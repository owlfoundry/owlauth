use std::time::Duration;

use sqlx::{Acquire, migrate::Migrator, postgres::PgConnectOptions};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};

use super::{
    migrate::{MIGRATOR, MigrationMode, migrate},
    pool::{PoolLimits, connect_pool},
};
use crate::error::{AppError, ErrorKind};

async fn postgres() -> Option<(ContainerAsync<GenericImage>, PgConnectOptions)> {
    let started = GenericImage::new("postgres", "17-bookworm")
        .with_exposed_port(5432.tcp())
        .with_wait_for(WaitFor::message_on_stdout(
            "PostgreSQL init process complete; ready for start up.",
        ))
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        .with_env_var("POSTGRES_DB", "owlauth_test")
        .with_env_var("POSTGRES_USER", "owlauth")
        .with_env_var("POSTGRES_PASSWORD", "owlauth_test")
        .start()
        .await;
    let container = match started {
        Ok(container) => container,
        Err(error) => {
            assert!(
                !std::env::var("OWLAUTH_REQUIRE_DOCKER").is_ok_and(|value| value == "1"),
                "required PostgreSQL container failed to start: {error}"
            );
            eprintln!("skipping PostgreSQL integration test: {error}");
            return None;
        }
    };
    let options = PgConnectOptions::new_without_pgpass()
        .host(&container.get_host().await.unwrap().to_string())
        .port(container.get_host_port_ipv4(5432).await.unwrap())
        .username("owlauth")
        .password("owlauth_test")
        .database("owlauth_test");
    Some((container, options))
}

fn limits() -> PoolLimits {
    PoolLimits {
        acquire: Duration::from_secs(5),
        lock: Duration::from_secs(2),
        statement: Duration::from_secs(10),
        idle_transaction: Duration::from_secs(2),
        idle_connection: Duration::from_mins(1),
    }
}

#[tokio::test]
async fn clean_migration_has_strict_history_and_indexed_foreign_keys() {
    let Some((_container, options)) = postgres().await else {
        return;
    };
    assert!(
        migrate(&options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    let (first, concurrent) = tokio::join!(
        migrate(&options, limits(), MigrationMode::Auto),
        migrate(&options, limits(), MigrationMode::Auto)
    );
    first.unwrap();
    concurrent.unwrap();
    migrate(&options, limits(), MigrationMode::Verify)
        .await
        .unwrap();
    let pool = connect_pool(&options, 2, limits(), "migration-test")
        .await
        .unwrap();
    let triggers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON t.tgrelid = c.oid
         JOIN pg_namespace n ON c.relnamespace = n.oid WHERE n.nspname = 'public' AND NOT t.tgisinternal",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(triggers, 0);
    let foreign_keys: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND connamespace = 'public'::regnamespace").fetch_one(&pool).await.unwrap();
    assert!(
        foreign_keys >= 30,
        "proof must inspect the actual application schema"
    );
    let unsupported: Vec<String> = sqlx::query_scalar(
        "SELECT fk.conrelid::regclass::text || '.' || fk.conname
         FROM pg_constraint fk
         WHERE fk.contype = 'f' AND fk.connamespace = 'public'::regnamespace
           AND NOT EXISTS (
             SELECT 1 FROM pg_index ix JOIN pg_class ci ON ci.oid = ix.indexrelid
             JOIN pg_am am ON am.oid = ci.relam
             WHERE ix.indrelid = fk.conrelid AND am.amname = 'btree'
               AND ix.indisvalid AND ix.indisready AND ix.indpred IS NULL
               AND ix.indnkeyatts >= cardinality(fk.conkey)
               AND ARRAY(SELECT ix.indkey[pos] FROM generate_series(0, cardinality(fk.conkey) - 1) pos) = fk.conkey
           ) ORDER BY 1",
    ).fetch_all(&pool).await.unwrap();
    assert!(
        unsupported.is_empty(),
        "foreign keys without a B-tree prefix: {unsupported:?}"
    );
    println!("PostgreSQL 17 verified {foreign_keys} foreign keys and {triggers} business triggers");

    assert_rejects_invalid_history(&options, &pool).await;
}

async fn assert_rejects_invalid_history(options: &PgConnectOptions, pool: &sqlx::PgPool) {
    // Strict Verify rejects unknown, dirty, missing and checksum-mismatched histories.
    sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (20260806000000, 'v0', true, '\\x00', 0)").execute(pool).await.unwrap();
    assert!(
        migrate(options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    assert!(
        migrate(options, limits(), MigrationMode::Auto)
            .await
            .is_err()
    );
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version=3")
        .execute(pool)
        .await
        .unwrap();
    assert!(
        migrate(options, limits(), MigrationMode::Verify)
            .await
            .is_err(),
        "missing presentation migration"
    );
    // Restore the removed history row before checking dirty and checksum-only failures.
    let added = MIGRATOR
        .iter()
        .find(|migration| migration.version == 3)
        .unwrap();
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version,description,success,checksum,execution_time)
        VALUES ($1,$2,true,$3,0)",
    )
    .bind(added.version)
    .bind(added.description.as_ref())
    .bind(added.checksum.as_ref())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE _sqlx_migrations SET success=false WHERE version=1")
        .execute(pool)
        .await
        .unwrap();
    assert!(
        migrate(options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    sqlx::query(
        "UPDATE _sqlx_migrations SET success=true, checksum=decode('00','hex') WHERE version=1",
    )
    .execute(pool)
    .await
    .unwrap();
    assert!(
        migrate(options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    sqlx::query("DELETE FROM _sqlx_migrations")
        .execute(pool)
        .await
        .unwrap();
    assert!(
        migrate(options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn upgrades_deployed_v1_provider_options_with_defaults_and_preserves_history() {
    let Some((_container, options)) = postgres().await else {
        return;
    };
    let pool = connect_pool(&options, 2, limits(), "oidc-upgrade")
        .await
        .unwrap();
    migrations_through(1).run(&pool).await.unwrap();
    let project = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO projects (id,public_id,name) VALUES ($1,'prj_upgrade','upgrade')")
        .bind(project)
        .execute(&pool)
        .await
        .unwrap();
    for (kind, issuer) in [
        ("oidc", "https://issuer.example"),
        ("github", "https://github.com"),
    ] {
        sqlx::query(
            "INSERT INTO provider_configurations
            (project_id,id,provider_key,kind,display_name,issuer,client_id,security_revision)
            VALUES ($1,$2,$3,$3,$3,$4,'client',8)",
        )
        .bind(project)
        .bind(uuid::Uuid::new_v4())
        .bind(kind)
        .bind(issuer)
        .execute(&pool)
        .await
        .unwrap();
    }
    assert!(
        migrate(&options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    migrate(&options, limits(), MigrationMode::Auto)
        .await
        .unwrap();
    migrate(&options, limits(), MigrationMode::Verify)
        .await
        .unwrap();
    let rows: Vec<(String, String, String, i64)> = sqlx::query_as("SELECT kind,pkce_metadata_policy,
        token_endpoint_auth_method,security_revision FROM provider_configurations WHERE project_id=$1 ORDER BY kind")
        .bind(project).fetch_all(&pool).await.unwrap();
    assert_eq!(
        rows,
        ["github", "oidc"].map(|kind| (
            kind.to_owned(),
            "require_s256_metadata".to_owned(),
            "auto".to_owned(),
            8
        ))
    );
    let github = sqlx::query(
        "UPDATE provider_configurations SET token_endpoint_auth_method='client_secret_basic'
        WHERE project_id=$1 AND kind='github'",
    )
    .bind(project)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        github.as_database_error().unwrap().constraint(),
        Some("provider_configurations_oidc_options_check")
    );
    let n = sqlx::query(
        "UPDATE provider_configurations SET token_endpoint_auth_method='client_secret_post',
        pkce_metadata_policy='operator_verified_s256' WHERE project_id=$1 AND kind='oidc'",
    )
    .bind(project)
    .execute(&pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(n, 1);
}

fn migrations_through(version: i64) -> Migrator {
    Migrator::with_migrations(
        MIGRATOR
            .iter()
            .filter(|migration| migration.version <= version)
            .cloned()
            .collect(),
    )
}

#[tokio::test]
async fn session_policy_migration_preserves_an_existing_v1_application_and_session() {
    let Some((_container, options)) = postgres().await else {
        return;
    };
    let pool = connect_pool(&options, 2, limits(), "session-policy-upgrade")
        .await
        .unwrap();
    migrations_through(1).run(&pool).await.unwrap();
    let (project, application) = super::sessions::tests::app(&pool).await;
    let user = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO project_users (project_id,id) VALUES ($1,$2)")
        .bind(project)
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    let session = super::sessions::tests::seed_session(&pool, project, application, user).await;
    let before: time::OffsetDateTime = sqlx::query_scalar(
        "SELECT expires_at FROM application_sessions WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(session)
    .fetch_one(&pool)
    .await
    .unwrap();

    migrate(&options, limits(), MigrationMode::Auto)
        .await
        .unwrap();
    migrate(&options, limits(), MigrationMode::Verify)
        .await
        .unwrap();
    let app: (i64, i64, Option<i32>, Option<i32>, bool) = sqlx::query_as(
        "SELECT security_revision,session_policy_revision,session_idle_seconds,session_max_seconds,session_unbounded
        FROM applications WHERE project_id=$1 AND id=$2",
    ).bind(project).bind(application).fetch_one(&pool).await.unwrap();
    assert_eq!(app, (1, 1, None, None, false));
    let row: (
        time::OffsetDateTime,
        Option<i64>,
        Option<i32>,
        Option<time::OffsetDateTime>,
    ) = sqlx::query_as(
        "SELECT expires_at,session_policy_revision,idle_window_seconds,absolute_expires_at
        FROM application_sessions WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(session)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row, (before, None, None, None));
}

#[tokio::test]
async fn hosted_presentation_upgrades_an_applied_v1_without_changing_security() {
    assert_presentation_upgrade(1).await;
}

#[tokio::test]
async fn hosted_presentation_preserves_deployed_oidc_options() {
    assert_presentation_upgrade(2).await;
}

async fn assert_presentation_upgrade(deployed_version: i64) {
    let Some((_container, options)) = postgres().await else {
        return;
    };
    let pool = connect_pool(&options, 2, limits(), "presentation-upgrade")
        .await
        .unwrap();
    migrations_through(deployed_version)
        .run(&pool)
        .await
        .unwrap();
    let project = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO projects(id,public_id,name,security_revision) VALUES($1,'prj_deployed','Deployed',7)")
        .bind(project).execute(&pool).await.unwrap();
    if deployed_version == 2 {
        sqlx::query("INSERT INTO provider_configurations
            (project_id,id,provider_key,kind,display_name,issuer,client_id,pkce_metadata_policy,token_endpoint_auth_method,security_revision)
            VALUES ($1,$2,'work','oidc','Work','https://issuer.example','client','operator_verified_s256','client_secret_post',8)")
            .bind(project).bind(uuid::Uuid::new_v4()).execute(&pool).await.unwrap();
    }
    assert!(
        migrate(&options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    migrate(&options, limits(), MigrationMode::Auto)
        .await
        .unwrap();
    migrate(&options, limits(), MigrationMode::Verify)
        .await
        .unwrap();
    let existing: (String, String, String, bool, String, i64, i64) = sqlx::query_as(
        "SELECT accent_theme,color_scheme,surface_style,show_powered_by,default_locale,presentation_revision,security_revision
         FROM projects WHERE public_id='prj_deployed'",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(
        existing,
        (
            "teal".into(),
            "system".into(),
            "grid".into(),
            true,
            "en".into(),
            1,
            7
        )
    );
    if deployed_version == 2 {
        let provider: (String, String, i64) = sqlx::query_as(
            "SELECT pkce_metadata_policy,token_endpoint_auth_method,security_revision FROM provider_configurations WHERE project_id=$1",
        ).bind(project).fetch_one(&pool).await.unwrap();
        assert_eq!(
            provider,
            (
                "operator_verified_s256".into(),
                "client_secret_post".into(),
                8
            )
        );
    }
    assert!(
        sqlx::query(
            "UPDATE projects SET default_locale='unsupported' WHERE public_id='prj_deployed'"
        )
        .execute(&pool)
        .await
        .unwrap_err()
        .as_database_error()
        .is_some_and(|error| error.code().as_deref() == Some("23514"))
    );
}

#[tokio::test]
async fn feishu_provider_upgrades_deployed_0003_and_enforces_kind_and_tenant() {
    let Some((_container, options)) = postgres().await else {
        return;
    };
    let pool = connect_pool(&options, 2, limits(), "feishu-upgrade")
        .await
        .unwrap();
    migrations_through(3).run(&pool).await.unwrap();
    let project = uuid::Uuid::new_v4();
    let provider = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects(id,public_id,name,default_locale,presentation_revision)
        VALUES($1,'prj_feishu_upgrade','Deployed','ja',7)",
    )
    .bind(project)
    .execute(&pool)
    .await
    .unwrap();
    let insert = "INSERT INTO provider_configurations
        (project_id,id,provider_key,kind,display_name,issuer,client_id,security_revision)
        VALUES ($1,$2,$3,$3,$3,$4,'app-id',8)";
    sqlx::query(insert)
        .bind(project)
        .bind(provider)
        .bind("github")
        .bind("https://github.com")
        .execute(&pool)
        .await
        .unwrap();
    migrate(&options, limits(), MigrationMode::Auto)
        .await
        .unwrap();
    migrate(&options, limits(), MigrationMode::Verify)
        .await
        .unwrap();
    let preserved: (i64, Option<String>, String, i64) = sqlx::query_as(
        "SELECT c.security_revision,c.expected_tenant_key,p.default_locale,p.presentation_revision
         FROM provider_configurations c JOIN projects p ON p.id=c.project_id WHERE c.id=$1",
    )
    .bind(provider)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(preserved, (8, None, "ja".into(), 7));
    let feishu = uuid::Uuid::new_v4();
    sqlx::query(insert)
        .bind(project)
        .bind(feishu)
        .bind("feishu")
        .bind("https://open.feishu.cn")
        .execute(&pool)
        .await
        .unwrap();
    let update = "UPDATE provider_configurations SET expected_tenant_key=$2 WHERE id=$1";
    sqlx::query(update)
        .bind(feishu)
        .bind("tenant")
        .execute(&pool)
        .await
        .unwrap();
    for (id, value) in [
        (provider, "tenant".to_owned()),
        (feishu, String::new()),
        (feishu, "t".repeat(129)),
    ] {
        let error = sqlx::query(update)
            .bind(id)
            .bind(value)
            .execute(&pool)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().unwrap().constraint(),
            Some("provider_configurations_expected_tenant_key_check")
        );
    }
    let error = sqlx::query("UPDATE provider_configurations SET token_endpoint_auth_method='client_secret_basic' WHERE id=$1")
        .bind(feishu).execute(&pool).await.unwrap_err();
    assert_eq!(
        error.as_database_error().unwrap().constraint(),
        Some("provider_configurations_oidc_options_check")
    );
    let user = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO project_users(project_id,id) VALUES($1,$2)")
        .bind(project)
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    for issuer in [
        "urn:owlauth:feishu:feishu:app1",
        "urn:owlauth:feishu:feishu:app2",
        "urn:owlauth:feishu:lark:app1",
    ] {
        sqlx::query("INSERT INTO user_identities(project_id,id,user_id,provider_id,kind,provider_issuer,provider_subject)
          VALUES($1,$2,$3,$4,'feishu',$5,'same-open-id')")
            .bind(project).bind(uuid::Uuid::new_v4()).bind(user).bind(feishu).bind(issuer)
            .execute(&pool).await.unwrap();
    }
}

#[tokio::test]
async fn serving_pool_releases_all_idle_connections_and_can_reconnect() {
    let Some((_container, options)) = postgres().await else {
        return;
    };
    let limits = PoolLimits {
        idle_connection: Duration::from_secs(1),
        ..limits()
    };
    let pool = connect_pool(&options, 2, limits, "idle-pool-test")
        .await
        .unwrap();
    let conn = pool.acquire().await.unwrap();
    assert_eq!(pool.size(), 1);
    drop(conn);
    tokio::time::timeout(Duration::from_secs(4), async {
        while pool.size() > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the pool should shrink to zero");
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn all_serving_timeouts_are_enforced_by_postgres() {
    let Some((_container, options)) = postgres().await else {
        return;
    };
    let limits = PoolLimits {
        acquire: Duration::from_secs(5),
        lock: Duration::from_millis(150),
        statement: Duration::from_millis(350),
        idle_transaction: Duration::from_secs(1),
        idle_connection: Duration::from_mins(1),
    };
    let pool = connect_pool(&options, 3, limits, "timeouts-test")
        .await
        .unwrap();
    sqlx::query("CREATE TABLE lock_target (id integer PRIMARY KEY)")
        .execute(&pool)
        .await
        .unwrap();
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE lock_target IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let lock = sqlx::query("SELECT id FROM lock_target")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(
        lock.as_database_error().unwrap().code().as_deref(),
        Some("55P03")
    );
    assert_eq!(AppError::from(lock).kind(), ErrorKind::Unavailable);
    blocker.rollback().await.unwrap();

    let statement = sqlx::query("SELECT pg_sleep(2)")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(
        statement.as_database_error().unwrap().code().as_deref(),
        Some("57014")
    );
    assert_eq!(AppError::from(statement).kind(), ErrorKind::Unavailable);

    let mut idle = pool.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *idle)
        .await
        .unwrap();
    let mut idle_transaction = idle.begin().await.unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let alive: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)")
                    .bind(pid)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("PostgreSQL should terminate the idle transaction");
    let idle_error = sqlx::query("SELECT 1")
        .execute(&mut *idle_transaction)
        .await
        .unwrap_err();
    assert_eq!(AppError::from(idle_error).kind(), ErrorKind::Unavailable);
    println!(
        "PostgreSQL 17 enforced lock_timeout=55P03, statement_timeout=57014, idle_in_transaction_session_timeout=backend termination"
    );
}
