use std::time::Duration;

use sqlx::{Acquire, postgres::PgConnectOptions};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};

use super::{
    migrate::{MigrationMode, migrate},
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

    // Strict Verify rejects unknown, dirty, missing and checksum-mismatched histories.
    sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (20260806000000, 'v0', true, '\\x00', 0)").execute(&pool).await.unwrap();
    assert!(
        migrate(&options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    assert!(
        migrate(&options, limits(), MigrationMode::Auto)
            .await
            .is_err()
    );
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version <> 1")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE _sqlx_migrations SET success = false")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        migrate(&options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    sqlx::query("UPDATE _sqlx_migrations SET success = true, checksum = '\\x00'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        migrate(&options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
    sqlx::query("DELETE FROM _sqlx_migrations")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        migrate(&options, limits(), MigrationMode::Verify)
            .await
            .is_err()
    );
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
