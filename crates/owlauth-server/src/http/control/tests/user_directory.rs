use axum::{Router, http::Method};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::{config, control, operator, postgres, request, router, service};
use crate::{
    http::server,
    service::server_api::{EmailData, ServerService},
};

const PRIMARY: &str = "primary@example.test";
const LOGIN: &str = "email-signin@example.test";
const OTHER: &str = "oidc@example.test";
const CANDIDATES: [(u128, &str, &str, i32); 5] = [
    (10, "oidc", OTHER, 1),
    (20, "email", "newer@example.test", 3),
    (30, "email", LOGIN, 2),
    (40, "email", "same-time@example.test", 2),
    (50, "oidc", PRIMARY, 4),
];

async fn seed_identities(pool: &PgPool, keys: &EmailData, project: Uuid, user: Uuid) {
    for (number, kind, address, day) in CANDIDATES {
        let id = Uuid::from_u128(number);
        let envelope = keys
            .0
            .seal(
                b"identity-email",
                &[project.as_bytes(), id.as_bytes()],
                address.as_bytes(),
            )
            .unwrap();
        sqlx::query(
            "INSERT INTO user_identities(project_id,id,user_id,provider_issuer,provider_subject,kind,
               verified_email_envelope,primary_profile,created_at)
             VALUES ($1,$2,$3,'test-issuer',$4,$5,$6,$7,timestamptz '2026-01-01 UTC' + $8::integer * interval '1 day')",
        )
        .bind(project)
        .bind(id)
        .bind(user)
        .bind(id.to_string())
        .bind(kind)
        .bind(envelope)
        .bind(address == PRIMARY)
        .bind(day)
        .execute(pool)
        .await
        .unwrap();
    }
    let digest = keys
        .0
        .digest(1, b"email-lookup", &[project.as_bytes()], OTHER.as_bytes())
        .unwrap();
    sqlx::query(
        "INSERT INTO email_identity_aliases(project_id,identity_id,digest_version,address_digest)
         VALUES ($1,$2,1,$3)",
    )
    .bind(project)
    .bind(Uuid::from_u128(10))
    .bind(digest.as_slice())
    .execute(pool)
    .await
    .unwrap();
}

async fn assert_user_mutations(app: &Router, pool: &PgPool, user_path: &str, project: Uuid) {
    let disable = format!("{user_path}/disable");
    let headers = [("idempotency-key", "disable-with-verified-email")];
    let input = json!({"expected_revision": 1});
    let (status, disabled) = request(
        app,
        Method::POST,
        &disable,
        &operator(),
        input.clone(),
        &headers,
    )
    .await;
    assert_eq!(status, 200, "{disabled}");
    assert_eq!(disabled["email"], PRIMARY);
    assert_eq!(disabled["status"], "disabled");
    let stored: Value = sqlx::query_scalar(
        "SELECT response_body FROM control_idempotency_records WHERE project_id=$1 AND operation='disableUser'",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(stored.get("email").is_none());

    sqlx::query("UPDATE user_identities SET verified_email_envelope=NULL WHERE project_id=$1 AND primary_profile")
        .bind(project).execute(pool).await.unwrap();
    let enabled = control(
        app,
        Method::POST,
        &format!("{user_path}/enable"),
        json!({"expected_revision": disabled["revision"]}),
        200,
    )
    .await;
    assert_eq!(
        enabled["email"], LOGIN,
        "select the oldest email identity, breaking ties by ID"
    );
    assert_eq!(enabled["status"], "active");

    sqlx::query("UPDATE user_identities SET verified_email_envelope=NULL WHERE project_id=$1 AND kind='email'")
        .bind(project).execute(pool).await.unwrap();
    let (status, replayed) =
        request(app, Method::POST, &disable, &operator(), input, &headers).await;
    assert_eq!(status, 200, "{replayed}");
    assert_eq!(replayed["revision"], disabled["revision"]);
    assert_eq!(replayed["status"], "disabled");
    assert_eq!(
        replayed["email"], OTHER,
        "replay reads the current verified email"
    );
    let active = control(app, Method::GET, user_path, Value::Null, 200).await;
    assert_eq!(active["status"], "active");
    assert_eq!(active["email"], OTHER);

    sqlx::query("UPDATE user_identities SET verified_email_envelope=decode('00','hex') WHERE project_id=$1 AND id=$2")
        .bind(project).bind(Uuid::from_u128(10)).execute(pool).await.unwrap();
    let (status, replayed) = request(
        app,
        Method::POST,
        &disable,
        &operator(),
        json!({"expected_revision": 1}),
        &headers,
    )
    .await;
    assert_eq!(status, 200, "{replayed}");
    assert_eq!(replayed["revision"], disabled["revision"]);
    assert_eq!(replayed.get("email"), Some(&Value::Null));
    let disabled = control(
        app,
        Method::POST,
        &disable,
        json!({"expected_revision": active["revision"]}),
        200,
    )
    .await;
    assert_eq!(disabled["status"], "disabled");
    assert_eq!(disabled.get("email"), Some(&Value::Null));
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT status FROM project_users WHERE project_id=$1 AND id=$2"
        )
        .bind(project)
        .bind(Uuid::from_u128(1))
        .fetch_one(pool)
        .await
        .unwrap(),
        "disabled"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "exercise the same directory fixture on Control and Server"
)]
async fn control_directory_exposes_only_verified_email() {
    let Some(config) = config(
        "http::control::tests::user_directory::control_directory_exposes_only_verified_email",
    ) else {
        return;
    };
    let Some((_db, pool)) = postgres().await else {
        return;
    };
    let server = server::full_router(ServerService {
        pool: pool.clone(),
        key_ring: config.server_key_digest_keys.clone(),
        email: EmailData(config.runtime_root_keys.clone()),
        auth_url: config.auth_url.clone(),
    });
    let (service, key, _) = service(config, pool.clone());
    let keys = service.email.clone();
    let app = router(service, key, false);
    let project = Uuid::new_v4();
    let other_project = Uuid::new_v4();
    let user = Uuid::from_u128(1);
    let no_email = Uuid::from_u128(2);
    let merged = Uuid::from_u128(3);
    let unverified = Uuid::from_u128(60);
    sqlx::query("INSERT INTO projects(id,public_id,name) VALUES ($1,'directory','Directory'),($2,'other','Other')")
        .bind(project).bind(other_project).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO project_users(project_id,id) VALUES ($1,$2),($1,$3),($4,$3)")
        .bind(project)
        .bind(user)
        .bind(no_email)
        .bind(other_project)
        .execute(&pool)
        .await
        .unwrap();
    seed_identities(&pool, &keys, project, user).await;
    seed_identities(&pool, &keys, other_project, no_email).await;
    sqlx::query("INSERT INTO user_identities(project_id,id,user_id,provider_issuer,provider_subject,kind,profile)
        VALUES ($1,$2,$3,'urn:owlauth:feishu:global:test','feishu-user','feishu',$4)")
        .bind(project).bind(unverified).bind(no_email).bind(json!({"email":"unverified@example.test"}))
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO user_merge_tombstones(project_id,merged_user_id,surviving_user_id) VALUES ($1,$2,$3)")
        .bind(project).bind(merged).bind(user).execute(&pool).await.unwrap();

    let collection = format!("/v1/projects/{project}/users");
    let user_path = format!("{collection}/{user}");
    let no_email_path = format!("{collection}/{no_email}");
    let tombstone_path = format!("{collection}/{merged}");
    let lookup_path = format!("{collection}/lookup");
    let page = control(&app, Method::GET, &collection, Value::Null, 200).await;
    let users = page["items"].as_array().unwrap();
    assert_eq!(users.len(), 2);
    assert_eq!(users[0]["id"], user.to_string());
    assert_eq!(users[0]["email"], PRIMARY);
    assert_eq!(users[1]["id"], no_email.to_string());
    assert_eq!(users[1].get("email"), Some(&Value::Null));
    assert_eq!(
        control(&app, Method::GET, &user_path, Value::Null, 200).await["email"],
        PRIMARY
    );
    let tombstone = control(&app, Method::GET, &tombstone_path, Value::Null, 200).await;
    assert_eq!(tombstone["status"], "merged");
    assert_eq!(tombstone.get("email"), Some(&Value::Null));
    let lookup_input = json!({"email": OTHER});
    let lookup = control(&app, Method::POST, &lookup_path, lookup_input.clone(), 200).await;
    assert_eq!(lookup["id"], user.to_string());
    assert_eq!(
        lookup["email"], PRIMARY,
        "lookup returns the selected email, not the alias"
    );

    let page = control(
        &app,
        Method::GET,
        &format!("{user_path}/identities"),
        Value::Null,
        200,
    )
    .await;
    let identities = page["items"].as_array().unwrap();
    assert_eq!(identities.len(), CANDIDATES.len());
    for (row, (number, _, address, _)) in identities.iter().zip(CANDIDATES) {
        assert_eq!(row["id"], Uuid::from_u128(number).to_string());
        assert_eq!(row["email"], address);
        assert!(row.get("verified_email_envelope").is_none());
    }
    let page = control(
        &app,
        Method::GET,
        &format!("{no_email_path}/identities"),
        Value::Null,
        200,
    )
    .await;
    assert_eq!(page["items"][0]["kind"], "feishu");
    assert_eq!(page["items"][0].get("email"), Some(&Value::Null));

    let key = control(
        &app,
        Method::POST,
        &format!("/v1/projects/{project}/server-keys"),
        json!({"name":"Directory boundary"}),
        201,
    )
    .await;
    let key = key["credential"].as_str().unwrap();
    for (method, path, input) in [
        (Method::GET, &user_path, Value::Null),
        (Method::POST, &lookup_path, lookup_input),
    ] {
        let (status, body) = request(&server, method, path, key, input, &[]).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["user_id"], user.to_string());
        assert!(body.get("email").is_none() && body.get("verified_email").is_none());
    }
    assert_user_mutations(&app, &pool, &user_path, project).await;
}
