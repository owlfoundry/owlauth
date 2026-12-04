//! Server API has independent state and authenticates inside the business read snapshot.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, FromRequest, MatchedPath, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use owlauth_types::server::{IntrospectTokenRequest, LookupUserByEmailRequest};
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use uuid::Uuid;

use super::{Plane, middleware::RequestContext};
use crate::{
    error::{AppError, ErrorKind},
    service::server_api::{Page, PageQuery, ServerService},
    telemetry::Metrics,
};

const USERS: &str = "/v1/projects/{project_id}/users";
const LOOKUP: &str = "/v1/projects/{project_id}/users/lookup";
const USER: &str = "/v1/projects/{project_id}/users/{user_id}";
const PROJECTION: &str = "/v1/projects/{project_id}/applications/{application_id}/users/{user_id}";
const INTROSPECT: &str = "/v1/projects/{project_id}/tokens/introspect";

pub(crate) fn full_router(service: ServerService) -> Router {
    Router::new()
        .route(USERS, get(dispatch))
        .route(LOOKUP, post(dispatch))
        .route(USER, get(dispatch))
        .route(PROJECTION, get(dispatch))
        .route(INTROSPECT, post(dispatch))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .with_state(service)
}

async fn dispatch(
    State(service): State<ServerService>,
    context: Option<Extension<RequestContext>>,
    Path(params): Path<HashMap<String, String>>,
    path: MatchedPath,
    request: Request,
) -> Response {
    let (id, metrics) = context.map_or_else(
        || (Uuid::new_v4().to_string(), Metrics::default()),
        |Extension(context)| (context.id, context.metrics),
    );
    let result = serve(&service, &params, path.as_str(), request, &metrics).await;
    if path.as_str() == INTROSPECT {
        metrics.introspection(
            result
                .as_ref()
                .map_err(|_| ())
                .and_then(|(_, active)| active.ok_or(())),
        );
    }
    let mut response = result.map_or_else(
        |error| super::error::response(&error, Plane::Server, &id),
        |(response, _)| response,
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}

async fn serve(
    service: &ServerService,
    params: &HashMap<String, String>,
    path: &str,
    request: Request,
    metrics: &Metrics,
) -> Result<(Response, Option<bool>), AppError> {
    let unauthorized = || AppError::new(ErrorKind::Unauthorized, "project server key");
    let uri = request.uri().clone();
    let admission: Result<_, AppError> = async {
        let project = path_uuid(params, "project_id").map_err(|_| unauthorized())?;
        let raw = authorization(request.headers())
            .ok_or_else(unauthorized)?
            .clone();
        // Buffer before taking a database connection; validation errors are returned after admission.
        let body = if request.method() == Method::POST {
            Some(read_json(request).await)
        } else {
            None
        };
        Ok((service.admit(project, credential(&raw)).await?, body))
    }
    .await;
    metrics.server_api_auth(admission.is_ok());
    let (mut read, body) = admission?;
    let mut active = None;
    let response = async {
        Ok(match path {
            USERS => {
                let Query(page) = Query::<PageQuery>::try_from_uri(&uri)
                    .map_err(|_| invalid("list users query"))?;
                Json(read.list(Page::parse_users(&page)?).await?).into_response()
            }
            LOOKUP => {
                let input: LookupUserByEmailRequest = decode(body.expect("POST route")?)?;
                Json(service.lookup(&mut read, &input.email).await?).into_response()
            }
            USER => Json(read.get(path_uuid(params, "user_id")?).await?).into_response(),
            PROJECTION => Json(
                service
                    .projection(
                        &mut read,
                        path_uuid(params, "application_id")?,
                        path_uuid(params, "user_id")?,
                    )
                    .await?,
            )
            .into_response(),
            INTROSPECT => {
                let input: IntrospectTokenRequest = decode(body.expect("POST route")?)?;
                let result = service
                    .introspect(
                        &mut read,
                        &input.token,
                        input.expected_application_id.as_deref(),
                    )
                    .await?;
                active = Some(result.active);
                Json(result).into_response()
            }
            _ => return Err(AppError::new(ErrorKind::NotFound, "server route")),
        })
    }
    .await;
    service.finish_read(read).await?;
    response.map(|response| (response, active))
}

pub(super) fn authorization(headers: &HeaderMap) -> Option<&HeaderValue> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    let (scheme, credential) = value.to_str().ok()?.split_once(' ')?;
    (values.next().is_none()
        && scheme.eq_ignore_ascii_case("bearer")
        && !credential.is_empty()
        && !credential
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == b','))
    .then_some(value)
}

pub(super) fn credential(header: &HeaderValue) -> &str {
    // Only called with a header already validated by `authorization`.
    header
        .to_str()
        .expect("validated text")
        .split_once(' ')
        .expect("validated scheme")
        .1
}

pub(super) fn path_uuid(params: &HashMap<String, String>, field: &str) -> Result<Uuid, AppError> {
    params
        .get(field)
        .and_then(|text| Uuid::parse_str(text).ok())
        .ok_or_else(|| invalid("path identifier"))
}

pub(super) async fn read_json(request: Request) -> Result<serde_json::Value, AppError> {
    Json::<serde_json::Value>::from_request(request, &())
        .await
        .map(|Json(input)| input)
        .map_err(|_| invalid("JSON body"))
}

pub(super) fn decode<T: DeserializeOwned>(input: serde_json::Value) -> Result<T, AppError> {
    serde_json::from_value(input).map_err(|_| invalid("JSON body fields"))
}

fn invalid(context: &'static str) -> AppError {
    AppError::new(ErrorKind::Invalid, context)
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        http::{HeaderMap, HeaderValue, Method, header},
    };
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use time::OffsetDateTime;
    use uuid::Uuid;

    use crate::{
        db::server_api::snapshot,
        http::control::tests::{AUTH, TIMEOUT, config, postgres, request},
        service::server_api::{EmailData, ServerCredential, ServerService},
    };

    #[test]
    fn bearer_header_is_single_and_bounded_to_one_credential() {
        let mut headers = HeaderMap::new();
        assert!(super::authorization(&headers).is_none());
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer opaque"),
        );
        assert_eq!(
            super::credential(super::authorization(&headers).unwrap()),
            "opaque"
        );
        headers.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer another"),
        );
        assert!(super::authorization(&headers).is_none());
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer opaque,another"),
        );
        assert!(super::authorization(&headers).is_none());
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end Server read and authorization journey"
    )]
    async fn server_reads_live_postgres_without_row_locks() {
        let Some(config) =
            config("http::server::tests::server_reads_live_postgres_without_row_locks")
        else {
            return;
        };
        let Some((_db, pool)) = postgres().await else {
            return;
        };
        let p = Uuid::new_v4();
        let other = Uuid::new_v4();
        let u = Uuid::new_v4();
        let merged = Uuid::new_v4();
        let a = Uuid::new_v4();
        let browser = Uuid::new_v4();
        let session = Uuid::new_v4();
        let identity = Uuid::new_v4();
        sqlx::query("INSERT INTO projects(id,public_id,name) VALUES($1,'project-public','Project'),($2,'other-project','Other')").bind(p).bind(other).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO applications(project_id,id,public_id,name) VALUES($1,$2,'app-public','Application')").bind(p).bind(a).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO project_users(project_id,id) VALUES($1,$2)")
            .bind(p)
            .bind(u)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO user_merge_tombstones(project_id,merged_user_id,surviving_user_id) VALUES($1,$2,$3)").bind(p).bind(merged).bind(u).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_identities(project_id,id,user_id,provider_issuer,provider_subject,kind) VALUES($1,$2,$3,'urn:owlauth:email','subject','email')")
            .bind(p).bind(identity).bind(u).execute(&pool).await.unwrap();
        let email = b"user@example.com";
        let digest = config
            .runtime_root_keys
            .digest(1, b"email-lookup", &[p.as_bytes()], email)
            .unwrap();
        sqlx::query("INSERT INTO email_identity_aliases(project_id,identity_id,digest_version,address_digest) VALUES($1,$2,1,$3)")
            .bind(p).bind(identity).bind(digest.as_slice()).execute(&pool).await.unwrap();
        let material = config
            .runtime_root_keys
            .seal(
                b"binding-email",
                &[p.as_bytes(), a.as_bytes(), u.as_bytes()],
                email,
            )
            .unwrap();
        sqlx::query("INSERT INTO application_user_bindings(project_id,application_id,user_id,projection,verified_email_envelope)
            VALUES($1,$2,$3,$4,$5)").bind(p).bind(a).bind(u).bind(json!({"display_name":"Demo","ignored":"private"})).bind(material).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO project_browser_sessions(project_id,id,user_id,cookie_digest,digest_version,project_revision,user_revision,expires_at,idle_expires_at)
            VALUES($1,$2,$3,$4,1,1,1,now()+interval '1 hour',now()+interval '1 hour')").bind(p).bind(browser).bind(u).bind([0_u8;32].as_slice()).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO application_sessions(project_id,id,application_id,user_id,browser_session_id,project_revision,application_revision,user_revision,browser_revision,refresh_expires_at,expires_at)
            VALUES($1,$2,$3,$4,$5,1,1,1,1,now()+interval '1 hour',now()+interval '1 hour')").bind(p).bind(session).bind(a).bind(u).bind(browser).execute(&pool).await.unwrap();
        let signer = SigningKey::from_bytes(&[64; 32]);
        sqlx::query("INSERT INTO project_signing_keys(project_id,id,key_id,provider_id,provider_format_version,public_key,status) VALUES($1,$2,'test-kid','software',1,$3,'active')")
            .bind(p).bind(Uuid::new_v4()).bind(signer.verifying_key().as_bytes().as_slice()).execute(&pool).await.unwrap();
        let key = ServerCredential::generate().unwrap();
        let digest = key.digest(&config.server_key_digest_keys, 1, p).unwrap();
        sqlx::query("INSERT INTO project_server_keys(project_id,id,key_id,display_prefix,name,digest_version,credential_digest)
            VALUES($1,$2,$3,$4,'Server',1,$5)").bind(p).bind(Uuid::new_v4()).bind(&key.key_id).bind(key.prefix()).bind(digest.as_slice()).execute(&pool).await.unwrap();
        let base = format!("/v1/projects/{p}");
        let users = format!("{base}/users");
        let secret = key.reveal();
        let capture = crate::telemetry::tests::Capture::start().await;
        let app = crate::http::shell(
            super::full_router(ServerService {
                pool: pool.clone(),
                key_ring: config.server_key_digest_keys,
                email: EmailData(config.runtime_root_keys),
                auth_url: config.auth_url,
            }),
            false,
            TIMEOUT,
        )
        .layer(axum::Extension(capture.metrics()));
        let wrong = request(
            &app,
            Method::GET,
            &format!("/v1/projects/{other}/users"),
            &secret,
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(wrong.0, 401);
        assert_eq!(
            request(
                &app,
                Method::GET,
                &users,
                "not-a-server-key",
                Value::Null,
                &[]
            )
            .await
            .0,
            401
        );
        let mut snapshot = snapshot(&pool).await.unwrap();
        let properties:(String,String)=sqlx::query_as("SELECT current_setting('transaction_isolation'),current_setting('transaction_read_only')").fetch_one(&mut *snapshot).await.unwrap();
        assert_eq!(properties, ("repeatable read".into(), "on".into()));
        snapshot.commit().await.unwrap();
        let mut lock = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM projects WHERE id=$1 FOR UPDATE")
            .bind(p)
            .execute(&mut *lock)
            .await
            .unwrap();
        sqlx::query("SELECT id FROM project_users WHERE project_id=$1 AND id=$2 FOR UPDATE")
            .bind(p)
            .bind(u)
            .execute(&mut *lock)
            .await
            .unwrap();
        let list = request(&app, Method::GET, &users, &secret, Value::Null, &[]).await;
        assert_eq!(list.0, 200, "{}", list.1);
        assert_eq!(list.1["items"][0]["user_id"], u.to_string());
        let lookup = request(
            &app,
            Method::POST,
            &format!("{users}/lookup"),
            &secret,
            json!({"email":" User@EXAMPLE.com "}),
            &[],
        )
        .await;
        assert_eq!(lookup.0, 200, "{}", lookup.1);
        assert_eq!(lookup.1["user_id"], u.to_string());
        let tombstone = request(
            &app,
            Method::GET,
            &format!("{users}/{merged}"),
            &secret,
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(tombstone.0, 200, "{}", tombstone.1);
        assert_eq!(tombstone.1["status"], "merged");
        assert_eq!(tombstone.1["merged_into_user_id"], u.to_string());
        let projection = request(
            &app,
            Method::GET,
            &format!("{base}/applications/{a}/users/{u}"),
            &secret,
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(projection.0, 200, "{}", projection.1);
        assert_eq!(projection.1["display_name"], "Demo");
        assert_eq!(projection.1["verified_email"], "user@example.com");
        assert!(projection.1.get("ignored").is_none());
        lock.rollback().await.unwrap();
        verify_users_cursor(&app, &pool, p, u, &users, &secret).await;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let token = sign(
            &signer,
            &json!({"iss":format!("{AUTH}projects/project-public"),"sub":u.to_string(),"aud":"project-public",
            "app_id":"app-public","typ":"access","claims_rev":1,"sid":session.to_string(),"iat":now,"nbf":now,"exp":now+300,"auth_time":now,"jti":Uuid::new_v4().to_string()}),
        );
        let introspect = format!("{base}/tokens/introspect");
        let valid = request(
            &app,
            Method::POST,
            &introspect,
            &secret,
            json!({"token":token,"expected_application_id":a.to_string()}),
            &[],
        )
        .await;
        assert_eq!(valid.0, 200, "{}", valid.1);
        assert_eq!(valid.1["active"], true);
        let wrong = request(
            &app,
            Method::POST,
            &introspect,
            &secret,
            json!({"token":token,"expected_application_id":"not-the-app"}),
            &[],
        )
        .await;
        assert_eq!(wrong, (200, json!({"active":false})));
        sqlx::query("UPDATE project_browser_sessions SET revoked_at=now(),security_revision=2 WHERE project_id=$1 AND id=$2").bind(p).bind(browser).execute(&pool).await.unwrap();
        assert_eq!(
            request(
                &app,
                Method::POST,
                &introspect,
                &secret,
                json!({"token":token}),
                &[]
            )
            .await,
            (200, json!({"active":false}))
        );
        sqlx::query("UPDATE applications SET status='disabled',security_revision=2 WHERE project_id=$1 AND id=$2")
            .bind(p).bind(a).execute(&pool).await.unwrap();
        let hidden = request(
            &app,
            Method::GET,
            &format!("{base}/applications/{a}/users/{u}"),
            &secret,
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(hidden.0, 404);
        sqlx::query("UPDATE project_server_keys SET revoked_at=now() WHERE key_id=$1")
            .bind(&key.key_id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            request(&app, Method::GET, &users, &secret, Value::Null, &[])
                .await
                .0,
            401
        );
        let snapshot = capture.finish().await;
        assert_eq!(
            snapshot.value(
                "owlauth_token_introspections_total",
                &[("outcome", "active")]
            ),
            Some(1.0)
        );
        assert_eq!(
            snapshot.value(
                "owlauth_token_introspections_total",
                &[("outcome", "inactive")]
            ),
            Some(2.0)
        );
        assert!(
            snapshot
                .value("owlauth_server_api_auth_total", &[("outcome", "rejected")])
                .unwrap()
                >= 2.0
        );
        assert_eq!(
            snapshot.value(
                "owlauth_http_requests_total",
                &[
                    ("plane", "server"),
                    ("route", super::INTROSPECT),
                    ("method", "POST"),
                    ("status_class", "2xx")
                ]
            ),
            Some(3.0)
        );
        assert_eq!(
            snapshot.value(
                "owlauth_http_request_duration_seconds_count",
                &[("plane", "server"), ("route_group", "server_introspect")]
            ),
            Some(3.0)
        );
        assert!(!snapshot.has_label_fragment(&p.to_string()));
        assert!(!snapshot.has_label_fragment(&session.to_string()));
    }

    fn sign(signer: &SigningKey, value: &Value) -> String {
        let head = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"EdDSA","kid":"test-kid"}"#);
        let body = URL_SAFE_NO_PAD.encode(value.to_string());
        let claims_input = format!("{head}.{body}");
        let signature = signer.sign(claims_input.as_bytes());
        format!(
            "{claims_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    async fn verify_users_cursor(
        router: &Router,
        pool: &PgPool,
        project: Uuid,
        first: Uuid,
        path: &str,
        key: &str,
    ) {
        let same_time = Uuid::max();
        let later = Uuid::nil();
        sqlx::query("UPDATE project_users SET created_at='2025-01-01 00:00:00Z' WHERE project_id=$1 AND id=$2")
            .bind(project).bind(first).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO project_users(project_id,id,created_at) VALUES($1,$2,'2025-01-01 00:00:00Z')")
            .bind(project).bind(same_time).execute(pool).await.unwrap();
        let (s, a) = request(
            router,
            Method::GET,
            &format!("{path}?limit=1"),
            key,
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(s, 200, "{a}");
        assert_eq!(a["items"][0]["user_id"], first.to_string());
        sqlx::query("INSERT INTO project_users(project_id,id,created_at) VALUES($1,$2,'2025-01-02 00:00:00Z')")
            .bind(project).bind(later).execute(pool).await.unwrap();
        let cursor = a["next_cursor"].as_str().unwrap();
        let (s, b) = request(
            router,
            Method::GET,
            &format!("{path}?limit=1&cursor={cursor}"),
            key,
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["items"][0]["user_id"], same_time.to_string());
        let cursor = b["next_cursor"].as_str().unwrap();
        let (s, c) = request(
            router,
            Method::GET,
            &format!("{path}?limit=1&cursor={cursor}"),
            key,
            Value::Null,
            &[],
        )
        .await;
        assert_eq!(s, 200, "{c}");
        assert_eq!(c["items"][0]["user_id"], later.to_string());
        assert!(c["next_cursor"].is_null());
    }
}
