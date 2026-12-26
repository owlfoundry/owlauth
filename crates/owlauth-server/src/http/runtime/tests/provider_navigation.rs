use super::*;

const APP_STATE: &str = "client state & /";
const APP_REDIRECT: &str = "https://app.example/cb?keep=1&error=registered";

async fn allow_query_redirect(pool: &PgPool, project: Uuid) {
    sqlx::query("UPDATE applications SET redirect_uris=ARRAY[$2] WHERE project_id=$1")
        .bind(project)
        .bind(APP_REDIRECT)
        .execute(pool)
        .await
        .unwrap();
}

async fn start_pinned(router: &Router, provider: &str) -> Url {
    start_login(router, Some(provider)).await
}

async fn start_login(router: &Router, provider: Option<&str>) -> Url {
    let response = request(router, Method::POST, "/v1/projects/prj_test/auth/login/start", None,
        Some(json!({"application_id":"app_test","publishable_key":"pk_test","redirect_uri":APP_REDIRECT,
            "pkce_challenge":URL_SAFE_NO_PAD.encode(Sha256::digest("v".repeat(43))),"state":APP_STATE,"ui_locale":"ja","provider_key":provider}))).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    Url::parse(body(response).await["hosted_url"].as_str().unwrap()).unwrap()
}

fn location(response: &Response) -> Url {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap()
}

fn callback_path(authorization: &Url, key: &str, query: &str) -> String {
    let state = authorization
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1;
    format!("/projects/prj_test/auth/callback/{key}?state={state}&{query}")
}

fn assert_error_return(response: &Response, code: &str) {
    let url = location(response);
    assert_eq!(url.origin().ascii_serialization(), "https://app.example");
    assert_eq!(url.path(), "/cb");
    assert_eq!(
        url.query_pairs().collect::<Vec<_>>(),
        vec![
            ("keep".into(), "1".into()),
            ("error".into(), code.into()),
            ("state".into(), APP_STATE.into())
        ]
    );
    assert!(
        !cookies(response)
            .any(|cookie| cookie.starts_with("owl_browser=") || cookie.starts_with("owl_lu_"))
    );
}

async fn assert_prefetch_does_not_launch(
    router: &Router,
    pool: &PgPool,
    project: Uuid,
    path: &str,
) {
    for (name, value) in [
        ("Sec-Purpose", "PREFETCH;prerender"),
        ("Purpose", "PreFetch"),
    ] {
        let prefetched = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::ACCEPT, "text/html")
                    .header(name, value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prefetched.status(), StatusCode::BAD_REQUEST);
        assert!(prefetched.headers().get(header::LOCATION).is_none());
        assert_eq!(cookies(&prefetched).count(), 0);
    }
    let untouched: bool = sqlx::query_scalar(
        "SELECT browser_binding_version IS NULL FROM auth_interactions WHERE project_id=$1",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(untouched);
    let callbacks: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provider_callback_states WHERE project_id=$1")
            .bind(project)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(callbacks, 0);
}

#[tokio::test]
async fn html_pin_rejects_prefetch_then_redirects_with_binding_and_completes_handoff() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let capture = crate::telemetry::tests::Capture::start().await;
    let router = runtime(
        &pool,
        keys("runtime", 1),
        add_github(&pool, project, application).await,
    )
    .layer(Extension(capture.metrics()));
    let hosted = start_pinned(&router, "github").await;
    assert_prefetch_does_not_launch(&router, &pool, project, hosted.path()).await;

    let retired = format!("{BROWSER}=99.{}", "A".repeat(43));
    let launch = document(&router, hosted.path(), &retired).await;
    let authorization = location(&launch);
    assert_eq!(authorization.host_str(), Some("upstream.example"));
    assert_eq!(launch.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(launch.headers()[header::VARY], "Accept");
    assert!(launch.headers().get(header::CONTENT_TYPE).is_none());
    let cookie = cookies(&launch)
        .find(|value| value.starts_with("owl_interaction="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let interaction = hosted
        .path()
        .rsplit('/')
        .next()
        .unwrap()
        .split('.')
        .next()
        .unwrap();
    for (path, age) in [
        ("/auth".into(), 1800),
        (
            format!("/v1/projects/prj_test/auth/interactions/{interaction}"),
            600,
        ),
        ("/projects/prj_test/auth/callback".into(), 1800),
    ] {
        assert!(
            cookies(&launch).any(|value| value.starts_with(&format!("{cookie};"))
                && value.contains(&format!(
                    "Path={path}; HttpOnly; SameSite=Lax; Max-Age={age}; Secure"
                )))
        );
    }
    assert!(
        cookies(&launch)
            .any(|value| value.starts_with("owl_browser=;") && value.contains("Max-Age=0"))
    );
    assert!(to_bytes(launch.into_body(), 1024).await.unwrap().is_empty());
    let callback = callback_path(&authorization, "github", "code=mock-code");
    let completed = location(&document(&router, &callback, &cookie).await);
    assert_eq!(
        completed.origin().ascii_serialization(),
        "https://app.example"
    );
    let params: std::collections::BTreeMap<_, _> = completed.query_pairs().collect();
    assert_eq!(params["state"], APP_STATE);
    assert!(!params.contains_key("code"));
    assert_hosted_error_headers(
        &document(&router, &callback, &cookie).await,
        StatusCode::UNAUTHORIZED,
    );
    let exchanged = request(&router, Method::POST, "/v1/projects/prj_test/auth/handoff/exchange", None,
        Some(json!({"application_id":"app_test","handoff_code":params["handoff_code"], "pkce_verifier":"v".repeat(43)}))).await;
    assert_eq!(
        exchanged.status(),
        StatusCode::OK,
        "{}",
        body(exchanged).await
    );
    assert_completed_revisits(&router, &pool, project, hosted.path(), &callback, &cookie).await;
    let metrics = capture.finish().await;
    for (outcome, count) in [("success", Some(1.0)), ("invalid", None)] {
        assert_eq!(
            metrics.value(
                "owlauth_auth_events_total",
                &[("flow", "provider_redirect"), ("outcome", outcome)]
            ),
            count
        );
    }
}

#[tokio::test]
async fn json_pin_bootstrap_preserves_binding_and_html_requires_its_cookie() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let router = runtime(
        &pool,
        keys("runtime", 1),
        add_github(&pool, project, application).await,
    );
    let hosted = start_pinned(&router, "github").await;
    let json = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(hosted.path())
                .header(header::ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json.status(), StatusCode::OK);
    let cookie = first_cookie_pair(&json);
    assert_eq!(body(json).await["selected_provider_key"], "github");
    let unauthorized = document(&router, hosted.path(), "").await;
    assert_hosted_error_headers(&unauthorized, StatusCode::UNAUTHORIZED);
    let redirected = document(&router, hosted.path(), &cookie).await;
    assert_eq!(location(&redirected).host_str(), Some("upstream.example"));
    assert_eq!(cookies(&redirected).count(), 0);
    assert_hosted_error_headers(
        &document(&router, hosted.path(), &cookie).await,
        StatusCode::UNAUTHORIZED,
    );
}

#[tokio::test]
async fn callback_prefetch_does_not_consume_state_or_close_login() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let router = runtime(
        &pool,
        keys("runtime", 1),
        add_github(&pool, project, application).await,
    );
    let hosted = start_pinned(&router, "github").await;
    let launch = document(&router, hosted.path(), "").await;
    let callback = callback_path(&location(&launch), "github", "error=access_denied");
    let cookie = first_cookie_pair(&launch);
    for (name, value) in [
        ("Sec-Purpose", "prefetch;prerender"),
        ("Purpose", "PreFetch"),
    ] {
        let prefetched = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&callback)
                    .header(header::ACCEPT, "text/html")
                    .header(header::COOKIE, &cookie)
                    .header(name, value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_hosted_error_headers(&prefetched, StatusCode::BAD_REQUEST);
        assert_eq!(cookies(&prefetched).count(), 0);
        let stored: (String, bool) = sqlx::query_as(
            "SELECT i.status, c.consumed_at IS NULL FROM auth_interactions i
             JOIN provider_callback_states c ON (i.project_id,i.id)=(c.project_id,c.interaction_id)
             WHERE i.project_id=$1 AND i.id=$2",
        )
        .bind(project)
        .bind(interaction_id(hosted.path()))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored, ("started".into(), true));
    }
    assert_error_return(
        &document(&router, &callback, &cookie).await,
        "access_denied",
    );
    assert_cancelled(&router, &pool, project, hosted.path(), &callback, &cookie).await;
}

#[tokio::test]
async fn github_cancellation_requires_valid_state_and_browser_binding() {
    check_denied("github").await;
}

#[tokio::test]
async fn google_cancellation_requires_valid_state_and_browser_binding() {
    check_denied("google").await;
}

async fn check_denied(provider: &str) {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let custody = add_github(&pool, project, application).await;
    if provider == "google" {
        sqlx::query("UPDATE provider_configurations SET provider_key='google', kind='oidc', issuer='https://accounts.google.com' WHERE project_id=$1")
            .bind(project).execute(&pool).await.unwrap();
    }
    let router = runtime(&pool, keys("runtime", 1), custody);
    let untrusted = "error=access_denied&error_description=private-upstream-detail";
    for (query, expected) in [
        (untrusted, "access_denied"),
        (
            "error=private-upstream-error&error_description=private-upstream-detail",
            "provider_error",
        ),
    ] {
        let hosted = start_pinned(&router, provider).await;
        let launch = document(&router, hosted.path(), "").await;
        let cookie = first_cookie_pair(&launch);
        let callback = callback_path(&location(&launch), provider, query);
        let incorrect = format!("/projects/prj_test/auth/callback/{provider}?state=bad&{query}");
        assert_hosted_error_headers(
            &document(&router, &incorrect, &cookie).await,
            StatusCode::UNAUTHORIZED,
        );
        assert_hosted_error_headers(
            &document(&router, &callback, "owl_interaction=invalid").await,
            StatusCode::UNAUTHORIZED,
        );
        let denied = document(&router, &callback, &cookie).await;
        assert_error_return(&denied, expected);
        assert_cancelled(&router, &pool, project, hosted.path(), &callback, &cookie).await;
    }
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM project_users WHERE project_id=$1")
        .bind(project)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
}

#[tokio::test]
async fn provider_failures_return_only_to_the_live_registered_callback() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let router = runtime(
        &pool,
        keys("runtime", 1),
        add_github(&pool, project, application).await,
    );
    for (query, expected) in [
        ("code=unavailable-code", "provider_unavailable"),
        ("code=invalid-code", "provider_error"),
    ] {
        let hosted = start_pinned(&router, "github").await;
        let launch = document(&router, hosted.path(), "").await;
        let cookie = first_cookie_pair(&launch);
        let callback = callback_path(&location(&launch), "github", query);
        assert_error_return(&document(&router, &callback, &cookie).await, expected);
        assert_cancelled(&router, &pool, project, hosted.path(), &callback, &cookie).await;
    }
    let hosted = start_pinned(&router, "github").await;
    let launched = document(&router, hosted.path(), "").await;
    let callback = callback_path(&location(&launched), "github", "error=access_denied");
    sqlx::query("UPDATE applications SET redirect_uris=ARRAY['https://other.example/cb'] WHERE project_id=$1")
        .bind(project).execute(&pool).await.unwrap();
    assert_hosted_error_headers(
        &document(&router, &callback, &first_cookie_pair(&launched)).await,
        StatusCode::UNAUTHORIZED,
    );
}

#[tokio::test]
async fn unavailable_pinned_launch_checks_the_handle_before_returning_to_the_app() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let router = runtime(
        &pool,
        keys("runtime", 1),
        add_github(&pool, project, application).await,
    );
    let capture = crate::telemetry::tests::Capture::start().await;
    let router = router.layer(Extension(capture.metrics()));
    let stale = start_pinned(&router, "github").await;
    sqlx::query("UPDATE provider_configurations SET security_revision=security_revision+1, client_id='unavailable-client' WHERE project_id=$1")
        .bind(project).execute(&pool).await.unwrap();
    let discovery_failure = start_pinned(&router, "github").await;
    for hosted in [stale, discovery_failure] {
        let invalid = format!(
            "{}.{}",
            hosted.path().split('.').next().unwrap(),
            "X".repeat(43)
        );
        assert_hosted_error_headers(
            &document(&router, &invalid, "").await,
            StatusCode::UNAUTHORIZED,
        );
        let response = document(&router, hosted.path(), "").await;
        assert_error_return(&response, "provider_unavailable");
        assert_eq!(cookies(&response).count(), 0);
        assert_hosted_error_headers(
            &document(&router, hosted.path(), "").await,
            StatusCode::UNAUTHORIZED,
        );
    }
    let cancelled: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_interactions WHERE project_id=$1 AND status='cancelled' AND browser_binding_digest IS NULL")
        .bind(project).fetch_one(&pool).await.unwrap();
    assert_eq!(cancelled, 2);
    let metrics = capture.finish().await;
    assert_eq!(
        metrics.value(
            "owlauth_auth_events_total",
            &[("flow", "provider_redirect"), ("outcome", "unavailable")]
        ),
        Some(2.0)
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provider_callback_states WHERE project_id=$1")
            .bind(project)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn callback_html_errors_use_only_active_project_presentation() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, _) = app(&pool).await;
    sqlx::query("UPDATE projects SET accent_theme='amber',surface_style='plain',show_powered_by=false WHERE id=$1")
        .bind(project).execute(&pool).await.unwrap();
    let router = runtime(&pool, keys("runtime", 1), ProviderRegistrations::new());
    let path = "/projects/prj_test/auth/callback/github?state=invalid&error=private-upstream-error";
    let active = document(&router, path, "").await;
    assert_hosted_error_headers(&active, StatusCode::UNAUTHORIZED);
    assert_eq!(
        parse_hosted_meta(active, "error").await,
        json!({"code":"invalid","presentation": {
            "accent_theme":"amber", "surface_style":"plain", "show_powered_by":false, "color_scheme":"system", "default_locale":"en"
        }})
    );
    assert_eq!(
        parse_hosted_meta(
            document(&router, &path.replace("prj_test", "unknown"), "").await,
            "error"
        )
        .await,
        json!({"code":"invalid"})
    );
    sqlx::query("UPDATE projects SET status='disabled' WHERE id=$1")
        .bind(project)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        parse_hosted_meta(document(&router, path, "").await, "error").await,
        json!({"code":"invalid"})
    );
}

fn interaction_id(hosted_path: &str) -> Uuid {
    hosted_path
        .rsplit('/')
        .next()
        .unwrap()
        .split('.')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

async fn assert_cancelled(
    router: &Router,
    pool: &PgPool,
    project: Uuid,
    hosted: &str,
    callback: &str,
    cookie: &str,
) {
    for path in [callback, hosted] {
        assert_hosted_error_headers(
            &document(router, path, cookie).await,
            StatusCode::UNAUTHORIZED,
        );
    }
    let id = interaction_id(hosted);
    let status: String =
        sqlx::query_scalar("SELECT status FROM auth_interactions WHERE project_id=$1 AND id=$2")
            .bind(project)
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(status, "cancelled");
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM provider_callback_states WHERE project_id=$1 AND interaction_id=$2",
    )
    .bind(project)
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

async fn assert_completed_revisits(
    router: &Router,
    pool: &PgPool,
    project: Uuid,
    hosted: &str,
    callback: &str,
    cookie: &str,
) {
    sqlx::query("UPDATE projects SET accent_theme='amber',surface_style='plain',show_powered_by=false WHERE id=$1")
        .bind(project).execute(pool).await.unwrap();
    for path in [callback, hosted] {
        let page = document(router, path, cookie).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(page.headers()[header::VARY], "Accept");
        assert!(page.headers().get(header::LOCATION).is_none());
        assert_eq!(cookies(&page).count(), 0);
        assert_eq!(
            parse_hosted_meta(page, "error").await,
            json!({"code":"ended", "ui_locale":"ja", "presentation": {
                "accent_theme":"amber", "surface_style":"plain", "show_powered_by":false, "color_scheme":"system", "default_locale":"en"
            }})
        );
        assert_hosted_error_headers(&document(router, path, "").await, StatusCode::UNAUTHORIZED);
    }
    let effect: (String, i64) = sqlx::query_as("SELECT status,(SELECT count(*) FROM provider_callback_states WHERE project_id=$1 AND interaction_id=$2) FROM auth_interactions WHERE project_id=$1 AND id=$2")
        .bind(project).bind(interaction_id(hosted)).fetch_one(pool).await.unwrap();
    assert_eq!(effect, ("consumed".into(), 1));
}

async fn age_login(pool: &PgPool, project: Uuid, hosted: &str, expired_seconds: i32) {
    let id = interaction_id(hosted);
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE auth_interactions SET expires_at=clock_timestamp() - make_interval(secs => $3::int) WHERE project_id=$1 AND id=$2")
        .bind(project).bind(id).bind(expired_seconds).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE provider_callback_states SET expires_at=(SELECT expires_at FROM auth_interactions WHERE project_id=$1 AND id=$2) WHERE project_id=$1 AND interaction_id=$2")
        .bind(project).bind(id).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn late_login_navigation_is_read_only_and_requires_both_proofs_inside_the_window() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let router = runtime(
        &pool,
        keys("runtime", 1),
        add_github(&pool, project, application).await,
    );
    let hosted = start_pinned(&router, "github").await;
    let launch = document(&router, hosted.path(), "").await;
    let callback = callback_path(&location(&launch), "github", "code=never-verified");
    let cookie = first_cookie_pair(&launch);
    age_login(&pool, project, hosted.path(), 300).await;
    for path in [hosted.path(), &callback] {
        assert_hosted_error_headers(&document(&router, path, "").await, StatusCode::UNAUTHORIZED);
        let response = document(&router, path, &cookie).await;
        assert_error_return(&response, "expired");
        assert_eq!(cookies(&response).count(), 0);
    }
    let wrong_handle = format!(
        "{}.{}",
        hosted.path().split('.').next().unwrap(),
        "X".repeat(43)
    );
    for path in [&wrong_handle, &callback.replace("state=", "state=X")] {
        assert_hosted_error_headers(
            &document(&router, path, &cookie).await,
            StatusCode::UNAUTHORIZED,
        );
    }
    let effect: (String, bool) = sqlx::query_as("SELECT i.status, c.consumed_at IS NULL FROM auth_interactions i JOIN provider_callback_states c ON (i.project_id,i.id)=(c.project_id,c.interaction_id) WHERE i.project_id=$1")
        .bind(project).fetch_one(&pool).await.unwrap();
    assert_eq!(effect, ("started".into(), true));
    age_login(&pool, project, hosted.path(), 1201).await;
    for path in [hosted.path(), &callback] {
        assert_hosted_error_headers(
            &document(&router, path, &cookie).await,
            StatusCode::UNAUTHORIZED,
        );
    }
    age_login(&pool, project, hosted.path(), 300).await;
    sqlx::query("UPDATE provider_configurations SET security_revision=security_revision+1 WHERE project_id=$1")
        .bind(project).execute(&pool).await.unwrap();
    for path in [hosted.path(), &callback] {
        assert_hosted_error_headers(
            &document(&router, path, &cookie).await,
            StatusCode::UNAUTHORIZED,
        );
    }
}

#[tokio::test]
async fn late_picker_login_rejects_a_deleted_provider_after_its_callback_is_removed() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let router = runtime(
        &pool,
        keys("runtime", 1),
        add_github(&pool, project, application).await,
    );
    let hosted = start_login(&router, None).await;
    let boot = request(&router, Method::GET, hosted.path(), None, None).await;
    assert_eq!(boot.status(), StatusCode::OK);
    let cookie = first_cookie_pair(&boot);
    let boot = body(boot).await;
    let launch = request(
        &router,
        Method::POST,
        &format!(
            "{AUTH}/interactions/{}/provider",
            boot["interaction_id"].as_str().unwrap()
        ),
        Some(&cookie),
        Some(json!({"provider_key":"github","csrf":boot["csrf"]})),
    )
    .await;
    assert_eq!(launch.status(), StatusCode::OK);
    let authorization = Url::parse(body(launch).await["url"].as_str().unwrap()).unwrap();
    let callback = callback_path(&authorization, "github", "error=access_denied");
    age_login(&pool, project, hosted.path(), 300).await;
    assert_error_return(&document(&router, hosted.path(), &cookie).await, "expired");

    sqlx::query(
        "DELETE FROM provider_configurations WHERE project_id=$1 AND provider_key='github'",
    )
    .bind(project)
    .execute(&pool)
    .await
    .unwrap();
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provider_callback_states WHERE project_id=$1")
            .bind(project)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    for path in [hosted.path(), &callback] {
        assert_hosted_error_headers(
            &document(&router, path, &cookie).await,
            StatusCode::UNAUTHORIZED,
        );
    }
}

#[tokio::test]
async fn only_the_callback_which_claimed_state_can_report_expiry_after_provider_io() {
    let Some((_container, pool)) = pg().await else {
        return;
    };
    let (project, application) = app(&pool).await;
    allow_query_redirect(&pool, project).await;
    let gate = Arc::new(ProofGate::default());
    let router = runtime_with_upstream(
        &pool,
        keys("runtime", 1),
        add_github(&pool, project, application).await,
        Arc::new(SystemClock),
        Upstream(Some(gate.clone())),
    );
    let hosted = start_pinned(&router, "github").await;
    let launch = document(&router, hosted.path(), "").await;
    let callback = callback_path(&location(&launch), "github", "code=mock-code");
    let cookie = first_cookie_pair(&launch);
    let original = tokio::spawn({
        let (router, callback, cookie) = (router.clone(), callback.clone(), cookie.clone());
        async move { document(&router, &callback, &cookie).await }
    });
    tokio::time::timeout(Duration::from_secs(3), gate.entered.notified())
        .await
        .unwrap();
    age_login(&pool, project, hosted.path(), 1).await;
    for path in [callback.as_str(), hosted.path()] {
        assert_hosted_error_headers(
            &document(&router, path, &cookie).await,
            StatusCode::UNAUTHORIZED,
        );
    }
    gate.resume.notify_one();
    assert_error_return(&original.await.unwrap(), "expired");
    for path in [callback.as_str(), hosted.path()] {
        assert_hosted_error_headers(
            &document(&router, path, &cookie).await,
            StatusCode::UNAUTHORIZED,
        );
    }
    let stored: (String, bool) = sqlx::query_as(
        "SELECT status, handoff_digest IS NULL FROM auth_interactions WHERE project_id=$1",
    )
    .bind(project)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, ("started".into(), true));
}
