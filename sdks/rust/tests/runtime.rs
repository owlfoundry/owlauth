use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex, OnceLock},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use owlauth_client::{
    BrowserLogoutOptions, Client, ClientConfig, HttpMethod, HttpRequest, HttpResponse,
    OwlAuthError, PendingLogin, StartLoginOptions, Transport, pkce_challenge, validate_callback,
};
use serde_json::{Value, json, to_value};
use url::Url;

fn corpus() -> &'static Value {
    static CORPUS: OnceLock<Value> = OnceLock::new();
    CORPUS
        .get_or_init(|| serde_json::from_str(include_str!("../../spec/conformance.json")).unwrap())
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}
fn status(value: &Value) -> u16 {
    value.as_u64().unwrap().try_into().unwrap()
}

fn config(url: &str) -> ClientConfig {
    ClientConfig::new(url, "prj_test", "app_test", "pk_test")
}

fn client_at(url: &str) -> Client {
    let mut cfg = config(url);
    cfg.allow_insecure_http = true;
    Client::new(cfg).unwrap()
}

struct Request {
    first_line: String,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Request {
    fn header(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

fn request(stream: &mut TcpStream) -> Request {
    let mut reader = BufReader::new(stream);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    let headers = std::iter::from_fn(|| {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let (key, value) = line.trim_end().split_once(':')?;
        Some((key.to_ascii_lowercase(), value.trim().to_owned()))
    })
    .collect();
    let mut req = Request {
        first_line,
        headers,
        body: Value::Null,
    };
    if let Some(n) = req.header("content-length") {
        let mut bytes = vec![0; n.parse().unwrap()];
        reader.read_exact(&mut bytes).unwrap();
        if !bytes.is_empty() {
            req.body = serde_json::from_slice(&bytes).unwrap();
        }
    }
    req
}

fn serve(
    count: usize,
    mut handler: impl FnMut(usize, &str, Request, &mut TcpStream) + Send + 'static,
) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let base = url.clone();
    let thread = thread::spawn(move || {
        for i in 0..count {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "missing request {i}");
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let req = request(&mut stream);
            handler(i, &base, req, &mut stream);
        }
    });
    (url, thread)
}

fn reply(stream: &mut TcpStream, code: u16, body: &str) {
    write!(stream, "HTTP/1.1 {code} Response\r\nContent-Length: {}\r\nContent-Type: application/json\r\nSet-Cookie: ignored=1; Path=/\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
}

fn golden_pending() -> PendingLogin {
    let callbacks = &corpus()["callbacks"];
    PendingLogin {
        hosted_url: String::new(),
        expires_at: String::new(),
        redirect_uri: text(&callbacks["redirect_uri"]).into(),
        state: text(&callbacks["state"]).into(),
        pkce_verifier: text(&corpus()["pkce"]["verifier"]).into(),
    }
}

#[test]
fn pkce_golden_vector() {
    let pkce = &corpus()["pkce"];
    assert_eq!(
        pkce_challenge(text(&pkce["verifier"])),
        text(&pkce["challenge"])
    );
}

#[test]
fn callback_golden_vectors() {
    for case in corpus()["callbacks"]["cases"].as_array().unwrap() {
        let mut pending = golden_pending();
        if let Some(uri) = case["redirect_uri"].as_str() {
            uri.clone_into(&mut pending.redirect_uri);
        }
        let result = validate_callback(text(&case["input"]), &pending);
        if let Some(code) = case["error"].as_str() {
            assert_eq!(result.unwrap_err().code, code, "{}", case["name"]);
        } else {
            let parsed = result.unwrap();
            assert_eq!(parsed.handoff_code, text(&case["handoff_code"]));
            assert!(!format!("{parsed:?}").contains(&parsed.handoff_code));
        }
    }
}

fn hosted(url: &str, value: &Value) -> Value {
    let mut output = value.clone();
    let path = Url::parse(text(&value["hosted_url"])).unwrap();
    output["hosted_url"] = json!(format!("{url}{}", path.path()));
    output
}

const ORDER: &[&str] = &[
    "config",
    "jwks",
    "start_login",
    "exchange_handoff",
    "refresh",
    "renew",
    "current_user",
    "logout",
    "prepare_browser_logout",
];

#[tokio::test]
async fn all_endpoint_requests_and_responses() {
    let endpoints = &corpus()["endpoints"];
    let sent = Arc::new(Mutex::new(Value::Null));
    let started = Arc::clone(&sent);
    let (url, worker) = serve(ORDER.len(), move |i, base, mut req, stream| {
        let expected = &endpoints[ORDER[i]];
        assert_eq!(
            req.first_line,
            format!(
                "{} {} HTTP/1.1\r\n",
                text(&expected["method"]),
                text(&expected["path"])
            )
        );
        assert_eq!(req.header("cookie"), None);
        assert_eq!(req.header("accept"), Some("application/json"));
        let bearer = expected["bearer"].as_str().map(|v| format!("Bearer {v}"));
        assert_eq!(req.header("authorization"), bearer.as_deref());
        if !req.body.is_null() {
            assert_eq!(req.header("content-type"), Some("application/json"));
        }
        if ORDER[i] == "start_login" {
            *started.lock().unwrap() = req.body.clone();
            req.body["pkce_challenge"] = corpus()["pkce"]["challenge"].clone();
            req.body["state"] = corpus()["callbacks"]["state"].clone();
        }
        assert_eq!(req.body, expected["request"]);
        let value = &expected["response"];
        let response = if value.is_null() {
            String::new()
        } else if value.get("hosted_url").is_some() {
            hosted(base, value).to_string()
        } else {
            value.to_string()
        };
        reply(stream, status(&expected["status"]), &response);
    });
    let client = client_at(&url);
    assert_eq!(
        to_value(client.get_config().await.unwrap()).unwrap(),
        endpoints["config"]["response"]
    );
    assert_eq!(
        to_value(client.get_jwks().await.unwrap()).unwrap(),
        endpoints["jwks"]["response"]
    );
    let pending = client
        .start_login(text(&corpus()["callbacks"]["redirect_uri"]))
        .await
        .unwrap();
    let expected = hosted(&url, &endpoints["start_login"]["response"]);
    assert_eq!(pending.hosted_url, text(&expected["hosted_url"]));
    assert_eq!(pending.expires_at, text(&expected["expires_at"]));
    verify_pending(&pending, &sent.lock().unwrap());
    let exchange = &endpoints["exchange_handoff"]["response"];
    let callback = text(&corpus()["callbacks"]["cases"][0]["input"]);
    let tokens = client
        .complete_login(callback, &golden_pending())
        .await
        .unwrap();
    let preview = format!("{tokens:?}");
    for secret in [&tokens.access_token, &tokens.refresh_token] {
        assert!(!preview.contains(secret));
    }
    assert_eq!(&to_value(&tokens).unwrap(), exchange);
    let next = client.refresh(&tokens.refresh_token).await.unwrap();
    assert_eq!(to_value(&next).unwrap(), endpoints["refresh"]["response"]);
    let renewed = client.renew(&next.refresh_token).await.unwrap();
    assert!(renewed.idle_renewal_available);
    assert!(!format!("{renewed:?}").contains(&renewed.tokens.refresh_token));
    assert_eq!(to_value(renewed).unwrap(), endpoints["renew"]["response"]);
    assert_eq!(
        to_value(client.current_user(&tokens.access_token).await.unwrap()).unwrap(),
        endpoints["current_user"]["response"]
    );
    client.logout(&tokens.access_token).await.unwrap();
    let logout = client
        .prepare_browser_logout(&tokens.access_token, &pending.redirect_uri)
        .await
        .unwrap();
    assert!(!format!("{logout:?}").contains(&logout.hosted_url));
    assert_eq!(
        to_value(logout).unwrap(),
        hosted(&url, &endpoints["prepare_browser_logout"]["response"])
    );
    worker.join().unwrap();
}

#[tokio::test]
async fn explicit_hosted_options_on_the_wire() {
    let fixture = corpus();
    let (url, worker) = serve(2, |i, base, mut req, stream| {
        let name = ["start_login", "prepare_browser_logout"][i];
        let vector = &corpus()["endpoints"][name];
        assert_eq!(
            req.first_line,
            format!(
                "{} {} HTTP/1.1\r\n",
                text(&vector["method"]),
                text(&vector["path"])
            )
        );
        if i == 0 {
            req.body["pkce_challenge"] = corpus()["pkce"]["challenge"].clone();
            req.body["state"] = corpus()["callbacks"]["state"].clone();
        }
        let mut expected = vector["request"].as_object().unwrap().clone();
        expected.extend(
            corpus()["hosted_options"][name]
                .as_object()
                .unwrap()
                .clone(),
        );
        assert_eq!(req.body, Value::Object(expected));
        reply(
            stream,
            status(&vector["status"]),
            &hosted(base, &vector["response"]).to_string(),
        );
    });
    let client = client_at(&url);
    let redirect = text(&fixture["callbacks"]["redirect_uri"]);
    let login = &fixture["hosted_options"]["start_login"];
    client
        .start_login_with_options(
            redirect,
            StartLoginOptions {
                ui_locale: Some(text(&login["ui_locale"])),
                provider_key: Some(text(&login["provider_key"])),
            },
        )
        .await
        .unwrap();
    client
        .prepare_browser_logout_with_options(
            text(&fixture["endpoints"]["prepare_browser_logout"]["bearer"]),
            redirect,
            BrowserLogoutOptions {
                ui_locale: Some(text(
                    &fixture["hosted_options"]["prepare_browser_logout"]["ui_locale"],
                )),
            },
        )
        .await
        .unwrap();
    worker.join().unwrap();
}

fn verify_pending(pending: &PendingLogin, sent: &Value) {
    for value in [&pending.state, &pending.pkce_verifier] {
        assert_eq!(value.len(), 43);
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        );
    }
    assert_ne!(pending.state, pending.pkce_verifier);
    assert_eq!(pending.state, text(&sent["state"]));
    assert_eq!(
        pkce_challenge(&pending.pkce_verifier),
        text(&sent["pkce_challenge"])
    );
    assert_eq!(
        to_value(pending).unwrap()["pkce_verifier"],
        pending.pkce_verifier
    );
    let preview = format!("{pending:?}");
    for secret in [&pending.hosted_url, &pending.state, &pending.pkce_verifier] {
        assert!(!preview.contains(secret));
    }
}

#[tokio::test]
async fn maps_errors_from_shared_vectors() {
    let errors = corpus()["errors"].as_array().unwrap();
    let (url, worker) = serve(errors.len(), move |i, _, _, stream| {
        let case = &errors[i];
        let body = case["body"]
            .as_str()
            .map_or_else(|| case["body"].to_string(), str::to_owned);
        reply(stream, status(&case["status"]), &body);
    });
    let client = client_at(&url);
    for case in errors {
        let error = client.get_config().await.unwrap_err();
        assert_eq!(
            json!({ "code": error.code, "status": error.status, "message": error.message,
            "request_id": error.request_id, "retryable": error.retryable }),
            case["expected"]
        );
    }
    worker.join().unwrap();
}

#[test]
fn https_required_except_explicit_loopback() {
    for (url, allow) in [
        ("http://127.0.0.1", false),
        ("http://public.example", true),
        ("http://127.1", true),
        ("http:///127.0.0.1", true),
        ("https://user:pass@auth.example", false),
        ("https://auth.example?#", false),
    ] {
        let mut cfg = config(url);
        cfg.allow_insecure_http = allow;
        assert_eq!(
            Client::new(cfg).err().unwrap().code,
            "invalid_configuration"
        );
    }
    let _client = client_at("http://[::1]:8765/base");
}

#[tokio::test]
async fn redirects_do_not_release_bearer_tokens() {
    let access = text(&corpus()["endpoints"]["current_user"]["bearer"]);
    let leaked_to = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    leaked_to.set_nonblocking(true).unwrap();
    let addr = leaked_to.local_addr().unwrap();
    let (url, worker) = serve(1, move |_, _, req, stream| {
        let bearer = format!("Bearer {access}");
        assert_eq!(req.header("authorization"), Some(bearer.as_str()));
        write!(
            stream,
            "HTTP/1.1 307 Redirect\r\nLocation: http://{addr}/leak\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
    });
    let error = client_at(&url).current_user(access).await.unwrap_err();
    assert_eq!(error.code, "redirect_rejected");
    assert!(leaked_to.accept().is_err());
    worker.join().unwrap();
}

#[tokio::test]
async fn timeout_covers_response_body() {
    let (url, worker) = serve(1, |_, _, _, stream| {
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
            .unwrap();
        thread::sleep(Duration::from_millis(300));
    });
    let mut cfg = config(&url);
    cfg.allow_insecure_http = true;
    cfg.timeout = Duration::from_millis(75);
    let client = Client::new(cfg).unwrap();
    let error = client.get_config().await.unwrap_err();
    assert_eq!(error.code, "timeout");
    assert!(error.retryable);
    worker.join().unwrap();
}

#[tokio::test]
async fn streamed_response_body_has_size_limit() {
    let (url, worker) = serve(1, |_, _, _, stream| {
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .unwrap();
        let _ = stream.write_all(&vec![b'x'; 1024 * 1024 + 1]);
    });
    let error = client_at(&url).get_config().await.unwrap_err();
    assert_eq!(error.code, "response_too_large");
    worker.join().unwrap();
}

struct EchoError;

#[async_trait::async_trait]
impl Transport for EchoError {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, OwlAuthError> {
        assert_eq!(req.method, HttpMethod::Get);
        assert!(req.body.is_none());
        assert_eq!(req.timeout, Duration::from_secs(10));
        let bearer = req.bearer.as_deref().unwrap();
        assert!(!format!("{req:?}").contains(bearer));
        let path = text(&corpus()["endpoints"]["current_user"]["path"]);
        assert_eq!(req.url.as_str(), format!("https://auth.example{path}"));
        let body = json!({ "code": "unauthorized", "message": format!("bad {bearer}"), "request_id": bearer });
        Ok(HttpResponse {
            status: 401,
            body: body.to_string().into_bytes(),
        })
    }
}

#[tokio::test]
async fn injected_transport_redacts_echoed_secrets() {
    let client =
        Client::with_transport(config("https://auth.example"), Arc::new(EchoError)).unwrap();
    let access = text(&corpus()["endpoints"]["current_user"]["bearer"]);
    let error = client.current_user(access).await.unwrap_err();
    assert_eq!(error.code, "unauthorized");
    assert_eq!(error.request_id.as_deref(), Some("[redacted]"));
    assert!(!format!("{error:?}").contains(access));
}

#[tokio::test]
async fn rejects_user_projection_from_another_application() {
    let (url, worker) = serve(1, |_, _, _, stream| {
        let mut user = corpus()["endpoints"]["current_user"]["response"].clone();
        user["application_id"] = json!("app_other");
        reply(stream, 200, &user.to_string());
    });
    let bearer = text(&corpus()["endpoints"]["current_user"]["bearer"]);
    let error = client_at(&url).current_user(bearer).await.unwrap_err();
    assert_eq!(error.code, "invalid_response");
    worker.join().unwrap();
}

#[tokio::test]
async fn rejects_unexpected_success_status_and_malformed_payloads() {
    let mut invalid_brand = corpus()["endpoints"]["config"]["response"].clone();
    invalid_brand["providers"] = json!([{
        "key": "google",
        "display_name": "Google",
        "kind": "oidc",
        "brand": 123
    }]);
    let (url, worker) = serve(3, move |i, _, _, stream| {
        if i == 0 {
            reply(
                stream,
                201,
                &corpus()["endpoints"]["config"]["response"].to_string(),
            );
        } else if i == 1 {
            reply(stream, 200, "{}");
        } else {
            reply(stream, 200, &invalid_brand.to_string());
        }
    });
    let client = client_at(&url);
    for _ in 0..3 {
        assert_eq!(
            client.get_config().await.unwrap_err().code,
            "invalid_response"
        );
    }
    worker.join().unwrap();
}

#[tokio::test]
async fn accepts_null_provider_brand() {
    let (url, worker) = serve(1, |_, _, _, stream| {
        let mut config = corpus()["endpoints"]["config"]["response"].clone();
        config["providers"] = json!([{
            "key": "corp",
            "display_name": "Company OIDC",
            "kind": "oidc",
            "brand": null
        }]);
        reply(stream, 200, &config.to_string());
    });
    let config = client_at(&url).get_config().await.unwrap();
    assert_eq!(config.providers[0].brand, None);
    worker.join().unwrap();
}
