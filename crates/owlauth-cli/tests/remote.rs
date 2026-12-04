#[path = "../src/test_http.rs"]
mod test_http;

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};
use test_http::{OPERATOR, Reply, serve};

const PROJECT: &str = "33333333-3333-4333-8333-333333333333";
const DISCOVERY: &str = "/.well-known/owlauth";

fn cli(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_owlauth"));
    command
        .env("OWLAUTH_CONFIG_DIR", config)
        .env_remove("OWLAUTH_CONTROL_API_KEY")
        .env_remove("TEST_OPERATOR")
        .env_remove("REBOUND_OPERATOR");
    command
}

fn output(
    Output {
        status,
        stdout,
        stderr,
    }: Output,
) -> Value {
    assert!(status.success(), "{}", String::from_utf8_lossy(&stderr));
    serde_json::from_slice(&stdout).unwrap()
}

fn failure(result: Output, message: &str) {
    assert!(!result.status.success());
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(
        stderr.contains(message),
        "expected {message:?} in {stderr:?}"
    );
    assert!(!stderr.contains(OPERATOR));
}

fn descriptor(origin: &str, id: &str) -> Value {
    json!({
        "schema_version": "1", "product": "owlauth-server", "instance_id": id,
        "api_base_url": format!("{origin}v1/"), "api_versions": ["v1"],
        "credential_class": "operator-api-key",
    })
}

fn system(origin: &str, request: &test_http::Request) -> Reply {
    if request.target == DISCOVERY {
        Reply::json(200, &descriptor(origin, "a"))
    } else {
        Reply::json(
            200,
            &json!({
                "deployment_id": "a", "api_version": "v1",
                "auth_url": "https://auth.example.test", "capabilities": ["system"],
            }),
        )
    }
}

fn add(config: &Path, origin: &str) -> Value {
    output(
        cli(config)
            .args([
                "profile",
                "add",
                "local",
                "--endpoint",
                origin,
                "--credential-env",
                "TEST_OPERATOR",
                "--yes",
            ])
            .output()
            .unwrap(),
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one continuous profile lifecycle exercises each transition"
)]
fn profile_lifecycle_checks_pin_before_credential_release() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path();
    let file = config.join("profiles.json");
    let mut discoveries = 0;
    let (original, original_worker) = serve(9, move |origin, request| {
        if request.target == DISCOVERY {
            discoveries += 1;
            if discoveries == 7 {
                return Reply::json(200, &descriptor(origin, "moved"));
            }
        }
        system(origin, request)
    });
    let preview = cli(config)
        .args(["profile", "add", "local", "--endpoint", &original])
        .output()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&preview.stdout).unwrap()["instance_id"],
        "a"
    );
    failure(preview, "--yes");
    assert!(!file.exists());
    let added = add(config, &original);
    assert_eq!(added["profile"]["credential_environment"], "TEST_OPERATOR");
    assert_eq!(
        output(cli(config).args(["profile", "list"]).output().unwrap()),
        json!([added])
    );
    assert_eq!(
        output(cli(config).args(["profile", "inspect"]).output().unwrap()),
        added
    );
    assert_eq!(
        output(cli(config).args(["profile", "check"]).output().unwrap())["instance_id"],
        "a"
    );
    assert_eq!(
        output(
            cli(config)
                .args(["profile", "use", "local"])
                .output()
                .unwrap()
        ),
        added
    );
    failure(
        cli(config)
            .arg("system")
            .env("OWLAUTH_CONTROL_API_KEY", OPERATOR)
            .output()
            .unwrap(),
        "TEST_OPERATOR is missing",
    );
    failure(
        cli(config)
            .arg("system")
            .env("TEST_OPERATOR", "not-an-operator-key")
            .output()
            .unwrap(),
        "not an OwlAuth operator API key",
    );
    let valid = cli(config)
        .args(["system", "--profile", "local"])
        .env("TEST_OPERATOR", OPERATOR)
        .output()
        .unwrap();
    // Discovery number seven is intentionally changed for this invocation.
    failure(valid, "no longer matches profile local");
    let valid = cli(config)
        .args(["--profile", "local", "system"])
        .env("TEST_OPERATOR", OPERATOR)
        .output()
        .unwrap();
    let system = output(valid);
    assert_eq!(system["deployment_id"], "a");
    assert_eq!(system["auth_url"], "https://auth.example.test");
    let original_requests = original_worker.join().unwrap();
    assert_eq!(
        original_requests
            .iter()
            .filter(|request| request.headers.contains_key("authorization"))
            .count(),
        1
    );
    assert_eq!(
        original_requests.last().unwrap().headers["authorization"],
        format!("Bearer {OPERATOR}")
    );
    assert!(
        original_requests
            .iter()
            .filter(|request| request.target == DISCOVERY)
            .all(|request| request.method == "GET" && request.body.is_empty())
    );
    assert!(!fs::read_to_string(&file).unwrap().contains(OPERATOR));

    let (rebound, rebound_worker) = serve(3, |origin, _| {
        let mut desc = descriptor(origin, "b");
        desc["mcp_url"] = json!(format!("{origin}mcp"));
        Reply::json(200, &desc)
    });
    failure(
        cli(config)
            .args([
                "profile",
                "rebind",
                "local",
                "--endpoint",
                &rebound,
                "--credential-env",
                "TEST_OPERATOR",
                "--yes",
            ])
            .output()
            .unwrap(),
        "different credential",
    );
    let rebind = |yes: bool| {
        let mut cmd = cli(config);
        cmd.args([
            "profile",
            "rebind",
            "local",
            "--endpoint",
            &rebound,
            "--credential-env",
            "REBOUND_OPERATOR",
        ]);
        if yes {
            cmd.arg("--yes");
        }
        cmd.output().unwrap()
    };
    let preview = rebind(false);
    let bindings: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(bindings["old"]["instance_id"], "a");
    assert_eq!(bindings["new"]["instance_id"], "b");
    failure(preview, "--yes");
    assert_eq!(
        output(cli(config).args(["profile", "inspect"]).output().unwrap()),
        added
    );
    let binding = output(rebind(true));
    assert_eq!(binding["profile"]["instance_id"], "b");
    assert_eq!(binding["profile"]["mcp_url"], format!("{rebound}mcp"));
    failure(
        cli(config)
            .arg("system")
            .env("TEST_OPERATOR", OPERATOR)
            .output()
            .unwrap(),
        "REBOUND_OPERATOR is missing",
    );
    assert!(
        rebound_worker
            .join()
            .unwrap()
            .iter()
            .all(|request| !request.headers.contains_key("authorization"))
    );
    let stored = fs::read_to_string(&file).unwrap();
    assert!(!stored.contains("TEST_OPERATOR"));
    assert!(!stored.contains(OPERATOR));
    assert_eq!(
        output(
            cli(config)
                .args(["profile", "remove", "local"])
                .output()
                .unwrap()
        ),
        Value::Null
    );
    assert_eq!(
        output(cli(config).args(["profile", "list"]).output().unwrap()),
        json!([])
    );
    failure(
        cli(config).arg("system").output().unwrap(),
        "no profile is selected",
    );
}

#[test]
fn invalid_discovery_cannot_create_a_pin() {
    let dir = tempfile::tempdir().unwrap();
    let replies = [
        ("schema_version", json!("2")),
        ("product", json!("other")),
        ("api_versions", json!(["v2"])),
        ("api_versions", json!(["v1", ""])),
        ("unreviewed", json!(true)),
        ("credential_class", json!("server-key")),
        ("api_base_url", json!("https://other.example/v1/")),
        ("mcp_url", json!("https://other.example/mcp")),
    ];
    for (field, value) in replies {
        let (origin, worker) = serve(1, move |origin, _| {
            let mut body = descriptor(origin, "a");
            body[field] = value.clone();
            Reply::json(200, &body)
        });
        failure(
            cli(dir.path())
                .args(["profile", "add", "local", "--endpoint", &origin, "--yes"])
                .output()
                .unwrap(),
            "descriptor is malformed or unsupported",
        );
        assert!(!dir.path().join("profiles.json").exists());
        assert!(
            !worker.join().unwrap()[0]
                .headers
                .contains_key("authorization")
        );
    }
}

#[test]
fn problems_require_rfc9457_media_type_and_matching_status() {
    let dir = tempfile::tempdir().unwrap();
    let mut calls = 0;
    let (origin, worker) = serve(7, move |origin, request| {
        if request.target == DISCOVERY {
            return system(origin, request);
        }
        calls += 1;
        let payload = json!({"type":"about:blank", "title":"Conflict", "status":if calls == 3 { 400 } else { 409 }, "code":"revision_conflict", "detail":"Revision changed", "request_id":"req-1"});
        Reply(
            409,
            if calls == 2 {
                "application/json"
            } else {
                "application/problem+json; charset=utf-8"
            },
            serde_json::to_vec(&payload).unwrap(),
        )
    });
    add(dir.path(), &origin);
    for expected in [
        "HTTP 409: revision_conflict: Revision changed (request req-1)",
        "unexpected HTTP status 409",
        "unexpected HTTP status 409",
    ] {
        let result = cli(dir.path())
            .arg("system")
            .env("TEST_OPERATOR", OPERATOR)
            .output()
            .unwrap();
        assert_eq!(result.stdout, b"");
        failure(result, expected);
    }
    assert_eq!(worker.join().unwrap().len(), 7);
}

#[test]
fn secret_sources_do_not_echo_or_persist_values() {
    let dir = tempfile::tempdir().unwrap();
    let (origin, worker) = serve(6, |origin, request| {
        if request.target == DISCOVERY {
            return system(origin, request);
        }
        if request.target.ends_with("/providers") {
            Reply::json(
                201,
                &json!({"id":"p", "key":"provider", "kind":"oidc", "display_name":"Provider", "issuer":"https://id.example/", "client_id":"client", "scopes":[], "status":"active", "revision":1, "callback_uri":"https://auth.example/callback"}),
            )
        } else {
            Reply::json(
                201,
                &json!({"id":"smtp", "project_id":null, "name":"Mail", "host":"mail.example", "port":465, "tls_mode":"implicit_tls", "sender_address":"mail@example.com", "username":"sender", "status":"draft", "revision":1, "last_test_status":null, "last_test_at":null}),
            )
        }
    });
    add(dir.path(), &origin);
    let provider = |source: &str| {
        cli(dir.path())
            .args([
                "provider",
                "create",
                PROJECT,
                "--key",
                "provider",
                "--kind",
                "oidc",
                "--display-name",
                "Provider",
                "--issuer",
                "https://id.example/",
                "--client-id",
                "client",
                "--client-secret-env",
                source,
            ])
            .env("TEST_OPERATOR", OPERATOR)
            .env("RESOURCE_SECRET", "oidc-fixture")
            .output()
            .unwrap()
    };
    assert_eq!(output(provider("RESOURCE_SECRET"))["client_id"], "client");
    let mut smtp = cli(dir.path())
        .args([
            "smtp",
            "deployment",
            "create",
            "--name",
            "Mail",
            "--host",
            "mail.example",
            "--port",
            "465",
            "--tls-mode",
            "implicit_tls",
            "--sender-address",
            "mail@example.com",
            "--username",
            "sender",
            "--password-stdin",
        ])
        .env("TEST_OPERATOR", OPERATOR)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    smtp.stdin
        .take()
        .unwrap()
        .write_all(b"mail-fixture\n")
        .unwrap();
    assert_eq!(
        output(smtp.wait_with_output().unwrap())["username"],
        "sender"
    );
    failure(
        provider("TEST_OPERATOR"),
        "must not reuse the operator credential",
    );
    let requests = worker.join().unwrap();
    let body = |index: usize| serde_json::from_slice::<Value>(&requests[index].body).unwrap();
    assert_eq!(body(2)["client_secret"], "oidc-fixture");
    assert_eq!(body(4)["password"], "mail-fixture");
    assert_eq!(body(4)["expected_revision"], Value::Null);
    let persisted = fs::read_to_string(dir.path().join("profiles.json")).unwrap();
    for secret in ["oidc-fixture", "mail-fixture", OPERATOR] {
        assert!(!persisted.contains(secret));
    }
}

#[test]
fn discovery_and_control_refuse_redirects_and_oversized_bodies() {
    use std::net::TcpListener;
    use std::thread;

    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    let location = format!("{origin}redirected");
    let redirect = thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&stream);
        while reader.read_line(&mut String::new()).unwrap() > 2 {}
        write!(stream, "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    });
    failure(
        cli(dir.path())
            .args(["profile", "add", "local", "--endpoint", &origin, "--yes"])
            .output()
            .unwrap(),
        "discovery returned HTTP 302",
    );
    redirect.join().unwrap();
    let (origin, worker) = serve(3, |origin, request| {
        if request.target == DISCOVERY {
            system(origin, request)
        } else {
            Reply(200, "application/json", vec![b' '; 2 * 1024 * 1024 + 1])
        }
    });
    add(dir.path(), &origin);
    failure(
        cli(dir.path())
            .arg("system")
            .env("TEST_OPERATOR", OPERATOR)
            .output()
            .unwrap(),
        "response is too large",
    );
    worker.join().unwrap();
}

#[test]
fn project_change_without_confirmation_prints_preview_without_authentication() {
    let dir = tempfile::tempdir().unwrap();
    let (origin, worker) = serve(2, system);
    add(dir.path(), &origin);
    let result = cli(dir.path())
        .args(["project", "delete", PROJECT, "--expected-revision", "4"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains(&format!(
        "profile local, DELETE {origin}v1/projects/{PROJECT}, expected revision 4"
    )));
    assert_eq!(result.stdout, b"");
    failure(result, "--yes");
    assert!(worker.join().unwrap().iter().all(
        |request| request.target == DISCOVERY && !request.headers.contains_key("authorization")
    ));
}

#[test]
fn credential_reference_rejects_an_accidentally_passed_raw_key() {
    let dir = tempfile::tempdir().unwrap();
    let result = cli(dir.path())
        .args([
            "profile",
            "add",
            "local",
            "--endpoint",
            "https://admin.example",
            "--credential-env",
            OPERATOR,
            "--yes",
        ])
        .output()
        .unwrap();
    assert_eq!(result.stdout, b"");
    failure(result, "invalid credential environment variable name");
    assert!(!dir.path().join("profiles.json").exists());
}

#[test]
fn pinned_update_dry_run_emits_json_without_contacting_github() {
    let dir = tempfile::tempdir().unwrap();
    let result = output(
        cli(dir.path())
            .args(["update", "--dry-run", "--version", "1.0.0"])
            .output()
            .unwrap(),
    );
    assert_eq!(result["status"], "dry-run");
    assert_eq!(result["selected_version"], "1.0.0");
}
