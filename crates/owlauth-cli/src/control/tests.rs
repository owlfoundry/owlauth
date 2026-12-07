use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use url::Url;

use super::*;
use crate::test_http::{OPERATOR, Reply, serve};

fn openapi() -> Value {
    serde_json::to_value(owlauth_types::control::openapi()).unwrap()
}

#[test]
fn every_authenticated_v1_operation_is_registered_exactly_once() {
    crate::command().debug_assert();
    let api = openapi();
    let documented: BTreeSet<_> = api["paths"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(path, _)| path.starts_with("/v1/"))
        .flat_map(|(path, methods)| {
            methods
                .as_object()
                .unwrap()
                .iter()
                .filter(|(_, details)| {
                    details["security"].as_array().is_some_and(|rules| {
                        rules
                            .iter()
                            .any(|rule| rule.get("operator_api_key").is_some())
                    })
                })
                .map(|(method, _)| (method.to_owned(), path.as_str()))
        })
        .collect();
    assert!(!documented.is_empty());
    let wired: BTreeSet<_> = OPERATIONS
        .iter()
        .map(|op| (op.method.as_str().to_ascii_lowercase(), op.path))
        .collect();
    assert_eq!(wired.len(), OPERATIONS.len(), "duplicate HTTP operation");
    assert_eq!(wired, documented);
}

fn expects_idempotency_key(method: &Method, operation_id: &Value) -> bool {
    *method != Method::GET
        && !matches!(
            operation_id.as_str(),
            Some(
                "lookupUserByEmail" | "preflightProvider" | "drainMaintenance" | "pruneMaintenance"
            )
        )
}

#[test]
fn every_command_round_trips_its_control_contract_over_http() {
    let api = openapi();
    for op in OPERATIONS {
        let doc = &api["paths"][op.path][op.method.as_str().to_ascii_lowercase()];
        let (status, response) = doc["responses"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(status, _)| status.starts_with('2'))
            .unwrap();
        let status: u16 = status.parse().unwrap();
        let output_schema = &response["content"]["application/json"]["schema"];
        let (response, expected_output) = response_fixture(op, output_schema, &api);
        let (origin, worker) = serve(1, move |_, _| {
            if status == 204 {
                Reply(204, "", Vec::new())
            } else {
                Reply::json(status, &response)
            }
        });
        let mut argv = vec!["owlauth".to_owned()];
        argv.extend(op.command.split(' ').map(str::to_owned));
        let mut expected_path = op.path.to_owned();
        let mut expected_query = BTreeMap::new();
        for parameter in doc["parameters"].as_array().into_iter().flatten() {
            let name = parameter["name"].as_str().unwrap();
            match parameter["in"].as_str().unwrap() {
                "path" => {
                    // Separate values catch swapped parameters; key IDs are opaque, not UUIDs.
                    let value = if name == "key_id" {
                        "kid:1?#".to_owned()
                    } else {
                        format!("00000000-0000-4000-8000-{:012}", argv.len())
                    };
                    let encoded = if name == "key_id" {
                        "kid:1%3F%23"
                    } else {
                        &value
                    };
                    expected_path = expected_path.replace(&format!("{{{name}}}"), encoded);
                    argv.push(value);
                }
                "query" => {
                    let value = match name {
                        "cursor" => "next+&= page",
                        "limit" => "17",
                        "belongs_to" => "team & friends",
                        "user_id" => "00000000-0000-4000-8000-000000000099",
                        _ => panic!("unknown query: {name}"),
                    };
                    flag(&mut argv, name, value);
                    expected_query.insert(name.to_owned(), value.to_owned());
                }
                _ => panic!("unexpected parameter: {parameter}"),
            }
        }
        let mutation = expects_idempotency_key(&op.method, &doc["operationId"]);
        if mutation {
            flag(&mut argv, "idempotency-key", "retry:1");
        }
        if matches!(
            op.command,
            "project delete" | "project enable" | "project disable"
        ) {
            argv.push("--yes".to_owned());
        }
        let request_schema = &doc["requestBody"]["content"]["application/json"]["schema"];
        let expected_input = request_arguments(request_schema, &api, &mut argv, op.command);
        let parsed = crate::command()
            .try_get_matches_from(argv)
            .unwrap_or_else(|err| panic!("{}: {err}", op.command));
        let (wired, leaf) = resolve(&parsed).unwrap();
        assert_eq!(wired.command, op.command);
        let mut output = Vec::new();
        wired
            .run(
                leaf,
                &ControlClient::for_test(&format!("{origin}v1/")),
                &mut output,
            )
            .unwrap_or_else(|err| panic!("{}: {err}", op.command));
        assert_eq!(
            serde_json::from_slice::<Value>(&output).unwrap(),
            expected_output,
            "{}",
            op.command
        );
        let requests = worker.join().unwrap();
        assert_request(
            op,
            &origin,
            &requests[0],
            &expected_path,
            &expected_query,
            mutation,
            &expected_input,
        );
    }
}

fn response_fixture(op: &Operation, output_schema: &Value, api: &Value) -> (Value, Value) {
    let mut response = sample(output_schema, api);
    if op.command == "webhook events get" {
        response["payload"] = json!({"projection": {"display_name": "private"}});
    } else if op.command == "webhook events list" {
        response["items"][0]["payload"] = json!({"projection": {"display_name": "private"}});
    }
    let mut expected_output = response.clone();
    if op.command == "webhook events get" {
        expected_output.as_object_mut().unwrap().remove("payload");
    } else if op.command == "webhook events list" {
        for event in expected_output["items"].as_array_mut().unwrap() {
            event.as_object_mut().unwrap().remove("payload");
        }
    }
    (response, expected_output)
}

fn assert_request(
    op: &Operation,
    origin: &str,
    request: &crate::test_http::Request,
    expected_path: &str,
    expected_query: &BTreeMap<String, String>,
    mutation: bool,
    expected_input: &Value,
) {
    let url = Url::parse(&format!(
        "{}{}",
        origin.trim_end_matches('/'),
        request.target
    ))
    .unwrap();
    assert_eq!(url.path(), expected_path, "{}", op.command);
    assert_eq!(
        url.query_pairs().into_owned().collect::<BTreeMap<_, _>>(),
        *expected_query,
        "{}",
        op.command
    );
    assert_eq!(request.method, op.method.as_str());
    assert_eq!(
        request.headers["authorization"],
        format!("Bearer {OPERATOR}")
    );
    assert_eq!(
        request.headers["accept"],
        "application/json, application/problem+json"
    );
    assert_eq!(
        request.headers.get("idempotency-key").map(String::as_str),
        mutation.then_some("retry:1")
    );
    if expected_input.is_null() {
        assert_eq!(request.body, b"");
        assert!(!request.headers.contains_key("content-type"));
    } else {
        assert_eq!(request.headers["content-type"], "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            *expected_input,
            "{}",
            op.command
        );
    }
}

fn flag(args: &mut Vec<String>, name: &str, value: &str) {
    args.push(format!("--{}={value}", name.replace('_', "-")));
}

fn dereference<'a>(schema: &'a Value, api: &'a Value) -> &'a Value {
    if let Some(reference) = schema["$ref"].as_str() {
        api.pointer(reference.strip_prefix('#').unwrap()).unwrap()
    } else {
        schema
    }
}

fn sample(schema: &Value, api: &Value) -> Value {
    let schema = dereference(schema, api);
    if let Some(first) = schema["enum"].get(0) {
        return first.clone();
    }
    // Nullable references use `oneOf` with `null` first in the Control contract.
    if let Some(branch) = schema["oneOf"]
        .as_array()
        .and_then(|choices| choices.iter().find(|choice| choice["type"] != "null"))
    {
        return sample(branch, api);
    }
    let kind = schema["type"].as_str().or_else(|| {
        schema["type"]
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .find(|kind| *kind != "null")
    });
    match kind {
        Some("string") => json!("sample-value"),
        Some("integer") => json!(11),
        Some("boolean") => json!(true),
        Some("array") => json!([sample(&schema["items"], api)]),
        Some("object") => json!(
            schema["properties"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, value)| (name.clone(), sample(value, api)))
                .collect::<BTreeMap<_, _>>()
        ),
        _ => Value::Null,
    }
}

fn request_arguments(schema: &Value, api: &Value, argv: &mut Vec<String>, command: &str) -> Value {
    let mut fixture = sample(schema, api);
    let Some(body) = fixture.as_object_mut() else {
        return fixture;
    };
    if matches!(command, "provider create" | "provider preflight") {
        body.insert("kind".into(), json!("feishu"));
    }
    for (name, value) in body {
        if command == "provider update" && name == "expected_tenant_key" {
            // An explicit empty CLI value clears the field, unlike an omitted flag.
            flag(argv, name, "");
            *value = Value::Null;
            continue;
        }
        if matches!(name.as_str(), "client_secret" | "password")
            || (name == "expected_revision"
                && command.starts_with("smtp ")
                && command.ends_with(" create"))
        {
            // Secret source behavior is exercised by process-level tests where env/stdin can be isolated.
            if name == "client_secret" {
                flag(argv, "client-secret-env", "PATH");
                *value = json!(std::env::var("PATH").unwrap());
            } else {
                *value = Value::Null;
            }
        } else if let Some(items) = value.as_array_mut() {
            items.push(json!("second-value"));
            for item in items {
                flag(argv, name, item.as_str().unwrap());
            }
        } else if !value.is_null() {
            flag(
                argv,
                name,
                &value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned),
            );
        }
    }
    fixture
}

#[test]
fn cli_rejects_invalid_inputs_before_transport() {
    for args in [
        vec!["owlauth", "project", "list", "--limit", "0"],
        vec!["owlauth", "project", "list", "--idempotency-key", "token"],
        vec![
            "owlauth",
            "project",
            "create",
            "--name",
            "Example",
            "--idempotency-key",
            "a,b",
        ],
        vec![
            "owlauth",
            "server-key",
            "revoke",
            "00000000-0000-4000-8000-000000000001",
            "..",
        ],
    ] {
        assert!(crate::command().try_get_matches_from(args).is_err());
    }
}
