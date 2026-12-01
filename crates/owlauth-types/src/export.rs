//! Deterministic export of the typed `OpenAPI` documents.
use std::str::FromStr;

use utoipa::openapi::OpenApi;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenApiPlane {
    Runtime,
    Server,
    Control,
}

impl FromStr for OpenApiPlane {
    type Err = &'static str;
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "runtime" => Ok(Self::Runtime),
            "server" => Ok(Self::Server),
            "control" => Ok(Self::Control),
            _ => Err("expected OpenAPI plane: runtime, server, or control"),
        }
    }
}

impl OpenApiPlane {
    #[must_use]
    pub fn document(self) -> OpenApi {
        match self {
            Self::Runtime => crate::runtime::openapi(),
            Self::Server => crate::server::openapi(),
            Self::Control => crate::control::openapi(),
        }
    }
}

/// Serializes one document using stable key ordering.
///
/// # Errors
/// Returns an error if the `OpenAPI` document cannot be serialized as JSON.
pub fn to_pretty_json(plane: OpenApiPlane) -> Result<String, serde_json::Error> {
    plane.document().to_pretty_json()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn exports_are_deterministic_openapi_31_and_all_refs_resolve() {
        for plane in [
            OpenApiPlane::Runtime,
            OpenApiPlane::Server,
            OpenApiPlane::Control,
        ] {
            let export = to_pretty_json(plane).unwrap();
            assert_eq!(export, to_pretty_json(plane).unwrap());
            let doc: Value = serde_json::from_str(&export).unwrap();
            assert_eq!(doc["openapi"], "3.1.0");
            assert!(doc["paths"]["/health"]["get"].is_object());
            assert!(doc["paths"]["/ready"]["get"].is_object());
            validate_refs(&doc, &doc);
            let mut operations = std::collections::BTreeSet::new();
            for (path, item) in doc["paths"].as_object().unwrap() {
                for op in item.as_object().unwrap().values() {
                    assert!(operations.insert(op["operationId"].as_str().unwrap()));
                    for parameter in path
                        .split('/')
                        .filter_map(|p| p.strip_prefix('{').and_then(|p| p.strip_suffix('}')))
                    {
                        assert!(op["parameters"].as_array().unwrap().iter().any(
                            |value| value["in"] == "path"
                                && value["required"] == true
                                && value["name"] == parameter
                        ));
                    }
                }
            }
        }
    }

    fn validate_refs(root: &Value, part: &Value) {
        match part {
            Value::Object(object) => {
                if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
                    assert!(
                        root.pointer(reference.strip_prefix('#').unwrap()).is_some(),
                        "unresolved ref: {reference}"
                    );
                }
                for value in object.values() {
                    validate_refs(root, value);
                }
            }
            Value::Array(array) => {
                for value in array {
                    validate_refs(root, value);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn each_plane_only_exposes_its_paths_credentials_and_error_schema() {
        let parse = |plane| serde_json::from_str::<Value>(&to_pretty_json(plane).unwrap()).unwrap();
        let runtime = parse(OpenApiPlane::Runtime);
        let server = parse(OpenApiPlane::Server);
        let control = parse(OpenApiPlane::Control);
        for (doc, schemes, own, foreign) in [
            (
                &runtime,
                &[
                    "project_access_token",
                    "interaction_cookie",
                    "identity_proof_cookie",
                    "logout_cookie",
                ][..],
                "RuntimeError",
                ["ServerError", "ProblemDetails"],
            ),
            (
                &server,
                &["project_server_key"][..],
                "ServerError",
                ["RuntimeError", "ProblemDetails"],
            ),
            (
                &control,
                &["operator_api_key"][..],
                "ProblemDetails",
                ["RuntimeError", "ServerError"],
            ),
        ] {
            let actual = doc["components"]["securitySchemes"].as_object().unwrap();
            assert_eq!(actual.len(), schemes.len());
            for scheme in schemes {
                assert!(actual.contains_key(*scheme));
            }
            assert!(doc["components"]["schemas"][own].is_object());
            for name in foreign {
                assert!(doc["components"]["schemas"].get(name).is_none());
            }
        }
        for path in runtime["paths"].as_object().unwrap().keys() {
            assert!(
                path.starts_with("/auth/")
                    || path.starts_with("/v1/projects/{project_public_id}/auth/")
                    || path.starts_with("/projects/{project_public_id}/")
                    || matches!(path.as_str(), "/health" | "/ready")
            );
        }
        assert_eq!(server["paths"].as_object().unwrap().len(), 7);
        for path in control["paths"].as_object().unwrap().keys() {
            assert!(!path.contains("/auth/"));
            assert!(!path.contains("/tokens/introspect"));
            assert!(!path.contains("acknowledge") && !path.contains("managed-"));
        }
    }
}
