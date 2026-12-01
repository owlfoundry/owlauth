//! Project server-key-only HTTP contracts for backend applications.
use crate::contract::{Contract, PAGINATION};

values!(ServerErrorCode {
    InvalidRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    RateLimited,
    Unavailable,
    Internal
});
values!(ServerUserStatus {
    Active,
    Disabled,
    Merged
});
response!(ServerError {
    code: ServerErrorCode,
    message: String,
    request_id: String
});
response!(ServerUser {
    project_id: String, user_id: String, status: ServerUserStatus,
    revision: i64, merged_into_user_id: Option<String>, created_at: String, updated_at: String,
});
page!(ServerUsers, ServerUser);
request!(LookupUserByEmailRequest { email: String });
response!(ServerApplicationUserProjection {
    project_id: String, application_id: String, user_id: String,
    revision: i64, display_name: Option<String>, picture_url: Option<String>,
    locale: Option<String>, verified_email: Option<String>,
});
request!(IntrospectTokenRequest {
    #[schema(write_only, min_length = 1, max_length = 16384)] token: String,
    expected_application_id: Option<String>,
});

/// Inactive introspection responses carry no token-derived identity data.
#[derive(Clone, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TokenIntrospection {
    Inactive,
    Active {
        project_id: String,
        application_id: String,
        user_id: String,
        session_id: String,
        issued_at: String,
        expires_at: String,
    },
}

/// Returns the Project server-key API document.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut api = Contract::new::<ServerError>("application/json");
    api.bearer("project_server_key");
    let key = Some("project_server_key");
    routes!(api;
        Get "/v1/projects/{project_id}/users", "listUsers", key, "200", _ => ServerUsers, PAGINATION;
        Post "/v1/projects/{project_id}/users/lookup", "lookupUserByEmail", key, "200", LookupUserByEmailRequest => ServerUser;
        Get "/v1/projects/{project_id}/users/{user_id}", "getUser", key, "200", _ => ServerUser;
        Get "/v1/projects/{project_id}/applications/{application_id}/users/{user_id}", "getApplicationUserProjection", key, "200", _ => ServerApplicationUserProjection;
        Post "/v1/projects/{project_id}/tokens/introspect", "introspectToken", key, "200", IntrospectTokenRequest => TokenIntrospection;
    );
    api.finish("OwlAuth Server API")
}
