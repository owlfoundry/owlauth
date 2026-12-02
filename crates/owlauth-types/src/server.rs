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
pub struct TokenIntrospection {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl TokenIntrospection {
    #[must_use]
    pub fn inactive() -> Self {
        Self {
            active: false,
            project_id: None,
            application_id: None,
            user_id: None,
            session_id: None,
            issued_at: None,
            expires_at: None,
        }
    }

    #[must_use]
    pub fn active(
        project_id: String,
        application_id: String,
        user_id: String,
        session_id: String,
        issued_at: String,
        expires_at: String,
    ) -> Self {
        Self {
            active: true,
            project_id: Some(project_id),
            application_id: Some(application_id),
            user_id: Some(user_id),
            session_id: Some(session_id),
            issued_at: Some(issued_at),
            expires_at: Some(expires_at),
        }
    }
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
