use utoipa::{
    PartialSchema, ToSchema,
    openapi::{
        Components, Content, Info, OpenApi, Ref, Required, Response, ResponseBuilder,
        header::Header,
        path::{HttpMethod, OperationBuilder, ParameterBuilder, ParameterIn, Paths},
        request_body::RequestBodyBuilder,
        schema::Schema,
        security::{
            ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityRequirement, SecurityScheme,
        },
    },
};

use crate::health::HealthResponse;

pub(crate) type Query = (&'static str, bool);
pub(crate) const PAGINATION: &[Query] = &[("cursor", false), ("limit", false)];

pub(crate) struct Contract {
    paths: Paths,
    components: Components,
    error_schema: Ref,
    error_type: &'static str,
}

impl Contract {
    pub(crate) fn new<T: ToSchema>(error_type: &'static str) -> Self {
        let mut api = Self {
            paths: Paths::new(),
            components: Components::new(),
            error_schema: Ref::from_schema_name(T::name()),
            error_type,
        };
        api.schema::<T>();
        api
    }

    pub(crate) fn schema<T: ToSchema>(&mut self) -> Ref {
        let mut dependencies = Vec::new();
        T::schemas(&mut dependencies);
        self.components.schemas.extend(dependencies);
        self.components
            .schemas
            .insert(T::name().into_owned(), T::schema());
        Ref::from_schema_name(T::name())
    }

    pub(crate) fn bearer(&mut self, name: &str) {
        self.components.add_security_scheme(
            name,
            SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
        );
    }

    pub(crate) fn cookie(&mut self, name: &str, cookie: &str) {
        self.components.add_security_scheme(
            name,
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(cookie))),
        );
    }

    fn probes(&mut self) {
        let health = self.schema::<HealthResponse>();
        for (path, id) in [("/health", "liveness"), ("/ready", "readiness")] {
            let mut op = OperationBuilder::new().operation_id(Some(id)).response(
                "200",
                json("Listener is responsive", "application/json", &health),
            );
            if path == "/ready" {
                op = op.response(
                    "503",
                    json("Listener is not ready", "application/json", &health),
                );
            }
            self.paths
                .add_path_operation(path, vec![HttpMethod::Get], op.build());
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "one declaration maps directly to a public operation"
    )]
    pub(crate) fn operation(
        &mut self,
        method: HttpMethod,
        path: &str,
        id: &str,
        auth: Option<&str>,
        status: &str,
        request: Option<Ref>,
        response: Option<Ref>,
        query: &[Query],
    ) {
        let success = if let Some(schema) = response {
            json("Success", "application/json", &schema)
        } else if status == "303" {
            ResponseBuilder::new()
                .description("Continue in the browser")
                .header("Location", Header::new(String::schema()))
                .build()
        } else {
            Response::new("Success")
        };
        let mut op = OperationBuilder::new()
            .operation_id(Some(id))
            .response(status, success);
        if let Some(name) = auth {
            op = op.security(SecurityRequirement::new(name, [] as [&str; 0]));
            let unauthorized = ResponseBuilder::new()
                .description("Credentials are missing or invalid")
                .content(
                    self.error_type,
                    Content::new(Some(self.error_schema.clone())),
                )
                .header("WWW-Authenticate", Header::new(String::schema()));
            let unauthorized = if matches!(
                name,
                "interaction_cookie" | "identity_proof_cookie" | "logout_cookie"
            ) {
                json(
                    "Browser context is missing or invalid",
                    self.error_type,
                    &self.error_schema,
                )
            } else {
                unauthorized.build()
            };
            op = op.response("401", unauthorized);
        }
        for (code, description) in [
            ("400", "Invalid request"),
            ("403", "Forbidden"),
            ("404", "Resource not found"),
            ("409", "Conflict"),
            ("429", "Too many requests"),
            ("500", "Internal error"),
            ("503", "Temporarily unavailable"),
        ] {
            op = op.response(code, json(description, self.error_type, &self.error_schema));
        }
        for part in path.split('/') {
            if let Some(name) = part
                .strip_prefix('{')
                .and_then(|part| part.strip_suffix('}'))
            {
                op = op.parameter(parameter(name, ParameterIn::Path, true, String::schema()));
            }
        }
        for &(name, required) in query {
            let schema = if name == "limit" {
                u32::schema()
            } else {
                String::schema()
            };
            op = op.parameter(parameter(name, ParameterIn::Query, required, schema));
        }
        if let Some(schema) = request {
            op = op.request_body(Some(
                RequestBodyBuilder::new()
                    .required(Some(Required::True))
                    .content("application/json", Content::new(Some(schema)))
                    .build(),
            ));
        }
        self.paths
            .add_path_operation(path, vec![method], op.build());
    }

    pub(crate) fn finish(mut self, title: &str) -> OpenApi {
        self.probes();
        let mut document = OpenApi::new(Info::new(title, "1.0.0"), self.paths);
        document.components = Some(self.components);
        document
    }
}

fn parameter(
    name: &str,
    location: ParameterIn,
    required: bool,
    schema: utoipa::openapi::RefOr<Schema>,
) -> utoipa::openapi::path::Parameter {
    ParameterBuilder::new()
        .name(name)
        .parameter_in(location)
        .required(if required {
            Required::True
        } else {
            Required::False
        })
        .schema(Some(schema))
        .build()
}

fn json(description: &str, media: &str, schema: &Ref) -> Response {
    ResponseBuilder::new()
        .description(description)
        .content(media, Content::new(Some(schema.clone())))
        .build()
}
