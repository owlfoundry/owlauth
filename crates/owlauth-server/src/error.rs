use std::error::Error as StdError;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ErrorKind {
    Invalid,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    Unavailable,
    Internal,
}

/// Context is a static operation label; the original cause is never formatted into logs.
pub(crate) struct AppError {
    kind: ErrorKind,
    context: &'static str,
    sqlstate: Option<String>,
    constraint: Option<String>,
    detail: Option<String>,
    cause: Option<Box<dyn StdError + Send + Sync>>,
}

impl AppError {
    pub(crate) const fn new(kind: ErrorKind, context: &'static str) -> Self {
        Self {
            kind,
            context,
            sqlstate: None,
            constraint: None,
            detail: None,
            cause: None,
        }
    }

    pub(crate) fn with_cause(mut self, cause: impl StdError + Send + Sync + 'static) -> Self {
        self.cause = Some(Box::new(cause));
        self
    }

    /// Attach sanitized diagnostics only (e.g. an HTTP status or a fixed error category).
    pub(crate) fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub(crate) const fn at(mut self, context: &'static str) -> Self {
        self.context = context;
        self
    }

    pub(crate) const fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub(crate) fn log(&self) {
        if matches!(self.kind, ErrorKind::Internal | ErrorKind::Unavailable) {
            tracing::error!(kind = ?self.kind, context = self.context, sqlstate = self.sqlstate.as_deref(), constraint = self.constraint.as_deref(), detail = self.detail.as_deref(), "operation failed");
        } else {
            tracing::debug!(kind = ?self.kind, context = self.context, sqlstate = self.sqlstate.as_deref(), constraint = self.constraint.as_deref(), "operation rejected");
        }
    }
}

impl fmt::Debug for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppError")
            .field("kind", &self.kind)
            .field("context", &self.context)
            .field("sqlstate", &self.sqlstate)
            .field("constraint", &self.constraint)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:?})", self.context, self.kind)
    }
}

impl StdError for AppError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.cause.as_deref().map(|cause| cause as &dyn StdError)
    }
}

impl From<sqlx::Error> for AppError {
    fn from(error: sqlx::Error) -> Self {
        let database = error.as_database_error();
        let sqlstate = database
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned);
        let constraint = database
            .and_then(sqlx::error::DatabaseError::constraint)
            .map(str::to_owned);
        let kind = match sqlstate.as_deref() {
            Some("23505" | "40001" | "40P01") => ErrorKind::Conflict,
            Some("55P03" | "57014" | "25P03" | "57P01" | "57P03") => ErrorKind::Unavailable,
            Some(code) if code.starts_with("08") => ErrorKind::Unavailable,
            _ => match error {
                sqlx::Error::RowNotFound => ErrorKind::NotFound,
                sqlx::Error::PoolTimedOut
                | sqlx::Error::PoolClosed
                | sqlx::Error::Io(_)
                | sqlx::Error::Tls(_) => ErrorKind::Unavailable,
                _ => ErrorKind::Internal,
            },
        };
        Self {
            kind,
            context: "database operation",
            sqlstate,
            constraint,
            detail: None,
            cause: Some(Box::new(error)),
        }
    }
}
