use std::time::Duration;

use sqlx::{
    ConnectOptions, Connection, PgConnection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::{
    config::PgConfig,
    error::{AppError, ErrorKind},
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct PoolLimits {
    pub acquire: Duration,
    pub lock: Duration,
    pub statement: Duration,
    pub idle_transaction: Duration,
    pub idle_connection: Duration,
}

pub(crate) struct DatabasePools {
    pub runtime: Option<PgPool>,
    pub server: Option<PgPool>,
    pub control: Option<PgPool>,
}

impl DatabasePools {
    pub(crate) async fn connect(config: &PgConfig) -> Result<Self, AppError> {
        // No serving pool ever uses the migration credential.
        async fn connect(
            options: Option<&PgConnectOptions>,
            max: u32,
            limits: PoolLimits,
            label: &'static str,
        ) -> Result<Option<PgPool>, AppError> {
            match options {
                Some(options) => connect_pool(options, max, limits, label).await.map(Some),
                None => Ok(None),
            }
        }
        let (runtime, server, control) = tokio::try_join!(
            connect(
                config.runtime.as_ref(),
                config.runtime_max,
                config.limits,
                "owlauth-runtime"
            ),
            connect(
                config.server.as_ref(),
                config.server_max,
                config.limits,
                "owlauth-server-api"
            ),
            connect(
                config.control.as_ref(),
                config.control_max,
                config.limits,
                "owlauth-control"
            ),
        )?;
        Ok(Self {
            runtime,
            server,
            control,
        })
    }
}

pub(crate) async fn connect_pool(
    options: &PgConnectOptions,
    max: u32,
    limits: PoolLimits,
    label: &'static str,
) -> Result<PgPool, AppError> {
    PgPoolOptions::new()
        .max_connections(max)
        .min_connections(0)
        .idle_timeout(limits.idle_connection)
        .acquire_timeout(limits.acquire)
        .after_connect(move |conn, _| Box::pin(verify_settings(conn, limits)))
        .connect_with(connect_options(options, limits, label))
        .await
        .map_err(|error| AppError::from(error).at(label))
}

pub(super) async fn connect_direct(
    options: &PgConnectOptions,
    limits: PoolLimits,
) -> Result<PgConnection, AppError> {
    let options = connect_options(options, limits, "owlauth-migrate");
    tokio::time::timeout(limits.acquire, async {
        let mut conn = PgConnection::connect_with(&options).await?;
        verify_settings(&mut conn, limits).await?;
        Ok::<_, sqlx::Error>(conn)
    })
    .await
    .map_err(|_| AppError::new(ErrorKind::Unavailable, "connect migration session"))?
    .map_err(|error| AppError::from(error).at("connect migration session"))
}

fn connect_options(
    options: &PgConnectOptions,
    limits: PoolLimits,
    label: &str,
) -> PgConnectOptions {
    // These are startup settings, in force before the first query and after RESET.
    options
        .clone()
        .disable_statement_logging()
        .application_name(label)
        .options([
            ("lock_timeout", milliseconds(limits.lock)),
            ("statement_timeout", milliseconds(limits.statement)),
            (
                "idle_in_transaction_session_timeout",
                milliseconds(limits.idle_transaction),
            ),
            ("search_path", "public,pg_temp".to_owned()),
            ("default_transaction_isolation", "read committed".to_owned()),
        ])
}

fn milliseconds(value: Duration) -> String {
    format!("{}ms", value.as_millis())
}

async fn verify_settings(conn: &mut PgConnection, limits: PoolLimits) -> Result<(), sqlx::Error> {
    let matches: bool = sqlx::query_scalar(
        "SELECT current_setting('lock_timeout')::interval = $1::text::interval
            AND current_setting('statement_timeout')::interval = $2::text::interval
            AND current_setting('idle_in_transaction_session_timeout')::interval = $3::text::interval
            AND current_schema() = 'public'
            AND current_setting('default_transaction_isolation') = 'read committed'",
    )
    .bind(milliseconds(limits.lock))
    .bind(milliseconds(limits.statement))
    .bind(milliseconds(limits.idle_transaction))
    .fetch_one(conn)
    .await?;
    if !matches {
        return Err(sqlx::Error::Protocol(
            "required PostgreSQL session settings are not in effect".to_owned(),
        ));
    }
    Ok(())
}
