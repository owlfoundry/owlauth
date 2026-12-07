use std::str::FromStr;

use sqlx::{
    Connection, PgConnection,
    migrate::{Migrate, Migrator},
    postgres::PgConnectOptions,
};

use super::pool::{PoolLimits, connect_direct};
use crate::error::{AppError, ErrorKind};

pub(super) static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MigrationMode {
    Auto,
    Verify,
}

impl FromStr for MigrationMode {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "verify" => Ok(Self::Verify),
            _ => Err(()),
        }
    }
}

pub(crate) async fn migrate(
    options: &PgConnectOptions,
    limits: PoolLimits,
    mode: MigrationMode,
) -> Result<(), AppError> {
    let mut conn = connect_direct(options, limits).await?;
    let result = match mode {
        // SQLx holds the database advisory lock while checking and applying the history.
        MigrationMode::Auto => MIGRATOR
            .run_direct(None, &mut conn, false)
            .await
            .map_err(migration_error),
        MigrationMode::Verify => {
            async {
                // Same lock as Auto; Verify never creates or modifies history.
                conn.lock().await.map_err(migration_error)?;
                verify(&mut conn).await
            }
            .await
        }
    };
    // On errors SQLx may return with its session lock held. Never return this connection to a pool.
    let closed = conn
        .close()
        .await
        .map_err(|error| AppError::from(error).at("close migration session"));
    result.and(closed)
}

async fn verify(conn: &mut PgConnection) -> Result<(), AppError> {
    let rows: Vec<(i64, Vec<u8>, bool)> = sqlx::query_as(
        "SELECT version, checksum, success FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(conn)
    .await
    .map_err(|error| AppError::from(error).at("read migration history"))?;
    let expected = || {
        MIGRATOR
            .iter()
            .filter(|migration| !migration.migration_type.is_down_migration())
    };
    if expected().count() != rows.len()
        || !expected()
            .zip(rows)
            .all(|(expected, (version, checksum, success))| {
                success && expected.version == version && expected.checksum.as_ref() == checksum
            })
    {
        return Err(AppError::new(
            ErrorKind::Internal,
            "PostgreSQL migration history does not match the v1 binary",
        ));
    }
    Ok(())
}

fn migration_error(error: sqlx::migrate::MigrateError) -> AppError {
    match error {
        sqlx::migrate::MigrateError::Execute(error) => {
            AppError::from(error).at("run PostgreSQL migrations")
        }
        error => AppError::new(ErrorKind::Internal, "run PostgreSQL migrations").with_cause(error),
    }
}
