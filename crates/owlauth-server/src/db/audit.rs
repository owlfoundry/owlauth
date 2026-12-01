//! Mutation audit and idempotency records share the caller's transaction.
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::AppError;

pub(crate) async fn record(
    conn: &mut PgConnection,
    project: Option<Uuid>,
    operation: &str,
    resource: Option<Uuid>,
    request_id: Uuid,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO audit_events (id, project_id, actor, action, resource_id, request_id)
        VALUES ($1,$2,'operator',$3,$4,$5)",
    )
    .bind(Uuid::new_v4())
    .bind(project)
    .bind(operation)
    .bind(resource)
    .bind(request_id)
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) struct IdempotencyResult<'a> {
    pub project: Option<Uuid>,
    pub operation: &'a str,
    pub key: &'a str,
    pub fingerprint: &'a [u8; 32],
    pub version: i32,
    pub status: i16,
    pub body: &'a Value,
}

pub(crate) async fn remember(
    conn: &mut PgConnection,
    result: IdempotencyResult<'_>,
) -> Result<(), AppError> {
    sqlx::query("INSERT INTO control_idempotency_records
        (id,project_id,operation,idempotency_key,request_fingerprint,fingerprint_version,response_status,response_body,expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now() + interval '1 day')")
        .bind(Uuid::new_v4()).bind(result.project).bind(result.operation).bind(result.key)
        .bind(result.fingerprint.as_slice()).bind(result.version).bind(result.status).bind(result.body)
        .execute(conn).await?;
    Ok(())
}
