use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    error::{AppError, ErrorKind},
    telemetry::Metrics,
};
use std::time::Instant;

pub struct PruneOptions {
    pub batch_size: u32,
}

impl Default for PruneOptions {
    fn default() -> Self {
        Self { batch_size: 1_000 }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct PruneReport {
    pub auth_interactions: u64,
    pub identity_mutation_intents: u64,
    pub email_challenges: u64,
    pub provider_callback_states: u64,
    pub browser_logout_preparations: u64,
    pub refresh_token_generations: u64,
    pub application_sessions: u64,
    pub project_browser_sessions: u64,
    pub mail_jobs: u64,
    pub webhook_deliveries: u64,
    pub webhook_events: u64,
    pub control_idempotency_records: u64,
}

pub(crate) async fn prune(
    pool: &PgPool,
    options: PruneOptions,
    metrics: &Metrics,
) -> Result<PruneReport, AppError> {
    let start = Instant::now();
    let result = prune_batches(pool, options, metrics).await;
    metrics.prune_duration(start);
    result
}

async fn prune_batches(
    pool: &PgPool,
    options: PruneOptions,
    metrics: &Metrics,
) -> Result<PruneReport, AppError> {
    if !(1..=10_000).contains(&options.batch_size) {
        return Err(AppError::new(
            ErrorKind::Invalid,
            "prune batch size must be 1..=10000",
        ));
    }
    let batch = i64::from(options.batch_size);
    let delete = async |table, key, order, eligible| {
        let count = delete_batch(pool, batch, table, key, order, eligible).await?;
        metrics.prune_rows(table, count);
        Ok::<_, AppError>(count)
    };
    // Visit children first so each batch reports its own rows rather than hiding them in cascades.
    let mail_jobs = delete("mail_jobs", "(t.project_id, t.id)", "t.next_attempt_at", "
         (t.status IN ('sent', 'failed', 'cancelled') AND t.next_attempt_at <= now() - interval '24 hours')
         OR (t.expires_at <= now() - interval '24 hours' AND (t.lease_until IS NULL OR t.lease_until <= now()))").await?;
    let email_challenges = delete("email_challenges", "(t.project_id, t.id)", "t.expires_at", "
         t.expires_at <= now() - interval '24 hours' AND NOT EXISTS (
             SELECT 1 FROM mail_jobs m WHERE (m.project_id, m.challenge_id) = (t.project_id, t.id))").await?;
    let provider_callback_states = delete(
        "provider_callback_states",
        "(t.project_id, t.id)",
        "t.expires_at",
        EXPIRED,
    )
    .await?;
    let auth_interactions = delete("auth_interactions", "(t.project_id, t.id)", "t.expires_at", "
         GREATEST(t.expires_at, t.handoff_expires_at) <= now() - interval '24 hours'
         AND NOT EXISTS (SELECT 1 FROM email_challenges c WHERE (c.project_id, c.interaction_id) = (t.project_id, t.id))
         AND NOT EXISTS (SELECT 1 FROM provider_callback_states c WHERE (c.project_id, c.interaction_id) = (t.project_id, t.id))").await?;
    let identity_mutation_intents = delete("identity_mutation_intents", "(t.project_id, t.id)", "t.expires_at", "
         t.expires_at <= now() - interval '24 hours' AND NOT EXISTS (
             SELECT 1 FROM identity_mutation_slots s WHERE (s.project_id, s.intent_id) = (t.project_id, t.id)
             AND (EXISTS (SELECT 1 FROM email_challenges c WHERE (c.project_id, c.mutation_slot_id) = (s.project_id, s.id))
               OR EXISTS (SELECT 1 FROM provider_callback_states c WHERE (c.project_id, c.mutation_slot_id) = (s.project_id, s.id))))").await?;
    let browser_logout_preparations = delete(
        "browser_logout_preparations",
        "(t.project_id, t.id)",
        "t.expires_at",
        EXPIRED,
    )
    .await?;
    let refresh_token_generations = delete(
        "refresh_token_generations",
        "(t.project_id, t.session_id, t.generation)",
        "t.retain_until",
        "t.retain_until <= now()",
    )
    .await?;
    let application_sessions = delete("application_sessions", "(t.project_id, t.id)", "LEAST(t.expires_at, t.revoked_at)", "
         LEAST(t.expires_at, t.revoked_at) <= now() - interval '24 hours'
         AND NOT EXISTS (SELECT 1 FROM refresh_token_generations g WHERE (g.project_id, g.session_id) = (t.project_id, t.id))
         AND NOT EXISTS (SELECT 1 FROM browser_logout_preparations b WHERE (b.project_id, b.application_session_id) = (t.project_id, t.id))").await?;
    let project_browser_sessions = delete("project_browser_sessions", "(t.project_id, t.id)", "LEAST(t.expires_at, t.revoked_at)", "
         LEAST(t.expires_at, t.revoked_at) <= now() - interval '24 hours'
         AND NOT EXISTS (SELECT 1 FROM application_sessions s WHERE (s.project_id, s.browser_session_id) = (t.project_id, t.id))
         AND NOT EXISTS (SELECT 1 FROM auth_interactions i WHERE (i.project_id, i.browser_session_id) = (t.project_id, t.id))").await?;
    let webhook_deliveries = delete("webhook_deliveries", "(t.project_id, t.id)", "t.next_attempt_at", "
         t.status IN ('delivered', 'failed', 'cancelled') AND t.next_attempt_at <= now() - interval '7 days'
         AND NOT EXISTS (SELECT 1 FROM webhook_deliveries r WHERE (r.project_id, r.replay_of) = (t.project_id, t.id))").await?;
    let webhook_events = delete("webhook_events", "(t.project_id, t.id)", "t.created_at", "
         t.created_at <= now() - interval '7 days' AND NOT EXISTS (
             SELECT 1 FROM webhook_deliveries w WHERE (w.project_id, w.application_id, w.event_id) = (t.project_id, t.application_id, t.id))").await?;
    let control_idempotency_records = delete(
        "control_idempotency_records",
        "t.id",
        "t.expires_at",
        "t.expires_at <= now()",
    )
    .await?;
    Ok(PruneReport {
        auth_interactions,
        identity_mutation_intents,
        email_challenges,
        provider_callback_states,
        browser_logout_preparations,
        refresh_token_generations,
        application_sessions,
        project_browser_sessions,
        mail_jobs,
        webhook_deliveries,
        webhook_events,
        control_idempotency_records,
    })
}

const EXPIRED: &str = "t.expires_at <= now() - interval '24 hours'";

async fn delete_batch(
    pool: &PgPool,
    batch: i64,
    table: &'static str,
    key: &'static str,
    order: &'static str,
    eligible: &'static str,
) -> Result<u64, AppError> {
    let mut tx = short_transaction(pool).await?;
    // Every SQL fragment comes from static reviewed call sites, not from options or persistent data.
    let select = format!(
        "SELECT t.ctid::text FROM {table} t WHERE ({eligible})
        ORDER BY {order}, {key} LIMIT $1 FOR UPDATE SKIP LOCKED"
    );
    let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(select))
        .bind(batch)
        .fetch_all(&mut *tx)
        .await?;
    // Recheck child-dependent predicates in a fresh READ COMMITTED snapshot after locking parents.
    let count = if rows.is_empty() {
        0
    } else {
        let delete =
            format!("DELETE FROM {table} t WHERE t.ctid = ANY($1::tid[]) AND ({eligible})");
        sqlx::query(sqlx::AssertSqlSafe(delete))
            .bind(&rows)
            .execute(&mut *tx)
            .await?
            .rows_affected()
    };
    tx.commit().await?;
    Ok(count)
}

pub(crate) async fn short_transaction(
    pool: &PgPool,
) -> Result<Transaction<'_, Postgres>, AppError> {
    let mut tx = pool.begin().await?;
    for command in [
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET LOCAL lock_timeout = '250ms'",
        "SET LOCAL statement_timeout = '5s'",
    ] {
        sqlx::query(command).execute(&mut *tx).await?;
    }
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use crate::db::outbox::tests::postgres;

    use super::*;

    const FIXTURE: &str = r"
        INSERT INTO projects (id,public_id,name) VALUES ('00000000-0000-0000-0000-000000000001','p','project');
        INSERT INTO applications (project_id,id,public_id,name) VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','a','application');
        INSERT INTO project_users (project_id,id) VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000003');
        INSERT INTO user_merge_tombstones (project_id,merged_user_id,surviving_user_id) VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000004','00000000-0000-0000-0000-000000000003');
        INSERT INTO audit_events (id,project_id,actor,action) VALUES ('00000000-0000-0000-0000-000000000005','00000000-0000-0000-0000-000000000001','operator','fixture');
        INSERT INTO provider_configurations (project_id,id,provider_key,kind,display_name,issuer,client_id) VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000006','oidc','oidc','OIDC','https://id.test','id');
        INSERT INTO application_user_bindings (project_id,application_id,user_id) VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000003');
        INSERT INTO project_browser_sessions (project_id,id,user_id,cookie_digest,digest_version,project_revision,user_revision,expires_at,idle_expires_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000007','00000000-0000-0000-0000-000000000003',decode(repeat('aa',32),'hex'),1,1,1,now()-interval '2 days',now()-interval '2 days');
        INSERT INTO application_sessions (project_id,id,application_id,user_id,browser_session_id,project_revision,application_revision,user_revision,expires_at,refresh_expires_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000008','00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000003','00000000-0000-0000-0000-000000000007',1,1,1,now()-interval '2 days',now()-interval '2 days');
        INSERT INTO refresh_token_generations (project_id,session_id,generation,token_digest,digest_version,retain_until)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000008',1,decode(repeat('bb',32),'hex'),1,now()-interval '1 second');
        INSERT INTO browser_logout_preparations (project_id,id,application_session_id,redirect_uri,challenge_digest,digest_version,expires_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000009','00000000-0000-0000-0000-000000000008','https://rp.test',decode(repeat('cc',32),'hex'),1,now()-interval '2 days');
        INSERT INTO auth_interactions (project_id,id,application_id,redirect_uri,client_state,pkce_challenge,project_revision,application_revision,bootstrap_digest,bootstrap_digest_version,expires_at)
            SELECT '00000000-0000-0000-0000-000000000001',id,'00000000-0000-0000-0000-000000000002','https://rp.test','state',decode(repeat('dd',32),'hex'),1,1,decode(repeat('ee',32),'hex'),1,expiry
            FROM (VALUES ('00000000-0000-0000-0000-000000000010'::uuid,now()-interval '2 days'),('00000000-0000-0000-0000-000000000011'::uuid,now()+interval '1 day')) AS x(id,expiry);
        INSERT INTO identity_mutation_intents (project_id,id,kind,user_id,project_revision,user_revision,bootstrap_digest,bootstrap_digest_version,status,expires_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000012','link','00000000-0000-0000-0000-000000000003',1,1,decode(repeat('aa',32),'hex'),1,'pending',now()-interval '2 days'),
                   ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000013','link','00000000-0000-0000-0000-000000000003',1,1,decode(repeat('bb',32),'hex'),1,'pending',now()+interval '1 day');
        INSERT INTO email_challenges (project_id,id,interaction_id,method,address_envelope,proof_digest,digest_version,expires_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000014','00000000-0000-0000-0000-000000000010','otp','opaque',decode(repeat('cc',32),'hex'),1,now()-interval '2 days');
        INSERT INTO provider_callback_states (project_id,id,provider_id,interaction_id,provider_revision,state_digest,digest_version,pkce_verifier_envelope,expires_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000015','00000000-0000-0000-0000-000000000006','00000000-0000-0000-0000-000000000010',1,decode(repeat('dd',32),'hex'),1,'opaque',now()-interval '2 days');
        INSERT INTO smtp_configurations (id,name,host,port,tls_mode,sender_address) VALUES ('00000000-0000-0000-0000-000000000016','relay','smtp.test',465,'implicit_tls','sender@example.com');
        INSERT INTO mail_jobs (project_id,id,smtp_configuration_id,smtp_security_revision,challenge_id,status,next_attempt_at,expires_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000017','00000000-0000-0000-0000-000000000016',1,'00000000-0000-0000-0000-000000000014','sent',now()-interval '2 days',now()-interval '2 days');
        INSERT INTO webhook_endpoints (project_id,id,application_id,url)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000018','00000000-0000-0000-0000-000000000002','https://webhook.test');
        INSERT INTO webhook_events (project_id,id,application_id,event_type,payload,created_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000019','00000000-0000-0000-0000-000000000002','test','{}',now()-interval '8 days'),
                   ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000002','test','{}',now()-interval '8 days');
        INSERT INTO webhook_deliveries (project_id,id,application_id,endpoint_id,event_id,status,next_attempt_at)
            VALUES ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000021','00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000018','00000000-0000-0000-0000-000000000019','failed',now()-interval '8 days'),
                   ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000022','00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000018','00000000-0000-0000-0000-000000000020','pending',now()-interval '8 days');
        INSERT INTO control_idempotency_records (id,operation,idempotency_key,request_fingerprint,fingerprint_version,response_status,expires_at)
            VALUES ('00000000-0000-0000-0000-000000000023','test','key',decode(repeat('aa',32),'hex'),1,200,now()-interval '1 second');
    ";

    #[tokio::test]
    async fn prune_cleans_every_expired_class_and_preserves_live_state_and_history() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        sqlx::raw_sql(FIXTURE).execute(&pool).await.unwrap();
        assert_eq!(
            prune(&pool, PruneOptions { batch_size: 0 }, &Metrics::default())
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::Invalid
        );
        let capture = crate::telemetry::tests::Capture::start().await;
        let report = prune(&pool, PruneOptions { batch_size: 1 }, &capture.metrics())
            .await
            .unwrap();
        let counts = serde_json::to_value(&report).unwrap();
        let counts = counts.as_object().unwrap();
        assert_eq!(counts.len(), 12);
        assert!(counts.values().all(|value| value == 1), "{report:?}");
        let next = serde_json::to_value(
            prune(&pool, PruneOptions::default(), &capture.metrics())
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(next.as_object().unwrap().values().all(|value| value == 0));
        let protected: (i64,i64,i64,i64,i64,i64) = sqlx::query_as("SELECT (SELECT count(*) FROM audit_events), (SELECT count(*) FROM user_merge_tombstones),
            (SELECT count(*) FROM auth_interactions), (SELECT count(*) FROM identity_mutation_intents),
            (SELECT count(*) FROM webhook_deliveries), (SELECT count(*) FROM webhook_events)").fetch_one(&pool).await.unwrap();
        assert_eq!(protected, (1, 1, 1, 1, 1, 1));
        let snapshot = capture.finish().await;
        for table in counts.keys() {
            assert_eq!(
                snapshot.value("owlauth_maintenance_prune_rows_total", &[("table", table)]),
                Some(1.0)
            );
        }
        assert_eq!(
            snapshot.value("owlauth_maintenance_prune_duration_seconds_count", &[]),
            Some(2.0)
        );
    }
}
