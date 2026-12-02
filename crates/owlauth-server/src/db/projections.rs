//! Authoritative Application projection and outbox writes under the caller's user lock.
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    crypto::{CryptoError, VersionedKeyRing},
    error::{AppError, ErrorKind},
};

#[derive(Clone, Copy)]
pub(crate) enum Sync {
    AllowCreate,
    Existing,
    EmitUpdate,
    Reenabled,
}

#[derive(FromRow)]
struct Source {
    id: Uuid,
    kind: String,
    profile: Value,
    verified_email_envelope: Option<Vec<u8>>,
    projection_fields: Vec<String>,
    user_revision: i64,
}

type VerifiedEmail = Zeroizing<Vec<u8>>;

impl Source {
    fn materialize(
        &self,
        keys: &VersionedKeyRing,
        project: Uuid,
    ) -> Result<(Value, Option<VerifiedEmail>), AppError> {
        let projection = self
            .projection_fields
            .iter()
            .filter(|field| matches!(field.as_str(), "display_name" | "picture_url" | "locale"))
            .filter_map(|field| {
                self.profile
                    .get(field)
                    .filter(|value| value.is_string())
                    .map(|value| (field.clone(), value.clone()))
            })
            .collect::<serde_json::Map<_, _>>();
        let projection = Value::Object(projection);
        let email = self
            .verified_email_envelope
            .as_ref()
            .filter(|_| {
                self.kind == "email"
                    || self
                        .projection_fields
                        .iter()
                        .any(|field| field == "verified_email")
            })
            .map(|envelope| {
                keys.open(
                    b"identity-email",
                    &[project.as_bytes(), self.id.as_bytes()],
                    envelope,
                )
            })
            .transpose()
            .map_err(crypto_error)?;
        Ok((projection, email))
    }
}

#[derive(FromRow)]
struct Binding {
    projection: Value,
    projection_revision: i64,
    verified_email_envelope: Option<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct Target {
    project: Uuid,
    application: Uuid,
    user: Uuid,
}

impl Target {
    fn email_context(&self) -> [&[u8]; 3] {
        [
            self.project.as_bytes(),
            self.application.as_bytes(),
            self.user.as_bytes(),
        ]
    }
}

pub(crate) fn email_context<'a>(project: &'a Uuid, event: &'a Uuid) -> [&'a [u8]; 2] {
    [project.as_bytes(), event.as_bytes()]
}

pub(crate) async fn sync_binding(
    conn: &mut PgConnection,
    keys: &VersionedKeyRing,
    project: Uuid,
    application: Uuid,
    user: Uuid,
    sync: Sync,
) -> Result<(), AppError> {
    let target = Target {
        project,
        application,
        user,
    };
    let current: Option<Binding> = sqlx::query_as(
        "SELECT projection,projection_revision,verified_email_envelope
        FROM application_user_bindings WHERE project_id=$1 AND application_id=$2 AND user_id=$3",
    )
    .bind(project)
    .bind(application)
    .bind(user)
    .fetch_optional(&mut *conn)
    .await?;
    if current.is_none() {
        if !matches!(sync, Sync::AllowCreate) {
            return Ok(());
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM application_user_bindings WHERE project_id=$1 AND user_id=$2",
        )
        .bind(project)
        .bind(user)
        .fetch_one(&mut *conn)
        .await?;
        if count >= 64 {
            return Err(AppError::new(
                ErrorKind::Conflict,
                "user Application binding limit",
            ));
        }
    }
    let source: Source = sqlx::query_as(
        "SELECT i.id,i.kind,i.profile,i.verified_email_envelope,a.projection_fields,u.user_revision
        FROM user_identities i JOIN applications a ON a.project_id=i.project_id AND a.id=$2
        JOIN project_users u ON u.project_id=i.project_id AND u.id=i.user_id
        WHERE i.project_id=$1 AND i.user_id=$3 AND i.primary_profile",
    )
    .bind(project)
    .bind(application)
    .bind(user)
    .fetch_one(&mut *conn)
    .await?;
    let (projection, email) = source.materialize(keys, project)?;
    let previous = current
        .as_ref()
        .and_then(|binding| binding.verified_email_envelope.as_ref())
        .map(|envelope| keys.open(b"binding-email", &target.email_context(), envelope))
        .transpose()
        .map_err(crypto_error)?;
    let changed = current.as_ref().is_none_or(|binding| {
        binding.projection != projection || previous.as_deref() != email.as_deref()
    });
    if !changed && !matches!(sync, Sync::EmitUpdate | Sync::Reenabled) {
        return Ok(());
    }
    let revision = if changed {
        let envelope = email
            .as_ref()
            .map(|clear| keys.seal(b"binding-email", &target.email_context(), clear))
            .transpose()
            .map_err(crypto_error)?;
        sqlx::query_scalar("INSERT INTO application_user_bindings (project_id,application_id,user_id,projection,verified_email_envelope)
            VALUES ($1,$2,$3,$4,$5) ON CONFLICT (project_id,application_id,user_id) DO UPDATE
            SET projection=excluded.projection,verified_email_envelope=excluded.verified_email_envelope,
                projection_revision=application_user_bindings.projection_revision+1,updated_at=now()
            RETURNING projection_revision")
            .bind(project).bind(application).bind(user).bind(&projection).bind(envelope).fetch_one(&mut *conn).await?
    } else if matches!(sync, Sync::Reenabled) {
        sqlx::query_scalar("UPDATE application_user_bindings SET projection_revision=projection_revision+1,updated_at=now()
            WHERE project_id=$1 AND application_id=$2 AND user_id=$3 RETURNING projection_revision")
            .bind(project).bind(application).bind(user).fetch_one(&mut *conn).await?
    } else {
        current
            .as_ref()
            .expect("unchanged binding exists")
            .projection_revision
    };
    let event = Event {
        kind: if current.is_some() {
            "user.projection.updated"
        } else {
            "user.projection.created"
        },
        user_revision: source.user_revision,
        revision,
        projection,
        email: email.as_deref().map(Vec::as_slice),
    };
    emit(conn, keys, target, event).await
}

pub(crate) async fn sync_existing(
    conn: &mut PgConnection,
    keys: &VersionedKeyRing,
    project: Uuid,
    user: Uuid,
    sync: Sync,
) -> Result<(), AppError> {
    let apps: Vec<Uuid> = sqlx::query_scalar(
        "SELECT application_id FROM application_user_bindings
        WHERE project_id=$1 AND user_id=$2 ORDER BY application_id LIMIT 65",
    )
    .bind(project)
    .bind(user)
    .fetch_all(&mut *conn)
    .await?;
    if apps.len() > 64 {
        return Err(AppError::new(
            ErrorKind::Conflict,
            "user Application binding limit",
        ));
    }
    for app in apps {
        sync_binding(conn, keys, project, app, user, sync).await?;
    }
    Ok(())
}

pub(crate) async fn emit_disabled(
    conn: &mut PgConnection,
    keys: &VersionedKeyRing,
    project: Uuid,
    user: Uuid,
) -> Result<(), AppError> {
    let bindings: Vec<(Uuid, i64, i64)> = sqlx::query_as("UPDATE application_user_bindings b SET projection_revision=b.projection_revision+1,updated_at=now()
        FROM project_users u WHERE b.project_id=$1 AND b.user_id=$2 AND u.project_id=b.project_id AND u.id=b.user_id
        RETURNING b.application_id,b.projection_revision,u.user_revision")
        .bind(project).bind(user).fetch_all(&mut *conn).await?;
    if bindings.len() > 64 {
        return Err(AppError::new(
            ErrorKind::Conflict,
            "user Application binding limit",
        ));
    }
    for (application, revision, user_revision) in bindings {
        emit(
            conn,
            keys,
            Target {
                project,
                application,
                user,
            },
            Event {
                kind: "user.projection.disabled",
                user_revision,
                revision,
                projection: json!({}),
                email: None,
            },
        )
        .await?;
    }
    Ok(())
}

struct Event<'a> {
    kind: &'static str,
    user_revision: i64,
    revision: i64,
    projection: Value,
    email: Option<&'a [u8]>,
}

async fn emit(
    conn: &mut PgConnection,
    keys: &VersionedKeyRing,
    target: Target,
    mut event: Event<'_>,
) -> Result<(), AppError> {
    let Target {
        project,
        application,
        user,
    } = target;
    let id = Uuid::new_v4();
    let (project_public, application_public, occurred_at): (String, String, OffsetDateTime) =
        sqlx::query_as(
            "SELECT p.public_id,a.public_id,now() FROM projects p
            JOIN applications a ON a.project_id=p.id WHERE p.id=$1 AND a.id=$2",
        )
        .bind(project)
        .bind(application)
        .fetch_one(&mut *conn)
        .await?;
    event.projection["verified_email"] = Value::Null;
    let payload = json!({
        "event_id": id.to_string(),
        "event_type": event.kind,
        "project_id": project_public,
        "application_id": application_public,
        "user_id": user.to_string(),
        "user_revision": event.user_revision,
        "projection_revision": event.revision,
        "projection_schema": 1,
        "occurred_at": occurred_at.format(&time::format_description::well_known::Rfc3339)
            .map_err(|cause| AppError::new(ErrorKind::Internal, "format projection event time").with_cause(cause))?,
        "projection": event.projection,
    });
    let envelope = event
        .email
        .map(|email| {
            keys.seal(
                b"webhook-projection-email",
                &email_context(&project, &id),
                email,
            )
        })
        .transpose()
        .map_err(crypto_error)?;
    sqlx::query("WITH event AS (
            INSERT INTO webhook_events (project_id,id,application_id,event_type,payload,verified_email_envelope)
            VALUES ($1,$2,$3,$4,$5,$6) RETURNING project_id,id,application_id,event_type
        ) INSERT INTO webhook_deliveries (project_id,id,application_id,endpoint_id,event_id)
        SELECT h.project_id,gen_random_uuid(),h.application_id,h.id,e.id FROM webhook_endpoints h
        JOIN event e ON h.project_id=e.project_id AND h.application_id=e.application_id
        WHERE h.status='active' AND e.event_type=ANY(h.event_types)")
        .bind(project).bind(id).bind(application).bind(event.kind).bind(payload).bind(envelope).execute(conn).await?;
    Ok(())
}

fn crypto_error(cause: CryptoError) -> AppError {
    AppError::new(ErrorKind::Internal, "protect Application projection data").with_cause(cause)
}
