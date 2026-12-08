//! Thin identity and binding persistence. Callers lock users before modifying identities.
use serde_json::Value;
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    crypto::VersionedKeyRing,
    db::sessions::{Digest, lock_user, unauthorized},
    error::{AppError, ErrorKind},
};

pub(crate) const EMAIL_ISSUER: &str = "urn:owlauth:email";

pub(crate) struct IdentityProof {
    pub issuer: String,
    pub subject: String,
    pub kind: String,
    pub provider: Option<Uuid>,
    /// An omitted field is unobserved; an explicit null clears it on profile refresh.
    pub profile: Value,
    pub email: Option<String>,
    pub aliases: Vec<Digest>,
}

#[derive(Clone, Copy, FromRow)]
pub(crate) struct IdentityOwner {
    pub identity: Uuid,
    pub user_id: Uuid,
    pub revision: i64,
}

pub(crate) async fn find(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    proof: &IdentityProof,
) -> Result<Option<IdentityOwner>, AppError> {
    if proof.kind != "email" {
        return Ok(sqlx::query_as("SELECT i.id AS identity,i.user_id,u.security_revision AS revision FROM user_identities i
           JOIN project_users u ON u.project_id=i.project_id AND u.id=i.user_id WHERE i.project_id=$1 AND i.provider_issuer=$2 AND i.provider_subject=$3")
           .bind(project).bind(&proof.issuer).bind(&proof.subject).fetch_optional(&mut **tx).await?);
    }
    let versions: Vec<_> = proof.aliases.iter().map(|item| item.version).collect();
    let digests: Vec<_> = proof
        .aliases
        .iter()
        .map(|item| item.value.to_vec())
        .collect();
    let matches: Vec<IdentityOwner> = sqlx::query_as(
        "SELECT DISTINCT i.id AS identity,i.user_id,u.security_revision AS revision
        FROM unnest($2::integer[],$3::bytea[]) AS d(version,address) JOIN email_identity_aliases a
          ON a.project_id=$1 AND a.digest_version=d.version AND a.address_digest=d.address
        JOIN user_identities i ON i.project_id=a.project_id AND i.id=a.identity_id
        JOIN project_users u ON u.project_id=i.project_id AND u.id=i.user_id",
    )
    .bind(project)
    .bind(versions)
    .bind(digests)
    .fetch_all(&mut **tx)
    .await?;
    if matches.len() > 1 {
        return Err(AppError::new(
            ErrorKind::Internal,
            "email aliases resolve to different identities",
        ));
    }
    Ok(matches.into_iter().next())
}

pub(crate) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    keys: &VersionedKeyRing,
    project: Uuid,
    proof: &IdentityProof,
) -> Result<IdentityOwner, AppError> {
    if let Some(owner) = find(tx, project, proof).await? {
        lock_user(tx, project, owner.user_id, owner.revision).await?;
        let current = find(tx, project, proof)
            .await?
            .filter(|current| {
                current.user_id == owner.user_id && current.identity == owner.identity
            })
            .ok_or_else(unauthorized)?;
        insert_aliases(tx, project, current.identity, &proof.aliases).await?;
        if proof.kind != "email"
            && refresh_identity(tx, keys, project, current.identity, proof).await?
        {
            sqlx::query("UPDATE project_users SET user_revision=user_revision+1,updated_at=now() WHERE project_id=$1 AND id=$2")
                .bind(project).bind(current.user_id).execute(&mut **tx).await?;
            super::projections::sync_existing(
                tx,
                keys,
                project,
                current.user_id,
                super::projections::Sync::Existing,
            )
            .await?;
        }
        return Ok(current);
    }
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO project_users (project_id,id) VALUES ($1,$2)")
        .bind(project)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    let identity = insert_identity(tx, keys, project, user_id, proof, true).await?;
    Ok(IdentityOwner {
        identity,
        user_id,
        revision: 1,
    })
}

pub(crate) async fn insert_identity(
    tx: &mut Transaction<'_, Postgres>,
    keys: &VersionedKeyRing,
    project: Uuid,
    user: Uuid,
    proof: &IdentityProof,
    primary: bool,
) -> Result<Uuid, AppError> {
    let id = Uuid::new_v4();
    let envelope = proof
        .email
        .as_ref()
        .map(|email| {
            keys.seal(
                b"identity-email",
                &[project.as_bytes(), id.as_bytes()],
                email.as_bytes(),
            )
        })
        .transpose()
        .map_err(crypto_error)?;
    sqlx::query("INSERT INTO user_identities (project_id,id,user_id,provider_issuer,provider_subject,provider_id,kind,
        verified_email_envelope,profile,primary_profile) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
        .bind(project).bind(id).bind(user).bind(&proof.issuer).bind(&proof.subject).bind(proof.provider).bind(&proof.kind)
        .bind(envelope).bind(&proof.profile).bind(primary).execute(&mut **tx).await?;
    insert_aliases(tx, project, id, &proof.aliases).await?;
    Ok(id)
}

async fn insert_aliases(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    identity: Uuid,
    aliases: &[Digest],
) -> Result<(), AppError> {
    let mut aliases = aliases.to_vec();
    aliases.sort_unstable_by_key(|digest| digest.version);
    for digest in aliases {
        let inserted = sqlx::query("INSERT INTO email_identity_aliases (project_id,identity_id,digest_version,address_digest)
            VALUES ($1,$2,$3,$4) ON CONFLICT (project_id,digest_version,address_digest) DO NOTHING")
            .bind(project).bind(identity).bind(digest.version).bind(digest.value.as_slice()).execute(&mut **tx).await?;
        if inserted.rows_affected() == 0 {
            let home: Uuid = sqlx::query_scalar("SELECT identity_id FROM email_identity_aliases WHERE project_id=$1 AND digest_version=$2 AND address_digest=$3")
                .bind(project).bind(digest.version).bind(digest.value.as_slice()).fetch_one(&mut **tx).await?;
            if home != identity {
                return Err(AppError::new(
                    ErrorKind::Conflict,
                    "email identity inserted concurrently",
                ));
            }
        }
    }
    Ok(())
}

async fn refresh_identity(
    conn: &mut sqlx::PgConnection,
    keys: &VersionedKeyRing,
    project: Uuid,
    id: Uuid,
    proof: &IdentityProof,
) -> Result<bool, AppError> {
    let (primary, profile, envelope): (bool, Value, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT primary_profile,profile,verified_email_envelope FROM user_identities WHERE project_id=$1 AND id=$2",
    )
    .bind(project).bind(id).fetch_one(&mut *conn).await?;
    let new_email = if let Some(email) = &proof.email {
        let context = [project.as_bytes().as_slice(), id.as_bytes().as_slice()];
        let current = envelope
            .as_ref()
            .map(|value| keys.open(b"identity-email", &context, value))
            .transpose()
            .map_err(crypto_error)?;
        if current
            .as_ref()
            .is_some_and(|current| current.as_slice() == email.as_bytes())
        {
            None
        } else {
            Some(
                keys.seal(b"identity-email", &context, email.as_bytes())
                    .map_err(crypto_error)?,
            )
        }
    } else {
        None
    };
    let mut updated_profile = profile.clone();
    if let (Some(current), Some(observed)) =
        (updated_profile.as_object_mut(), proof.profile.as_object())
    {
        current.extend(observed.clone());
    }
    if updated_profile == profile && new_email.is_none() {
        return Ok(false);
    }
    sqlx::query("UPDATE user_identities SET profile=$3,verified_email_envelope=COALESCE($4,verified_email_envelope) WHERE project_id=$1 AND id=$2")
        .bind(project).bind(id).bind(updated_profile).bind(new_email).execute(&mut *conn).await?;
    Ok(primary)
}

fn crypto_error(cause: crate::crypto::CryptoError) -> AppError {
    AppError::new(ErrorKind::Internal, "protect persisted identity data").with_cause(cause)
}

#[derive(FromRow)]
pub(crate) struct Intent {
    pub project_id: Uuid,
    pub project_revision: i64,
    pub id: Uuid,
    pub kind: String,
    pub user_id: Uuid,
    pub user_revision: i64,
    pub other_user_id: Option<Uuid>,
    pub other_user_revision: Option<i64>,
    pub identity_id: Option<Uuid>,
    pub bootstrap_digest: Vec<u8>,
    pub bootstrap_digest_version: i32,
    pub expires_at: time::OffsetDateTime,
}

#[derive(FromRow)]
pub(crate) struct Slot {
    pub id: Uuid,
    pub purpose: String,
    pub expected_user_id: Option<Uuid>,
    pub expected_identity_id: Option<Uuid>,
    pub expected_identity_revision: Option<i64>,
    pub verified_identity_id: Option<Uuid>,
    pub proof_provider_id: Option<Uuid>,
    pub proof_provider_revision: Option<i64>,
    pub proof_issuer: Option<String>,
    pub proof_subject: Option<String>,
    pub proof_profile: Option<Value>,
    pub verified_email_envelope: Option<Vec<u8>>,
    pub verified_at: Option<time::OffsetDateTime>,
}

pub(crate) async fn intent(
    tx: &mut Transaction<'_, Postgres>,
    project: Option<Uuid>,
    id: Uuid,
) -> Result<Intent, AppError> {
    sqlx::query_as("SELECT i.* FROM identity_mutation_intents i JOIN projects p ON p.id=i.project_id WHERE i.id=$2
        AND ($1::uuid IS NULL OR i.project_id=$1) AND i.status='pending' AND i.expires_at>now()
        AND i.project_revision=p.security_revision AND p.status='active'")
        .bind(project).bind(id).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)
}

pub(crate) async fn slots(
    tx: &mut Transaction<'_, Postgres>,
    intent: &Intent,
) -> Result<Vec<Slot>, AppError> {
    Ok(sqlx::query_as("SELECT * FROM identity_mutation_slots WHERE project_id=$1 AND intent_id=$2 ORDER BY ordinal")
        .bind(intent.project_id).bind(intent.id).fetch_all(&mut **tx).await?)
}

pub(crate) async fn confirmation_slots(
    conn: &mut sqlx::PgConnection,
    project: Uuid,
    intent: Uuid,
    required: usize,
) -> Result<Vec<Slot>, AppError> {
    let slots: Vec<Slot> = sqlx::query_as("SELECT * FROM identity_mutation_slots WHERE project_id=$1 AND intent_id=$2 ORDER BY ordinal FOR UPDATE")
        .bind(project).bind(intent).fetch_all(&mut *conn).await?;
    let now: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *conn)
        .await?;
    if slots.len() != required
        || slots.iter().any(|slot| {
            slot.verified_at
                .is_none_or(|proof| proof < now - time::Duration::minutes(5))
        })
    {
        return Err(AppError::new(
            ErrorKind::Conflict,
            "missing or stale identity proof",
        ));
    }
    for slot in &slots {
        let current: bool = if slot.proof_issuer.as_deref() == Some(EMAIL_ISSUER)
            && slot.proof_provider_id.is_none()
            && slot.proof_provider_revision.is_none()
        {
            sqlx::query_scalar("SELECT email_enabled FROM projects WHERE id=$1")
                .bind(project)
                .fetch_one(&mut *conn)
                .await?
        } else if let Some((provider, revision)) =
            slot.proof_provider_id.zip(slot.proof_provider_revision)
        {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM provider_configurations
                WHERE project_id=$1 AND id=$2 AND security_revision=$3 AND status='active')",
            )
            .bind(project)
            .bind(provider)
            .bind(revision)
            .fetch_one(&mut *conn)
            .await?
        } else {
            false
        };
        if !current {
            return Err(AppError::new(
                ErrorKind::Conflict,
                "identity proof authority changed",
            ));
        }
    }
    Ok(slots)
}

pub(crate) async fn owner_intent(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    slot: Uuid,
) -> Result<Uuid, AppError> {
    sqlx::query_scalar(
        "SELECT intent_id FROM identity_mutation_slots WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(slot)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(unauthorized)
}

pub(crate) async fn lock_intent(
    tx: &mut Transaction<'_, Postgres>,
    intent: &Intent,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>("SELECT true FROM identity_mutation_intents WHERE project_id=$1 AND id=$2 AND status='pending'
         AND expires_at>now() AND bootstrap_digest_version=$3 AND bootstrap_digest=$4 FOR UPDATE")
        .bind(intent.project_id).bind(intent.id).bind(intent.bootstrap_digest_version).bind(&intent.bootstrap_digest)
        .fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)?;
    Ok(())
}

pub(crate) async fn set_binding(
    tx: &mut Transaction<'_, Postgres>,
    intent: &Intent,
    digest: Digest,
) -> Result<(), AppError> {
    sqlx::query("UPDATE identity_mutation_intents SET bootstrap_digest=$3,bootstrap_digest_version=$4 WHERE project_id=$1 AND id=$2")
        .bind(intent.project_id).bind(intent.id).bind(digest.value.as_slice()).bind(digest.version).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) async fn lock_users(
    tx: &mut Transaction<'_, Postgres>,
    intent: &Intent,
) -> Result<(), AppError> {
    let users = [Some(intent.user_id), intent.other_user_id]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let revisions = super::control::lock_users(tx, intent.project_id, &users).await?;
    if !revisions.contains(&(intent.user_id, intent.user_revision))
        || intent.other_user_id.is_some_and(|id| {
            !intent
                .other_user_revision
                .is_some_and(|rev| revisions.contains(&(id, rev)))
        })
    {
        return Err(unauthorized());
    }
    Ok(())
}

async fn check_slot_identity(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    slot: &Slot,
    found: IdentityOwner,
) -> Result<(), AppError> {
    if slot.expected_user_id != Some(found.user_id)
        || slot
            .expected_identity_id
            .is_some_and(|id| id != found.identity)
    {
        return Err(unauthorized());
    }
    let revision: i64 = sqlx::query_scalar("SELECT security_revision FROM user_identities WHERE project_id=$1 AND id=$2 AND user_id=$3")
        .bind(project).bind(found.identity).bind(found.user_id).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)?;
    if slot
        .expected_identity_revision
        .is_some_and(|expected| expected != revision)
    {
        return Err(unauthorized());
    }
    Ok(())
}

pub(crate) async fn validate_slot(
    tx: &mut Transaction<'_, Postgres>,
    intent: &Intent,
    slot: &Slot,
    proof: &IdentityProof,
) -> Result<Option<Uuid>, AppError> {
    let found = find(tx, intent.project_id, proof).await?;
    match (slot.purpose.as_str(), found) {
        ("existing_identity", Some(found)) => {
            check_slot_identity(tx, intent.project_id, slot, found).await?;
            Ok(Some(found.identity))
        }
        ("new_identity", None) => Ok(None),
        _ => Err(unauthorized()),
    }
}

pub(crate) async fn record_slot(
    tx: &mut Transaction<'_, Postgres>,
    keys: &VersionedKeyRing,
    intent: &Intent,
    slot: Uuid,
    verified_identity: Option<Uuid>,
    provider_revision: Option<i64>,
    proof: &IdentityProof,
) -> Result<(), AppError> {
    let envelope = proof
        .email
        .as_ref()
        .map(|email| {
            keys.seal(
                b"mutation-email",
                &[intent.project_id.as_bytes(), slot.as_bytes()],
                email.as_bytes(),
            )
        })
        .transpose()
        .map_err(crypto_error)?;
    let profile = serde_json::json!({"kind": proof.kind, "profile": proof.profile});
    let updated = sqlx::query("UPDATE identity_mutation_slots SET verified_identity_id=$4,proof_issuer=$5,proof_subject=$6,proof_profile=$7,
        verified_email_envelope=$8,proof_provider_id=$9,proof_provider_revision=$10,verified_at=now(),
        expected_identity_revision=COALESCE(expected_identity_revision,(SELECT security_revision FROM user_identities WHERE project_id=$1 AND id=$4))
        WHERE project_id=$1 AND intent_id=$2 AND id=$3 AND verified_at IS NULL")
        .bind(intent.project_id).bind(intent.id).bind(slot).bind(verified_identity).bind(&proof.issuer).bind(&proof.subject)
        .bind(profile).bind(envelope).bind(proof.provider).bind(provider_revision).execute(&mut **tx).await?;
    if updated.rows_affected() != 1 {
        return Err(unauthorized());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::sessions::tests::{app, pg};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    fn email_proof(keys: &VersionedKeyRing, project: Uuid) -> IdentityProof {
        let email = "rotation@example.test";
        let aliases = keys
            .versions()
            .map(|version| Digest {
                version,
                value: keys
                    .digest(
                        version,
                        b"email-lookup",
                        &[project.as_bytes()],
                        email.as_bytes(),
                    )
                    .unwrap(),
            })
            .collect();
        IdentityProof {
            issuer: EMAIL_ISSUER.into(),
            subject: Uuid::new_v4().to_string(),
            kind: "email".into(),
            provider: None,
            profile: serde_json::json!({}),
            email: Some(email.into()),
            aliases,
        }
    }

    #[tokio::test]
    async fn unobserved_oidc_profile_attributes_do_not_churn_projection_or_webhook() {
        use crate::db::projections::{self, Sync};
        use serde_json::json;
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, application) = app(&pool).await;
        sqlx::query("UPDATE applications SET projection_fields=ARRAY['display_name','picture_url','locale','verified_email']
            WHERE project_id=$1 AND id=$2").bind(project).bind(application).execute(&pool).await.unwrap();
        let keys =
            VersionedKeyRing::parse("runtime", &format!("1:{}", URL_SAFE_NO_PAD.encode([1; 32])))
                .unwrap();
        let mut proof = IdentityProof {
            issuer: "https://issuer.example".into(),
            subject: "opaque".into(),
            kind: "oidc".into(),
            provider: None,
            profile: json!({"display_name":"User","picture_url":"https://img.example/user","locale":"fr"}),
            email: Some("user@example.test".into()),
            aliases: vec![],
        };
        let mut tx = pool.begin().await.unwrap();
        let user = resolve(&mut tx, &keys, project, &proof).await.unwrap();
        projections::sync_binding(
            &mut tx,
            &keys,
            project,
            application,
            user.user_id,
            Sync::AllowCreate,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let state = || {
            sqlx::query_as::<_, (Value, i64, i64, i64)>("SELECT i.profile, u.user_revision,
            b.projection_revision,(SELECT count(*) FROM webhook_events e WHERE e.project_id=i.project_id)
            FROM user_identities i JOIN project_users u ON (i.project_id, i.user_id)=(u.project_id,u.id)
            JOIN application_user_bindings b ON (u.project_id,u.id)=(b.project_id,b.user_id)
            WHERE i.project_id=$1 AND i.id=$2").bind(project).bind(user.identity).fetch_one(&pool)
        };
        let before = state().await.unwrap();
        proof.profile = json!({"display_name":"User"});
        proof.email = None;
        let mut tx = pool.begin().await.unwrap();
        resolve(&mut tx, &keys, project, &proof).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(state().await.unwrap(), before);
        proof.profile = json!({"display_name":"New name"});
        let mut tx = pool.begin().await.unwrap();
        resolve(&mut tx, &keys, project, &proof).await.unwrap();
        tx.commit().await.unwrap();
        let (updated, user_revision, projection_revision, events) = state().await.unwrap();
        assert_eq!(
            updated,
            json!({"display_name":"New name","picture_url":"https://img.example/user","locale":"fr"})
        );
        assert_eq!(
            (user_revision, projection_revision, events),
            (before.1 + 1, before.2 + 1, before.3 + 1)
        );
    }

    #[tokio::test]
    async fn email_alias_is_backfilled_for_new_root_without_duplicate_identity() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, _) = app(&pool).await;
        let old = URL_SAFE_NO_PAD.encode([1u8; 32]);
        let new = URL_SAFE_NO_PAD.encode([2u8; 32]);
        let v1 = VersionedKeyRing::parse("runtime", &format!("1:{old}")).unwrap();
        let v2_with_old = VersionedKeyRing::parse("runtime", &format!("2:{new},1:{old}")).unwrap();
        let v2 = VersionedKeyRing::parse("runtime", &format!("2:{new}")).unwrap();
        let mut first_user = None;
        for ring in [&v1, &v2_with_old, &v2] {
            let mut tx = pool.begin().await.unwrap();
            let owner = resolve(&mut tx, ring, project, &email_proof(ring, project))
                .await
                .unwrap();
            assert_eq!(*first_user.get_or_insert(owner.user_id), owner.user_id);
            tx.commit().await.unwrap();
        }
        let stored: (i64,i64) = sqlx::query_as("SELECT count(*),count(DISTINCT identity_id) FROM email_identity_aliases WHERE project_id=$1")
            .bind(project).fetch_one(&pool).await.unwrap();
        assert_eq!(stored, (2, 1));
    }
}
