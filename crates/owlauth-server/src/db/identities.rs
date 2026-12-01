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

pub(crate) async fn bind(
    tx: &mut Transaction<'_, Postgres>,
    keys: &VersionedKeyRing,
    app: &super::auth::App,
    user: Uuid,
) -> Result<(), AppError> {
    let (id, kind, verified_email, profile): (Uuid, String, Option<Vec<u8>>, Value) =
        sqlx::query_as(
            "SELECT id,kind,verified_email_envelope,profile FROM user_identities
        WHERE project_id=$1 AND user_id=$2 AND primary_profile",
        )
        .bind(app.project)
        .bind(user)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(unauthorized)?;
    let envelope = if kind == "email"
        || app
            .projection_fields
            .iter()
            .any(|field| field == "verified_email")
    {
        verified_email
            .map(|envelope| {
                let clear = keys.open(
                    b"identity-email",
                    &[app.project.as_bytes(), id.as_bytes()],
                    &envelope,
                )?;
                keys.seal(
                    b"binding-email",
                    &[
                        app.project.as_bytes(),
                        app.application.as_bytes(),
                        user.as_bytes(),
                    ],
                    &clear,
                )
            })
            .transpose()
            .map_err(crypto_error)?
    } else {
        None
    };
    let mut fields = serde_json::Map::new();
    for name in ["display_name", "picture_url", "locale"] {
        if app.projection_fields.iter().any(|field| field == name)
            && let Some(value) = profile.get(name).filter(|value| value.is_string())
        {
            fields.insert(name.into(), value.clone());
        }
    }
    sqlx::query("INSERT INTO application_user_bindings (project_id,application_id,user_id,projection,verified_email_envelope)
        VALUES ($1,$2,$3,$4,$5) ON CONFLICT (project_id,application_id,user_id) DO NOTHING")
        .bind(app.project).bind(app.application).bind(user).bind(Value::Object(fields)).bind(envelope).execute(&mut **tx).await?;
    Ok(())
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
    let a = (intent.user_id, intent.user_revision);
    if let Some(other) = intent.other_user_id.zip(intent.other_user_revision) {
        let mut users = [a, other];
        users.sort_unstable_by_key(|(id, _)| *id);
        for (id, revision) in users {
            lock_user(tx, intent.project_id, id, revision).await?;
        }
    } else {
        lock_user(tx, intent.project_id, a.0, a.1).await?;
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
    let profile = serde_json::json!({"kind": proof.kind, "provider": proof.provider.map(|id| id.to_string()), "profile": proof.profile});
    let updated = sqlx::query("UPDATE identity_mutation_slots SET verified_identity_id=$4,proof_issuer=$5,proof_subject=$6,proof_profile=$7,
        verified_email_envelope=$8,verified_at=now() WHERE project_id=$1 AND intent_id=$2 AND id=$3 AND verified_at IS NULL")
        .bind(intent.project_id).bind(intent.id).bind(slot).bind(verified_identity).bind(&proof.issuer).bind(&proof.subject)
        .bind(profile).bind(envelope).execute(&mut **tx).await?;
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
