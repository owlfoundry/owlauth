//! Runtime establishes proof readiness; Control applies the authorized intent.
use owlauth_types::presentation::HostedLocale;
use owlauth_types::runtime::{
    EmailChallengeResponse, EmailProofMode, MutationBootstrap, MutationKind, MutationResult,
    MutationSlot, MutationSlotResult, MutationStatus, SlotPurpose,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::auth::{
    BrowserProof, Runtime, check_secret, internal, modes, parse_handle, public_methods, secret,
    timestamp,
};
use crate::{
    crypto::secret_eq,
    db::{
        auth as db,
        identities::{self, IdentityProof, Intent, Slot},
        sessions::{self, Digest, check_digest, unauthorized},
    },
    error::{AppError, ErrorKind},
};

impl Runtime {
    pub(crate) async fn bootstrap_mutation(
        &self,
        handle: &str,
        cookie: Option<&str>,
    ) -> Result<(MutationBootstrap, Option<String>), AppError> {
        let (id, bootstrap) = match parse_handle(handle) {
            Ok((id, secret)) => (id, Some(secret)),
            Err(_) => (Uuid::parse_str(handle).map_err(|_| unauthorized())?, None),
        };
        let mut tx = self.pool.begin().await?;
        let intent = identities::intent(&mut tx, None, id).await?;
        sessions::lock_project(&mut tx, intent.project_id, intent.project_revision).await?;
        identities::lock_intent(&mut tx, &intent).await?;
        let context: &[&[u8]] = &[intent.project_id.as_bytes(), id.as_bytes()];
        let (version, browser, binding) = if let Some(value) =
            cookie.filter(|value| self.mutation_binding(&intent, value).is_ok())
        {
            (intent.bootstrap_digest_version, value.to_owned(), None)
        } else {
            let bootstrap = bootstrap.ok_or_else(unauthorized)?;
            if !check_digest(
                &self.keys,
                b"mutation-bootstrap",
                context,
                intent.bootstrap_digest_version,
                bootstrap.as_bytes(),
                &intent.bootstrap_digest,
            )? {
                return Err(unauthorized());
            }
            let value = secret()?;
            let digest = self.digest(b"mutation-binding", context, value.as_bytes())?;
            identities::set_binding(&mut tx, &intent, digest).await?;
            (digest.version, value.clone(), Some(value))
        };
        let slots = identities::slots(&mut tx, &intent)
            .await?
            .iter()
            .map(slot_dto)
            .collect::<Result<_, _>>()?;
        let providers = public_methods(&db::methods(&mut tx, intent.project_id, None).await?)?;
        let modes = mutation_email_modes(&mut tx, intent.project_id).await?;
        let (project_public_id, project_name) =
            sqlx::query_as("SELECT public_id, name FROM projects WHERE id=$1")
                .bind(intent.project_id)
                .fetch_one(&mut *tx)
                .await?;
        let result = MutationBootstrap {
            project_public_id,
            project_name,
            intent_id: id.to_string(),
            kind: kind(&intent.kind)?,
            status: MutationStatus::Pending,
            slots,
            providers,
            email_proof_modes: modes,
            csrf: self.csrf(b"mutation-csrf", context, version, &browser)?,
            expires_at: timestamp(intent.expires_at)?,
            presentation: db::presentation(&mut tx, intent.project_id).await?,
        };
        tx.commit().await?;
        Ok((result, binding))
    }

    pub(crate) async fn mutation_slot(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project: Uuid,
        slot: Uuid,
        cookie: &str,
    ) -> Result<Intent, AppError> {
        let id = identities::owner_intent(tx, project, slot).await?;
        let intent = identities::intent(tx, Some(project), id).await?;
        self.mutation_binding(&intent, cookie)?;
        ensure_slot(tx, &intent, slot).await?;
        Ok(intent)
    }

    pub(crate) async fn select_mutation_provider(
        &self,
        project: &str,
        id: Uuid,
        slot: Uuid,
        browser: BrowserProof<'_>,
        provider_key: &str,
    ) -> Result<String, AppError> {
        let mut tx = sessions::read_snapshot(&self.pool).await?;
        let intent = self.mutation_proof(&mut tx, project, id, browser).await?;
        ensure_slot(&mut tx, &intent, slot).await?;
        let provider = db::provider(&mut tx, intent.project_id, None, provider_key).await?;
        let policy = db::egress_policy(&mut tx, intent.project_id).await?;
        tx.commit().await?;
        let (url, callback) = self
            .provider_authorization(
                project,
                intent.project_id,
                db::Target::Mutation(slot),
                &provider,
                &policy,
            )
            .await?;
        let mut tx = self.pool.begin().await?;
        sessions::lock_project(&mut tx, intent.project_id, intent.project_revision).await?;
        provider.lock(&mut tx, intent.project_id, None).await?;
        identities::lock_intent(&mut tx, &intent).await?;
        ensure_slot(&mut tx, &intent, slot).await?;
        db::insert_callback(&mut tx, intent.project_id, callback, intent.expires_at).await?;
        tx.commit().await?;
        Ok(url)
    }

    pub(crate) async fn create_mutation_email(
        &self,
        project: &str,
        id: Uuid,
        slot: Uuid,
        browser: BrowserProof<'_>,
        input: &owlauth_types::runtime::EmailChallengeRequest,
    ) -> Result<EmailChallengeResponse, AppError> {
        let mut tx = self.pool.begin().await?;
        let intent = self.mutation_proof(&mut tx, project, id, browser).await?;
        sessions::lock_project(&mut tx, intent.project_id, intent.project_revision).await?;
        if !mutation_email_modes(&mut tx, intent.project_id)
            .await?
            .contains(&input.method)
        {
            return Err(unauthorized());
        }
        let smtp = db::smtp(&mut tx, intent.project_id).await?;
        identities::lock_intent(&mut tx, &intent).await?;
        ensure_slot(&mut tx, &intent, slot).await?;
        let new = self.email_job(
            intent.project_id,
            db::Target::Mutation(slot),
            &input.email,
            input.method,
            intent.expires_at,
            input
                .lang
                .as_deref()
                .and_then(HostedLocale::normalize)
                .unwrap_or(
                    db::presentation(&mut tx, intent.project_id)
                        .await?
                        .default_locale,
                ),
        )?;
        let response = EmailChallengeResponse {
            challenge_id: new.id.to_string(),
            expires_at: timestamp(new.expires)?,
        };
        db::insert_email(&mut tx, intent.project_id, &smtp, new).await?;
        tx.commit().await?;
        self.wake.mail();
        Ok(response)
    }

    pub(crate) async fn verify_mutation_email(
        &self,
        project: &str,
        id: Uuid,
        slot: Uuid,
        browser: BrowserProof<'_>,
        proof: super::auth::PresentedEmail<'_>,
    ) -> Result<MutationSlotResult, AppError> {
        let mut tx = sessions::read_snapshot(&self.pool).await?;
        let intent = self.mutation_proof(&mut tx, project, id, browser).await?;
        let challenge = db::email(
            &mut tx,
            intent.project_id,
            proof.id,
            db::Target::Mutation(slot),
            proof.method,
        )
        .await?;
        tx.commit().await?;
        if let Some(proof) = self.email_proof(intent.project_id, &challenge, proof.value)? {
            self.complete_slot(&intent, slot, None, Some(&challenge), &proof)
                .await
        } else {
            let mut tx = self.pool.begin().await?;
            sessions::lock_project(&mut tx, intent.project_id, intent.project_revision).await?;
            db::lock_smtp(&mut tx, intent.project_id, &challenge.smtp()?).await?;
            identities::lock_intent(&mut tx, &intent).await?;
            db::finish_email(&mut tx, intent.project_id, challenge.id, false).await?;
            tx.commit().await?;
            Err(unauthorized())
        }
    }

    pub(crate) async fn complete_slot(
        &self,
        intent: &Intent,
        id: Uuid,
        provider: Option<&db::Provider>,
        email: Option<&db::Email>,
        proof: &IdentityProof,
    ) -> Result<MutationSlotResult, AppError> {
        let mut tx = self.pool.begin().await?;
        sessions::lock_project(&mut tx, intent.project_id, intent.project_revision).await?;
        identities::lock_users(&mut tx, intent).await?;
        identities::lock_intent(&mut tx, intent).await?;
        let slot = ensure_slot(&mut tx, intent, id).await?;
        if let Some(provider) = provider {
            provider.lock(&mut tx, intent.project_id, None).await?;
        }
        if let Some(email) = email {
            db::lock_smtp(&mut tx, intent.project_id, &email.smtp()?).await?;
        }
        let existing = identities::validate_slot(&mut tx, intent, &slot, proof).await?;
        identities::record_slot(
            &mut tx,
            &self.keys,
            intent,
            id,
            existing,
            provider.map(|p| p.method.security_revision),
            proof,
        )
        .await?;
        if let Some(email) = email {
            db::finish_email(&mut tx, intent.project_id, email.id, true).await?;
        }
        tx.commit().await?;
        let mut dto = slot_dto(&slot)?;
        dto.verified = true;
        Ok(MutationSlotResult { slot: dto })
    }

    pub(crate) async fn confirm_mutation(
        &self,
        project: &str,
        id: Uuid,
        browser: BrowserProof<'_>,
    ) -> Result<MutationResult, AppError> {
        let mut tx = self.pool.begin().await?;
        let intent = self.mutation_proof(&mut tx, project, id, browser).await?;
        sessions::lock_project(&mut tx, intent.project_id, intent.project_revision).await?;
        identities::lock_users(&mut tx, &intent).await?;
        identities::lock_intent(&mut tx, &intent).await?;
        let slots = identities::confirmation_slots(
            &mut tx,
            intent.project_id,
            id,
            if intent.kind == "unlink" { 1 } else { 2 },
        )
        .await?;
        let mut verified = Vec::with_capacity(slots.len());
        for slot in &slots {
            let proof = self.stored_proof(&intent, slot)?;
            let live = identities::validate_slot(&mut tx, &intent, slot, &proof).await?;
            if live != slot.verified_identity_id {
                return Err(unauthorized());
            }
            verified.push((slot, live));
        }
        let proves = |user: Uuid| {
            verified
                .iter()
                .any(|(slot, live)| slot.expected_user_id == Some(user) && live.is_some())
        };
        let ready = match kind(&intent.kind)? {
            MutationKind::Link => {
                proves(intent.user_id)
                    && verified
                        .iter()
                        .any(|(slot, live)| slot.purpose == "new_identity" && live.is_none())
            }
            MutationKind::Unlink => verified.iter().any(|(slot, live)| {
                slot.expected_user_id == Some(intent.user_id)
                    && slot.expected_identity_id.is_some()
                    && *live == intent.identity_id
                    && *live == slot.expected_identity_id
            }),
            MutationKind::Merge => {
                proves(intent.user_id) && intent.other_user_id.is_some_and(proves)
            }
        };
        if !ready {
            return Err(unauthorized());
        }
        sqlx::query("UPDATE identity_mutation_intents SET ready_at=COALESCE(ready_at,now()) WHERE project_id=$1 AND id=$2")
            .bind(intent.project_id).bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        // A Hosted browser establishes proof readiness only; Control must authorize and apply the mutation.
        Ok(MutationResult {
            intent_id: id.to_string(),
            status: MutationStatus::Pending,
            surviving_user_id: None,
        })
    }

    fn stored_proof(&self, intent: &Intent, slot: &Slot) -> Result<IdentityProof, AppError> {
        let profile = slot.proof_profile.as_ref().ok_or_else(unauthorized)?;
        let kind = profile["kind"]
            .as_str()
            .ok_or_else(unauthorized)?
            .to_owned();
        let project = intent.project_id;
        let email = slot
            .verified_email_envelope
            .as_ref()
            .map(|envelope| {
                let data = self
                    .keys
                    .open(
                        b"mutation-email",
                        &[project.as_bytes(), slot.id.as_bytes()],
                        envelope,
                    )
                    .map_err(internal)?;
                Ok::<_, AppError>(std::str::from_utf8(&data).map_err(internal)?.to_owned())
            })
            .transpose()?;
        let aliases = match (&*kind, &email) {
            ("email", Some(email)) => self
                .keys
                .versions()
                .map(|version| {
                    self.keys
                        .digest(
                            version,
                            b"email-lookup",
                            &[project.as_bytes()],
                            email.as_bytes(),
                        )
                        .map(|value| Digest { version, value })
                        .map_err(internal)
                })
                .collect::<Result<_, _>>()?,
            _ => vec![],
        };
        Ok(IdentityProof {
            issuer: slot.proof_issuer.clone().ok_or_else(unauthorized)?,
            subject: slot.proof_subject.clone().ok_or_else(unauthorized)?,
            kind,
            provider: slot.proof_provider_id,
            email,
            profile: profile["profile"].clone(),
            aliases,
        })
    }

    async fn mutation_proof(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project: &str,
        id: Uuid,
        browser: BrowserProof<'_>,
    ) -> Result<Intent, AppError> {
        let project = db::project_id(tx, project).await?;
        let intent = identities::intent(tx, Some(project), id).await?;
        self.mutation_binding(&intent, browser.cookie)?;
        let expected = self.csrf(
            b"mutation-csrf",
            &[intent.project_id.as_bytes(), id.as_bytes()],
            intent.bootstrap_digest_version,
            browser.cookie,
        )?;
        if !secret_eq(expected.as_bytes(), browser.csrf.as_bytes()) {
            return Err(unauthorized());
        }
        Ok(intent)
    }

    pub(crate) fn mutation_binding(&self, intent: &Intent, cookie: &str) -> Result<(), AppError> {
        if !check_digest(
            &self.keys,
            b"mutation-binding",
            &[intent.project_id.as_bytes(), intent.id.as_bytes()],
            intent.bootstrap_digest_version,
            check_secret(cookie)?.as_bytes(),
            &intent.bootstrap_digest,
        )? {
            return Err(unauthorized());
        }
        Ok(())
    }
}

async fn mutation_email_modes(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
) -> Result<Vec<EmailProofMode>, AppError> {
    let (otp, magic): (bool, bool) = sqlx::query_as("SELECT email_enabled AND email_otp_enabled,email_enabled AND email_magic_link_enabled FROM projects WHERE id=$1 AND status='active'")
        .bind(project).fetch_one(&mut **tx).await?;
    Ok(modes(otp, magic))
}

async fn ensure_slot(
    tx: &mut Transaction<'_, Postgres>,
    intent: &Intent,
    id: Uuid,
) -> Result<Slot, AppError> {
    identities::slots(tx, intent)
        .await?
        .into_iter()
        .find(|slot| slot.id == id && slot.verified_at.is_none())
        .ok_or_else(unauthorized)
}

fn kind(value: &str) -> Result<MutationKind, AppError> {
    match value {
        "link" => Ok(MutationKind::Link),
        "unlink" => Ok(MutationKind::Unlink),
        "merge" => Ok(MutationKind::Merge),
        _ => Err(AppError::new(
            ErrorKind::Internal,
            "invalid stored mutation kind",
        )),
    }
}

fn slot_dto(slot: &Slot) -> Result<MutationSlot, AppError> {
    let purpose = match slot.purpose.as_str() {
        "existing_identity" => SlotPurpose::ExistingIdentity,
        "new_identity" => SlotPurpose::NewIdentity,
        _ => {
            return Err(AppError::new(
                ErrorKind::Internal,
                "invalid stored mutation slot purpose",
            ));
        }
    };
    Ok(MutationSlot {
        id: slot.id.to_string(),
        purpose,
        verified: slot.verified_at.is_some(),
    })
}
