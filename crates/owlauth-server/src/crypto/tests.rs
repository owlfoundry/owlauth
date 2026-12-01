use owlauth_key_provider::{
    ConfigurationSecretOpener, ConfigurationSecretSealer, ContextVersion, DeploymentId,
    FieldPurpose, MaterialId, MaterialKind, OpenSecretRequest, OwnerId, OwnerKind, ProjectId,
    ProtectionContext, ProtectionContextParts, ProviderFormatVersion, ProviderId, Scope,
    SealSecretRequest, SecretPlaintext,
};

use super::*;

fn ring(domain: &'static str, versions: &[(i32, u8)]) -> VersionedKeyRing {
    let keys = versions
        .iter()
        .map(|&(version, byte)| format!("{version}:{}", URL_SAFE_NO_PAD.encode([byte; 32])))
        .collect::<Vec<_>>()
        .join(",");
    VersionedKeyRing::parse(domain, &keys).unwrap()
}

#[test]
fn root_rotation_reads_retained_envelopes_and_digests_and_writes_active() {
    let old = ring("runtime", &[(1, 7)]);
    let staged = ring("runtime", &[(1, 7), (2, 8)]);
    let rotated = ring("runtime", &[(2, 8), (1, 7)]);
    let context: &[&[u8]] = &[b"project", b"session"];
    let before = old.seal(b"session", context, b"old").unwrap();
    let after = rotated.seal(b"session", context, b"new").unwrap();
    assert_eq!(&after[1..5], &2_i32.to_be_bytes());
    assert_eq!(staged.active_version(), 1);
    assert_eq!(
        staged.open(b"session", context, &after).unwrap().as_slice(),
        b"new"
    );
    assert_eq!(
        rotated
            .open(b"session", context, &before)
            .unwrap()
            .as_slice(),
        b"old"
    );
    assert!(matches!(
        old.open(b"session", context, &after),
        Err(CryptoError::UnknownVersion)
    ));
    assert!(matches!(
        ring("runtime", &[(2, 8)]).open(b"session", context, &before),
        Err(CryptoError::UnknownVersion)
    ));
    let prior = old.digest(1, b"session", context, b"secret").unwrap();
    assert!(secret_eq(
        &prior,
        &rotated.digest(1, b"session", context, b"secret").unwrap()
    ));
    assert!(!secret_eq(
        &prior,
        &rotated.digest(2, b"session", context, b"secret").unwrap()
    ));
}

#[test]
fn envelopes_authenticate_version_purpose_domain_and_framed_context() {
    let ring = ring("runtime", &[(2, 8), (1, 7)]);
    let envelope = ring.seal(b"session", &[b"ab", b"c"], b"secret").unwrap();
    assert!(ring.open(b"session", &[b"a", b"bc"], &envelope).is_err());
    assert!(ring.open(b"other", &[b"ab", b"c"], &envelope).is_err());
    let mut tampered = envelope.clone();
    tampered[4] = 1;
    assert!(matches!(
        ring.open(b"session", &[b"ab", b"c"], &tampered),
        Err(CryptoError::Integrity)
    ));
    tampered = envelope;
    *tampered.last_mut().unwrap() ^= 1;
    assert!(matches!(
        ring.open(b"session", &[b"ab", b"c"], &tampered),
        Err(CryptoError::Integrity)
    ));
    let a = ring.digest(2, b"session", &[b"ab", b"c"], b"same").unwrap();
    let b = ring.digest(2, b"session", &[b"a", b"bc"], b"same").unwrap();
    assert!(!secret_eq(&a, &b));
}

fn context(kind: MaterialKind, generation: u64) -> ProtectionContext {
    ProtectionContext::new(ProtectionContextParts {
        version: ContextVersion::V1,
        deployment_id: DeploymentId::new("deployment").unwrap(),
        scope: Scope::Project(ProjectId::new("project").unwrap()),
        material_id: MaterialId::new("material").unwrap(),
        material_kind: kind,
        owner_kind: OwnerKind::new("provider").unwrap(),
        owner_id: OwnerId::new("owner").unwrap(),
        generation,
        field_purpose: FieldPurpose::new("value").unwrap(),
        provider_id: ProviderId::new("software").unwrap(),
        provider_format_version: ProviderFormatVersion::new(1).unwrap(),
    })
    .unwrap()
}

#[tokio::test]
async fn software_custody_opens_retained_roots_and_rejects_another_owner_generation() {
    let provider = |versions| {
        SoftwareCustodyProvider::new(
            ProviderId::new("software").unwrap(),
            ring("software-custody", versions),
        )
    };
    let old = provider(&[(1, 7)]);
    let rotated = provider(&[(2, 8), (1, 7)]);
    let retired = provider(&[(2, 8)]);
    let ctx = context(MaterialKind::ConfigurationSecret, 1);
    let sealed = old
        .seal(SealSecretRequest {
            context: ctx.clone(),
            plaintext: SecretPlaintext::new(b"secret".to_vec()).unwrap(),
        })
        .await
        .unwrap();
    let sealed_clone = || {
        owlauth_key_provider::OpaqueEnvelope::new(sealed.envelope.expose(<[u8]>::to_vec)).unwrap()
    };
    let value = rotated
        .open(OpenSecretRequest {
            context: ctx.clone(),
            envelope: sealed_clone(),
        })
        .await
        .unwrap();
    value.expose(|bytes| assert_eq!(bytes, b"secret"));
    assert!(
        rotated
            .open(OpenSecretRequest {
                context: context(MaterialKind::ConfigurationSecret, 2),
                envelope: sealed_clone()
            })
            .await
            .is_err()
    );
    assert!(
        retired
            .open(OpenSecretRequest {
                context: ctx,
                envelope: sealed.envelope
            })
            .await
            .is_err()
    );
}

#[test]
fn ed25519_verification_is_strict() {
    use ed25519_dalek::{Signer as _, SigningKey};
    let sign = SigningKey::from_bytes(&[7; 32]);
    let signature = sign.sign(b"test").to_bytes();
    assert!(verify_ed25519(
        &sign.verifying_key().to_bytes(),
        b"test",
        &signature
    ));
    assert!(!verify_ed25519(
        &sign.verifying_key().to_bytes(),
        b"other",
        &signature
    ));
    assert!(!verify_ed25519(&[0; 32], b"test", &[0; 64]));
}

#[tokio::test]
async fn software_signer_reads_a_signing_handle_created_before_rotation() {
    use owlauth_key_provider::{
        OperationId, ProvisionSigningKeyRequest, RuntimeSigner, SignRequest, SigningAlgorithm,
        SigningInput, SigningKeyProvisioner,
    };
    let id = ProviderId::new("software").unwrap();
    let old = SoftwareCustodyProvider::new(id.clone(), ring("software-custody", &[(1, 7)]));
    let rotated = SoftwareCustodyProvider::new(id, ring("software-custody", &[(2, 8), (1, 7)]));
    let context = context(MaterialKind::SigningKey, 1);
    let provisioned = old
        .provision(ProvisionSigningKeyRequest {
            operation_id: OperationId::new("operation").unwrap(),
            algorithm: SigningAlgorithm::Ed25519,
            context: context.clone(),
        })
        .await
        .unwrap();
    let signature = rotated
        .sign(SignRequest {
            algorithm: SigningAlgorithm::Ed25519,
            context,
            handle: provisioned.handle,
            signing_input: SigningInput::new(b"message".to_vec()).unwrap(),
        })
        .await
        .unwrap();
    assert!(verify_ed25519(
        provisioned.public_key.as_bytes().try_into().unwrap(),
        b"message",
        signature.as_bytes().try_into().unwrap(),
    ));
}
