use super::{CryptoError, VersionedKeyRing};
use async_trait::async_trait;
use ed25519_dalek::{Signer as _, SigningKey};
use owlauth_key_provider::{
    ConfigurationSecretOpener, ConfigurationSecretSealer, DestroyOutcome, DestroySigningKeyRequest,
    InspectSigningKeyRequest, MaterialKind, OpaqueEnvelope, OpaqueHandle, OpenSecretRequest,
    ProviderError, ProviderErrorClass, ProviderErrorCode, ProviderFormatVersion,
    ProviderFormatVersions, ProviderId, ProvisionSigningKeyRequest, ProvisionedSigningKey,
    RequestFingerprint, RetryClassification, RuntimeSigner, SealSecretRequest, SealedSecret,
    SecretPlaintext, SignRequest, Signature, SigningAlgorithm, SigningKeyProvisioner,
    SigningProviderCapabilities, SigningProvisioningSemantics, SigningPublicKey,
};
use zeroize::Zeroizing;

const ENVELOPE_VERSION: u8 = 1;
const ED25519_SEED_LEN: usize = 32;

/// A stateless handle keeps the root version in its authenticated envelope header.
#[derive(Clone, Debug)]
pub(crate) struct SoftwareCustodyProvider {
    provider_id: ProviderId,
    keys: VersionedKeyRing,
}

impl SoftwareCustodyProvider {
    pub(crate) const fn new(provider_id: ProviderId, keys: VersionedKeyRing) -> Self {
        Self { provider_id, keys }
    }

    fn format_versions() -> ProviderFormatVersions {
        ProviderFormatVersions::new(&[ProviderFormatVersion::new(u16::from(ENVELOPE_VERSION))
            .expect("software envelope version is non-zero")])
        .expect("software format set is valid")
    }

    fn signing_capabilities() -> SigningProviderCapabilities {
        SigningProviderCapabilities::new(&[SigningAlgorithm::Ed25519], Self::format_versions())
            .expect("software signing capabilities are valid")
    }

    fn validate_context(
        &self,
        context: &owlauth_key_provider::ProtectionContext,
        expected_kind: MaterialKind,
    ) -> Result<(), ProviderError> {
        let parts = context.parts();
        if parts.provider_id != self.provider_id
            || parts.provider_format_version.get() != u16::from(ENVELOPE_VERSION)
            || parts.material_kind != expected_kind
        {
            return Err(provider_error(
                ProviderErrorClass::InvalidRequest,
                RetryClassification::Never,
                "context.mismatch",
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl SigningKeyProvisioner for SoftwareCustodyProvider {
    fn provider_id(&self) -> ProviderId {
        self.provider_id.clone()
    }

    fn capabilities(&self) -> SigningProviderCapabilities {
        Self::signing_capabilities()
    }

    fn provisioning_semantics(&self) -> SigningProvisioningSemantics {
        SigningProvisioningSemantics::StatelessHandle
    }

    async fn provision(
        &self,
        request: ProvisionSigningKeyRequest,
    ) -> Result<ProvisionedSigningKey, ProviderError> {
        self.validate_context(&request.context, MaterialKind::SigningKey)?;
        if request.algorithm != SigningAlgorithm::Ed25519 {
            return Err(unsupported_algorithm());
        }
        let mut seed = Zeroizing::new([0_u8; ED25519_SEED_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| unavailable())?;
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = SigningPublicKey::new(
            SigningAlgorithm::Ed25519,
            signing_key.verifying_key().to_bytes().to_vec(),
        )
        .map_err(|_| integrity())?;
        let envelope = self
            .keys
            .seal(
                b"signing",
                &[request.context.canonical_bytes()],
                seed.as_ref(),
            )
            .map_err(envelope_error)?;
        Ok(ProvisionedSigningKey {
            handle: OpaqueHandle::new(envelope).map_err(|_| integrity())?,
            public_key,
        })
    }

    async fn inspect(
        &self,
        _request: InspectSigningKeyRequest,
    ) -> Result<ProvisionedSigningKey, ProviderError> {
        // No provider-side result exists: PostgreSQL owns the sole self-contained live handle.
        Err(provider_error(
            ProviderErrorClass::NotFound,
            RetryClassification::ExactInputSafe,
            "stateless.no-result",
        ))
    }

    async fn destroy(
        &self,
        _request: DestroySigningKeyRequest,
    ) -> Result<DestroyOutcome, ProviderError> {
        // PostgreSQL crypto-erasure removes the self-contained handle from live authority.
        Ok(DestroyOutcome::Unsupported)
    }
}

#[async_trait]
impl RuntimeSigner for SoftwareCustodyProvider {
    fn provider_id(&self) -> ProviderId {
        self.provider_id.clone()
    }

    fn capabilities(&self) -> SigningProviderCapabilities {
        Self::signing_capabilities()
    }

    async fn sign(&self, request: SignRequest) -> Result<Signature, ProviderError> {
        self.validate_context(&request.context, MaterialKind::SigningKey)?;
        if request.algorithm != SigningAlgorithm::Ed25519 {
            return Err(unsupported_algorithm());
        }
        let stored = request
            .handle
            .expose(|handle| {
                self.keys
                    .open(b"signing", &[request.context.canonical_bytes()], handle)
            })
            .map_err(envelope_error)?;
        let seed: &[u8; ED25519_SEED_LEN] =
            stored.as_slice().try_into().map_err(|_| integrity())?;
        let signing_key = SigningKey::from_bytes(seed);
        Signature::new(
            SigningAlgorithm::Ed25519,
            signing_key
                .sign(request.signing_input.as_bytes())
                .to_bytes()
                .to_vec(),
        )
        .map_err(|_| integrity())
    }
}

#[async_trait]
impl ConfigurationSecretSealer for SoftwareCustodyProvider {
    fn provider_id(&self) -> ProviderId {
        self.provider_id.clone()
    }

    fn supported_format_versions(&self) -> ProviderFormatVersions {
        Self::format_versions()
    }

    async fn seal(&self, request: SealSecretRequest) -> Result<SealedSecret, ProviderError> {
        self.validate_context(&request.context, MaterialKind::ConfigurationSecret)?;
        let fingerprint = request
            .plaintext
            .expose(|plaintext| {
                self.keys.digest(
                    self.keys.active_version(),
                    b"configuration-fingerprint",
                    &[request.context.canonical_bytes()],
                    plaintext,
                )
            })
            .map_err(envelope_error)?;
        let envelope = request
            .plaintext
            .expose(|plaintext| {
                self.keys.seal(
                    b"configuration",
                    &[request.context.canonical_bytes()],
                    plaintext,
                )
            })
            .map_err(envelope_error)?;
        Ok(SealedSecret {
            envelope: OpaqueEnvelope::new(envelope).map_err(|_| integrity())?,
            request_fingerprint: RequestFingerprint::new(fingerprint.to_vec())
                .map_err(|_| integrity())?,
        })
    }
}

#[async_trait]
impl ConfigurationSecretOpener for SoftwareCustodyProvider {
    fn provider_id(&self) -> ProviderId {
        self.provider_id.clone()
    }

    fn supported_format_versions(&self) -> ProviderFormatVersions {
        Self::format_versions()
    }

    async fn open(&self, request: OpenSecretRequest) -> Result<SecretPlaintext, ProviderError> {
        self.validate_context(&request.context, MaterialKind::ConfigurationSecret)?;
        let plaintext = request
            .envelope
            .expose(|envelope| {
                self.keys.open(
                    b"configuration",
                    &[request.context.canonical_bytes()],
                    envelope,
                )
            })
            .map_err(envelope_error)?;
        SecretPlaintext::from_zeroizing(plaintext).map_err(|_| integrity())
    }
}

fn provider_error(
    class: ProviderErrorClass,
    retry: RetryClassification,
    code: &str,
) -> ProviderError {
    let error = ProviderError::new(class, retry);
    ProviderErrorCode::new(code).map_or(error.clone(), |code| error.with_code(code))
}

fn unsupported_algorithm() -> ProviderError {
    provider_error(
        ProviderErrorClass::UnsupportedAlgorithm,
        RetryClassification::Never,
        "algorithm.unsupported",
    )
}

fn unavailable() -> ProviderError {
    provider_error(
        ProviderErrorClass::Unavailable,
        RetryClassification::ExactInputSafe,
        "software.unavailable",
    )
}

fn integrity() -> ProviderError {
    provider_error(
        ProviderErrorClass::Integrity,
        RetryClassification::Never,
        "software.integrity",
    )
}

fn envelope_error(error: CryptoError) -> ProviderError {
    match error {
        CryptoError::UnknownVersion => provider_error(
            ProviderErrorClass::Unavailable,
            RetryClassification::Never,
            "key.version-missing",
        ),
        CryptoError::Unavailable => unavailable(),
        CryptoError::Integrity | CryptoError::InvalidRing => integrity(),
    }
}
