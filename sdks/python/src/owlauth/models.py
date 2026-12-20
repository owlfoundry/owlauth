"""Runtime values. Sensitive credentials are readable but omitted from repr()."""

from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True, slots=True)
class PublicProvider:
    key: str
    display_name: str
    kind: Literal["oidc", "github", "feishu"]
    brand: str | None = None


@dataclass(frozen=True, slots=True)
class PublicApplicationConfig:
    project_id: str
    application_id: str
    application_name: str
    providers: list[PublicProvider]
    email_proof_modes: list[Literal["otp", "magic_link"]]


@dataclass(frozen=True, slots=True)
class PublicJwk:
    kty: str
    crv: str
    alg: str
    use: str
    kid: str
    x: str


@dataclass(frozen=True, slots=True)
class JwksDocument:
    keys: list[PublicJwk]


@dataclass(frozen=True, slots=True)
class HostedNavigation:
    hosted_url: str = field(repr=False)
    expires_at: str


@dataclass(frozen=True, slots=True)
class PendingLogin(HostedNavigation):
    redirect_uri: str
    state: str = field(repr=False)
    pkce_verifier: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class ValidatedCallback:
    handoff_code: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class SessionTokens:
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    token_type: str
    expires_in: int
    session_expires_at: str


@dataclass(frozen=True, slots=True)
class SessionGrant:
    tokens: SessionTokens
    idle_renewal_available: bool


@dataclass(frozen=True, slots=True)
class UserProjection:
    user_id: str
    revision: int
    display_name: str | None
    picture_url: str | None
    locale: str | None
    verified_email: str | None


@dataclass(frozen=True, slots=True)
class CurrentUser:
    project_id: str
    application_id: str
    user_id: str
    projection: UserProjection
    authenticated_at: str
    session_expires_at: str
