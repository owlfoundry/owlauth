"""Storage-free Project Auth client and hosted-login helpers."""

import base64
import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
from collections.abc import Callable
from typing import TypeVar
from urllib.parse import SplitResult, parse_qs, quote, urlencode, urlsplit

from .errors import OwlAuthError
from .models import (
    CurrentUser,
    HostedNavigation,
    JwksDocument,
    PendingLogin,
    PublicApplicationConfig,
    PublicJwk,
    PublicProvider,
    SessionGrant,
    SessionTokens,
    UserProjection,
    ValidatedCallback,
)
from .transport import MAX_BODY, Transport, stdlib_transport

T = TypeVar("T")
Bound = TypeVar("Bound", PublicApplicationConfig, CurrentUser)
_UNSAFE_URL = re.compile(r"[\s\\\x00-\x1f\x7f#]")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _url(value: str, invalid: OwlAuthError) -> SplitResult:
    if _UNSAFE_URL.search(value) or not re.match(r"https?://", value, re.IGNORECASE):
        raise invalid
    try:
        parsed = urlsplit(value)
        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.port == 0
            or not parsed.hostname.isascii()
            or "%" in parsed.hostname
        ):
            raise invalid
    except ValueError:
        raise invalid from None
    return parsed


def _secure_url(value: str, allow_http: bool, invalid: OwlAuthError) -> SplitResult:
    parsed = _url(value, invalid)
    if parsed.scheme != "https" and not (allow_http and parsed.hostname in _LOOPBACK):
        raise invalid
    return parsed


def _origin(url: SplitResult) -> tuple[str, str, int]:
    assert url.hostname is not None
    host = url.hostname
    if ":" in host:
        host = ipaddress.IPv6Address(host).compressed
    return url.scheme, host, url.port or (443 if url.scheme == "https" else 80)


def _path(raw: str) -> str:
    # Match the server's URL serializer without decoding escaped path separators.
    segments = raw[1:].split("/")
    path = []
    for index, segment in enumerate(segments):
        dots = segment.lower().replace("%2e", ".")
        if dots in {".", ".."}:
            if dots == ".." and path:
                path.pop()
            if index == len(segments) - 1:
                path.append("")
        else:
            path.append(segment)
    return quote("/" + "/".join(path), safe="/!$&'()*+,-.:;=@[]_|~%")


def pkce_challenge(verifier: str) -> str:
    """Return the unpadded base64url SHA-256 PKCE challenge."""
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


def validate_callback(callback: str, pending: PendingLogin) -> ValidatedCallback:
    """Validate an absolute callback URL or an application-supplied query string."""
    invalid = OwlAuthError("invalid_callback", "Invalid login callback")
    if _UNSAFE_URL.search(callback):
        raise invalid
    if callback.startswith("?") or re.match(r"[^:/?=]+=", callback):
        query = callback.removeprefix("?")
    else:
        actual, expected = _url(callback, invalid), _url(pending.redirect_uri, invalid)
        if _origin(actual) != _origin(expected) or _path(actual.path) != _path(expected.path):
            raise invalid
        query = actual.query
    params = parse_qs(query, keep_blank_values=True)
    states, codes = params.get("state", []), params.get("handoff_code", [])
    if len(states) != 1 or not states[0] or len(codes) > 1:
        raise invalid
    if not hmac.compare_digest(pending.state.encode(), states[0].encode()):
        raise OwlAuthError("state_mismatch", "Login callback state does not match")
    if codes and codes[0]:
        return ValidatedCallback(codes[0])
    errors = params.get("error", [])
    if not codes and len(errors) == 1 and errors[0]:
        raise OwlAuthError("callback_error", "Login callback reported an error")
    raise invalid


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise ValueError
    return value


def _string(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError
    return value


def _strings(obj: dict, *names: str) -> list[str]:
    return [_string(obj[name]) for name in names]


def _list(value: object) -> list:
    if not isinstance(value, list):
        raise ValueError
    return value


def _config(value: object) -> PublicApplicationConfig:
    obj = _object(value)
    project, app, name = _strings(obj, "project_id", "application_id", "application_name")
    providers = []
    for entry in _list(obj["providers"]):
        provider = _object(entry)
        key, label, kind = _strings(provider, "key", "display_name", "kind")
        if kind != "oidc" and kind != "github" and kind != "feishu":
            raise ValueError
        brand = provider.get("brand")
        if brand is not None and not isinstance(brand, str):
            raise ValueError
        providers.append(PublicProvider(key, label, kind, brand))
    modes = []
    for mode in _list(obj["email_proof_modes"]):
        if mode != "otp" and mode != "magic_link":
            raise ValueError
        modes.append(mode)
    return PublicApplicationConfig(project, app, name, providers, modes)


def _jwks(value: object) -> JwksDocument:
    return JwksDocument(
        [
            PublicJwk(*_strings(_object(key), "kty", "crv", "alg", "use", "kid", "x"))
            for key in _list(_object(value)["keys"])
        ]
    )


def _tokens(value: object) -> SessionTokens:
    obj = _object(value)
    access, refresh, kind, until = _strings(
        obj, "access_token", "refresh_token", "token_type", "session_expires_at"
    )
    duration = obj["expires_in"]
    if not isinstance(duration, int) or isinstance(duration, bool) or not 0 <= duration < 2**32:
        raise ValueError
    return SessionTokens(access, refresh, kind, duration, until)


def _grant(value: object) -> SessionGrant:
    available = _object(value).get("idle_renewal_available")
    if available is not None and not isinstance(available, bool):
        raise ValueError
    return SessionGrant(_tokens(value), available is True)


def _user(value: object) -> CurrentUser:
    obj = _object(value)
    project, app, user, auth_time, until = _strings(
        obj, "project_id", "application_id", "user_id", "authenticated_at", "session_expires_at"
    )
    projection = _object(obj["projection"])
    revision = projection["revision"]
    if (
        not isinstance(revision, int)
        or isinstance(revision, bool)
        or not -(2**63) <= revision < 2**63
    ):
        raise ValueError
    optional = [
        projection[key] for key in ("display_name", "picture_url", "locale", "verified_email")
    ]
    if any(entry is not None and not isinstance(entry, str) for entry in optional):
        raise ValueError
    return CurrentUser(
        project,
        app,
        user,
        UserProjection(_string(projection["user_id"]), revision, *optional),
        auth_time,
        until,
    )


def _sanitize(value: str, credentials: list[str | None]) -> str:
    if any(credential and credential in value for credential in credentials):
        return "[redacted]"
    return re.sub(r"[\x00-\x1f\x7f]", " ", value)[:256]


class Client:
    """One Project and Application, using only the public Runtime surface."""

    def __init__(
        self,
        base_url: str,
        project_public_id: str,
        application_id: str,
        publishable_key: str,
        *,
        allow_insecure_http: bool = False,
        timeout: float = 10.0,
        transport: Transport | None = None,
    ) -> None:
        invalid = OwlAuthError("invalid_configuration", "Invalid Runtime client configuration")
        base = _secure_url(base_url, allow_insecure_http, invalid)
        self._base = base._replace(path=_path(base.path))
        if (
            "?" in base_url
            or not re.fullmatch(r"[A-Za-z0-9_-]+", project_public_id)
            or not application_id
            or not publishable_key
            or not math.isfinite(timeout)
            or not 0 < timeout <= 2_147_483.647
        ):
            raise invalid
        self._project_id = project_public_id
        self._project = "/projects/" + project_public_id
        self._application = application_id
        self._publishable_key = publishable_key
        self._allow_insecure_http = allow_insecure_http
        self._timeout = timeout
        self._transport = stdlib_transport if transport is None else transport

    def get_config(self) -> PublicApplicationConfig:
        query = urlencode({"application_id": self._application})
        return self._bound(self._request(f"{self._auth('config')}?{query}", 200, _config))

    def get_jwks(self) -> JwksDocument:
        return self._request(f"{self._project}/.well-known/jwks.json", 200, _jwks)

    def start_login(
        self, redirect_uri: str, *, ui_locale: str | None = None, provider_key: str | None = None
    ) -> PendingLogin:
        self._redirect(redirect_uri)
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        nav = self._request(
            self._auth("login/start"),
            201,
            self._navigation,
            {
                "application_id": self._application,
                "publishable_key": self._publishable_key,
                "redirect_uri": redirect_uri,
                "pkce_challenge": pkce_challenge(verifier),
                "state": state,
                **({"ui_locale": ui_locale} if ui_locale is not None else {}),
                **({"provider_key": provider_key} if provider_key is not None else {}),
            },
        )
        return PendingLogin(nav.hosted_url, nav.expires_at, redirect_uri, state, verifier)

    def exchange_handoff(self, handoff_code: str, pkce_verifier: str) -> SessionTokens:
        return self._exchange(handoff_code, pkce_verifier, _tokens)

    def exchange_handoff_grant(self, handoff_code: str, pkce_verifier: str) -> SessionGrant:
        return self._exchange(handoff_code, pkce_verifier, _grant)

    def _exchange(self, handoff_code: str, pkce_verifier: str, parse: Callable[[object], T]) -> T:
        return self._request(
            self._auth("handoff/exchange"),
            200,
            parse,
            {
                "application_id": self._application,
                "handoff_code": handoff_code,
                "pkce_verifier": pkce_verifier,
            },
        )

    def complete_login(self, callback: str, pending: PendingLogin) -> SessionTokens:
        code = validate_callback(callback, pending).handoff_code
        return self.exchange_handoff(code, pending.pkce_verifier)

    def complete_login_grant(self, callback: str, pending: PendingLogin) -> SessionGrant:
        code = validate_callback(callback, pending).handoff_code
        return self.exchange_handoff_grant(code, pending.pkce_verifier)

    def refresh(self, refresh_token: str) -> SessionTokens:
        """Rotate tokens without extending the session deadline."""
        return self._rotate("sessions/refresh", refresh_token, _tokens)

    def refresh_grant(self, refresh_token: str) -> SessionGrant:
        return self._rotate("sessions/refresh", refresh_token, _grant)

    def renew(self, refresh_token: str) -> SessionGrant:
        """Rotate tokens and extend an eligible session. Serialize with refresh."""
        return self._rotate("sessions/renew", refresh_token, _grant)

    def _rotate(self, path: str, refresh_token: str, parse: Callable[[object], T]) -> T:
        return self._request(
            self._auth(path),
            200,
            parse,
            {
                "application_id": self._application,
                "refresh_token": refresh_token,
            },
        )

    def current_user(self, access_token: str) -> CurrentUser:
        return self._bound(self._request(self._auth("users/me"), 200, _user, bearer=access_token))

    def logout(self, access_token: str) -> None:
        return self._request(
            self._auth("sessions/logout"), 204, lambda _: None, bearer=access_token
        )

    def prepare_browser_logout(
        self, access_token: str, redirect_uri: str, *, ui_locale: str | None = None
    ) -> HostedNavigation:
        self._redirect(redirect_uri)
        return self._request(
            self._auth("browser-logout/prepare"),
            201,
            self._navigation,
            {
                "redirect_uri": redirect_uri,
                **({"ui_locale": ui_locale} if ui_locale is not None else {}),
            },
            access_token,
        )

    def _bound(self, value: Bound) -> Bound:
        if value.project_id != self._project_id or value.application_id != self._application:
            raise OwlAuthError("invalid_response", "Invalid Runtime response", 200)
        return value

    def _auth(self, action: str) -> str:
        return f"/v1{self._project}/auth/{action}"

    def _redirect(self, uri: str) -> None:
        invalid = OwlAuthError("invalid_configuration", "Invalid application redirect URI")
        parsed = _secure_url(
            uri, self._allow_insecure_http and self._base.scheme == "http", invalid
        )
        if parse_qs(parsed.query, keep_blank_values=True).keys() & {"state", "handoff_code"}:
            raise invalid

    def _navigation(self, value: object) -> HostedNavigation:
        uri, expires = _strings(_object(value), "hosted_url", "expires_at")
        invalid = OwlAuthError("invalid_response", "Invalid Runtime hosted URL", 201)
        url = _secure_url(uri, self._allow_insecure_http, invalid)
        if _origin(url) != _origin(self._base):
            raise invalid
        return HostedNavigation(uri, expires)

    def _request(
        self,
        path: str,
        expected: int,
        decode: Callable[[object], T],
        body: dict[str, str] | None = None,
        bearer: str | None = None,
    ) -> T:
        url = self._base.geturl().rstrip("/") + path
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        try:
            response = self._transport(
                "POST" if body is not None or expected == 204 else "GET",
                url,
                headers,
                None if body is None else json.dumps(body).encode(),
                self._timeout,
            )
        except OwlAuthError:
            raise
        except TimeoutError:
            raise OwlAuthError("timeout", "Runtime request timed out") from None
        except Exception:
            raise OwlAuthError(
                "network_error", "Runtime request failed to reach the service"
            ) from None
        status = response.status
        if 300 <= status < 400:
            raise OwlAuthError("redirect_rejected", "Runtime API redirect rejected", status)
        if len(response.body) > MAX_BODY:
            raise OwlAuthError("response_too_large", "Runtime response is too large", status)
        if status == expected == 204:
            return decode(None)
        try:
            value = json.loads(response.body.decode("utf-8"))
        except (ValueError, RecursionError):
            value = None
        if status == expected:
            try:
                return decode(value)
            except (ValueError, KeyError):
                pass
        if 200 <= status < 300:
            raise OwlAuthError("invalid_response", "Invalid Runtime response", status)
        try:
            code, message, request = _strings(_object(value), "code", "message", "request_id")
        except (ValueError, KeyError):
            code = message = request = ""
        if code and message and request:
            sent = body or {}
            credentials = [
                bearer,
                *(sent.get(k) for k in ("refresh_token", "pkce_verifier", "handoff_code", "state")),
            ]
            raise OwlAuthError(
                _sanitize(code, credentials),
                _sanitize(message, credentials),
                status,
                _sanitize(request, credentials),
            )
        raise OwlAuthError("http_error", "Runtime request failed", status)
