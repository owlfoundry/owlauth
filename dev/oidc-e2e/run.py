#!/usr/bin/env python3
"""Exercise real upstream OIDC providers against a disposable OwlAuth deployment."""

import argparse
import base64
import hashlib
import http.client
import http.cookiejar
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from urllib.request import Request

HERE = Path(__file__).resolve().parent
PROJECT = "owlauth-oidc-e2e"
AUTH = "http://localhost:8080"
CONTROL = "http://localhost:8081"
APP = "http://localhost:43210"
PROBE = f"{AUTH}/fixture-probe"
CLIENT = "owlauth-fixture"
SECRET = "owlauth-fixture-client-secret"
PASSWORD = "owlauth-oidc-local,NotForProduction42"
OPERATOR = "owl_ctrl_v1_CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk"
SCOPES = ["openid", "profile", "email"]


class Failure(Exception):
    pass


def require(value, message):
    if not value:
        raise Failure(message)


@dataclass(frozen=True)
class Provider:
    name: str
    issuer_path: str
    template: str
    username: str
    display: str
    method: str
    algorithm: str = "RS256"

    @property
    def origin(self):
        return f"https://{self.name}.oidc.test:8443"

    @property
    def issuer(self):
        return self.origin + self.issuer_path

    @property
    def email(self):
        return f"{self.name}-user@example.test"


PROVIDERS = (
    Provider(
        "keycloak",
        "/realms/fixture",
        "realm.json",
        "fixture",
        "Keycloak Fixture",
        "client_secret_basic",
    ),
    Provider(
        "authelia", "", "authelia.yml", "fixture", "Authelia Fixture", "client_secret_post", "ES256"
    ),
    Provider(
        "dex", "/dex", "dex.yml", "dex-user@example.test", "Dex Fixture", "client_secret_basic"
    ),
)


def command(*args, env=None, capture=False):
    result = subprocess.run(args, env=env, cwd=HERE, check=True, text=True, capture_output=capture)
    return result.stdout.strip() if capture else None


def openssl(*args):
    command("openssl", *map(str, args), capture=True)


def create_ca(directory):
    ca_key, ca = directory / "ca.key", directory / "ca.crt"
    leaf_key, leaf = directory / "leaf.key", directory / "leaf.crt"
    request, ext = directory / "leaf.csr", directory / "leaf.ext"
    openssl(
        "req",
        "-new",
        "-x509",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-days",
        2,
        "-subj",
        "/CN=OwlAuth OIDC local fixture CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        ca_key,
        "-out",
        ca,
    )
    openssl(
        "req",
        "-new",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-subj",
        "/CN=OwlAuth OIDC fixture",
        "-keyout",
        leaf_key,
        "-out",
        request,
    )
    names = ",".join(f"DNS:{urlsplit(p.origin).hostname}" for p in PROVIDERS)
    ext.write_text(
        f"subjectAltName={names}\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
    )
    openssl(
        "x509",
        "-req",
        "-in",
        request,
        "-CA",
        ca,
        "-CAkey",
        ca_key,
        "-CAcreateserial",
        "-days",
        2,
        "-extfile",
        ext,
        "-out",
        leaf,
    )
    # Fixture-only material; the parent directory is 0700. The containers use different UIDs.
    leaf_key.chmod(0o644)


def create_dns(directory, prefix):
    (directory / "Corefile").write_text(
        "oidc.test:53 {\n  file /fixture/oidc.test.zone\n  errors\n}\n"
    )
    records = [
        "$ORIGIN oidc.test.",
        "$TTL 30",
        "@ IN SOA dns hostmaster (1 60 60 60 30)",
        "@ IN NS dns",
        f"dns IN A {prefix}.2",
    ]
    records.extend(f"{p.name} IN A {prefix}.{index}" for index, p in enumerate(PROVIDERS, 11))
    (directory / "oidc.test.zone").write_text("\n".join(records) + "\n")
    (directory / "resolv.conf").write_text(f"nameserver {prefix}.2\n")


def render_providers(directory, project_public):
    rsa_key, ec_key = directory / "rs256.key", directory / "es256.key"
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsa_key)
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", ec_key)
    shutil.copyfile(HERE / "authelia-users.yml", directory / "authelia-users.yml")
    for provider in PROVIDERS:
        callback = f"{AUTH}/projects/{project_public}/auth/callback/{provider.name}"
        template = (HERE / f"{provider.template}.in").read_text().replace("@CALLBACK@", callback)
        for name, key in (("@RSA_JWK@", rsa_key), ("@EC_JWK@", ec_key)):
            template = template.replace(
                name, "\n".join(f"          {line}" for line in key.read_text().splitlines())
            )
        (directory / provider.template).write_text(template)


def origin(url):
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def path_only(url):
    parts = urlsplit(url)
    return f"{parts.path or '/'}?{parts.query}" if parts.query else parts.path or "/"


@dataclass
class Response:
    url: str
    status: int
    headers: http.client.HTTPMessage
    body: bytes

    def info(self):
        return self.headers

    def json(self):
        return json.loads(self.body)

    def target(self):
        require(
            self.status in (301, 302, 303, 307, 308) and self.headers.get("Location"),
            f"expected redirect from {urlsplit(self.url).path}, got HTTP {self.status}",
        )
        return urljoin(self.url, self.headers["Location"])


class Browser:
    def __init__(self, ports, ca):
        self.ports = ports
        self.trust = ssl.create_default_context(cafile=str(ca))
        self.cookies = http.cookiejar.CookieJar()

    def request(self, url, *, method="GET", json_body=None, form=None, headers=None):
        parts = urlsplit(url)
        port = self.ports.get(origin(url))
        require(port is not None, f"unexpected request origin: {origin(url)}")
        request = Request(url, method=method, headers=headers or {})
        self.cookies.add_cookie_header(request)
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(
                parts.hostname, parts.port, timeout=10, context=self.trust
            )
            # Keep the actual issuer authority as the TLS SNI, hostname and HTTP Host.
            conn._create_connection = lambda _, timeout, source: socket.create_connection(
                ("127.0.0.1", port), timeout, source
            )
        else:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            request.add_header("Host", parts.netloc)
        body = None
        if json_body is not None:
            body = json.dumps(json_body)
            request.add_header("Content-Type", "application/json")
        if form is not None:
            body = urlencode(form)
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            conn.request(method, path_only(url), body=body, headers=dict(request.header_items()))
            result = conn.getresponse()
            response = Response(url, result.status, result.headers, result.read(2 * 1024 * 1024))
            self.cookies.extract_cookies(response, request)
            return response
        finally:
            conn.close()

    def follow(self, response, stop_url):
        for _ in range(10):
            if response.status not in (301, 302, 303, 307, 308):
                return response
            target = response.target()
            if target.split("?", 1)[0] == stop_url:
                return response
            response = self.request(target)
        raise Failure("too many IdP redirects")


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.active = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.active = (attrs.get("action", ""), {})
            self.forms.append(self.active)
        if tag == "input" and self.active and "name" in attrs:
            self.active[1][attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.active = None


def get_json(response, expected, step):
    if response.status != expected:
        error = ""
        try:
            data = response.json()
            if isinstance(data, dict):
                error = "; response: " + str(
                    {k: data[k] for k in ("code", "error", "type", "title", "status") if k in data}
                )
        except ValueError:
            pass
        raise Failure(f"{step}: expected HTTP {expected}, got HTTP {response.status}{error}")
    try:
        return response.json()
    except ValueError as exc:
        raise Failure(f"{step}: expected JSON") from exc


def pkce():
    verifier = secrets.token_urlsafe(36)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    return verifier, challenge


def user_login(browser, provider, authz, callback):
    page = browser.follow(browser.request(authz), callback)
    if provider.name == "authelia" and page.status == 200:
        redirect = parse_qs(urlsplit(page.url).query).get("rd", [authz])[0]
        result = browser.request(
            f"{provider.origin}/api/firstfactor",
            method="POST",
            headers={"Origin": provider.origin, "Referer": page.url},
            json_body={
                "username": provider.username,
                "password": PASSWORD,
                "keepMeLoggedIn": False,
                "targetURL": redirect,
            },
        )
        data = get_json(result, 200, "Authelia first factor")
        require(data.get("status") == "OK", "Authelia first factor rejected fixture credentials")
        redirect = (data.get("data") or {}).get("redirect") or redirect
        if redirect.split("?", 1)[0] == callback:
            return redirect
        page = browser.follow(browser.request(redirect), callback)
    elif page.status == 200:
        form = LoginForm()
        form.feed(page.body.decode())
        password_forms = [(action, fields) for action, fields in form.forms if "password" in fields]
        require(len(password_forms) == 1, f"{provider.name}: expected exactly one password form")
        action, fields = password_forms[0]
        fields["login" if provider.name == "dex" else "username"] = provider.username
        fields["password"] = PASSWORD
        action = urljoin(page.url, action)
        require(origin(action) == provider.origin, f"{provider.name}: login form changed origin")
        result = browser.request(
            action,
            method="POST",
            form=fields,
            headers={"Origin": provider.origin, "Referer": page.url},
        )
        page = browser.follow(result, callback)
    target = page.target()
    require(
        target.split("?", 1)[0] == callback, f"{provider.name}: expected the exact OAuth callback"
    )
    result = parse_qs(urlsplit(target).query)
    if "code" not in result:
        raise Failure(f"{provider.name}: no authorization code; error={result.get('error')}")
    return target


def wait_for(callback, name, timeout=90):
    deadline = time.monotonic() + timeout
    while True:
        try:
            return callback()
        except (OSError, Failure, http.client.HTTPException) as exc:
            if time.monotonic() >= deadline:
                raise Failure(f"{name} did not become ready: {exc}") from exc
            time.sleep(1)


def inspect_provider(browser, provider):
    document = wait_for(
        lambda: get_json(
            browser.request(provider.issuer + "/.well-known/openid-configuration"),
            200,
            f"{provider.name} discovery",
        ),
        provider.name,
    )
    require(
        document.get("issuer") == provider.issuer, f"{provider.name}: discovery issuer mismatch"
    )
    require(
        "S256" in document.get("code_challenge_methods_supported", ()),
        f"{provider.name}: no S256 metadata",
    )
    require(
        provider.method in document.get("token_endpoint_auth_methods_supported", ()),
        f"{provider.name}: no configured token authentication method in discovery",
    )
    require(
        provider.algorithm in document.get("id_token_signing_alg_values_supported", ()),
        f"{provider.name}: missing {provider.algorithm} discovery algorithm",
    )
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
        require(
            origin(document.get(key, "")) == provider.origin,
            f"{provider.name}: invalid {key} origin",
        )
    return document


def jwt_segment(token, index):
    value = token.split(".")[index]
    return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))


def probe_provider(browser, provider, document):
    verifier, challenge = pkce()
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    query = urlencode(
        {
            "client_id": CLIENT,
            "response_type": "code",
            "scope": " ".join(SCOPES),
            "redirect_uri": PROBE,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    callback = user_login(
        browser, provider, document["authorization_endpoint"] + "?" + query, PROBE
    )
    params = parse_qs(urlsplit(callback).query)
    require(params["state"] == [state], f"{provider.name}: direct probe state changed")
    form = {
        "grant_type": "authorization_code",
        "code": params["code"][0],
        "redirect_uri": PROBE,
        "code_verifier": verifier,
    }
    headers = {}
    if provider.method == "client_secret_post":
        form.update(client_id=CLIENT, client_secret=SECRET)
    else:
        credential = base64.b64encode(f"{CLIENT}:{SECRET}".encode()).decode()
        headers["Authorization"] = f"Basic {credential}"
    tokens = get_json(
        browser.request(document["token_endpoint"], method="POST", form=form, headers=headers),
        200,
        f"{provider.name} direct token probe",
    )
    header, claims = (jwt_segment(tokens["id_token"], i) for i in (0, 1))
    require(
        header.get("alg") == provider.algorithm and claims.get("nonce") == nonce,
        f"{provider.name}: direct probe alg/nonce mismatch",
    )
    info = get_json(
        browser.request(
            document["userinfo_endpoint"],
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        ),
        200,
        f"{provider.name} direct UserInfo probe",
    )
    require(
        info.get("sub") == claims.get("sub") and bool(claims.get("sub")),
        f"{provider.name}: direct probe subject mismatch",
    )
    require(
        info.get("email") == provider.email and info.get("email_verified") is True,
        f"{provider.name}: direct probe missing verified fixture email",
    )
    if provider.name == "authelia":
        require(
            not {"name", "email", "email_verified"} & claims.keys(),
            "Authelia ID token carried profile claims",
        )
        require(
            info.get("name") == provider.display, "Authelia UserInfo missing fixture display name"
        )
        print(
            "Authelia direct probe: name/email/email_verified absent from ID token, "
            "present in matching UserInfo",
            flush=True,
        )
    print(
        f"{provider.name}: real authorization code + S256 + "
        f"{provider.method} + {provider.algorithm}",
        flush=True,
    )


def control(browser, method, path, payload=None, expected=200):
    return get_json(
        browser.request(
            CONTROL + path,
            method=method,
            json_body=payload,
            headers={"Authorization": f"Bearer {OPERATOR}"},
        ),
        expected,
        f"{method} {path}",
    )


def login_through_owlauth(browser, provider, project, app, callback):
    public_id = project["public_id"]
    auth = f"{AUTH}/v1/projects/{public_id}/auth"
    verifier, challenge = pkce()
    flow_state = secrets.token_urlsafe(24)
    entered = get_json(
        browser.request(
            f"{auth}/login/start",
            method="POST",
            headers={"Origin": APP},
            json_body={
                "application_id": app["public_id"],
                "publishable_key": app["publishable_keys"][0],
                "redirect_uri": f"{APP}/callback",
                "state": flow_state,
                "pkce_challenge": challenge,
            },
        ),
        201,
        "start OwlAuth application login",
    )
    boot = get_json(
        browser.request(entered["hosted_url"], headers={"Accept": "application/json"}),
        200,
        "bootstrap OwlAuth hosted interaction",
    )
    navigation = get_json(
        browser.request(
            f"{auth}/interactions/{boot['interaction_id']}/provider",
            method="POST",
            headers={"Origin": AUTH, "Sec-Fetch-Site": "same-origin"},
            json_body={"provider_key": provider.name, "csrf": boot["csrf"]},
        ),
        200,
        f"select {provider.name}",
    )
    authz = navigation["url"]
    query = parse_qs(urlsplit(authz).query)
    require(
        origin(authz) == provider.origin
        and query.get("redirect_uri") == [callback]
        and query.get("code_challenge_method") == ["S256"]
        and bool(query.get("nonce"))
        and query.get("code_challenge") not in (None, [challenge]),
        f"{provider.name}: invalid OwlAuth upstream authorization request",
    )
    done = browser.request(user_login(browser, provider, authz, callback))
    require(
        done.status == 303, f"{provider.name}: OwlAuth callback HTTP {done.status}, expected 303"
    )
    handoff = done.target()
    require(
        handoff.split("?", 1)[0] == f"{APP}/callback",
        f"{provider.name}: incorrect application callback",
    )
    q = parse_qs(urlsplit(handoff).query)
    require(
        q.get("state") == [flow_state] and "handoff_code" in q,
        f"{provider.name}: no state-preserving handoff; error={q.get('error')}",
    )
    tokens = get_json(
        browser.request(
            f"{auth}/handoff/exchange",
            method="POST",
            headers={"Origin": APP},
            json_body={
                "application_id": app["public_id"],
                "handoff_code": q["handoff_code"][0],
                "pkce_verifier": verifier,
            },
        ),
        200,
        "exchange OwlAuth handoff",
    )
    user = get_json(
        browser.request(
            f"{auth}/users/me",
            headers={"Origin": APP, "Authorization": f"Bearer {tokens['access_token']}"},
        ),
        200,
        "read OwlAuth current user",
    )
    require(
        user["projection"].get("verified_email") == provider.email,
        f"{provider.name}: OwlAuth projection lacks verified fixture email",
    )
    require(
        user["projection"].get("display_name") == provider.display,
        f"{provider.name}: OwlAuth projection lacks fixture display name",
    )
    print(
        f"{provider.name}: OwlAuth allowed preflight, callback, handoff, and verified profile",
        flush=True,
    )
    return user["user_id"]


def validate_owlauth(browser_factory, project, prefix, providers):
    browser = browser_factory()
    base = f"/v1/projects/{project['id']}"
    app = control(
        browser,
        "POST",
        base + "/applications",
        {
            "name": "OIDC E2E",
            "allowed_origins": [APP],
            "redirect_uris": [f"{APP}/callback"],
            "projection_fields": ["display_name", "verified_email"],
        },
        201,
    )
    policy_path = base + "/provider-egress-policy"
    policy = control(browser, "GET", policy_path)
    preflight_path = base + "/providers/preflight"
    first = providers[0]
    rejected = control(browser, "POST", preflight_path, {"kind": "oidc", "issuer": first.issuer})
    require(
        not rejected["allowed"]
        and {"stage": "discovery", "reason": "blocked_egress"} in rejected.get("diagnostics", ()),
        "expected Control to block private provider egress without a CIDR override",
    )
    policy = control(
        browser,
        "PUT",
        policy_path,
        {
            "mode": "allowlist",
            "allowed_origins": [],
            "allowed_cidrs": [f"{prefix}.0/24"],
            "expected_revision": policy["revision"],
        },
    )
    rejected = control(browser, "POST", preflight_path, {"kind": "oidc", "issuer": first.issuer})
    require(
        not rejected["allowed"]
        and {"stage": "discovery", "reason": "blocked_egress"} in rejected.get("diagnostics", ()),
        "expected Control to block private provider egress without an origin override",
    )
    control(
        browser,
        "PUT",
        policy_path,
        {
            "mode": "allowlist",
            "allowed_origins": [p.origin for p in providers],
            "allowed_cidrs": [
                f"{prefix}.{index}/32" for index, p in enumerate(PROVIDERS, 11) if p in providers
            ],
            "expected_revision": policy["revision"],
        },
    )
    print("OwlAuth blocked preflight without either private egress permission", flush=True)
    users = set()
    for provider in providers:
        options = {
            "kind": "oidc",
            "issuer": provider.issuer,
            "token_endpoint_auth_method": provider.method,
        }
        result = control(browser, "POST", preflight_path, options)
        require(
            result.get("allowed") is True,
            f"{provider.name}: Control preflight rejected: {result.get('diagnostics')}",
        )
        require(
            result["oidc"].get("pkce_metadata") == "s256"
            and result["oidc"].get("has_userinfo") is True,
            f"{provider.name}: unexpected preflight PKCE or UserInfo classification",
        )
        created = control(
            browser,
            "POST",
            base + "/providers",
            {
                **options,
                "key": provider.name,
                "display_name": provider.name,
                "client_id": CLIENT,
                "client_secret": SECRET,
                "scopes": SCOPES,
            },
            201,
        )
        callback = f"{AUTH}/projects/{project['public_id']}/auth/callback/{provider.name}"
        require(
            created.get("callback_uri") == callback,
            f"{provider.name}: callback differs from exact registration",
        )
        control(browser, "PUT", f"{base}/applications/{app['id']}/providers/{created['id']}")
        user_id = login_through_owlauth(browser_factory(), provider, project, app, callback)
        require(user_id not in users, f"{provider.name}: independent provider identity collided")
        users.add(user_id)


def clean_shutdown(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--binary", type=Path, help="path to the built Linux owlauth-server")
    mode.add_argument(
        "--providers-only", action="store_true", help="probe real IdPs without OwlAuth"
    )
    parser.add_argument(
        "--provider",
        action="append",
        choices=tuple(p.name for p in PROVIDERS),
        help="run only the selected provider(s); defaults to all three",
    )
    args = parser.parse_args()
    providers = tuple(p for p in PROVIDERS if not args.provider or p.name in args.provider)
    binary = args.binary.resolve() if args.binary else Path("/dev/null")
    if args.binary:
        require(
            binary.is_file() and os.access(binary, os.X_OK), "--binary must be an executable file"
        )
    require(
        not command(
            "docker",
            "ps",
            "-aq",
            "--filter",
            f"label=com.docker.compose.project={PROJECT}",
            capture=True,
        )
        and not command(
            "docker",
            "network",
            "ls",
            "-q",
            "--filter",
            f"label=com.docker.compose.project={PROJECT}",
            capture=True,
        )
        and not command(
            "docker",
            "volume",
            "ls",
            "-q",
            "--filter",
            f"label=com.docker.compose.project={PROJECT}",
            capture=True,
        ),
        f"Docker project {PROJECT} already exists; refusing to reuse or remove it",
    )
    signal.signal(signal.SIGTERM, clean_shutdown)
    with tempfile.TemporaryDirectory(prefix=".run-", dir=HERE) as temporary:
        directory = Path(temporary)
        prefix = f"10.231.{secrets.randbelow(254) + 1}"
        env = {
            **os.environ,
            "PREFIX": prefix,
            "FIXTURE": str(directory),
            "OWLAUTH_BINARY": str(binary),
        }

        def compose(*subcommand, capture=False):
            return command(
                "docker",
                "compose",
                "-p",
                PROJECT,
                "--env-file",
                "/dev/null",
                "-f",
                "compose.yml",
                *subcommand,
                env=env,
                capture=capture,
            )

        def port(service, container_port):
            return int(
                compose("port", service, str(container_port), capture=True).rsplit(":", 1)[1]
            )

        # Prevent concurrent runs from this checkout.
        lock = HERE / ".lock"
        lock.mkdir()
        try:
            create_ca(directory)
            create_dns(directory, prefix)
            ports = {}

            def browser():
                return Browser(ports, directory / "ca.crt")

            project = None
            if args.binary:
                compose("up", "-d", "owlauth")
                ports.update({AUTH: port("owlauth", 8080), CONTROL: port("owlauth", 8081)})
                for listener in (AUTH, CONTROL):
                    wait_for(lambda: ready(browser(), listener), listener)
                project = control(browser(), "POST", "/v1/projects", {"name": "OIDC E2E"}, 201)
            render_providers(directory, project["public_id"] if project else "smoke")
            compose("up", "-d", *(p.name for p in providers))
            ports.update({p.origin: port(p.name, 8443) for p in providers})
            for p in providers:
                metadata = inspect_provider(browser(), p)
                probe_provider(browser(), p, metadata)
            if project:
                validate_owlauth(browser, project, prefix, providers)
        except (Failure, subprocess.CalledProcessError, OSError, ValueError, KeyError):
            compose("logs", "--no-color", "--tail", "30")
            raise
        finally:
            try:
                compose("down", "--volumes", "--timeout", "5")
            finally:
                lock.rmdir()


def ready(browser, listener):
    status = browser.request(listener + "/ready").status
    require(status == 200, f"HTTP {status}")


if __name__ == "__main__":
    try:
        main()
    except Failure as exc:
        sys.exit(str(exc))
    except KeyboardInterrupt:
        sys.exit(130)
