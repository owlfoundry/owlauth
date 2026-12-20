import http.client
import json
import re
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from owlauth import Client, OwlAuthError, PendingLogin, Response, pkce_challenge, validate_callback

CORPUS = json.loads((Path(__file__).parents[2] / "spec/conformance.json").read_text())
ENDPOINTS = CORPUS["endpoints"]
CALLBACKS = CORPUS["callbacks"]
PKCE = CORPUS["pkce"]
ACCESS = ENDPOINTS["current_user"]["bearer"]


def client_at(url="https://auth.example", **opts):
    return Client(url, "prj_test", "app_test", "pk_test", **opts)


@contextmanager
def serve(handler):
    errors = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                handler(self, base_url)
            except Exception as error:
                errors.append(error)

        do_POST = do_GET

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        base_url = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield base_url
        finally:
            server.shutdown()
            thread.join()
            if errors:
                raise errors[0]


def reply(handler, status, value):
    data = (
        b""
        if value is None
        else (value.encode() if isinstance(value, str) else json.dumps(value).encode())
    )
    handler.send_response(status)
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Set-Cookie", "ignored=1; Path=/")
    handler.end_headers()
    if data:
        handler.wfile.write(data)


def test_golden_pkce():
    assert pkce_challenge(PKCE["verifier"]) == PKCE["challenge"]


@pytest.mark.parametrize("case", CALLBACKS["cases"], ids=lambda item: item["name"])
def test_callback(case):
    pending = PendingLogin(
        "",
        "",
        case.get("redirect_uri", CALLBACKS["redirect_uri"]),
        CALLBACKS["state"],
        PKCE["verifier"],
    )
    if "error" in case:
        with pytest.raises(OwlAuthError) as exc:
            validate_callback(case["input"], pending)
        assert exc.value.code == case["error"]
    else:
        valid = validate_callback(case["input"], pending)
        assert valid.handoff_code == case["handoff_code"]
        assert valid.handoff_code not in repr(valid)


def test_all_endpoint_requests_and_public_responses():
    cases = iter(ENDPOINTS.values())
    verified = []
    started = []

    def handler(request, url):
        expected = next(cases)
        assert request.path == expected["path"]
        assert request.command == expected["method"]
        assert request.headers["Accept"] == "application/json"
        assert request.headers["Cookie"] is None
        bearer = expected.get("bearer")
        assert request.headers["Authorization"] == (f"Bearer {bearer}" if bearer else None)
        length = int(request.headers.get("Content-Length", 0))
        body = json.loads(request.rfile.read(length)) if length else None
        if body:
            assert request.headers["Content-Type"] == "application/json"
        if expected is ENDPOINTS["start_login"]:
            started.append(body)
            body = {**body, "pkce_challenge": PKCE["challenge"], "state": CALLBACKS["state"]}
        assert body == expected.get("request")
        value = expected.get("response")
        if value and "hosted_url" in value:
            value = {**value, "hosted_url": url + urlsplit(value["hosted_url"]).path}
        verified.append(request.path)
        reply(request, expected["status"], value)

    with serve(handler) as url:
        client = client_at(url, allow_insecure_http=True)
        expected_config = {
            **ENDPOINTS["config"]["response"],
            "providers": [
                {"brand": None, **provider}
                for provider in ENDPOINTS["config"]["response"]["providers"]
            ],
        }
        assert asdict(client.get_config()) == expected_config
        assert asdict(client.get_jwks()) == ENDPOINTS["jwks"]["response"]
        pending = client.start_login(CALLBACKS["redirect_uri"])
        hosted = ENDPOINTS["start_login"]["response"]
        assert pending.hosted_url == url + urlsplit(hosted["hosted_url"]).path
        assert pending.expires_at == hosted["expires_at"]
        assert pending.state == started[0]["state"]
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", pending.state)
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", pending.pkce_verifier)
        assert pending.pkce_verifier != pending.state
        assert pkce_challenge(pending.pkce_verifier) == started[0]["pkce_challenge"]
        assert asdict(pending)["pkce_verifier"] == pending.pkce_verifier
        for secret in (pending.hosted_url, pending.pkce_verifier, pending.state):
            assert secret not in repr(pending)
        tokens = client.complete_login(
            CALLBACKS["cases"][0]["input"],
            replace(pending, state=CALLBACKS["state"], pkce_verifier=PKCE["verifier"]),
        )
        assert asdict(tokens) == ENDPOINTS["exchange_handoff"]["response"]
        assert tokens.access_token not in repr(tokens)
        assert tokens.refresh_token not in repr(tokens)
        next_tokens = client.refresh(tokens.refresh_token)
        assert asdict(next_tokens) == ENDPOINTS["refresh"]["response"]
        renewed = client.renew(next_tokens.refresh_token)
        assert {
            **asdict(renewed.tokens),
            "idle_renewal_available": renewed.idle_renewal_available,
        } == ENDPOINTS["renew"]["response"]
        assert renewed.tokens.refresh_token not in repr(renewed)
        assert (
            asdict(client.current_user(tokens.access_token))
            == ENDPOINTS["current_user"]["response"]
        )
        assert client.logout(ACCESS) is None
        preparation = client.prepare_browser_logout(ACCESS, CALLBACKS["redirect_uri"])
        expected = ENDPOINTS["prepare_browser_logout"]["response"]
        assert asdict(preparation) == {
            **expected,
            "hosted_url": url + urlsplit(expected["hosted_url"]).path,
        }
        assert preparation.hosted_url not in repr(preparation)
    assert verified == [case["path"] for case in ENDPOINTS.values()]


def test_explicit_hosted_options_on_the_wire():
    options = CORPUS["hosted_options"]
    paths = {ENDPOINTS[name]["path"]: name for name in options}
    seen = []

    def handler(request, url):
        name = paths[request.path]
        vector = ENDPOINTS[name]
        assert request.command == vector["method"]
        body = json.loads(request.rfile.read(int(request.headers["Content-Length"])))
        if name == "start_login":
            body.update(pkce_challenge=PKCE["challenge"], state=CALLBACKS["state"])
        assert body == {**vector["request"], **options[name]}
        seen.append(name)
        response = vector["response"]
        reply(
            request,
            vector["status"],
            {**response, "hosted_url": url + urlsplit(response["hosted_url"]).path},
        )

    with serve(handler) as url:
        client = client_at(url, allow_insecure_http=True)
        client.start_login(CALLBACKS["redirect_uri"], **options["start_login"])
        client.prepare_browser_logout(
            ACCESS, CALLBACKS["redirect_uri"], **options["prepare_browser_logout"]
        )
    assert seen == ["start_login", "prepare_browser_logout"]


@pytest.mark.parametrize("case", CORPUS["errors"], ids=lambda item: str(item["status"]))
def test_http_errors(case):
    with serve(lambda req, _: reply(req, case["status"], case["body"])) as url:
        with pytest.raises(OwlAuthError) as exc:
            client_at(url, allow_insecure_http=True).get_config()
    assert vars(exc.value) == case["expected"]


@pytest.mark.parametrize(
    ("url", "allow"),
    [
        ("http://127.0.0.1", False),
        ("http://public.example", True),
        ("http://127.1", True),
        ("http:///127.0.0.1", True),
        ("https://user:pass@auth.example", False),
        ("https://auth.example?#", False),
    ],
)
def test_rejects_insecure_or_invalid_urls(url, allow):
    with pytest.raises(OwlAuthError, match="Invalid Runtime client configuration"):
        client_at(url, allow_insecure_http=allow)


def test_allows_explicit_ipv6_loopback():
    client_at("http://[::1]:8765/base", allow_insecure_http=True)


def test_does_not_follow_redirect():
    calls = []

    def handler(request, _):
        calls.append(request.path)
        assert request.headers["Authorization"] == f"Bearer {ACCESS}"
        request.send_response(307)
        request.send_header("Location", "/leak")
        request.end_headers()

    with serve(handler) as url:
        with pytest.raises(OwlAuthError) as exc:
            client_at(url, allow_insecure_http=True).current_user(ACCESS)
    assert exc.value.code == "redirect_rejected"
    assert calls == [ENDPOINTS["current_user"]["path"]]


def test_timeout_covers_body():
    def handler(request, _):
        request.send_response(200)
        request.send_header("Content-Length", "100")
        request.end_headers()
        request.wfile.write(b"{")
        time.sleep(0.3)

    with serve(handler) as url:
        with pytest.raises(OwlAuthError) as exc:
            client_at(url, allow_insecure_http=True, timeout=0.075).get_config()
    assert exc.value.code == "timeout"
    assert exc.value.retryable


def test_deadline_covers_dns_and_late_connection_sends_no_request(monkeypatch):
    resolve = socket.getaddrinfo
    resolving = threading.Event()
    release = threading.Event()
    received = threading.Event()
    finished = threading.Event()

    def delayed(*args, **kwargs):
        resolving.set()
        assert release.wait(2)
        return resolve(*args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", delayed)
    close = http.client.HTTPConnection.close

    def observe_close(connection):
        close(connection)
        if threading.current_thread().daemon:
            finished.set()

    monkeypatch.setattr(http.client.HTTPConnection, "close", observe_close)
    with serve(lambda *_: received.set()) as url:
        try:
            with pytest.raises(OwlAuthError) as exc:
                client_at(url, allow_insecure_http=True, timeout=0.075).get_config()
            assert resolving.is_set()
            assert exc.value.code == "timeout"
        finally:
            release.set()
        assert finished.wait(1)
        assert not received.is_set()


def test_rejects_truncated_http_response_even_when_prefix_is_valid_json():
    def handler(request, _):
        data = json.dumps(ENDPOINTS["config"]["response"]).encode()
        request.send_response(200)
        request.send_header("Content-Length", str(len(data) + 1))
        request.end_headers()
        request.wfile.write(data)

    with serve(handler) as url:
        with pytest.raises(OwlAuthError) as exc:
            client_at(url, allow_insecure_http=True).get_config()
    assert exc.value.code == "network_error"


def test_bounds_response_body():
    def handler(request, _):
        request.send_response(200)
        request.end_headers()
        try:
            request.wfile.write(b"x" * (1024 * 1024 + 1))
        except BrokenPipeError:
            pass

    with serve(handler) as url:
        with pytest.raises(OwlAuthError) as exc:
            client_at(url, allow_insecure_http=True).get_config()
    assert exc.value.code == "response_too_large"


def test_injected_transport_and_error_redaction():
    calls = []

    def transport(method, url, headers, body, timeout):
        calls.append((method, url, headers, body, timeout))
        return Response(
            401,
            json.dumps(
                {
                    "code": "unauthorized",
                    "message": f"bad {ACCESS}",
                    "request_id": ACCESS,
                }
            ).encode(),
        )

    with pytest.raises(OwlAuthError) as exc:
        client_at(transport=transport).current_user(ACCESS)
    assert calls == [
        (
            "GET",
            "https://auth.example" + ENDPOINTS["current_user"]["path"],
            {"Accept": "application/json", "Authorization": f"Bearer {ACCESS}"},
            None,
            10.0,
        )
    ]
    assert exc.value.code == "unauthorized"
    assert exc.value.request_id == "[redacted]"
    assert ACCESS not in repr(exc.value)


def test_rejects_user_projection_from_another_application():
    payload = {**ENDPOINTS["current_user"]["response"], "application_id": "app_other"}

    with pytest.raises(OwlAuthError) as exc:
        client_at(transport=lambda *_: Response(200, json.dumps(payload).encode())).current_user(
            ACCESS
        )
    assert exc.value.code == "invalid_response"


@pytest.mark.parametrize(
    "status,payload",
    [
        (201, ENDPOINTS["config"]["response"]),
        (200, {}),
        (
            200,
            {
                **ENDPOINTS["config"]["response"],
                "providers": [
                    {"key": "google", "display_name": "Google", "kind": "oidc", "brand": 123}
                ],
            },
        ),
    ],
)
def test_rejects_wrong_success_status_or_payload(status, payload):
    def transport(*_):
        return Response(status, json.dumps(payload).encode())

    with pytest.raises(OwlAuthError) as exc:
        client_at(transport=transport).get_config()
    assert exc.value.code == "invalid_response"


def test_accepts_null_provider_brand():
    payload = {
        **ENDPOINTS["config"]["response"],
        "providers": [
            {"key": "corp", "display_name": "Company OIDC", "kind": "oidc", "brand": None}
        ],
    }
    config = client_at(
        transport=lambda *_: Response(200, json.dumps(payload).encode())
    ).get_config()
    assert config.providers[0].brand is None
