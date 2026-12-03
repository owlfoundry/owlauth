"""Injectable, cookie-free HTTP transport using the standard library."""

import http.client
import socket
import threading
import time
from concurrent.futures import Future
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

from .errors import OwlAuthError

MAX_BODY = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    body: bytes = field(repr=False)


class Transport(Protocol):
    """Enforce the request deadline (`timeout` seconds) through the body read.

    Perform one request without redirects or cookies. Limit response reads to
    1 MiB and raise `TimeoutError` if the request exceeds its deadline.
    """

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> Response: ...


def stdlib_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> Response:
    parsed = urlsplit(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    connection_type = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    connection = connection_type(parsed.netloc, timeout=timeout)
    deadline = time.monotonic() + timeout
    result: Future[Response] = Future()
    active_socket: socket.socket | None = None

    def send() -> Response:
        nonlocal active_socket
        connection.connect()
        active_socket = connection.sock
        # A timed-out DNS/connect may finish later. Never send a request after that deadline.
        if time.monotonic() >= deadline:
            raise TimeoutError
        connection.request(method, path, body, headers)
        with connection.getresponse() as reply:
            status = reply.status
            if 300 <= status < 400 or status == 204:
                return Response(status, b"")
            data = bytearray()
            while chunk := reply.read1(min(65536, MAX_BODY + 1 - len(data))):
                data.extend(chunk)
                if len(data) > MAX_BODY:
                    raise OwlAuthError(
                        "response_too_large", "Runtime response is too large", status
                    )
            if reply.length:
                raise http.client.IncompleteRead(b"", reply.length)
            return Response(status, bytes(data))

    def run() -> None:
        try:
            result.set_result(send())
        except Exception as error:
            result.set_exception(error)
        finally:
            connection.close()

    # DNS lookups and idle timeouts do not provide a wall-clock request deadline.
    threading.Thread(target=run, daemon=True).start()
    try:
        return result.result(timeout=max(0.0, deadline - time.monotonic()))
    except TimeoutError:
        if active_socket is not None:
            try:
                active_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        raise
