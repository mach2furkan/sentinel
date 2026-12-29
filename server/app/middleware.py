"""One ASGI middleware for the cross-cutting concerns of every request.

It rejects request bodies above the configured size before they are read, adds the security headers
browsers act on, and feeds the request counters. It is written against the ASGI interface directly:
it sits in front of the report endpoint every agent calls every few seconds, and the generic
middleware base class would add a task switch to each of those calls.
"""

import time

from . import telemetry

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
]
# The panel loads its own scripts only. Styles need 'unsafe-inline' because charts position elements inline.
PANEL_POLICY = (
    b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    b"font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)
TOO_LARGE = b'{"detail":"\xc4\xb0stek g\xc3\xb6vdesi izin verilen boyutu a\xc5\x9f\xc4\xb1yor"}'


class RequestGuard:
    def __init__(self, app, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        group = telemetry.route_group(path)
        started = time.perf_counter()
        status = 500

        declared = next((value for name, value in scope.get("headers", []) if name == b"content-length"), None)
        if declared is not None and declared.isdigit() and int(declared) > self.max_body_bytes:
            telemetry.rejected_oversize_total += 1
            telemetry.observe_request(group, 413, 0.0)
            await send({"type": "http.response.start", "status": 413, "headers": [
                (b"content-type", b"application/json; charset=utf-8"), (b"content-length", str(len(TOO_LARGE)).encode()),
                *SECURITY_HEADERS,
            ]})
            await send({"type": "http.response.body", "body": TOO_LARGE})
            return

        # A body sent without a declared length (chunked) is counted as it arrives.
        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    telemetry.rejected_oversize_total += 1
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = list(message.get("headers", []))
                present = {name for name, _ in headers}
                headers += [item for item in SECURITY_HEADERS if item[0] not in present]
                # The interactive API documentation loads its assets from a CDN and keeps its own policy.
                if not path.startswith("/api/docs") and b"content-security-policy" not in present:
                    headers.append((b"content-security-policy", PANEL_POLICY))
                if path.startswith("/api/") and b"cache-control" not in present:
                    headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        finally:
            telemetry.observe_request(group, status, time.perf_counter() - started)
