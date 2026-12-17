# SPDX-License-Identifier: Apache-2.0
"""Dependency-free server middleware. Use one instance per configured route."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore
from time import monotonic
from .traffic import TrafficEvent

class _Observer:
    def __init__(self, app, *, monitor, host, route, on_error, enforce=False, fail_open=False, context=None):
        self.app, self.monitor, self.host, self.route = app, monitor, host, route
        self.on_error, self.enforce, self.fail_open, self.context = on_error, enforce, fail_open, context
        self.pool, self.capacity = ThreadPoolExecutor(max_workers=4), BoundedSemaphore(128)

    def notify(self, exc):
        try:
            self.on_error(exc)
        except Exception:
            pass

    def begin(self, method, scope):
        event = TrafficEvent.request(method, self.host, self.route)
        try:
            values = self.context(scope) if self.context else {}
            for key in ("actor_ref","session_ref","client_ip","ip_source","authentication_subject","inputs"):
                if key in values:
                    setattr(event,key,values[key])
            event.inspection = "complete" if event.inputs else "metadata_only"
            event.to_dict()
            decision = self.monitor.evaluate_traffic(event) if self.enforce else None
            if decision and decision["action"] != "observe":
                return event, decision, 403, "blocked"
            return event, decision, None, "observed"
        except Exception as exc:
            self.notify(exc)
            return event, None, 503 if self.enforce and not self.fail_open else None, "failed"

    def finish(self, event, decision, status, enforcement, started):
        def deliver(outcome):
            try:
                receipt = self.monitor.report_traffic([outcome])[0]
                if not receipt["ok"]:
                    raise RuntimeError("Traffic outcome rejected")
            except Exception as exc:
                self.notify(exc)
            finally:
                self.capacity.release()
        try:
            outcome = self.monitor.outcome(event, decision=decision, status=status, enforcement=enforcement)
            outcome.duration_ms = round((monotonic() - started) * 1000)
            if not self.capacity.acquire(blocking=False):
                raise RuntimeError("Traffic outcome queue full")
            try:
                self.pool.submit(deliver, outcome)
            except Exception:
                self.capacity.release()
                raise
        except Exception as exc:
            self.notify(exc)

    def close(self):
        self.pool.shutdown(wait=True)

class MonitorASGI(_Observer):
    """Wrap an ASGI application such as FastAPI. Non-HTTP scopes pass through."""
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = monotonic()
        event, decision, stop, state = await asyncio.to_thread(self.begin, scope["method"], scope)
        status = 500
        async def forward(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = [(k,v) for k,v in message.get("headers", ()) if k.lower() != b"x-proximus-request-id"]
                headers.append((b"x-proximus-request-id", event.request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)
        try:
            if stop:
                await forward({"type":"http.response.start","status":stop,"headers":[]})
                return await forward({"type":"http.response.body","body":b""})
            await self.app(scope, receive, forward)
        finally:
            self.finish(event, decision, status, state, started)

class MonitorWSGI(_Observer):
    """Wrap a Django WSGI application without consuming the input stream."""
    def __call__(self, environ, start_response):
        started = monotonic()
        event, decision, stop, state = self.begin(environ["REQUEST_METHOD"], environ)
        status = 500
        def forward(line, headers, *args):
            nonlocal status
            status = int(line.split()[0])
            headers = [(k,v) for k,v in headers if k.lower() != "x-proximus-request-id"]
            headers.append(("X-Proximus-Request-ID", event.request_id))
            return start_response(line, headers, *args)
        try:
            if stop:
                forward("403 Forbidden" if stop == 403 else "503 Service Unavailable", [])
                return
            yield from self.app(environ, forward)
        finally:
            self.finish(event, decision, status, state, started)
