# SPDX-License-Identifier: Apache-2.0
from dataclasses import dataclass
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from .core import (
    Action,
    Client,
    ProximusError,
    Verdict,
    cancelled,
    encode,
    identifier,
    invalid,
    one_of,
    request_id,
    text,
)


MONITOR_VERSION = "0.3.0a4"


@dataclass
class MonitorEvent:
    event_id: str
    event_type: str
    severity: str = "info"
    message: str = ""
    transaction_hash: str | None = None

    def to_dict(self):
        identifier(self.event_id)
        one_of(self.event_type, ("heartbeat", "transaction", "alert"), "event type")
        one_of(self.severity, ("info", "warning", "critical"), "severity")
        if self.event_type == "alert" and self.severity == "info":
            invalid("Alerts require warning or critical severity.")
        if self.event_type == "heartbeat" and (
            self.severity != "info" or self.transaction_hash is not None
        ):
            invalid("Invalid heartbeat fields.")
        if not isinstance(self.message, str) or len(self.message) > 500:
            invalid("Message exceeds 500 characters.")
        body = {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "severity": self.severity,
            "message": self.message,
        }
        if self.transaction_hash is not None:
            body["transaction_hash"] = text(self.transaction_hash, "transaction hash")
        encode(body, 4096)
        return body


class Heartbeat:
    def __init__(self, monitor, interval, on_error):
        self._stop = threading.Event()

        def run():
            while not self._stop.is_set():
                try:
                    monitor.heartbeat(cancel=self._stop)
                except Exception as error:
                    if not self._stop.is_set():
                        try:
                            on_error(error)
                        except Exception:
                            self._stop.set()
                if self._stop.wait(interval):
                    break

        self._thread = threading.Thread(
            target=run, name="proximus-heartbeat", daemon=True
        )
        self._thread.start()

    def stop(self, *, wait: bool = True):
        self._stop.set()
        if wait and threading.current_thread() is not self._thread:
            self._thread.join()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stop()


from .traffic import TrafficMethods


class SecurityMonitor(TrafficMethods, Client):
    def __init__(self, api_key: str, integration_id: str, **options):
        if not re.fullmatch(
            r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", integration_id
        ):
            invalid("Invalid integration UUID.")
        super().__init__(api_key, **options)
        self.integration_id = integration_id

    def record(self, event: MonitorEvent, *, cancel=None):
        result = self.request(
            f"/v1/integrations/{self.integration_id}/events",
            method="POST",
            body=event.to_dict(),
            cancel=cancel,
        )
        if not isinstance(result, dict) or result.get("ok") is not True:
            raise ProximusError("Invalid event receipt.", "INVALID_RESPONSE")
        return result

    def heartbeat(self, event_id: str | None = None, *, cancel=None):
        return self.record(
            MonitorEvent(event_id or request_id(), "heartbeat", message=f"sdk/v1/python/{MONITOR_VERSION}"), cancel=cancel
        )

    def start_heartbeat(self, *, on_error, interval: float = 60.0) -> Heartbeat:
        if (
            type(interval) not in (int, float)
            or not 10 <= interval <= 240
            or not callable(on_error)
        ):
            invalid("Provide on_error and an interval of 10-240 seconds.")
        return Heartbeat(self, interval, on_error)


@dataclass
class SandboxCase:
    name: str
    action: Action
    expected: Verdict


@dataclass
class SandboxResult:
    name: str
    request_id: str
    passed: bool = False
    verdict: Verdict | None = None
    error: str | None = None
    latency_ms: float = 0


def run_sandbox_checks(
    client: Client,
    cases: list[SandboxCase],
    *,
    authorized: bool,
    concurrency: int = 1,
    cancel=None,
) -> list[SandboxResult]:
    if authorized is not True or not client._api_key.startswith("prox_test_"):
        invalid("Explicit authorization and a sandbox key are required.")
    if (
        type(concurrency) is not int
        or not 1 <= concurrency <= 5
        or not 1 <= len(cases) <= 100
    ):
        invalid("Use 1-100 cases and concurrency 1-5.")
    stable = [
        SandboxCase(
            text(c.name, "case name", 128),
            c.action.validated(),
            one_of(c.expected, ("allow", "challenge", "block"), "expected verdict"),
        )
        for c in cases
    ]
    if len(set(c.action.request_id for c in stable)) != len(stable):
        invalid("Use unique request IDs.")
    stopped = threading.Event()

    def run(case):
        result = SandboxResult(case.name, case.action.request_id)
        if stopped.is_set() or cancel is not None and cancel.is_set():
            result.error = "CANCELLED"
            return result
        start = time.monotonic()
        try:
            review = client.review(case.action, cancel=cancel)
            if review.environment != "sandbox":
                stopped.set()
                raise ProximusError(
                    "Production response; tests stopped.", "ENVIRONMENT_MISMATCH"
                )
            result.verdict, result.passed = (
                review.verdict,
                review.verdict == case.expected,
            )
        except ProximusError as error:
            result.error = error.code
            if error.status in (401, 403, 429):
                stopped.set()
        except Exception:
            result.error = "ERROR"
            stopped.set()
        result.latency_ms = (time.monotonic() - start) * 1000
        return result

    with ThreadPoolExecutor(
        max_workers=concurrency, thread_name_prefix="proximus-sandbox"
    ) as pool:
        return list(pool.map(run, stable))
