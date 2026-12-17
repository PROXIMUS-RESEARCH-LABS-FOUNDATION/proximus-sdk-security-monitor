import copy
# SPDX-License-Identifier: Apache-2.0
"""Request monitoring, selected-input inspection and enforcement helpers."""
from dataclasses import dataclass, field, asdict, replace
from datetime import datetime, timezone
import re
from .core import ProximusError, invalid, encode, request_id

_SECRET = re.compile(r'password|passwd|secret|token|cookie|authorization|private.?key|seed|mnemonic|card.?number|cvv|cvc|api.?key|access.?key|one.?time.?pass|security.?code|(^|[^a-z])(pin|pan|otp|totp|mfa|2fa|iban|pwd)([^a-z]|$)|card.?pan|card.?pin|pin.?code|otp.?code', re.I)

@dataclass
class InspectedInput:
    field: str
    value: str
    kind: str = 'text'

@dataclass
class TrafficEvent:
    event_id: str
    request_id: str
    occurred_at: str
    method: str
    host: str
    route: str
    phase: str = 'response'
    source: str = 'sdk'
    scheme: str = 'https'
    client_ip: str | None = None
    ip_source: str = 'unavailable'
    actor_ref: str | None = None
    session_ref: str | None = None
    key_ref: str | None = None
    edge_request_id: str | None = None
    trace_id: str | None = None
    deployment: str | None = None
    status: int | None = None
    duration_ms: float | None = None
    request_bytes: int | None = None
    response_bytes: int | None = None
    inputs: list[InspectedInput] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    edge: dict | None = None
    provider_detections: list[dict] = field(default_factory=list)
    authentication_subject: str | None = None
    enforcement: str = 'none'
    decision_id: str | None = None
    inspection: str = 'metadata_only'
    authorized_test: bool = False

    @classmethod
    def request(cls, method: str, host: str, route: str, **fields):
        return cls(request_id(), request_id(), datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'), method, host, route, phase='request', **fields)

    def to_dict(self):
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', self.event_id) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', self.request_id):
            invalid('Use stable event and request IDs.')
        if not re.fullmatch(r'/[^?#\r\n]*', self.route) or len(self.route) > 512:
            invalid('Use a route template without query parameters.')
        if len(self.inputs) > 24:
            invalid('Inspect at most 24 selected fields.')
        body = {key: value for key, value in asdict(self).items() if value is not None}
        body['inputs'] = []
        for item in self.inputs:
            if _SECRET.search(item.field) or item.kind == 'code':
                continue
            if not re.fullmatch(r'[A-Za-z0-9_.\[\]-]{1,100}', item.field) or not isinstance(item.value, str) or len(item.value) > 4096:
                invalid('Each inspected value must be a named string of at most 4096 characters.')
            body['inputs'].append(asdict(item))
        if not body["inputs"] and body["inspection"] == "complete":
            body["inspection"] = "metadata_only"
        if self.edge is not None and set(self.edge) - {"country", "asn", "tls_version", "rule_ids", "action", "bot_score", "waf_score"}:
            invalid("Unexpected edge field.")
        if any(set(d) - {"model_id", "rule_id", "severity"} for d in self.provider_detections):
            invalid("Unexpected detection field.")
        encode(body, 60000)
        return body


def _decision(monitor, result, event):
    environment = 'sandbox' if monitor._api_key.startswith('prox_test_') else 'production'
    if not isinstance(result, dict) or result.get('ok') is not True or result.get('event_id') != event['event_id'] or result.get('request_id') != event['request_id'] or result.get('environment') != environment or result.get('action') not in ('observe', 'challenge', 'block') or result.get('mode') not in ('observe', 'enforce') or not isinstance(result.get('detections'), list) or not isinstance(result.get('id'), str) or not re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}', result['id']):
        raise ProximusError('Invalid monitoring decision.', 'INVALID_RESPONSE')
    return result

class TrafficMethods:
    def _traffic_request(self, path, **kwargs):
        # Preserve custom endpoints and transports without mutating a shared client.
        client = copy.copy(self)
        if client.base_url == 'https://api.proximus.sh':
            client.base_url = 'https://api.v1.proximus.sh/monitor'
        return client.request(path, **kwargs)

    def monitoring_configuration(self, *, cancel=None):
        return self._traffic_request(f'/v1/integrations/{self.integration_id}/monitoring', cancel=cancel)

    def evaluate_traffic(self, event: TrafficEvent, *, cancel=None):
        stable = replace(event, phase='request', enforcement='none').to_dict()
        if stable.get('decision_id'):
            invalid('A new evaluation cannot reference a previous decision.')
        result = self._traffic_request(f'/v1/integrations/{self.integration_id}/traffic/evaluate', method='POST', body=stable, cancel=cancel)
        return _decision(self, result, stable)

    def report_traffic(self, events: list[TrafficEvent], *, cancel=None):
        if not 1 <= len(events) <= 25 or len(set(e.event_id for e in events)) != len(events):
            invalid('Send 1-25 events with unique event IDs.')
        stable = [e.to_dict() for e in events]
        result = self._traffic_request(f'/v1/integrations/{self.integration_id}/traffic', method='POST', body={'events': stable}, cancel=cancel)
        receipts = result.get('receipts') if isinstance(result, dict) else None
        if not isinstance(receipts, list) or len(receipts) != len(events):
            raise ProximusError('Invalid monitoring receipts.', 'INVALID_RESPONSE')
        for receipt, event in zip(receipts, stable):
            if not isinstance(receipt, dict):
                raise ProximusError('Invalid monitoring receipt.', 'INVALID_RESPONSE')
            if receipt.get('ok') is True:
                _decision(self, receipt, event)
            elif receipt.get('ok') is not False or receipt.get('event_id') != event['event_id'] or type(receipt.get('status')) is not int or not 400 <= receipt['status'] <= 599:
                raise ProximusError('Invalid monitoring failure receipt.', 'INVALID_RESPONSE')
        return receipts

    def outcome(self, event: TrafficEvent, *, decision=None, status=None, signals=(), enforcement="observed"):
        if decision is not None and decision.get("request_id") != event.request_id:
            invalid("Decision does not match this request.")
        return replace(event, phase="response", event_id=request_id(),
                       occurred_at=datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),
                       decision_id=decision["id"] if decision else None, status=status,
                       inputs=[] if decision else event.inputs, signals=list(signals),
                       inspection="metadata_only" if decision else event.inspection, enforcement=enforcement)

    def guard(self, event: TrafficEvent, execute, *, challenge=None, cancel=None):
        """Evaluate before executing once. Report response status/signals after execution.

        Configure timeout=0.4 for a short request deadline. Monitoring failures and
        block decisions raise without executing. A challenge callback must verify
        the user before it authorizes a separate action.
        """
        decision = self.evaluate_traffic(event, cancel=cancel)
        if decision['action'] == 'block':
            raise TrafficBlocked(decision)
        if decision['action'] == 'challenge':
            if challenge is None:
                raise TrafficBlocked(decision)
            return decision, challenge(decision)
        return decision, execute()

class TrafficBlocked(ProximusError):
    def __init__(self, decision):
        super().__init__('Request requires security intervention.', 'TRAFFIC_BLOCKED', 403)
        self.decision = decision
