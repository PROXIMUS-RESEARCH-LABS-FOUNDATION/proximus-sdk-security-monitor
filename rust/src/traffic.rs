// SPDX-License-Identifier: Apache-2.0
use crate::{
    core::{encode, error, invalid},
    Cancellation, Result, SecurityMonitor,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectedInput {
    pub field: String,
    pub value: String,
    #[serde(default = "text_kind")]
    pub kind: String,
}
fn text_kind() -> String {
    "text".into()
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge: Option<Value>,
    #[serde(default)]
    pub provider_detections: Vec<Value>,
    pub event_id: String,
    pub request_id: String,
    pub occurred_at: String,
    pub method: String,
    pub host: String,
    pub route: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge_request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<u64>,
    #[serde(default)]
    pub inputs: Vec<InspectedInput>,
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspection: Option<String>,
    #[serde(default)]
    pub authorized_test: bool,
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
}
fn sensitive(field: &str) -> bool {
    let s = field.to_lowercase().replace(['_', '-', '.'], "");
    [
        "password",
        "passwd",
        "secret",
        "token",
        "cookie",
        "authorization",
        "privatekey",
        "seed",
        "mnemonic",
        "cardnumber",
        "cvv",
        "cvc",
        "apikey",
        "accesskey",
        "onetimepass",
        "securitycode",
        "cardpin",
        "cardpan",
        "pincode",
        "otpcode",
    ]
    .iter()
    .any(|key| s.contains(key))
        || field
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|part| {
                matches!(
                    part,
                    "pin" | "pan" | "otp" | "totp" | "mfa" | "iban" | "pwd"
                )
            })
        || s.contains("2fa")
}
impl TrafficEvent {
    /// Create an outcome once, then reuse it for exact delivery retries.
    pub fn outcome(
        &self,
        decision: &TrafficDecision,
        event_id: String,
        occurred_at: String,
        status: u16,
        enforcement: &str,
    ) -> Result<Self> {
        if self.request_id != decision.request_id
            || self.event_id != decision.event_id
            || self.event_id == event_id
            || !identifier(&event_id)
            || !(100..=599).contains(&status)
        {
            return Err(invalid("Invalid outcome or mismatched decision."));
        }
        Ok(Self {
            event_id,
            occurred_at,
            status: Some(status),
            enforcement: Some(enforcement.into()),
            decision_id: Some(decision.id.clone()),
            phase: Some("response".into()),
            inspection: Some("metadata_only".into()),
            inputs: vec![],
            signals: vec![],
            ..self.clone()
        })
    }
    pub fn body(&self) -> Result<Value> {
        if !identifier(&self.event_id)
            || !identifier(&self.request_id)
            || !self.route.starts_with('/')
            || self.route.len() > 512
            || self.route.contains(['?', '#', '\r', '\n'])
            || self.inputs.len() > 24
        {
            return Err(invalid(
                "Invalid traffic IDs, route template or input count.",
            ));
        }
        let mut stable = self.clone();
        stable
            .inputs
            .retain(|input| !sensitive(&input.field) && input.kind != "code");
        if stable.inputs.is_empty() && stable.inspection.as_deref() == Some("complete") {
            stable.inspection = Some("metadata_only".into());
        }
        let known = |v: &Value, keys: &[&str]| {
            v.as_object()
                .is_some_and(|m| m.keys().all(|k| keys.contains(&k.as_str())))
        };
        if stable.edge.as_ref().is_some_and(|e| {
            !known(
                e,
                &[
                    "country",
                    "asn",
                    "tls_version",
                    "rule_ids",
                    "action",
                    "bot_score",
                    "waf_score",
                ],
            )
        }) || stable
            .provider_detections
            .iter()
            .any(|d| !known(d, &["model_id", "rule_id", "severity"]))
        {
            return Err(invalid("Unexpected monitoring field."));
        }
        for input in &stable.inputs {
            if input.field.is_empty()
                || input.field.len() > 100
                || !input
                    .field
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.[]-".contains(&c))
                || input.value.chars().count() > 4096
            {
                return Err(invalid("Invalid inspected field or value length."));
            }
        }
        encode(&stable, 60000)?;
        serde_json::to_value(stable).map_err(|_| invalid("Invalid traffic event."))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingExplanation {
    pub title: String,
    pub summary: String,
    pub evidence: String,
    pub impact: String,
    pub severity_reason: String,
    pub remediation: Vec<String>,
    pub verification: Vec<String>,
    pub limitation: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficDetection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<FindingExplanation>,
    pub model_id: String,
    pub detector_id: String,
    pub detector_version: u32,
    pub severity: String,
    pub confidence: String,
    pub stage: String,
    pub evidence: Value,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficDecision {
    pub ok: bool,
    pub status: u16,
    pub id: String,
    pub event_id: String,
    pub request_id: String,
    pub environment: String,
    pub action: String,
    pub mode: String,
    pub detections: Vec<TrafficDetection>,
    pub catalog_version: String,
    pub detector_version: String,
    pub policy_revision: u32,
    pub coverage: Value,
    pub received_at: String,
    pub replayed: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficFailure {
    pub ok: bool,
    pub event_id: String,
    pub status: u16,
    pub error: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TrafficReceipt {
    Decision(TrafficDecision),
    Failure(TrafficFailure),
}
impl SecurityMonitor {
    fn validate_traffic(&self, value: Value, event: &TrafficEvent) -> Result<TrafficDecision> {
        let d: TrafficDecision = serde_json::from_value(value)
            .map_err(|_| error("INVALID_RESPONSE", "Invalid monitoring decision."))?;
        let env = if self.client.is_sandbox_key() {
            "sandbox"
        } else {
            "production"
        };
        let parts: Vec<_> = d.id.split('-').collect();
        if !d.ok
            || d.event_id != event.event_id
            || d.request_id != event.request_id
            || d.environment != env
            || !matches!(d.action.as_str(), "observe" | "challenge" | "block")
            || !matches!(d.mode.as_str(), "observe" | "enforce")
            || parts.len() != 5
            || parts
                .iter()
                .zip([8, 4, 4, 4, 12])
                .any(|(p, n)| p.len() != n || !p.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(error("INVALID_RESPONSE", "Invalid monitoring decision."));
        }
        Ok(d)
    }
    pub fn monitoring_configuration(&self, cancel: &Cancellation) -> Result<Value> {
        self.traffic_client.request(
            "GET",
            &format!("/v1/integrations/{}/monitoring", self.integration_id),
            None,
            None,
            cancel,
        )
    }
    pub fn evaluate_traffic(
        &self,
        event: &TrafficEvent,
        cancel: &Cancellation,
    ) -> Result<TrafficDecision> {
        let mut stable = event.clone();
        stable.phase = Some("request".into());
        stable.enforcement = Some("none".into());
        if stable.decision_id.is_some() {
            return Err(invalid(
                "A new evaluation cannot reference a previous decision.",
            ));
        }
        let body = stable.body()?;
        let result = self.traffic_client.request(
            "POST",
            &format!("/v1/integrations/{}/traffic/evaluate", self.integration_id),
            Some(&body),
            None,
            cancel,
        )?;
        self.validate_traffic(result, &stable)
    }
    pub fn report_traffic(
        &self,
        events: &[TrafficEvent],
        cancel: &Cancellation,
    ) -> Result<Vec<TrafficReceipt>> {
        let mut seen = HashSet::new();
        if events.is_empty()
            || events.len() > 25
            || events.iter().any(|e| !seen.insert(e.event_id.as_str()))
        {
            return Err(invalid("Send 1-25 events with unique event IDs."));
        }
        let bodies: Vec<_> = events
            .iter()
            .map(TrafficEvent::body)
            .collect::<Result<_>>()?;
        let result = self.traffic_client.request(
            "POST",
            &format!("/v1/integrations/{}/traffic", self.integration_id),
            Some(&json!({"events":bodies})),
            None,
            cancel,
        )?;
        let receipts = result["receipts"]
            .as_array()
            .filter(|r| r.len() == events.len())
            .ok_or_else(|| error("INVALID_RESPONSE", "Invalid monitoring receipts."))?;
        receipts
            .iter()
            .zip(events)
            .map(|(r, e)| {
                if r["ok"] == true {
                    Ok(TrafficReceipt::Decision(
                        self.validate_traffic(r.clone(), e)?,
                    ))
                } else {
                    let f: TrafficFailure = serde_json::from_value(r.clone()).map_err(|_| {
                        error("INVALID_RESPONSE", "Invalid monitoring failure receipt.")
                    })?;
                    if f.ok || f.event_id != e.event_id || !(400..=599).contains(&f.status) {
                        return Err(error(
                            "INVALID_RESPONSE",
                            "Invalid monitoring failure receipt.",
                        ));
                    }
                    Ok(TrafficReceipt::Failure(f))
                }
            })
            .collect()
    }
    /// Executes once only after an observe decision. Blocks/challenges and monitoring
    /// errors return before execution. Report the resulting response separately.
    pub fn guard_traffic<T>(
        &self,
        event: &TrafficEvent,
        cancel: &Cancellation,
        execute: impl FnOnce(&TrafficDecision) -> Result<T>,
    ) -> Result<(TrafficDecision, T)> {
        let decision = self.evaluate_traffic(event, cancel)?;
        if decision.action != "observe" {
            return Err(error(
                "TRAFFIC_BLOCKED",
                "Request requires security intervention.",
            ));
        }
        let result = execute(&decision)?;
        Ok((decision, result))
    }
}

#[cfg(test)]
mod explanation_tests {
    use super::*;
    #[test]
    fn explanation_survives_decoding_and_old_responses_remain_valid() {
        let mut raw = json!({"model_id":"sql","detector_id":"input.sql","detector_version":1,"severity":"high","confidence":"high","stage":"attempt","evidence":{}});
        assert!(serde_json::from_value::<TrafficDetection>(raw.clone())
            .unwrap()
            .explanation
            .is_none());
        raw["explanation"] = json!({"title":"SQL Injection","summary":"Attempt","evidence":"query","impact":"Data access","severity_reason":"Selected input","remediation":["Use bound parameters"],"verification":["Repeat controlled test"],"limitation":"Not proof of compromise"});
        let detection: TrafficDetection = serde_json::from_value(raw).unwrap();
        assert_eq!(
            detection.explanation.unwrap().remediation[0],
            "Use bound parameters"
        );
    }
}

#[test]
fn payment_input_names() {
    for field in [
        "api_key",
        "apiKey",
        "x-api-key",
        "card.pan",
        "OTP",
        "PIN",
        "pan",
    ] {
        assert!(sensitive(field));
    }
    assert!(!sensitive("shipping"));
}
