// SPDX-License-Identifier: Apache-2.0
use crate::core::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitorEvent {
    pub event_id: String,
    pub event_type: String,
    #[serde(default = "info")]
    pub severity: String,
    #[serde(default)]
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_hash: Option<String>,
}
fn info() -> String {
    "info".into()
}
impl MonitorEvent {
    pub fn body(&self) -> Result<Value> {
        identifier(&self.event_id)?;
        if !matches!(
            self.event_type.as_str(),
            "heartbeat" | "transaction" | "alert"
        ) || !matches!(self.severity.as_str(), "info" | "warning" | "critical")
            || self.event_type == "alert" && self.severity == "info"
            || self.event_type == "heartbeat"
                && (self.severity != "info" || self.transaction_hash.is_some())
        {
            return Err(invalid("Invalid monitoring event."));
        }
        if self.message.chars().count() > 500 {
            return Err(invalid("Message exceeds 500 characters."));
        }
        if let Some(hash) = &self.transaction_hash {
            text(hash, 256)?
        }
        encode(self, 4096)?;
        serde_json::to_value(self).map_err(|_| invalid("Invalid event."))
    }
}
#[derive(Clone)]
pub struct SecurityMonitor {
    pub client: Client,
    pub(crate) traffic_client: Client,
    pub(crate) integration_id: String,
}
impl SecurityMonitor {
    /// Hosted monitoring with dedicated traffic ingestion and the platform heartbeat endpoint.
    pub fn hosted(api_key: impl Into<String>, integration_id: &str) -> Result<Self> {
        let key = api_key.into();
        let mut monitor = Self::new(Client::new(key.clone())?, integration_id)?;
        monitor.traffic_client = Client::with_options(
            key,
            "https://api.v1.proximus.sh/monitor",
            Duration::from_secs(15),
        )?;
        Ok(monitor)
    }

    pub fn new(client: Client, integration_id: &str) -> Result<Self> {
        let parts: Vec<_> = integration_id.split('-').collect();
        if parts.len() != 5
            || parts
                .iter()
                .zip([8, 4, 4, 4, 12])
                .any(|(p, n)| p.len() != n || !p.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(invalid("Invalid integration UUID."));
        }
        Ok(Self {
            traffic_client: client.clone(),
            client,
            integration_id: integration_id.into(),
        })
    }
    pub fn record(&self, event: &MonitorEvent, cancel: &Cancellation) -> Result<Value> {
        let body = event.body()?;
        let result = self.client.request(
            "POST",
            &format!("/v1/integrations/{}/events", self.integration_id),
            Some(&body),
            None,
            cancel,
        )?;
        if result["ok"] != true {
            return Err(error("INVALID_RESPONSE", "Invalid event receipt."));
        }
        Ok(result)
    }
    pub fn heartbeat(&self, event_id: &str, cancel: &Cancellation) -> Result<Value> {
        self.record(
            &MonitorEvent {
                event_id: event_id.into(),
                event_type: "heartbeat".into(),
                severity: info(),
                message: concat!("sdk/v1/rust/", env!("CARGO_PKG_VERSION")).into(),
                transaction_hash: None,
            },
            cancel,
        )
    }
    pub fn start_heartbeat(
        &self,
        interval: Duration,
        on_error: impl Fn(Error) + Send + 'static,
    ) -> Result<Heartbeat> {
        if !(Duration::from_secs(10)..=Duration::from_secs(240)).contains(&interval) {
            return Err(invalid("Heartbeat interval must be 10-240 seconds."));
        }
        let monitor = self.clone();
        let cancel = Cancellation::new();
        let worker_cancel = cancel.clone();
        let (stop, receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            while !worker_cancel.is_cancelled() {
                if let Err(e) = monitor.heartbeat(&event_id(), &worker_cancel) {
                    if !worker_cancel.is_cancelled() {
                        on_error(e)
                    }
                }
                if receiver.recv_timeout(interval) != Err(mpsc::RecvTimeoutError::Timeout) {
                    break;
                }
            }
        });
        Ok(Heartbeat {
            cancel,
            stop,
            worker: Some(worker),
        })
    }
}
pub struct Heartbeat {
    cancel: Cancellation,
    stop: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Heartbeat {
    pub fn stop(&mut self) {
        self.cancel.cancel();
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.stop();
    }
}
fn event_id() -> String {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(
        "hb_{ns}_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}
#[derive(Clone, Debug)]
pub struct SandboxCase {
    pub name: String,
    pub action: Action,
    pub expected: Verdict,
}
#[derive(Clone, Debug, Serialize)]
pub struct SandboxResult {
    pub name: String,
    pub request_id: String,
    pub passed: bool,
    pub verdict: Option<Verdict>,
    pub error: Option<String>,
    pub latency_ms: u128,
}
#[derive(Clone, Copy)]
pub struct SandboxOptions {
    pub authorized: bool,
    pub concurrency: usize,
}
pub fn run_sandbox_checks(
    client: &Client,
    cases: &[SandboxCase],
    options: SandboxOptions,
    cancel: &Cancellation,
) -> Result<Vec<SandboxResult>> {
    if !options.authorized || !client.is_sandbox_key() {
        return Err(invalid(
            "Explicit authorization and a sandbox key are required.",
        ));
    }
    if !(1..=5).contains(&options.concurrency) || cases.is_empty() || cases.len() > 100 {
        return Err(invalid("Use 1-100 cases and concurrency 1-5."));
    }
    let mut ids = HashSet::new();
    for c in cases {
        text(&c.name, 128)?;
        c.action.validate()?;
        if !ids.insert(&c.action.request_id) {
            return Err(invalid("Use unique request IDs."));
        }
    }
    let results = Mutex::new(vec![None; cases.len()]);
    let next = AtomicUsize::new(0);
    let stopped = Cancellation::new();
    thread::scope(|scope| {
        for _ in 0..options.concurrency {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= cases.len() {
                    break;
                }
                let c = &cases[i];
                let mut result = SandboxResult {
                    name: c.name.clone(),
                    request_id: c.action.request_id.clone(),
                    passed: false,
                    verdict: None,
                    error: None,
                    latency_ms: 0,
                };
                if stopped.is_cancelled() || cancel.is_cancelled() {
                    result.error = Some("CANCELLED".into());
                } else {
                    let start = Instant::now();
                    match client.review(&c.action, cancel) {
                        Ok(r) => {
                            if r.environment != "sandbox" {
                                stopped.cancel();
                                result.error = Some("ENVIRONMENT_MISMATCH".into())
                            } else {
                                result.passed = r.verdict == c.expected;
                                result.verdict = Some(r.verdict)
                            }
                        }
                        Err(e) => {
                            if matches!(e.status, Some(401 | 403 | 429)) {
                                stopped.cancel()
                            }
                            result.error = Some(e.code.into());
                        }
                    }
                    result.latency_ms = start.elapsed().as_millis();
                }
                results.lock().expect("result lock")[i] = Some(result);
            });
        }
    });
    Ok(results
        .into_inner()
        .map_err(|_| error("ERROR", "Test worker failed."))?
        .into_iter()
        .flatten()
        .collect())
}
