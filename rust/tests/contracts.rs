use proximus_sdk_security_monitor::*;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
    time::Duration,
};
fn fixtures() -> Value {
    serde_json::from_str(include_str!("fixtures.json")).unwrap()
}
fn build(input: Value, signature: bool) -> Result<Action> {
    let _ = signature;
    let a: Action = serde_json::from_value(input).unwrap();
    a.validate()?;
    Ok(a)
}
fn first_action() -> Action {
    build(fixtures()["cases"][0]["input"].clone(), false).unwrap()
}
fn decision(a: &Action, verdict: Verdict) -> Review {
    serde_json::from_value(json!({"ok":true,"request_id":a.request_id,"analysis_status":"completed","verdict":verdict,"risk_score":0.1,"environment":"sandbox"})).unwrap()
}
#[test]
fn shared_fixtures() {
    let f = fixtures();
    for c in f["cases"].as_array().unwrap() {
        let a = build(c["input"].clone(), c["signature"] == true).unwrap();
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            c["expected"],
            "{}",
            c["name"]
        )
    }
    for c in f["invalid"].as_array().unwrap() {
        assert!(build(c["input"].clone(), false).is_err(), "{}", c["name"])
    }
}
#[test]
fn execution_gates() {
    let a = first_action();
    for v in [Verdict::Allow, Verdict::Challenge, Verdict::Block] {
        let mut called = false;
        let result = review_and_execute(
            &a,
            |a| Ok(authorization(a, v)),
            |_, _| {
                called = true;
                Ok("sent")
            },
            &Cancellation::new(),
        );
        assert_eq!(called, v == Verdict::Allow);
        assert_eq!(result.is_ok(), v == Verdict::Allow)
    }
    assert!(review_and_execute(
        &a,
        |a| {
            let mut r = decision(a, Verdict::Allow);
            r.request_id = "wrong".into();
            Ok(r)
        },
        |_, _| -> Result<()> { panic!("mismatched decision executed") },
        &Cancellation::new()
    )
    .is_err())
}
#[test]
fn cancelled_before_reviewer() {
    let cancel = Cancellation::new();
    cancel.cancel();
    let result: Result<(Review, ())> = review_and_execute(
        &first_action(),
        |_| panic!("called reviewer"),
        |_, _| panic!("executed"),
        &cancel,
    );
    assert_eq!(result.unwrap_err().code, "ABORTED")
}
#[test]
fn cancelled_after_reviewer() {
    let cancel = Cancellation::new();
    let result: Result<(Review, ())> = review_and_execute(
        &first_action(),
        |a| {
            cancel.cancel();
            Ok(decision(a, Verdict::Allow))
        },
        |_, _| panic!("executed"),
        &cancel,
    );
    assert_eq!(result.unwrap_err().code, "ABORTED")
}
#[test]
fn configuration_and_size() {
    for base in [
        "http://example.com",
        "https://user:secret@example.com",
        "https://example.com?x=y",
        "https://example.com#x",
    ] {
        assert!(Client::with_options("prox_test_fixture", base, Duration::from_secs(1)).is_err())
    }
    let mut a = first_action();
    a.payload.insert("large".into(), json!("x".repeat(65536)));
    assert!(a.validate().is_err())
}
// One-response loopback fixture server; it never contacts the hosted service.
fn server(
    status: u16,
    body: String,
    delay: Duration,
) -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = socket.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..n]);
            if let Some(end) = request.windows(4).position(|v| v == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&request[..end]).to_lowercase();
                let length = headers
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= end + 4 + length {
                    break;
                }
            }
        }
        let _ = tx.send(String::from_utf8(request).unwrap());
        thread::sleep(delay);
        let response=format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nLocation: /redirected\r\nRetry-After: 12\r\nConnection: close\r\n\r\n{body}",body.len());
        let _ = socket.write_all(response.as_bytes());
    });
    (format!("http://{address}"), rx, worker)
}
#[test]
fn transport_headers_and_decision() {
    let a = first_action();
    let (base, rx, worker) = server(
        200,
        serde_json::to_string(&decision(&a, Verdict::Allow)).unwrap(),
        Duration::ZERO,
    );
    let client = Client::with_options("prox_test_fixture", &base, Duration::from_secs(2)).unwrap();
    assert_eq!(
        client.review(&a, &Cancellation::new()).unwrap().verdict,
        Verdict::Allow
    );
    let request = rx.recv().unwrap();
    let headers = request.split("\r\n\r\n").next().unwrap().to_lowercase();
    assert!(headers.starts_with("post /v1/review/action"));
    assert!(headers.contains("authorization: bearer prox_test_fixture"));
    assert!(headers.contains(&format!("idempotency-key: {}", a.request_id)));
    assert!(!headers.contains("cookie:"));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body, serde_json::to_value(a).unwrap());
    worker.join().unwrap()
}
#[test]
fn invalid_responses() {
    let a = first_action();
    let mut missing = serde_json::to_value(decision(&a, Verdict::Allow)).unwrap();
    missing.as_object_mut().unwrap().remove("risk_score");
    let mut mismatch = decision(&a, Verdict::Allow);
    mismatch.request_id = "wrong".into();
    for body in [
        "not json".into(),
        "x".repeat(1048577),
        missing.to_string(),
        serde_json::to_string(&mismatch).unwrap(),
    ] {
        let (base, _, worker) = server(200, body, Duration::ZERO);
        let client =
            Client::with_options("prox_test_fixture", &base, Duration::from_secs(2)).unwrap();
        let result: Result<(Review, ())> = review_and_execute(
            &a,
            |a| client.review(a, &Cancellation::new()),
            |_, _| panic!("invalid response executed"),
            &Cancellation::new(),
        );
        assert!(result.is_err());
        worker.join().unwrap()
    }
}
#[test]
fn redirects_rate_limits_and_timeout() {
    for status in [302, 429] {
        let (base, _, worker) = server(status, "{}".into(), Duration::ZERO);
        let client =
            Client::with_options("prox_test_fixture", &base, Duration::from_secs(1)).unwrap();
        let e = client
            .review(&first_action(), &Cancellation::new())
            .unwrap_err();
        assert_eq!(e.status, Some(status));
        assert_eq!(e.retry_after.as_deref(), Some("12"));
        worker.join().unwrap()
    }
    let (base, _, worker) = server(200, "{}".into(), Duration::from_millis(80));
    let client =
        Client::with_options("prox_test_fixture", &base, Duration::from_millis(20)).unwrap();
    assert_eq!(
        client
            .review(&first_action(), &Cancellation::new())
            .unwrap_err()
            .code,
        "TIMEOUT"
    );
    worker.join().unwrap()
}
#[test]
fn stored_review() {
    let (base, rx, worker) = server(
        200,
        json!({"ok":true,"review":{"request_id":"stored_01"}}).to_string(),
        Duration::ZERO,
    );
    let client = Client::with_options("prox_test_fixture", &base, Duration::from_secs(1)).unwrap();
    assert_eq!(
        client
            .get_review("stored_01", &Cancellation::new())
            .unwrap()["request_id"],
        "stored_01"
    );
    assert!(rx.recv().unwrap().starts_with("GET /v1/reviews/stored_01"));
    worker.join().unwrap()
}

#[test]
fn events_and_sandbox_halt() {
    let (base, rx, worker) = server(200, json!({"ok":true}).to_string(), Duration::ZERO);
    let monitor = SecurityMonitor::new(
        Client::with_options("prox_test_fixture", &base, Duration::from_secs(1)).unwrap(),
        "11111111-1111-4111-8111-111111111111",
    )
    .unwrap();
    monitor.heartbeat("hb_01", &Cancellation::new()).unwrap();
    assert!(rx
        .recv()
        .unwrap()
        .starts_with("POST /v1/integrations/11111111-1111-4111-8111-111111111111/events"));
    worker.join().unwrap();
    let event = MonitorEvent {
        event_id: "alert".into(),
        event_type: "alert".into(),
        severity: "info".into(),
        message: String::new(),
        transaction_hash: None,
    };
    assert!(event.body().is_err());
    let a = first_action();
    let mut second = a.clone();
    second.request_id = "second".into();
    let mut review = decision(&a, Verdict::Allow);
    review.environment = "production".into();
    let (base, _, worker) = server(200, serde_json::to_string(&review).unwrap(), Duration::ZERO);
    let client = Client::with_options("prox_test_fixture", &base, Duration::from_secs(1)).unwrap();
    let cases = [
        SandboxCase {
            name: "one".into(),
            action: a,
            expected: Verdict::Allow,
        },
        SandboxCase {
            name: "two".into(),
            action: second,
            expected: Verdict::Allow,
        },
    ];
    let result = run_sandbox_checks(
        &client,
        &cases,
        SandboxOptions {
            authorized: true,
            concurrency: 1,
        },
        &Cancellation::new(),
    )
    .unwrap();
    assert_eq!(result[0].error.as_deref(), Some("ENVIRONMENT_MISMATCH"));
    assert_eq!(result[1].error.as_deref(), Some("CANCELLED"));
    worker.join().unwrap();
    assert!(run_sandbox_checks(
        &client,
        &cases,
        SandboxOptions {
            authorized: false,
            concurrency: 1
        },
        &Cancellation::new()
    )
    .is_err());
}

fn authorization(a: &Action, verdict: Verdict) -> Review {
    let mut bound = a.clone();
    bound.protection.get_or_insert(ProtectionRequirements {
        expected_environment: "sandbox".into(),
        max_age_seconds: 120,
        required_checks: vec!["action_rules".into(), "decoded_effects".into()],
    });
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 120000;
    let mut r = decision(a, verdict);
    r.details.insert("binding".into(),json!({"version":"proximus-decision-v1","action":bound,"environment":"sandbox","action_digest":"a".repeat(64),"executable":true,"required_checks":bound.protection.as_ref().unwrap().required_checks,"missing_checks":[],"expires_at_ms":expiry}));
    r.details.insert("execution_claim".into(),json!({"ok":true,"execution_id":a.request_id,"request_id":a.request_id,"environment":"sandbox","action_digest":"a".repeat(64),"execute":true,"replayed":false,"expires_at_ms":expiry,"expires_at":""}));
    r
}
#[test]
fn review_only_cannot_execute() {
    let a = first_action();
    let result: Result<(Review, ())> = review_and_execute(
        &a,
        |a| Ok(decision(a, Verdict::Allow)),
        |_, _| panic!("review-only response executed"),
        &Cancellation::new(),
    );
    assert!(result.is_err());
    for (field, value) in [
        ("execute", json!(false)),
        ("replayed", json!(true)),
        ("action_digest", json!("bad")),
        ("expires_at_ms", json!(0)),
        ("request_id", json!("wrong")),
    ] {
        let mut r = authorization(&a, Verdict::Allow);
        r.details.get_mut("execution_claim").unwrap()[field] = value;
        let result: Result<(Review, ())> = review_and_execute(
            &a,
            |_| Ok(r),
            |_, _| panic!("invalid claim executed"),
            &Cancellation::new(),
        );
        assert!(result.is_err());
    }
}

#[test]
fn traffic_guards_binding_and_redaction() {
    let event = TrafficEvent {
        event_id: "event_1".into(),
        request_id: "req_1".into(),
        occurred_at: "2026-12-04T10:00:00Z".into(),
        method: "POST".into(),
        host: "example.test".into(),
        route: "/login".into(),
        inputs: vec![
            InspectedInput {
                field: "password".into(),
                value: "secret".into(),
                kind: "text".into(),
            },
            InspectedInput {
                field: "q".into(),
                value: "hello".into(),
                kind: "text".into(),
            },
        ],
        ..Default::default()
    };
    assert_eq!(event.body().unwrap()["inputs"].as_array().unwrap().len(), 1);
    for (action, env, allowed) in [
        ("observe", "sandbox", true),
        ("block", "sandbox", false),
        ("challenge", "sandbox", false),
        ("observe", "production", false),
    ] {
        let body = json!({"ok":true,"status":200,"id":"10000000-0000-4000-8000-000000000001","event_id":"event_1","request_id":"req_1","environment":env,"action":action,"mode":"enforce","detections":[],"catalog_version":"test","detector_version":"test","policy_revision":0,"coverage":{},"received_at":"2026-12-04T10:00:00Z","replayed":false});
        let (base, rx, worker) = server(200, body.to_string(), Duration::ZERO);
        let m = SecurityMonitor::new(
            Client::with_options("prox_test_fixture", &base, Duration::from_secs(2)).unwrap(),
            "10000000-0000-4000-8000-000000000001",
        )
        .unwrap();
        let mut called = false;
        let result = m.guard_traffic(&event, &Cancellation::new(), |_| {
            called = true;
            Ok(())
        });
        assert_eq!(called, allowed);
        assert_eq!(result.is_ok(), allowed);
        let wire = rx.recv().unwrap();
        assert!(!wire.contains("secret"));
        assert!(wire.contains("/traffic/evaluate"));
        worker.join().unwrap();
    }
    let mut invalid = event;
    invalid.route = "/login?secret=value".into();
    assert!(invalid.body().is_err());
}
