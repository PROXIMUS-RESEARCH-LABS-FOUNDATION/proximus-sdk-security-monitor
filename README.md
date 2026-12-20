# Proximus Security monitoring SDK

Monitor application requests, detect suspicious inputs and repeated activity, and enforce your threat policies before a request handler runs. Create an API key in your PROXIMUS dashboard, install the SDK and connect to the hosted API.

## Install

Install the versioned archive after it is available on the website.

```sh
npm install https://www.proximus.sh/sdk/proximuslabs-sdk-security-monitor-0.3.0-alpha.4.tgz
```

Create an API key in your PROXIMUS dashboard and pass it to the client. The SDK connects to `https://api.proximus.sh` by default. Customers do not deploy the security engine.

## Request monitoring

Follow the [complete Security Monitor tutorial](https://www.proximus.sh/tutorials/security-monitor-integration) for dashboard setup, screenshots, request guards, trusted IPs, Cloudflare and Vercel logs, and production verification.

1. Create a key with `monitor:write` in **API keys**.
2. In **Integrations**, add your application, choose its environment and link that key.
3. Copy the application ID from **Connection guide**.
4. Install the SDK in the server or collector that handles requests.
5. Open **Security**, select the application's settings and configure monitoring actions.
6. Verify requests in **Requests** and detections in **Findings** before enabling enforcement.

```ts
import { createSecurityMonitor, withRequestMonitoring } from '@proximuslabs/sdk-security-monitor';
const monitor = createSecurityMonitor({
  apiKey: process.env.PROXIMUS_API_KEY!,
  integrationId: process.env.PROXIMUS_INTEGRATION_ID!,
});
export const GET = withRequestMonitoring(monitor,
  async () => Response.json({ ok: true }),
  { route: '/api/health', enforce: true, deadlineMs: 400,
    onError: error => console.error('Monitoring delivery failed', error.code) });
```

The application policy starts in Observe mode. Enforce returns a configured `block` or `challenge` decision. The wrapper stops before the handler when either is returned. A missing challenge handler blocks. Monitoring failures also stop execution unless you explicitly select `failureMode: 'open'`. Your existing authentication, authorization and parameterized database queries still apply.

Pass selected public fields through the `inputs` callback. Use `identify` for identities and client IPs obtained from a trusted server or verified proxy. Do not copy arbitrary forwarded headers. Full request bodies, passwords, cookies and authorization headers must not be sent. Input values are inspected transiently and excluded from stored events.

| Method | Purpose |
| --- | --- |
| `monitor.evaluate(event)` | Evaluate before execution, returns action, detections and decision ID |
| `monitor.report(events)` | Store 1-25 request or response events, returns a receipt for each |
| `monitor.configuration()` | Read the application's current policy and capabilities |
| `withRequestMonitoring(...)` | Instrument a Web Request or Next.js handler |
| `createTrafficQueue(...)` | Bounded in-memory report queue with retries and explicit drop callbacks |
| `createLogReceiver(...)` | Authenticated Cloudflare Logpush or Vercel drain receiver |

Use a new event ID for each observation and the same request ID for its evaluation and outcome. Exact retries retain the original event ID and body. Response reports reference the evaluation's `decision_id`. Inspect partial failure receipts. The TypeScript queue retries transient failures and rate limits, with bounded backoff, memory and shutdown time. Use your own durable queue when events must survive a process restart.

Reports are limited to 64 KiB per call. Only connected sources are visible. A catalog entry does not imply a detector evaluated it. Responses identify input coverage, bounded traffic-window coverage and behavior-model availability. The 400 ms setting is a client deadline, not a latency guarantee.

### Language equivalents

| TypeScript | Python | Go | Rust |
| --- | --- | --- | --- |
| `evaluate` | `evaluate_traffic` | `EvaluateTraffic` | `evaluate_traffic` |
| `report` | `report_traffic` | `ReportTraffic` | `report_traffic` |
| `configuration` | `monitoring_configuration` | `MonitoringConfiguration` | `monitoring_configuration` |
| `withRequestMonitoring` | `guard` | `MonitorHTTP` | `guard_traffic` |

Python and Rust guards return the decision with your result. Report the resulting response and application signals separately. Go HTTP middleware reports the outcome and sends delivery failures to `OnError`. TypeScript has the provider receivers and queue. Other languages can send normalized events with `report_traffic` or `ReportTraffic`.

## Heartbeats and alerts

```js
import { createSecurityMonitor } from "@proximuslabs/sdk-security-monitor";
const monitor = createSecurityMonitor({
  apiKey: process.env.PROXIMUS_API_KEY,
  baseUrl: process.env.PROXIMUS_BASE_URL,
  integrationId: process.env.PROXIMUS_INTEGRATION_ID,
});
const loop = monitor.startHeartbeat({
  onError: error => console.error(error.code ?? "monitor_unavailable"),
});
// During graceful shutdown: loop.stop();

await monitor.record({
  event_id: "alert_123",
  event_type: "alert",
  severity: "warning",
  message: "Unexpected approval request",
});
```

Link this API key to the integration through an authenticated admin flow. The hosted API verifies workspace, environment, scope and linked key. A heartbeat proves possession of that key, not independent domain ownership or chain state. The SDK never grants itself integration ownership. Connection status uses fresh API activity; installed SDK version is not yet automatically detected.

Heartbeat default: 60 seconds, one in flight. `stop()` aborts the current request and timer. Supply `onError`; do not silently ignore delivery failures. An exception in your error callback stops the loop. Individual events support retry by reusing the same event ID and body; fresh activity needs a new ID. The request-traffic queue is separate from this legacy heartbeat and alert interface.

## Payload and small load tests

```js
import { runSandboxChecks } from "@proximuslabs/sdk-security-monitor";
const results = await runSandboxChecks({
  apiKey: process.env.PROXIMUS_SANDBOX_KEY,
  baseUrl: process.env.PROXIMUS_BASE_URL,
}, [{
  name: "Known blocked fixture",
  action: {
    request_id: "test_run_123_case_1",
    network: "web", action_type: "web_session",
    origin: "https://your-owned-app.example",
    payload: { fixture_verdict: "block" },
  },
  expected: "block",
}], { authorized: true, concurrency: 1 });
```

`fixture_verdict` is only understood by the reference gateway's explicit test engine; hosted/real engines need fixtures meaningful to their actual policies. The runner requires a sandbox key and explicit authorization. Limits: 100 requests and concurrency 5 per call; it stops scheduling on auth/rate errors, cancellation or a production response. API limits and usage still apply. It does not target arbitrary URLs, discover vulnerabilities, send exploitation payloads, saturate networks or provide a complete penetration test. Broader testing requires an approved test environment and a dedicated test plan.

## Self-hosting

The repository's `self-hosted/` directory contains a standalone single-tenant gateway, SQLite/PostgreSQL adapters, a Dockerfile and setup instructions. Existing action-review and heartbeat APIs connect to it by changing `baseUrl`. The new request-traffic endpoints require the hosted PROXIMUS API. It does not contact Proximus and returns unavailable until you provide compute. See [self-hosting](self-hosted/README.md). The downloadable source archive includes the gateway; the npm SDK tarball does not.

## Protect an action

Use `protectAndExecute` in JavaScript or TypeScript, `protect_and_execute` in Python or Rust, or `ProtectAndExecute` in Go to review an action before calling your signer or payment provider. The SDK proceeds only when the action is allowed, its required checks completed and its execution authorization is current. Blocked, incomplete and expired reviews stop execution.

Use the returned execution ID for your provider's idempotency key. Retrieve the provider result before retrying an uncertain payment.

See the [integration guide](https://www.proximus.sh/documentation/security-protected-execution) for setup, examples and supported checks. Each review shows which checks completed and whether the action can proceed.

## Shared configuration and errors

- `apiKey`: scoped server-side API key. `review:write` for review submission, `security:execute` for execution authorization, `reviews:read` for retrieval and capabilities. monitoring additionally needs `monitor:write` and a linked integration.
- `baseUrl`: defaults to `https://api.proximus.sh`. Set your own HTTPS gateway URL for self-hosting. Loopback HTTP is allowed locally. A base path such as `https://app.example/security` is supported when your proxy mounts the contract there. The SDK does not follow redirects or send browser cookies.
- `fetch`: optional compatible implementation for your runtime. `timeoutMs`: default 15000, maximum 120000. Pass `{ signal }` to each request.
- Supply an immutable `requestId`. Reuse it with the identical body for retries. Action reviews never retry or charge automatically. The opt-in traffic queue retries monitoring deliveries. `requestId()` generates a secure UUID where `crypto.randomUUID` is available.
- `ProximusError` exposes `code`, `status` and `retryAfter`; it never includes your secret key or raw error response. 401/403 require configuration fixes, 402 is a hosted credit limit, 409 is a conflict/in-progress request, 429 is a rate limit and 503 is unavailable analysis. First retrieve uncertain reviews before deciding to submit another ID.
- `client.getReview(requestId)` returns the backend's stored review record. Hosted and reference-gateway storage shapes may differ; use the submitted review response for immediate execution gating.
- `reviewAndExecute` and wallet/payment guards require an exact, unexpired action binding and a fresh execution claim. On your backend, call `client.authorize(action)` to produce this response. Use a durable execution ID and wallet or payment-provider idempotency. A claimed attempt must be reconciled before retrying.
- No telemetry, private-key custody, background scanning or direct database access is performed by these SDKs.

Use `client.capabilities()` to read the current supported networks, checks and behavior-model availability. Solana protection includes `external_state` by default, so unavailable chain simulation pauses execution.

## Platforms

The transport and action builders are TypeScript with ESM/CommonJS outputs. Payment fee calculations use `decimal.js` for decimal arithmetic. Node 22+ is the tested server target. Browser, React Native and Electron frontends use the action builders/guards with a reviewer calling their own authenticated backend; `createClient` rejects known browser/React Native environments to reduce accidental secret exposure. This runtime check is a guardrail, not a substitute for secure application architecture.

`examples/browser-reviewer.ts`, `examples/BackendReviewer.swift` and `examples/BackendReviewer.kt` demonstrate that backend boundary. Swift and Kotlin examples are not published native SDKs. React Native may need fetch, AbortController, TextEncoder and secure UUID polyfills; compatibility depends on runtime version. Do not put long-lived API keys in mobile or desktop binaries.

Your backend must authenticate the app user, verify their ownership/permissions, derive the exact action, validate origin/CSRF where applicable, enforce quotas and apply decisions. A client can bypass its own UI guard.

## Language packages

All six SDK products are available in TypeScript, Go, Python and Rust with licensing scope described in `LICENSING.md`. The TypeScript package stays at the repository root. Each language has typed feature inputs, guarded execution, exact amounts, hosted/self-hosted URLs, examples and loopback HTTP tests.

| Language | Package and setup |
| --- | --- |
| TypeScript | This directory - ESM, CommonJS and declarations |
| Go | [go/README.md](go/README.md) - standard library, context cancellation |
| Python | [python/README.md](python/README.md) - Python 3.10+, standard library, typed inputs |
| Rust | [rust/README.md](rust/README.md) - blocking reqwest, serde types |

Public release packages are available through the installation guide. Python uses the equivalent version 0.3.0a4. The guide selects a verified registry release or a direct PROXIMUS package URL for each language.

## Platform APIs

Use the [platform SDK](https://www.proximus.sh/documentation/platform-sdk) for chat, agents, testing and workspace APIs. This specialized package retains its review contract and execution guards. See the [API reference](https://www.proximus.sh/documentation/api-reference) for current public operations and required scopes.

## Contributing

Bug reports, examples and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) to get started and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

Copyright 2026 PROXIMUS Research Labs Foundation. See [LICENSE](LICENSE), [LICENSING.md](LICENSING.md) and [LEGACY-LICENSE](LEGACY-LICENSE) for current and legacy terms. Ordinary commercial SDK integration remains free for parties outside the Anthropic exclusion. Commercial AI training and dataset resale require separate permission for Covered Material. Hosted services have separate access and pricing terms.

## Payment fee estimates

Use `estimatePaymentFees` to calculate the PROXIMUS curve, partner fees and a network-cost reserve in exact atomic units. `prepareAndExecutePayment` calls your existing provider to prepare the complete unsigned payment, reviews that final action and invokes execution once after authorization. Include every fee recipient and amount before review.

The same workflow is available as `estimate_payment_fees` and `prepare_and_execute_payment` in Python and Rust, and `EstimatePaymentFees` and `PrepareAndExecutePayment` in Go. Amounts use integer strings. The estimate does not sign a transaction or collect a payment.

See [payment integration](https://www.proximus.sh/documentation/sdk-payment-integration) for arguments, return values, examples and supported execution responsibilities.

## Hosted traffic monitoring

Version `0.3.0-alpha.4` routes traffic checks, configuration and reports to `https://api.v1.proximus.sh/monitor`. Explicit custom endpoints remain supported. Rust applications should construct `SecurityMonitor::hosted(api_key, integration_id)` for the hosted service. Platform heartbeat and review operations retain their existing API endpoint.

Install the SDK, add an application in Integrations and select **Start monitoring - 10 credits/day** in **Billing > Active services** or **Security > Security Monitor**. Monitoring deducts 10 whole credits per 24 hours while enabled, or 300 credits over 30 days. One million requests per 30 days are shared across workspace applications and environments. A request and response with the same integration and request ID count once. Stop anytime to prevent future daily charges. Insufficient credits pause monitoring and adding credits resumes an enabled service without back-charging paused days. Low-credit alerts and billing emails link to Billing, including after sign-in. There is no trial or separate monthly pass. Raw event retention is at most 7 days. Follow the [current integration tutorial](https://www.proximus.sh/tutorials/security-monitor-integration) for setup, request limits and failure handling.

Detection explanations include observed evidence, impact, severity rationale, remediation and verification steps. An attempted attack does not prove a successful exploit. Configure your failure behavior, collect response outcomes and monitor delivery errors. Inline timeouts are client deadlines, not a network SLA.

Follow the [complete integration tutorial](https://www.proximus.sh/tutorials/security-monitor-integration).

## Verify a route and report outcomes

Use a linked Sandbox key with `await monitor.verify()` on a client created by `createTrafficMonitor`. This exercises a local synthetic handler and sends two monitoring events. The result contains the request ID, decision ID, outcome ID, action and policy revision. A heartbeat alone only establishes connectivity. Check real routes separately in Security > Verify.

The Web adapter returns the application response without awaiting the report. For short-lived functions supply a framework scheduler. Set `awaitDelivery: true` for a command-line job that must wait. The Go adapter supports `AwaitDelivery`. Always handle delivery errors, and keep application exceptions separate from monitoring failures.

Use `expressMonitoring(monitor, {host, route, onError})` as per-route middleware, or wrap a Python application with `MonitorASGI(app, monitor=client, host=host, route=route, on_error=callback)` or `MonitorWSGI`. Use a static route template. These adapters collect metadata by default. Return only selected public inputs from the context callback. Challenges without a verification handler stop the request.

For a dedicated Node worker, `createDurableTrafficQueue(monitor, options)` accepts the usual queue options plus `directory`, `environment`, `integrationId` and a stable 32-byte `key`. Give each worker its own private persistent directory. The queue encrypts pending records with AES-256-GCM. Enqueue writes synchronously to disk, so provision fast local storage. Keep the key separate from the directory. A failed restore stops startup. Inspect `stats()`, handle `onDrop`, and await `close()` on shutdown. Exhausted network retries stay on disk until restart. The collector accepts events up to 24 hours old.

A client created with `createSecurityMonitor` supports `paymentStatus(requestId, "confirmed", eventId)`. Use opaque identifiers and keep event IDs stable on retries. Confirmations and reversals represent application reports. See the [read API and MCP reference](https://www.proximus.sh/documentation/sdk-monitoring) for timeline queries.

### Monitor version

The built-in heartbeat carries the language and monitor version in its message so the dashboard can identify the installed package independently of the shared HTTP transport. Keep the same client version when retrying an existing heartbeat ID.

### Delivery counters

Pass `delivery: () => queue.stats()` to `monitor.startHeartbeat` or call `await monitor.reportDelivery(queue.stats())` once. Health displays the latest reporting worker's queue depth, drops, retries, oldest age in milliseconds and delivery count. Counters restart with the worker. Use separate local metrics for fleet totals.

## Licensing scope

See [LICENSING.md](LICENSING.md) for the effective boundary, the Anthropic group exclusion and restrictions on commercial AI-data use. Existing grants and third-party rights remain effective. Covered Material is source-available.
