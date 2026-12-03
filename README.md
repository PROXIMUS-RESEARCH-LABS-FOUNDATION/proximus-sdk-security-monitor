# Proximus Security monitoring SDK

Send application heartbeats and security events, and test how your integration handles review decisions. Create an API key in your PROXIMUS dashboard, install the SDK and connect to the hosted API.

## Install

Install the SDK in your application:

```sh
npm install @proximuslabs/sdk-security-monitor@0.2.0-alpha.5
```

A direct public download is also available:

```sh
npm install https://www.proximus.sh/sdk/proximuslabs-sdk-security-monitor-0.2.0-alpha.5.tgz
```

Create an API key in your PROXIMUS dashboard and pass it to the client. The SDK connects to `https://api.proximus.sh` by default. Customers do not deploy the security engine.

## Monitoring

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

Heartbeat default: 60 seconds, one in flight. `stop()` aborts the current request and timer. Supply `onError`; do not silently ignore delivery failures. An exception in your error callback stops the loop. Individual events support retry by reusing the same event ID and body; fresh activity needs a new ID. No automatic retry queue is included yet.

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

The repository's `self-hosted/` directory contains a standalone single-tenant gateway, SQLite/PostgreSQL adapters, a Dockerfile and setup instructions. All six SDKs connect to it by changing `baseUrl`. It does not contact Proximus and returns unavailable until you provide compute. See [self-hosting](self-hosted/README.md). The downloadable source archive includes the gateway; the npm SDK tarball does not.

## Protect an action

Use `protectAndExecute` in JavaScript or TypeScript, `protect_and_execute` in Python or Rust, or `ProtectAndExecute` in Go to review an action before calling your signer or payment provider. The SDK proceeds only when the action is allowed, its required checks completed and its execution authorization is current. Blocked, incomplete and expired reviews stop execution.

Use the returned execution ID for your provider's idempotency key. Retrieve the provider result before retrying an uncertain payment.

See the [integration guide](https://www.proximus.sh/documentation/security-protected-execution) for setup, examples and supported checks. Each review shows which checks completed and whether the action can proceed.

## Shared configuration and errors

- `apiKey`: scoped server-side API key. `review:write` for review submission, `security:execute` for execution authorization, `reviews:read` for retrieval and capabilities. monitoring additionally needs `monitor:write` and a linked integration.
- `baseUrl`: defaults to `https://api.proximus.sh`. Set your own HTTPS gateway URL for self-hosting. Loopback HTTP is allowed locally. A base path such as `https://app.example/security` is supported when your proxy mounts the contract there. The SDK does not follow redirects or send browser cookies.
- `fetch`: optional compatible implementation for your runtime. `timeoutMs`: default 15000, maximum 120000. Pass `{ signal }` to each request.
- Supply an immutable `requestId`. Reuse it with the identical body for retries. The SDK never retries or charges automatically. `requestId()` generates a secure UUID where `crypto.randomUUID` is available.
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

All six SDK products are available in TypeScript, Go, Python and Rust under Apache 2.0. The TypeScript package stays at the repository root. Each language has typed feature inputs, guarded execution, exact amounts, hosted/self-hosted URLs, examples and loopback HTTP tests.

| Language | Package and setup |
| --- | --- |
| TypeScript | This directory - ESM, CommonJS and declarations |
| Go | [go/README.md](go/README.md) - standard library, context cancellation |
| Python | [python/README.md](python/README.md) - Python 3.10+, standard library, typed inputs |
| Rust | [rust/README.md](rust/README.md) - blocking reqwest, serde types |

Public release packages are available through the installation guide. Python uses the equivalent version 0.2.0a5. The guide selects a verified registry release or a direct PROXIMUS package URL for each language.

## Platform APIs

Use the [platform SDK](https://www.proximus.sh/documentation/platform-sdk) for chat, agents, testing and workspace APIs. This specialized package retains its review contract and execution guards. See the [API reference](https://www.proximus.sh/documentation/api-reference) for current public operations and required scopes.

## Contributing

Bug reports, examples and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) to get started and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

Copyright 2026 PROXIMUS Research Labs Foundation. The SDK is licensed under Apache 2.0, which permits integration, modification and commercial use subject to its terms. The license grants permission to use the code, it does not transfer copyright or grant rights to PROXIMUS trademarks. Hosted services have separate access and pricing terms. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Payment fee estimates

Use `estimatePaymentFees` to calculate the PROXIMUS curve, partner fees and a network-cost reserve in exact atomic units. `prepareAndExecutePayment` calls your existing provider to prepare the complete unsigned payment, reviews that final action and invokes execution once after authorization. Include every fee recipient and amount before review.

The same workflow is available as `estimate_payment_fees` and `prepare_and_execute_payment` in Python and Rust, and `EstimatePaymentFees` and `PrepareAndExecutePayment` in Go. Amounts use integer strings. The estimate does not sign a transaction or collect a payment.

See [payment integration](https://www.proximus.sh/documentation/sdk-payment-integration) for arguments, return values, examples and supported execution responsibilities.
