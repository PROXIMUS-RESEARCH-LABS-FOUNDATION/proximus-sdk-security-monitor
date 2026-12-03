# Proximus Security monitoring SDK

`@proximuslabs/sdk-security-monitor` - `0.2.0-alpha.2`

API-first integration foundation from PROXIMUS Research Labs Foundation. Use the hosted API or a gateway on your own infrastructure. This is an unaudited alpha, not a complete wallet, payment processor or security engine.


## Protected execution in alpha.2

All four language packages include protected execution and native security fee APIs. Use `protectAndExecute` in TypeScript/JavaScript, `protect_and_execute` in Python/Rust or `ProtectAndExecute` in Go. These methods require an exact action binding, matching environment, completed required checks, a live decision and an atomic server execution claim. A replay never invokes the callback. Use the claim execution ID as your payment-provider idempotency key and reconcile uncertain outcomes before retrying.

The default required checks are `action_rules` and `decoded_effects`. Request `isolation_forest`, `hidden_markov` or `threat_intelligence` when your workflow requires them. Missing artifacts or evidence stop protected execution. `withContext` / `with_context` / `WithContext` attaches backend-derived observations without replacing existing chain fields.

The client exposes fee availability, quote and settlement methods. A quote never transfers funds. The application obtains payer consent and uses its existing signer. Missing fee destinations or tariffs return unavailable. Fees currently support configured native EVM, SOL, BTC and NEAR transfers. PSP application fees, token fees, automatic splitting and refunds require separate adapters.

Existing review-only and callback helpers remain compatibility APIs. Use the protected client workflow for server authorization. A legacy self-hosted reference gateway without the new endpoints fails closed and cannot authorize these calls.

See the [complete integration contract](https://www.proximus.sh/documentation/security-protected-execution) for all languages, HTTP/MCP methods, data handling and supported decoding. The 146-entry catalog is coverage metadata, not a claim that every threat detector ran. Runtime model coverage depends on a promoted artifact and matching input features.

## Current SDK and hosted platform scope

Reviewed 2026-12-03 against the alpha source and hosted documentation. Authenticated integration heartbeats, events and bounded Sandbox review fixtures. The fixture runner is limited to 100 review requests and concurrency 5. It does not scan arbitrary websites or execute protocol exploits.

Agent wallet custody, the eligible $50/action automatic spending allowance, manual EVM bridging, workspace RPC overrides, protocol inventory and isolated contract tests are hosted dashboard workflows. They are not additional methods in this package. A dashboard session route is not an API-key SDK endpoint. API clients continue to use the documented review and monitoring contract at `https://api.proximus.sh`.

Use [SDK capabilities](https://www.proximus.sh/documentation/sdk-capabilities) for the language and feature matrix, [this SDK's guide](https://www.proximus.sh/documentation/sdk-monitoring) for request examples and [SDK installation](https://www.proximus.sh/documentation/sdk-installation) for public installation commands. Compare downloaded archives with the release [SHA256SUMS](https://www.proximus.sh/sdk/SHA256SUMS) before installation.

For hosted workflows, see [testing tutorials](https://www.proximus.sh/documentation/testing-tutorial), [protocol testing](https://www.proximus.sh/documentation/protocol-testing), [interactive maps](https://www.proximus.sh/documentation/test-maps), [Agent wallets](https://www.proximus.sh/documentation/agent-wallets) and [RPC settings](https://www.proximus.sh/documentation/environment-variables).

## Install

Install the SDK in your application:

```sh
npm install @proximuslabs/sdk-security-monitor@0.2.0-alpha.2
```

A direct public download is also available:

```sh
npm install https://www.proximus.sh/sdk/proximuslabs-sdk-security-monitor-0.2.0-alpha.2.tgz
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

## Shared configuration and errors

- `apiKey`: scoped server-side API key. `review:write` for review submission, `reviews:read` for retrieval; monitoring additionally needs `monitor:write` and a linked integration.
- `baseUrl`: defaults to `https://api.proximus.sh`. Set your own HTTPS gateway URL for self-hosting. Loopback HTTP is allowed locally. A base path such as `https://app.example/security` is supported when your proxy mounts the contract there. The SDK does not follow redirects or send browser cookies.
- `fetch`: optional compatible implementation for your runtime. `timeoutMs`: default 15000, maximum 120000. Pass `{ signal }` to each request.
- Supply an immutable `requestId`. Reuse it with the identical body for retries. The SDK never retries or charges automatically. `requestId()` generates a secure UUID where `crypto.randomUUID` is available.
- `ProximusError` exposes `code`, `status` and `retryAfter`; it never includes your secret key or raw error response. 401/403 require configuration fixes, 402 is a hosted credit limit, 409 is a conflict/in-progress request, 429 is a rate limit and 503 is unavailable analysis. First retrieve uncertain reviews before deciding to submit another ID.
- `client.getReview(requestId)` returns the backend's stored review record. Hosted and reference-gateway storage shapes may differ; use the submitted review response for immediate execution gating.
- `reviewAndExecute` and wallet/payment guards call execution only on a valid matching allow response. Execution callbacks can still be called again if your app reruns the helper; protect all money movement with wallet/PSP idempotency.
- No telemetry, private-key custody, background scanning or direct database access is performed by these SDKs.

## Platforms

The transport and action builders are TypeScript with ESM/CommonJS outputs and no runtime dependencies. Node 22+ is the tested server target. Browser, React Native and Electron frontends use the action builders/guards with a reviewer calling their own authenticated backend; `createClient` rejects known browser/React Native environments to reduce accidental secret exposure. This runtime check is a guardrail, not a substitute for secure application architecture.

`examples/browser-reviewer.ts`, `examples/BackendReviewer.swift` and `examples/BackendReviewer.kt` demonstrate that backend boundary. Swift and Kotlin examples are not published native SDKs. React Native may need fetch, AbortController, TextEncoder and secure UUID polyfills; compatibility depends on runtime version. Native mobile, Windows, macOS, Linux, browser and hardware-wallet device matrices remain to be tested. Do not put long-lived API keys in mobile or desktop binaries.

Your backend must authenticate the app user, verify their ownership/permissions, derive the exact action, validate origin/CSRF where applicable, enforce quotas and apply decisions. A client can bypass its own UI guard.

## Build and verify

```sh
npm install
npm run build
npm test
npm pack --dry-run
```

Tests cover transport failures, cancellation, idempotency headers, exact amounts and allow-only execution. The Swift backend example passed a macOS SDK typecheck; the Kotlin example has not been compiled in this environment. The gateway test suite additionally exercises real HTTP and persistent storage. There are no claims of production security certification or live-chain/provider validation.

## License and roadmap

Apache-2.0, copyright PROXIMUS Research Labs Foundation. See LICENSE and NOTICE. See ROADMAP.md for the staged plan; full binary parsers, provider conformance, audited compute, native libraries and production self-hosting are follow-up work.

## Language packages

All six SDK products are available in TypeScript, Go, Python and Rust under Apache 2.0. The TypeScript package stays at the repository root. Each language has typed feature inputs, guarded execution, exact amounts, hosted/self-hosted URLs, examples and loopback HTTP tests.

| Language | Package and setup |
| --- | --- |
| TypeScript | This directory - ESM, CommonJS and declarations |
| Go | [go/README.md](go/README.md) - standard library, context cancellation |
| Python | [python/README.md](python/README.md) - Python 3.10+, standard library, typed inputs |
| Rust | [rust/README.md](rust/README.md) - blocking reqwest, serde types |

Public release packages are available through the installation guide. Python uses the equivalent version 0.2.0a2. The guide selects a verified registry release or a direct PROXIMUS package URL for each language.

Language contract fixtures live in `test/fixtures/language-contract.json` and are copied unchanged into each language package. Root tests verify TypeScript outputs against these fixtures. Website packaging rejects transport or fixture drift. Run every language test job before a release.

## Platform APIs

Use the [platform SDK](https://www.proximus.sh/documentation/platform-sdk) for chat, agents, testing and workspace APIs. This specialized package retains its review contract and execution guards. See the [API reference](https://www.proximus.sh/documentation/api-reference) for current public operations and required scopes.
