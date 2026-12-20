# Proximus Security monitoring SDK

Use this Go client to connect your application to the hosted PROXIMUS API. Create a dashboard API key and follow the [installation guide](https://www.proximus.sh/documentation/sdk-installation).

## Protect an action

Review the action before calling your signer or payment provider. The protected execution helper proceeds only when the action is allowed and all required checks completed. Blocked, incomplete and expired reviews stop execution.

See the [integration guide](https://www.proximus.sh/documentation/security-protected-execution) for examples and supported checks. Each review shows which checks completed and whether the action can proceed.

## Connect

Use an API key with `review:write` on your backend. For monitoring use `monitor:write` and a linked integration UUID. Keep credentials out of browsers, mobile binaries and source control. Set the client's API URL to your own gateway for private database/compute deployments. Database credentials belong to the gateway, never this client.

Only a completed matching `allow` decision can execute through the guarded helpers. `challenge`, `block`, unavailable analysis and network failures pause execution. A review does not charge a card, transfer funds, sign a transaction or guarantee that an application enforces the decision. Your backend must authenticate the caller, verify ownership and derive the actual order/action. Use a fresh request ID for changed actions; retries of the same action reuse its ID. Apply a separate idempotency key to your payment provider.

Amounts use exact strings. Card details, passwords, signing keys and raw customer identifiers do not belong in payloads. Bitcoin/Solana envelopes are validated but not completely decoded or simulated; the signer must independently check outputs, fees and network.

Transport uses HTTPS (loopback HTTP for local tests), rejects redirects, bounds request/response sizes and does not automatically retry payment POSTs. Errors carry stable codes, HTTP status and Retry-After where available. Do not blindly retry a signing/provider operation after an uncertain response.


## Go 1.23+

This alpha is distributed as source, not a published Go module version. Extract the archive and point your application's go.mod at it:

```sh
go mod edit -require=github.com/PROXIMUS-RESEARCH-LABS-FOUNDATION/proximus-sdk-security-monitor/go@v0.0.0
go mod edit -replace=github.com/PROXIMUS-RESEARCH-LABS-FOUNDATION/proximus-sdk-security-monitor/go=./proximus-sdk-security-monitor/go
go mod tidy
```

Inside this module:

```sh
go vet ./...
```

Import `proximus "github.com/PROXIMUS-RESEARCH-LABS-FOUNDATION/proximus-sdk-security-monitor/go"`. Create `NewClient(Options{APIKey: key, BaseURL: url})`, then call the typed review helper with `context.Context`. Cancel the context to abort HTTP. Call `Close()` on shutdown. Guarded execution is available through `ReviewAndExecute` plus domain-specific helpers.

## Run the live example

After configuring the example's required inputs and scoped Sandbox credentials on your backend, run:

```sh
go run ./examples/review
```

A Sandbox review key does not switch a wallet to a blockchain testnet. No real payment or signing callback should be connected while validating the integration.

## Contributing

Examples, documentation improvements and bug reports are welcome. See the repository's [contribution guide](../CONTRIBUTING.md).

## Request monitoring

Use the typed `TrafficEvent` API to evaluate requests and report their outcomes. See the [complete integration tutorial](https://www.proximus.sh/tutorials/security-monitor-integration) for application setup, language examples, threat actions and verification. The request-traffic endpoints use the hosted API.

## Hosted traffic monitoring

Version `0.3.0-alpha.4` routes traffic checks, configuration and reports to `https://api.v1.proximus.sh/monitor`. Explicit custom endpoints remain supported. Rust applications should construct `SecurityMonitor::hosted(api_key, integration_id)` for the hosted service. Platform heartbeat and review operations retain their existing API endpoint.

Install the SDK, add an application in Integrations and select **Start monitoring - 10 credits/day** in **Billing > Active services** or **Security > Security Monitor**. Monitoring deducts 10 whole credits per 24 hours while enabled, or 300 credits over 30 days. One million requests per 30 days are shared across workspace applications and environments. A request and response with the same integration and request ID count once. Stop anytime to prevent future daily charges. Insufficient credits pause monitoring and adding credits resumes an enabled service without back-charging paused days. Low-credit alerts and billing emails link to Billing, including after sign-in. There is no trial or separate monthly pass. Raw event retention is at most 7 days. Follow the [current integration tutorial](https://www.proximus.sh/tutorials/security-monitor-integration) for setup, request limits and failure handling.

Detection explanations include observed evidence, impact, severity rationale, remediation and verification steps. An attempted attack does not prove a successful exploit. Configure your failure behavior, collect response outcomes and monitor delivery errors. Inline timeouts are client deadlines, not a network SLA.

Follow the [complete integration tutorial](https://www.proximus.sh/tutorials/security-monitor-integration).

## Licensing scope

See [LICENSING.md](LICENSING.md) for the effective boundary, the Anthropic group exclusion and restrictions on commercial AI-data use. Existing grants and third-party rights remain effective. Covered Material is source-available.
