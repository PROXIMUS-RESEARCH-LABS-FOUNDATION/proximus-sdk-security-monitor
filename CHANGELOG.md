# Changelog

## 0.3.0-alpha.4 - 2026-12-17

- Preserve application errors in observe mode. Response reports run in the background by default in Web and Go adapters.
- Filter additional financial fields, enforce byte limits and isolate rejected log records.
- Add Sandbox verification, encrypted local recovery, Express, ASGI and WSGI adapters, and payment updates.
- Provide Python and Rust outcome builders and Go bounded delivery.


## 0.3.0-alpha.3 - 2026-12-04

- Align installation guides in all four languages with daily prepaid monitoring.
- Document Start and Stop, low-credit recovery, billing links and the shared request allowance.
- Runtime APIs remain compatible with 0.3.0-alpha.2. Existing installations use daily billing after the workspace enables the service.

## 0.3.0-alpha.2

- Dedicated hosted traffic ingestion for TypeScript, Python and Go. Rust provides `SecurityMonitor::hosted` while retaining custom-client construction.
- Findings include severity reasoning, redacted evidence, remediation and verification steps.
- Request and response pairs share one metered request. Retries retain their original event ID.
- The Web Request adapter supports a bounded delivery queue without waiting for an outcome upload.
- Workspace trial and prepaid access are configured in Security > Monitoring access.


## 0.3.0-alpha.2 - 2026-12-04

- Request and response monitoring, linked to shared threat models.
- Selected input checks, application security signals and trusted client identity.
- Request guards in TypeScript, Python, Go and Rust.
- Web Request and Go HTTP middleware, plus a bounded TypeScript delivery queue.
- Authenticated Cloudflare Logpush and Vercel drain receivers.
- Stable event IDs, partial failure receipts and observe or enforce policies.


## 0.2.0-alpha.5 - 2026-12-03

- Add matching payment fee estimates and guarded provider execution in Python, Go and Rust.
- Verify exact cross-language amounts, quote expiry, reserve limits and one-time execution with shared fixtures.

- Add `estimatePaymentFees` with exact atomic-unit totals, a decreasing effective service fee, partner fees and a network-cost reserve.
- Add `prepareAndExecutePayment` to compose a payment with an existing provider, review the final action and invoke execution once after authorization. Expired provider quotes, incomplete checks and changed actions stop execution.
- Add `reconcilePaymentGas` to calculate the unused reserve. Collection and refunds remain the payment provider's responsibility.

## 0.2.0-alpha.4

- Require bound decisions and one-time execution claims in every signing and payment helper.
- Add backend authorization and current security capabilities in all four languages.
- Require chain-state coverage by default for Solana protected execution.
- Clarify copyright and integration rights.


## 0.2.0-alpha.3

- Simplified installation and protected execution guidance across all languages.
- Added contributor links and removed internal release notes from package documentation.
- JavaScript packages use the `@proximuslabs` npm scope.

## Documentation refresh - 2026-11-06

- Document the current SDK boundary separately from hosted wallets, RPC settings, testing and maps.
- Link current tutorials and checksum-verified local downloads across all four languages.
- Distinguish offline contract tests from live example requests.
- Keep package versions unchanged. No runtime API or registry release is introduced by this documentation update.

## 0.2.0-alpha.2

- Add Go, Python and Rust implementations alongside the TypeScript SDK.
- Match payment/wallet action envelopes and review decisions across all four languages.
- Add typed inputs, guarded execution, monitoring and bounded sandbox test helpers.
- Add contract fixtures, transport tests, native language CI, examples and local package artifacts.
- Preserve configurable hosted/self-hosted API URLs and Apache 2.0 licensing.

## 0.1.0-alpha.1

- Initial TypeScript integration packages and self-hosted reference gateway.

## 0.2.0-alpha.2

- Add protected execution claims, binding and expiry checks in four languages
- Add fee capability, quote, settlement and execution report methods
- Preserve backend context and add regression coverage for failed authorization
