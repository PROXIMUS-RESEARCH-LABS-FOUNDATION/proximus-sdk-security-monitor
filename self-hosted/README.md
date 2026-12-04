# Self-hosted reference gateway

An independent, single-tenant gateway for the five SDKs. It runs on your compute, uses your database and never calls Proximus by default. This alpha implements review submission/retrieval and integration events, not the complete hosted dashboard, billing, threat intelligence or security engine.

## Local start

From the SDK-security-monitor root:

```sh
npm install
npm run build
cd self-hosted
npm run setup
npm start
```

Node 22.13+ is required; SQLite is built in and may print an experimental warning on Node 22. Setup creates a hashed key configuration and a private `client.env` for your server-side client. Never put that file in source control or a browser bundle. The gateway listens on loopback port 8787. Change `PORT` if needed.

Without compute, reviews return HTTP 503 and no verdict. Monitoring still works. This is deliberate: having a running API is not evidence that transactions were analyzed.

For explicit fixture tests only, run `PROXIMUS_TEST_ENGINE=true npm start`. A request payload must contain `fixture_verdict: "allow"`, `"challenge"` or `"block"`. The response marks its model as `fixture-only`. Production configuration rejects fixture mode. Never use it to protect real payments.

## Your compute

Set `PROXIMUS_COMPUTE_URL` and `PROXIMUS_COMPUTE_KEY` on this gateway process to point to an engine you operate. `compute.mjs` documents the same `/engine/actions/private` stateless contract used by the website API. HTTPS is required except loopback. Redirects, malformed output, oversized output and missing isolation headers are rejected.

Alternatively inject your own async `compute(input, { workspace, environment })` into `createGateway`. It must return a completed verdict, risk score and honest coverage/limitations. The actual Proximus engine source/model artifacts are not included in these SDK repositories. Connecting an engine with the right JSON shape does not establish equivalent security coverage. This gateway does not apply the hosted dashboard's policy sets.

## Database choices

- Local: SQLite, `PROXIMUS_SQLITE_PATH`. One process, persistent disk, restricted file permissions.
- PostgreSQL: run `npm install` in `self-hosted`, set `PROXIMUS_STORAGE=postgres` and `PROXIMUS_POSTGRES_URL` in this process's private environment. Use a dedicated database/schema role and certificate-verified TLS for remote databases.
- Supabase: use its PostgreSQL connection with the PostgreSQL adapter. This does not use Supabase Auth or Storage.
- Other SQL systems: implement the `openStore` interface and run the contract tests. They are not automatically supported by a connection string.

All five SDKs use the same gateway and tables. `proximus_sdk_reviews` and `proximus_sdk_events` are namespaced separately from the website's schema. Existing website migrations and this gateway are not interchangeable. Tables are created additively on startup; production upgrades need versioned migrations before schema changes.

## Keys and ownership

`gateway.config.json` contains workspace/environment plus keys with SHA-256 hashes, scopes and permitted integration UUIDs. Give an application's key only its own integration IDs. Heartbeats prove possession of that linked key, not domain ownership or a wallet owner's identity. Bootstrap the binding through your authenticated admin flow. Rotate by adding a new hashed key, distributing it securely, disabling the old key and restarting the gateway. No raw API keys are stored in SQL.

`expiresAt` and `disabled` are supported on key entries. Use `prox_test_` prefixes for sandbox and `prox_live_` for production. Keep configuration private: even hashed credentials and integration mappings are operational data.

## Deployment

A Dockerfile is included; build from the SDK root with `docker build -f self-hosted/Dockerfile -t proximus-gateway .`. Mount a persistent `/data` volume containing your config, writable only by the container user (UID 1000). Terminate TLS on infrastructure you control, restrict ingress, use secret injection and keep the default loopback binding unless a reverse proxy/container network requires another bind address. No Docker image has been published.

The request-rate counter is per process and per key. Production ingress must additionally enforce connection/IP limits and body timeouts. SQLite is for local/single-process use. PostgreSQL is required for multiple gateway processes; use external rate limiting across replicas. This alpha has no management UI, streaming dashboard, billing, production deployment support bundle, retention scheduler or general-purpose penetration scanner.

## Idempotency and operations

Identical review IDs return the stored result. Changed bodies return 409. Concurrent requests reserve an ID before compute. A crash can leave a pending reservation: investigate before administratively removing it; never assume a payment was executed or create a new charge. Unavailable results are stored. First retrieve an uncertain request; only deliberately start a new review after the failure is understood. Payment-provider idempotency is a separate responsibility.

Duplicate event IDs preserve their original receipt time, so replayed heartbeats cannot refresh a connection. Do not log payloads or credentials. Back up the database, define retention, restrict access and test restore before using real customer data.

Run `npm test` in this directory after the parent SDK build. Set `PROXIMUS_TEST_POSTGRES_URL` to a disposable test database to run the same storage contract against PostgreSQL. Test data uses random workspace identifiers.

Enterprise deployment assistance, dedicated compute and support are custom priced. These services do not restrict the Apache-2.0 rights granted for the SDK/reference code.

## Request traffic monitoring

The 0.3 SDK request-traffic methods use the hosted PROXIMUS API. This reference gateway implements the earlier heartbeat, alert and action-review contracts. It does not implement `/traffic`, `/traffic/evaluate` or `/monitoring` and does not provide the hosted dashboard, traffic correlation or retention service.
