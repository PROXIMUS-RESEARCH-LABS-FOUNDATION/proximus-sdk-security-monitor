import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openStore } from '../storage.mjs';
import { createGateway, hash } from '../gateway.mjs';
import { sandboxFixture, httpCompute } from '../compute.mjs';
import { createClient, createSecurityMonitor } from '../../dist/esm/index.js';
const token = 'prox_test_reference_test_secret';
const integration = '11111111-1111-4111-8111-111111111111';
const action = { request_id: 'review_1', origin: 'https://app.test', network: 'web', action_type: 'web_session', payload: { fixture_verdict: 'allow' } };
const config = () => ({ workspaceId: randomUUID(), environment: 'sandbox', keys: [{ sha256: hash(token), scopes: ['review:write', 'reviews:read', 'monitor:write'], integrationIds: [integration] }] });
async function serve(t, opts = {}) {
  const store = opts.store ?? await openStore({ filename: ':memory:' });
  const server = createGateway({ store, config: opts.config ?? config(), compute: opts.compute, rateLimit: opts.rateLimit ?? 120 });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); if (!opts.store) await store.close(); });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const options = { baseUrl, apiKey: token };
  return { baseUrl, options, client: createClient(options), server, store };
}
test('without compute the gateway fails closed, including retries', async t => {
  const { client } = await serve(t);
  await assert.rejects(client.review(action), e => e.status === 503);
  await assert.rejects(client.review(action), e => e.status === 503);
  const row = await client.getReview(action.request_id);
  assert.equal(row.response.verdict, null); assert.equal(row.response.analysis_status, 'unavailable');
});
test('idempotency persists results and rejects changed bodies without another compute call', async t => {
  let calls = 0;
  const { client } = await serve(t, { compute: async (input, scope) => { calls++; return sandboxFixture(input, scope); } });
  const first = await client.review(action); assert.equal(first.verdict, 'allow');
  assert.deepEqual(await client.review(action), first);
  await assert.rejects(client.review({ ...action, payload: { fixture_verdict: 'block' } }), e => e.status === 409);
  assert.equal(calls, 1);
});
test('concurrent duplicate requests cannot execute compute twice', async t => {
  let release; let started;
  const entered = new Promise(resolve => { started = resolve; });
  const delayed = new Promise(resolve => { release = resolve; });
  let calls = 0;
  const { client } = await serve(t, { compute: async (input, scope) => { calls++; started(); await delayed; return sandboxFixture(input, scope); } });
  const pending = client.review(action); await entered;
  await assert.rejects(client.review(action), e => e.status === 409 && e.retryAfter === '2');
  release(); await pending; assert.equal(calls, 1);
});
test('monitoring enforces linked key ownership and duplicate heartbeat receipt time', async t => {
  const { options } = await serve(t);
  const monitor = createSecurityMonitor({ ...options, integrationId: integration });
  const first = await monitor.heartbeat('event_1'); const second = await monitor.heartbeat('event_1');
  assert.equal(first.duplicate, false); assert.equal(second.duplicate, true); assert.equal(first.received_at, second.received_at);
  await assert.rejects(monitor.record({ event_id: 'event_1', event_type: 'alert', severity: 'critical' }), e => e.status === 409);
  await assert.rejects(createSecurityMonitor({ ...options, integrationId: '22222222-2222-4222-8222-222222222222' }).heartbeat('x'), e => e.status === 404);
});
test('auth, scopes, key expiry and rate limits are enforced', async t => {
  const scoped = config(); scoped.keys[0].scopes = ['monitor:write'];
  const { client, options } = await serve(t, { config: scoped, rateLimit: 2 });
  await assert.rejects(createClient({ ...options, apiKey: 'prox_test_wrong' }).review(action), e => e.status === 401);
  await assert.rejects(client.review(action), e => e.status === 403);
  await assert.rejects(client.getReview('missing'), e => e.status === 403);
  await assert.rejects(client.review(action), e => e.status === 429);
  const expired = config(); expired.keys[0].expiresAt = '2020-01-01';
  await assert.rejects((await serve(t, { config: expired })).client.review(action), e => e.status === 401);
});
test('malformed engine output and sandbox fixtures in production cannot allow payments', async t => {
  const { client } = await serve(t, { compute: async () => ({ analysis_status: 'completed', verdict: 'allow' }) });
  await assert.rejects(client.review(action), e => e.status === 503);
  assert.throws(() => sandboxFixture(action, { environment: 'production' }));
});
test('request schema and idempotency mismatch return validation errors', async t => {
  const { baseUrl } = await serve(t, { compute: sandboxFixture });
  const post = payload => fetch(`${baseUrl}/v1/review/action`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(payload) });
  assert.equal((await post({ ...action, unexpected: true })).status, 400);
  assert.equal((await post({ ...action, network: 'unknown' })).status, 400);
  assert.equal((await post({ ...action, payload: { huge: 'x'.repeat(65536) } })).status, 413);
  const mismatch = await fetch(`${baseUrl}/v1/review/action`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', 'idempotency-key': 'other' }, body: JSON.stringify(action) });
  assert.equal(mismatch.status, 400);
});
test('SQLite data persists across restart and workspace/environment isolation holds', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'proximus-storage-')); const filename = join(dir, 'test.sqlite');
  try {
    let store = await openStore({ filename }); await store.reserve('a', 'sandbox', 'same', 'hash'); await store.finish('a', 'sandbox', 'same', 200, { verdict: 'block' }); await store.close();
    store = await openStore({ filename });
    try { assert.equal((await store.review('a', 'sandbox', 'same')).status, 200); assert.equal(await store.review('b', 'sandbox', 'same'), undefined); assert.equal(await store.review('a', 'production', 'same'), undefined); }
    finally { await store.close(); }
  } finally { await rm(dir, { recursive: true, force: true }); }
});
test('PostgreSQL storage contract', { skip: !process.env.PROXIMUS_TEST_POSTGRES_URL }, async () => {
  const store = await openStore({ driver: 'postgres', connectionString: process.env.PROXIMUS_TEST_POSTGRES_URL }); const workspace = randomUUID();
  try {
    assert.equal((await store.reserve(workspace, 'sandbox', 'same', 'abc')).fresh, true);
    await store.finish(workspace, 'sandbox', 'same', 200, { verdict: 'challenge' });
    assert.equal((await store.reserve(workspace, 'sandbox', 'same', 'abc')).fresh, false);
    assert.equal(JSON.parse((await store.review(workspace, 'sandbox', 'same')).response).verdict, 'challenge');
    assert.equal(await store.review(workspace, 'production', 'same'), undefined);
    const first = await store.event(workspace, 'sandbox', integration, { event_id: 'event' }, 'hash');
    const second = await store.event(workspace, 'sandbox', integration, { event_id: 'event' }, 'hash');
    assert.equal(first.fresh, true); assert.equal(second.fresh, false); assert.equal(first.received_at, second.received_at);
  } finally { await store.close(); }
});
test('compute adapter rejects insecure endpoints, bad isolation and partial results', async () => {
  assert.throws(() => httpCompute({ url: 'http://external.test', apiKey: 'key' }));
  for (const response of [Response.json({}), Response.json({ analysis_status: 'completed', result: { decision: 'allow' } }, { headers: { 'x-proximus-isolation': 'stateless-v1' } })]) {
    const compute = httpCompute({ url: 'https://compute.test', apiKey: 'key', fetch: async () => response });
    await assert.rejects(compute(action, { workspace: 'x', environment: 'sandbox' }));
  }
});
