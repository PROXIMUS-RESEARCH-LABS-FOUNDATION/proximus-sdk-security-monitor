import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSecurityMonitor, runSandboxChecks } from '../dist/esm/index.js';
const options = { apiKey: 'prox_test_test_token', baseUrl: 'http://127.0.0.1:3000', integrationId: '11111111-1111-4111-8111-111111111111' };
const action = { request_id: 'case_1', network: 'web', action_type: 'web_session', origin: 'https://app.test', payload: {} };
test('heartbeat is bound to linked integration and supports replay IDs', async () => {
  let posted;
  const monitor = createSecurityMonitor({ ...options, fetch: async (url, init) => { posted = { url, body: JSON.parse(init.body) }; return Response.json({ ok: true }); } });
  await monitor.heartbeat('heartbeat_1');
  assert.equal(posted.url, `${options.baseUrl}/v1/integrations/${options.integrationId}/events`);
  assert.equal(posted.body.event_id, 'heartbeat_1'); assert.equal(posted.body.event_type, 'heartbeat');
  assert.equal(posted.body.message, 'sdk/v1/typescript/0.3.0-alpha.4');
  await assert.rejects(monitor.record({ event_id: 'x', event_type: 'alert', severity: 'info' }));
  await assert.rejects(monitor.record({ event_id: 'x', event_type: 'heartbeat', transaction_hash: 'hash' }));
});
test('heartbeat lifecycle aborts in-flight requests and reports errors', async () => {
  let signal;
  const monitor = createSecurityMonitor({ ...options, fetch: async (_, init) => { signal = init.signal; return new Promise(() => {}); } });
  const loop = monitor.startHeartbeat({ onError: () => assert.fail('Cancellation is not an error callback') });
  loop.stop(); assert.equal(signal.aborted, true);
});
test('sandbox tests reject production keys, excessive load and duplicate IDs before fetching', async () => {
  const opts = { ...options, fetch: async () => assert.fail('must not fetch') };
  const cases = [{ name: 'test', action, expected: 'allow' }];
  await assert.rejects(runSandboxChecks({ ...opts, apiKey: 'prox_live_x' }, cases, { authorized: true }));
  await assert.rejects(runSandboxChecks(opts, cases, { authorized: true, concurrency: 6 }));
  await assert.rejects(runSandboxChecks(opts, [...cases, ...cases], { authorized: true }));
  await assert.rejects(runSandboxChecks(opts, cases, { authorized: false }));
});
test('bounded parallel policy tests compare expected verdicts', async () => {
  let active = 0; let peak = 0;
  const opts = { ...options, fetch: async (_, init) => { active++; peak = Math.max(active, peak); await new Promise(r => setTimeout(r, 3)); active--; return Response.json({ ok: true, request_id: JSON.parse(init.body).request_id, environment: 'sandbox', analysis_status: 'completed', verdict: 'block', risk_score: 1 }); } };
  const cases = Array.from({ length: 8 }, (_, i) => ({ name: `case ${i}`, action: { ...action, request_id: `case_${i}` }, expected: 'block' }));
  const results = await runSandboxChecks(opts, cases, { authorized: true, concurrency: 2 });
  assert.equal(peak, 2); assert.ok(results.every(r => r.passed));
});
