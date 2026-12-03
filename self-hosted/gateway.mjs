import { createServer } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { validateAction, validateReview } from '../dist/esm/core.js';
export const hash = value => createHash('sha256').update(value).digest('hex');
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  return value;
}
const jsonHash = value => hash(JSON.stringify(canonical(value)));
function fail(status, message) { return Object.assign(new Error(message), { status }); }
function send(res, status, data, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers });
  res.end(JSON.stringify(data));
}
async function body(req, maxBytes) {
  if (!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) throw fail(415, 'Use application/json.');
  if (req.headers['content-encoding'] && req.headers['content-encoding'] !== 'identity') throw fail(415, 'Compressed requests are not accepted.');
  if (Number(req.headers['content-length'] ?? 0) > maxBytes) throw fail(413, 'Request too large.');
  const chunks = []; let length = 0;
  for await (const chunk of req) { length += chunk.length; if (length > maxBytes) throw fail(413, 'Request too large.'); chunks.push(chunk); }
  try { const input = JSON.parse(Buffer.concat(chunks).toString('utf8')); if (!input || typeof input !== 'object' || Array.isArray(input)) throw Error(); return input; }
  catch { throw fail(400, 'Invalid JSON object.'); }
}
function eventInput(raw) {
  if (Object.keys(raw).some(k => !['event_id', 'event_type', 'severity', 'message', 'transaction_hash'].includes(k)) || typeof raw.event_id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(raw.event_id) || !['heartbeat', 'transaction', 'alert'].includes(raw.event_type)) throw fail(400, 'Invalid event.');
  const event = { event_id: raw.event_id, event_type: raw.event_type, severity: raw.severity ?? 'info', message: typeof raw.message === 'string' ? raw.message.trim() : '' };
  if (!['info', 'warning', 'critical'].includes(event.severity) || (raw.message !== undefined && typeof raw.message !== 'string') || event.message.length > 500) throw fail(400, 'Invalid event details.');
  if (raw.transaction_hash !== undefined) { if (typeof raw.transaction_hash !== 'string' || !raw.transaction_hash.trim() || raw.transaction_hash.length > 256) throw fail(400, 'Invalid transaction hash.'); event.transaction_hash = raw.transaction_hash.trim(); }
  if ((event.event_type === 'alert' && event.severity === 'info') || (event.event_type === 'heartbeat' && (event.severity !== 'info' || event.transaction_hash))) throw fail(400, 'Invalid event severity.');
  return event;
}
export function createGateway({ store, config, compute, rateLimit = 120 }) {
  if (!config || !/^[A-Za-z0-9_-]{1,128}$/.test(config.workspaceId ?? '') || !['sandbox', 'production'].includes(config.environment) || !Array.isArray(config.keys) || !config.keys.length || !Number.isInteger(rateLimit) || rateLimit < 1 || rateLimit > 10000) throw Error('Invalid gateway configuration.');
  for (const key of config.keys) {
    if (!/^[a-f0-9]{64}$/.test(key.sha256) || !Array.isArray(key.scopes) || key.scopes.some(s => !['review:write', 'reviews:read', 'monitor:write'].includes(s)) || !Array.isArray(key.integrationIds) || key.integrationIds.some(id => !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id))) throw Error('Invalid gateway key configuration.');
  }
  const buckets = new Map(); const { workspaceId: workspace, environment } = config;
  const server = createServer(async (req, res) => {
    try {
      const path = new URL(req.url ?? '/', 'http://localhost').pathname;
      if (req.method === 'GET' && path === '/health') return send(res, 200, { ok: true, service: 'proximus-reference-gateway', compute_configured: Boolean(compute) });
      const token = /^Bearer ([^\s]{1,512})$/.exec(req.headers.authorization ?? '')?.[1];
      const digest = Buffer.from(hash(token ?? ''), 'hex');
      const key = config.keys.find(candidate => timingSafeEqual(Buffer.from(candidate.sha256, 'hex'), digest));
      if (!token || !key || key.disabled || (key.expiresAt && (!Number.isFinite(Date.parse(key.expiresAt)) || Date.parse(key.expiresAt) <= Date.now()))) throw fail(401, 'Invalid API key.');
      if ((environment === 'sandbox' && !token.startsWith('prox_test_')) || (environment === 'production' && !token.startsWith('prox_live_'))) throw fail(401, 'API key environment mismatch.');
      const minute = Math.floor(Date.now() / 60000); const bucket = buckets.get(key.sha256);
      const usage = bucket?.minute === minute ? bucket : { minute, count: 0 }; usage.count++; buckets.set(key.sha256, usage);
      if (usage.count > rateLimit) return send(res, 429, { ok: false, error: 'Rate limit exceeded.' }, { 'Retry-After': '60' });
      const permit = scope => { if (!key.scopes.includes(scope)) throw fail(403, 'API key scope is required.'); };
      if (req.method === 'POST' && path === '/v1/review/action') {
        permit('review:write'); const raw = await body(req, 65536);
        if (Object.keys(raw).some(k => !['request_id', 'network', 'action_type', 'origin', 'account', 'payload', 'context', 'user_ref_hash'].includes(k))) throw fail(400, 'Unknown review field.');
        let input; try { input = validateAction(raw); } catch { throw fail(400, 'Invalid review action.'); }
        if (req.headers['idempotency-key'] && req.headers['idempotency-key'] !== input.request_id) throw fail(400, 'Idempotency-Key must match request_id.');
        const fingerprint = jsonHash(input);
        const row = await store.reserve(workspace, environment, input.request_id, fingerprint);
        if (!row.fresh) {
          if (row.input_hash !== fingerprint) throw fail(409, 'Request ID already belongs to a different payload.');
          if (!row.response) return send(res, 409, { ok: false, error: 'Review is processing.' }, { 'Retry-After': '2' });
          return send(res, row.status, JSON.parse(row.response));
        }
        let response; let status;
        try {
          if (!compute) throw Error('No engine configured.');
          const result = await compute(input, { workspace, environment });
          response = validateReview({ ...result, ok: true, request_id: input.request_id, environment }, input.request_id);
          status = 200;
        } catch {
          status = 503; response = { ok: false, request_id: input.request_id, environment, analysis_status: 'unavailable', verdict: null, credits_used: 0, error: 'No valid analysis is available. Protected actions must stay paused.' };
        }
        await store.finish(workspace, environment, input.request_id, status, response);
        return send(res, status, response);
      }
      const reviewRoute = /^\/v1\/reviews\/([A-Za-z0-9_-]{1,128})$/.exec(path);
      if (req.method === 'GET' && reviewRoute) {
        permit('reviews:read'); const row = await store.review(workspace, environment, reviewRoute[1]);
        if (!row) throw fail(404, 'Review not found.');
        return send(res, 200, { ok: true, review: { request_id: row.request_id, environment, status: row.status, response: row.response ? JSON.parse(row.response) : null } });
      }
      const eventRoute = /^\/v1\/integrations\/([0-9a-f-]{36})\/events$/i.exec(path);
      if (req.method === 'POST' && eventRoute) {
        permit('monitor:write');
        if (!key.integrationIds.includes(eventRoute[1])) throw fail(404, 'Integration is not linked to this API key.');
        const event = eventInput(await body(req, 4096)); const fingerprint = jsonHash(event);
        const receipt = await store.event(workspace, environment, eventRoute[1], event, fingerprint);
        if (!receipt.fresh && receipt.input_hash !== fingerprint) throw fail(409, 'Event ID already belongs to a different payload.');
        return send(res, receipt.fresh ? 201 : 200, { ok: true, event_id: event.event_id, duplicate: !receipt.fresh, received_at: receipt.received_at });
      }
      throw fail(404, 'Endpoint not found.');
    } catch (error) {
      if (!res.headersSent && !res.destroyed) send(res, error.status ?? 503, { ok: false, error: error.status ? error.message : 'Gateway operation unavailable.' });
    }
  });
  server.requestTimeout = 20000; server.headersTimeout = 10000; server.keepAliveTimeout = 5000;
  return server;
}
