/** Adapter for the existing stateless private-engine contract. */
export function httpCompute({ url, apiKey, timeoutMs = 20000, fetch: fetcher = globalThis.fetch }) {
  const base = new URL(url);
  if ((base.protocol !== 'https:' && !(base.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname))) || base.username || base.password || base.search || base.hash || !apiKey || /\s/.test(apiKey)) throw Error('Invalid compute endpoint or credentials.');
  return async (input, { workspace, environment }) => {
    const response = await fetcher(`${base.toString().replace(/\/$/, '')}/engine/actions/private`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}`, 'x-proximus-workspace': workspace, 'x-proximus-environment': environment, 'x-request-id': input.request_id },
      body: JSON.stringify({ network: input.network, action_type: input.action_type, origin: input.origin, account: input.account, payload: input.payload, context: input.context })
    });
    if (!response.ok || response.headers.get('x-proximus-isolation') !== 'stateless-v1' || !response.body) { await response.body?.cancel(); throw Error('Compute unavailable.'); }
    const reader = response.body.getReader(); const chunks = []; let bytes = 0;
    try {
      while (true) { const { done, value } = await reader.read(); if (done) break; bytes += value.byteLength; if (bytes > 262144) { await reader.cancel(); throw Error('Compute response too large.'); } chunks.push(value); }
    } finally { reader.releaseLock(); }
    const data = JSON.parse(Buffer.concat(chunks).toString('utf8')); const result = data.result;
    const stringArray = v => Array.isArray(v) && v.every(s => typeof s === 'string');
    const object = v => v && typeof v === 'object' && !Array.isArray(v);
    const score = v => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1;
    if (data.analysis_status !== 'completed' || typeof data.engine_version !== 'string' || !data.engine_version || !stringArray(data.coverage) || !stringArray(data.limitations) || !result || !['allow', 'safe', 'challenge', 'block', 'unsafe', 'quarantine'].includes(result.decision) || !score(result.risk_score) || !score(result.confidence) || !/^[a-f0-9]{64}$/.test(result.evidence_hash ?? '') || typeof result.action_hash !== 'string' || typeof result.created_at !== 'string' || !object(result.effects) || !object(result.components) || !(result.reasons === null || stringArray(result.reasons)) || !(result.matched_threat_models === null || (Array.isArray(result.matched_threat_models) && result.matched_threat_models.every(m => object(m) && typeof m.threat_model_id === 'string')))) throw Error('Incomplete compute result.');
    const verdict = ['block', 'unsafe', 'quarantine'].includes(result.decision) ? 'block' : result.decision === 'challenge' ? 'challenge' : 'allow';
    return { analysis_status: 'completed', verdict, risk_score: result.risk_score, confidence: result.confidence, reasons: result.reasons ?? [], model_version: data.engine_version, metadata: { coverage: data.coverage, limitations: data.limitations, engine_evidence_hash: result.evidence_hash } };
  };
}
/** Test fixture only. No transaction decoding, threat intelligence or real security analysis. */
export function sandboxFixture(input, scope) {
  if (scope.environment !== 'sandbox') throw Error('Fixture compute cannot run in production.');
  const verdict = input.payload.fixture_verdict;
  if (!['allow', 'challenge', 'block'].includes(verdict)) throw Error('Provide fixture_verdict for the test engine.');
  return { analysis_status: 'completed', verdict, risk_score: verdict === 'block' ? 1 : verdict === 'challenge' ? 0.5 : 0, model_version: 'fixture-only', metadata: { coverage: [], limitations: ['TEST FIXTURE - no security analysis was performed.'] } };
}
