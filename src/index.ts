// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
export * from "./core.js";
export * from "./payment.js";
export * from "./traffic.js";
export * from "./collectors.js";
export * from "./outbox.js";
export * from "./express.js";
import { createTrafficMonitor, MONITOR_VERSION } from "./traffic.js";
import { createClient, identifier, oneOf, ProximusError, requestId, text, validateAction, type ClientOptions, type RequestOptions, type Review, type ReviewAction } from "./core.js";
export interface MonitorEvent {
  event_id: string; event_type: "heartbeat" | "transaction" | "alert";
  severity?: "info" | "warning" | "critical"; message?: string; transaction_hash?: string;
}
export interface EventReceipt { ok: true; [key: string]: unknown }
export function createSecurityMonitor(options: ClientOptions & { integrationId: string }) {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(options.integrationId)) throw new ProximusError("Invalid integration ID.", "VALIDATION");
  const client = createClient(options);
  const path = `/v1/integrations/${options.integrationId}/events`;
  async function record(event: MonitorEvent, opts?: RequestOptions): Promise<EventReceipt> {
    identifier(event.event_id, "event ID");
    oneOf(event.event_type, ["heartbeat", "transaction", "alert"], "event type");
    const severity = oneOf(event.severity ?? "info", ["info", "warning", "critical"], "severity");
    if (event.event_type === "alert" && severity === "info") throw new ProximusError("Alerts require warning or critical severity.", "VALIDATION");
    if (event.event_type === "heartbeat" && (severity !== "info" || event.transaction_hash !== undefined)) throw new ProximusError("Heartbeat must have info severity and no transaction hash.", "VALIDATION");
    if (event.message !== undefined && (typeof event.message !== "string" || event.message.length > 500)) throw new ProximusError("Message exceeds 500 characters.", "VALIDATION");
    const body = { event_id: event.event_id, event_type: event.event_type, severity, message: event.message ?? "", ...(event.transaction_hash ? { transaction_hash: text(event.transaction_hash, "transaction hash") } : {}) };
    if (new TextEncoder().encode(JSON.stringify(body)).length > 4096) throw new ProximusError("Event exceeds 4 KiB.", "VALIDATION");
    const result = await client.request(path, "POST", body, undefined, opts) as EventReceipt;
    if (!result || result.ok !== true) throw new ProximusError("Invalid event receipt.", "INVALID_RESPONSE");
    return result;
  }
  type DeliveryStats = { pending: number; dropped: number; retries: number; oldest_ms: number; delivered: number };
  const sdkReport = "sdk/v1/typescript/" + MONITOR_VERSION;
  function reportDelivery(stats: DeliveryStats, eventId = requestId(), opts?: RequestOptions) {
    const values = [stats.pending, stats.dropped, stats.retries, stats.oldest_ms, stats.delivered];
    if (!values.every(n => Number.isSafeInteger(n) && n >= 0)) {
      throw new ProximusError("Delivery counters must be non-negative integers.", "VALIDATION");
    }
    return record({ event_id: eventId, event_type: "heartbeat", message: sdkReport + "/delivery/v1/" + values.join("/") }, opts);
  }
  function startHeartbeat(config: { intervalMs?: number; onError: (error: unknown) => void; delivery?: () => DeliveryStats }) {
    const interval = config.intervalMs ?? 60000;
    if (!Number.isFinite(interval) || interval < 10000 || interval > 240000) throw new ProximusError("Heartbeat interval must be 10-240 seconds.", "VALIDATION");
    const controller = new AbortController(); let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      if (controller.signal.aborted) return;
      try {
        const opts = { signal: controller.signal };
        if (config.delivery) await reportDelivery(config.delivery(), requestId(), opts);
        else await record({ event_id: requestId(), event_type: "heartbeat", message: sdkReport }, opts);
      }
      catch (error) { if (!controller.signal.aborted) { try { config.onError(error); } catch { controller.abort(); } } }
      finally { if (!controller.signal.aborted) timer = setTimeout(() => { void tick(); }, interval); }
    };
    void tick();
    return { stop() { controller.abort(); clearTimeout(timer); } };
  }
  function paymentStatus(request:string, state:'submitted'|'confirmed'|'failed'|'reversed'|'unknown', eventId:string,opts?:RequestOptions) {
    if(!/^[A-Za-z0-9_.:-]{1,128}$/.test(request))throw new ProximusError("Use an opaque payment request ID.","VALIDATION");
    oneOf(state,["submitted","confirmed","failed","reversed","unknown"],"payment state");
    return record({event_id:eventId,event_type:"transaction",message:`payment/${request}/${state}`},opts);
  }
  return Object.freeze({ ...client, ...createTrafficMonitor(options), paymentStatus, reportDelivery, record, startHeartbeat, heartbeat: (eventId = requestId(), opts?: RequestOptions) => record({ event_id: eventId, event_type: "heartbeat", message: sdkReport }, opts) });
}
export interface SandboxCase { name: string; action: ReviewAction; expected: Review["verdict"] }
export interface SandboxResult { name: string; requestId: string; passed: boolean; verdict?: Review["verdict"]; error?: string; latencyMs: number }
/** Bounded, authorized API/policy testing. No URL crawling, exploit generation or penetration-test guarantee. */
export async function runSandboxChecks(options: ClientOptions, cases: readonly SandboxCase[], config: { authorized: true; concurrency?: number; signal?: AbortSignal }): Promise<SandboxResult[]> {
  if (config.authorized !== true) throw new ProximusError("Explicit test authorization is required.", "VALIDATION");
  if (!options.apiKey.startsWith("prox_test_")) throw new ProximusError("Use a sandbox API key for payload/load tests.", "VALIDATION");
  const concurrency = config.concurrency ?? 1;
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 5 || !cases.length || cases.length > 100) throw new ProximusError("Use 1-100 cases and concurrency 1-5.", "VALIDATION");
  const ids = new Set<string>();
  const stable = cases.map(test => {
    const action = validateAction(test.action); text(test.name, "case name", 128); oneOf(test.expected, ["allow", "challenge", "block"], "expected verdict");
    if (ids.has(action.request_id)) throw new ProximusError("Each test case needs a unique request ID.", "VALIDATION"); ids.add(action.request_id);
    return { ...test, action };
  });
  const client = createClient(options); const results: SandboxResult[] = new Array(stable.length); let next = 0; let stop = false;
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (next < stable.length) {
      const index = next++; const test = stable[index]!;
      const start = Date.now();
      if (config.signal?.aborted || stop) { results[index] = { name: test.name, requestId: test.action.request_id, passed: false, error: "CANCELLED", latencyMs: 0 }; continue; }
      try {
        const review = await client.review(test.action, { signal: config.signal });
        if (review.environment !== "sandbox") { stop = true; throw new ProximusError("Gateway returned a production result; tests stopped.", "ENVIRONMENT_MISMATCH"); }
        results[index] = { name: test.name, requestId: test.action.request_id, passed: review.verdict === test.expected, verdict: review.verdict, latencyMs: Date.now() - start };
      } catch (error) {
        if (error instanceof ProximusError && [401, 403, 429].includes(error.status ?? 0)) stop = true;
        results[index] = { name: test.name, requestId: test.action.request_id, passed: false, error: error instanceof ProximusError ? error.code : "ERROR", latencyMs: Date.now() - start };
      }
    }
  }));
  return results;
}
