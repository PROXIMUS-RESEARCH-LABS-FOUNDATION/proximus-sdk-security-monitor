import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EventEmitter } from "node:events";
import {
  createLogReceiver,
  createDurableTrafficQueue,
  createTrafficMonitor,
  expressMonitoring,
  withRequestMonitoring,
  sanitizeTrafficEvent,
} from "../dist/esm/index.js";
const request = () => new Request("https://example.test/demo");
const event = () => ({
  host: "example.test",
  route: "/demo",
  method: "GET",
  occurred_at: new Date().toISOString(),
  event_id: randomUUID(),
  request_id: randomUUID(),
});
const config = { route: "/demo", onError: () => {} };
test("observation fails open, preserves app exceptions and bounds extraction time", async () => {
  for (const inputs of [
    () => {
      throw Error("mapping");
    },
    () => new Promise(() => {}),
    () => [{ field: "password", value: "ignored" }],
  ]) {
    let seen,
      calls = 0;
    const report = async ([e]) => {
      seen = e;
      return [{ ok: true }];
    };
    const h = withRequestMonitoring(
      { report },
      () => {
        calls++;
        return new Response("yes");
      },
      { ...config, inputs, deadlineMs: 12 },
    );
    assert.equal((await h(request())).status, 200);
    assert.equal(calls, 1);
    assert.equal(seen.inspection, "metadata_only");
  }
  const problem = new Error("app");
  await assert.rejects(
    withRequestMonitoring(
      {},
      () => {
        throw problem;
      },
      config,
    )(request()),
    (e) => e === problem,
  );
});
test("delivery failures and stalled transports cannot replace the application response", async () => {
  for (const schedule of [
    undefined,
    () => {
      throw Error("scheduler");
    },
  ]) {
    const h = withRequestMonitoring({ report: () => new Promise(() => {}) }, () => new Response("ok"), {
      ...config,
      schedule,
    });
    assert.equal((await h(request())).status, 200);
  }
});
test("financial aliases and unknown properties never reach transport", async () => {
  const calls = [];
  const monitor = createTrafficMonitor({
    apiKey: "prox_test_fixture",
    integrationId: randomUUID(),
    fetch: async (_, init) => {
      calls.push(JSON.parse(init.body));
      return new Response(null, { status: 400 });
    },
  });
  await assert.rejects(monitor.evaluate({ ...event(), edge: { secret: "x" } }));
  await assert.rejects(monitor.evaluate({ ...event(), unexpected: "x" }));
  assert.equal(calls.length, 0);
  await assert.rejects(
    monitor.evaluate({
      ...event(),
      inputs: ["apiKey", "x-api-key", "api_key", "OTP", "pin", "pan", "password", "shipping"].map((field) => ({
        field,
        value: "fixture",
      })),
    }),
  );
  assert.deepEqual(
    calls[0].inputs.map((i) => i.field),
    ["shipping"],
  );
});
test("only failed transient receipts are retried and batches respect both bounds", async () => {
  const secret = "s".repeat(32),
    attempts = [],
    rejects = [];
  const options = {
    host: "example.test",
    secret,
    routeTemplate: (p) => p,
    provider: "cloudflare",
    onError: () => {},
    onReject: (r) => rejects.push(r),
  };
  const receiver = createLogReceiver(
    {
      report: async (events) => {
        attempts.push(events.map((e) => e.event_id));
        assert.ok(Buffer.byteLength(JSON.stringify({ events: events.map(sanitizeTrafficEvent) })) <= 65536);
        return events.map((e, i) =>
          attempts.length === 1 && i < 2 ? { ok: false, event_id: e.event_id, status: i ? 429 : 400 } : { ok: true },
        );
      },
    },
    options,
  );
  const records = Array.from({ length: 25 }, (_, n) => ({
    ClientRequestHost: options.host,
    RayID: "evt" + n,
    ClientRequestURI: "/demo",
    ClientRequestMethod: "GET",
    SecurityRuleIDs: Array.from({ length: 24 }, (_, i) => i + "a".repeat(110)),
    EdgeStartTimestamp: Date.now(),
    EdgeResponseStatus: 200,
  }));
  const response = await receiver(
    new Request("https://example.test/log", {
      method: "POST",
      headers: { authorization: "Bearer " + secret },
      body: JSON.stringify(records),
    }),
  );
  assert.equal(response.status, 207);
  assert.equal((await response.json()).recorded, 24);
  assert.equal(rejects.length, 1);
  assert.deepEqual(attempts[1], ["cf_evt1"]);
  assert.equal(attempts.length, 3);
});
test("durable outcome replay is encrypted, scoped and retains event identity", async () => {
  const directory = mkdtempSync(join(tmpdir(), "px-outbox-"));
  try {
    const opts = {
      directory,
      environment: "sandbox",
      integrationId: randomUUID(),
      key: randomBytes(32),
      maxEvents: 1,
      onError: () => {},
      onDrop: () => {},
      maxAttempts: 1,
    };
    const input = { ...event(), actor_ref: "private_fixture" };
    const down = createDurableTrafficQueue({ report: async () => [{ ok: false, status: 503 }] }, opts);
    down.enqueue(input);
    assert.equal(down.enqueue(input), false);
    assert.equal(down.stats().dropped, 0);
    assert.equal(down.enqueue(event()), false);
    assert.equal(down.stats().dropped, 1);
    await down.close();
    const [filename] = readdirSync(directory);
    assert.equal(readFileSync(join(directory, filename)).includes("private_fixture"), false);
    assert.throws(() => createDurableTrafficQueue({}, { ...opts, environment: "production" }));
    let id;
    const restored = createDurableTrafficQueue(
      {
        report: async ([e]) => {
          id = e.event_id;
          return [{ ok: true }];
        },
      },
      opts,
    );
    await restored.close();
    assert.equal(id, input.event_id);
    assert.equal(restored.stats().on_disk, 0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
test("Express adapter waits for finish without intercepting the response body", async () => {
  const res = Object.assign(new EventEmitter(), { setHeader() {}, statusCode: 201 });
  let captured;
  const fn = expressMonitoring(
    {
      report: async ([e]) => {
        captured = e;
        return [{ ok: true }];
      },
    },
    { ...config, host: "example.test" },
  );
  await fn({ method: "POST" }, res, () => res.emit("finish"));
  assert.equal(captured.status, 201);
});

test("installation verification checks a bound pair in sandbox only", async () => {
  const sent = [];
  const opts = {
    apiKey: "prox_test_fixture",
    integrationId: randomUUID(),
    fetch: async (_, init) => {
      const input = JSON.parse(init.body),
        e = input.events?.[0] ?? input;
      sent.push(e);
      const receipt = {
        ok: true,
        id: randomUUID(),
        action: "observe",
        mode: "observe",
        status: 200,
        request_id: e.request_id,
        event_id: e.event_id,
        environment: "sandbox",
        coverage: { inspection: e.inspection },
        detections: [],
        policy_revision: 7,
      };
      return Response.json(input.events ? { receipts: [receipt] } : receipt);
    },
  };
  await assert.rejects(createTrafficMonitor({ ...opts, apiKey: "prox_live_fixture" }).verify());
  assert.equal(sent.length, 0);
  const check = await createTrafficMonitor(opts).verify();
  assert.equal(check.policy_revision, 7);
  assert.equal(sent.length, 2);
  assert.equal(sent[1].decision_id, check.decision_id);
  assert.ok(sent.every((e) => e.authorized_test && e.request_id === check.request_id));
});
test("delivery heartbeat sends only numeric counters and stops cleanly", async () => {
  const { createSecurityMonitor } = await import("../dist/esm/index.js");
  const calls = [];
  const monitor = createSecurityMonitor({
    apiKey: "prox_test_fixture",
    integrationId: randomUUID(),
    fetch: async (_, init) => {
      calls.push(JSON.parse(init.body));
      return Response.json({ ok: true });
    },
  });
  const counters = { pending: 3, dropped: 2, retries: 1, oldest_ms: 50, delivered: 75, extra: "discard-me" };
  assert.throws(() => monitor.reportDelivery({ ...counters, dropped: NaN }));
  const pulse = monitor.startHeartbeat({ delivery: () => counters, onError: assert.fail });
  await new Promise((resolve) => setImmediate(resolve));
  pulse.stop();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].event_type, "heartbeat");
  assert.equal(calls[0].message, "sdk/v1/typescript/0.3.0-alpha.4/delivery/v1/3/2/1/50/75");
  assert.ok(!JSON.stringify(calls).includes(counters.extra));
});
