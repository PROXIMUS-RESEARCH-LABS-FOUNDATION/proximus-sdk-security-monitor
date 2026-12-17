// SPDX-License-Identifier: Apache-2.0
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync, renameSync, readFileSync, readdirSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { createTrafficQueue, sanitizeTrafficEvent, type TrafficMonitor, type TrafficEvent } from "./traffic.js";
import { ProximusError } from "./core.js";

type Options = Omit<Parameters<typeof createTrafficQueue>[1], "onDelivered"> & {
  directory: string;
  key: Uint8Array;
  integrationId: string;
  environment: "sandbox" | "production";
};
/** One private directory per worker. A stable 32-byte key is required across restarts. */
export function createDurableTrafficQueue(monitor: TrafficMonitor, options: Options) {
  const { directory, key, integrationId, environment } = options;
  if (!directory || key.length !== 32 || !integrationId || !["sandbox", "production"].includes(environment))
    throw new ProximusError("Provide queue directory, binding and 32-byte key.", "CONFIGURATION");
  const binding = Buffer.from(JSON.stringify([integrationId, environment]));
  const path = (id: string) => join(directory, createHash("sha256").update(binding).update(id).digest("hex") + ".pxq");
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const files = readdirSync(directory).filter((name) => /^[a-f0-9]{64}\.pxq$/.test(name));
  if (files.length > (options.maxEvents ?? 500))
    throw new ProximusError("Increase capacity to restore all pending outcomes.", "CONFIGURATION");
  const restored = files.map((name) => {
    const file = join(directory, name);
    const data = readFileSync(file);
    const cipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
    cipher.setAAD(binding);
    cipher.setAuthTag(data.subarray(12, 28));
    const event = sanitizeTrafficEvent(
      JSON.parse(Buffer.concat([cipher.update(data.subarray(28)), cipher.final()]).toString()),
    );
    if (file !== path(event.event_id)) throw new ProximusError("Queue record mismatch.", "VALIDATION");
    return event;
  });
  const saved = new Set(restored.map((e) => e.event_id));
  const remove = (e: TrafficEvent) => {
    unlinkSync(path(e.event_id));
    saved.delete(e.event_id);
  };
  const queue = createTrafficQueue(monitor, {
    ...options,
    onDelivered: remove,
    onDrop(event, reason) {
      // Shutdown and exhausted network retries remain recoverable on restart.
      if ((/(^HTTP_4)/.test(reason) && reason !== "HTTP_429") || reason === "DELIVERY_REJECTED") remove(event);
      options.onDrop(event, reason);
    },
  });
  for (const e of restored) queue.enqueue(e);
  let closed = false,
    rejected = 0;
  return {
    enqueue(input: TrafficEvent) {
      if (closed) throw new ProximusError("Queue is closed.", "VALIDATION");
      const e = sanitizeTrafficEvent(input);
      if (saved.has(e.event_id) || saved.size >= (options.maxEvents ?? 500)) {
        const duplicate = saved.has(e.event_id);
        if (!duplicate) rejected++;
        try {
          options.onDrop(e, duplicate ? "DUPLICATE_EVENT_ID" : "QUEUE_FULL");
        } catch (error) {
          try {
            options.onError(error);
          } catch {
            /* Delivery observers are isolated. */
          }
        }
        return false;
      }
      const iv = randomBytes(12),
        cipher = createCipheriv("aes-256-gcm", key, iv);
      cipher.setAAD(binding);
      const payload = Buffer.concat([cipher.update(JSON.stringify(e)), cipher.final()]);
      const name = path(e.event_id),
        tmp = name + "." + iv.toString("hex") + ".tmp";
      writeFileSync(tmp, Buffer.concat([iv, cipher.getAuthTag(), payload]), { mode: 0o600, flag: "wx", flush: true });
      renameSync(tmp, name);
      saved.add(e.event_id);
      return queue.enqueue(e);
    },
    get pending() {
      return queue.pending;
    },
    stats: () => {
      const metrics = queue.stats();
      return { ...metrics, dropped: metrics.dropped + rejected, on_disk: saved.size };
    },
    flush: queue.flush,
    close(ms?: number) {
      closed = true;
      return queue.close(ms);
    },
  };
}
