// SPDX-License-Identifier: Apache-2.0
import type { IncomingMessage, ServerResponse } from "node:http";
import { requestId, ProximusError } from "./core.js";
import { sanitizeTrafficEvent, type TrafficEvent, type TrafficMonitor, type WebMonitorOptions } from "./traffic.js";

type ExpressOptions = Pick<
  WebMonitorOptions,
  "route" | "deadlineMs" | "enforce" | "failureMode" | "queue" | "onError"
> & {
  host: string;
  context?: (
    request: IncomingMessage,
  ) => Pick<
    TrafficEvent,
    "actor_ref" | "session_ref" | "ip_source" | "client_ip" | "inputs" | "authentication_subject"
  >;
  signals?: (response: ServerResponse) => TrafficEvent["signals"];
};
/** Configure per route. Never read the body stream or trust forwarded identity implicitly. */
export function expressMonitoring(monitor: TrafficMonitor, options: ExpressOptions) {
  const notify = (e: unknown) => {
    try {
      options.onError(e);
    } catch {}
  };
  return async (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    const start = performance.now(),
      id = requestId();
    let event: TrafficEvent = {
      request_id: id,
      event_id: requestId(),
      occurred_at: new Date().toISOString(),
      method: (req.method ?? "OTHER") as TrafficEvent["method"],
      host: options.host,
      route: options.route,
      phase: "request",
    };
    let enforcement: TrafficEvent["enforcement"] = "observed",
      stop = 0;
    try {
      const { actor_ref, session_ref, ip_source, client_ip, inputs, authentication_subject } =
        options.context?.(req) ?? {};
      event = sanitizeTrafficEvent({
        ...event,
        actor_ref,
        session_ref,
        ip_source,
        client_ip,
        inputs,
        authentication_subject,
        inspection: inputs?.length ? "complete" : "metadata_only",
      });
      if (options.enforce) {
        const d = await monitor.evaluate(event, { signal: AbortSignal.timeout(options.deadlineMs ?? 400) });
        event.decision_id = d.id;
        event.inputs = [];
        event.inspection = "metadata_only";
        if (d.action !== "observe") {
          stop = 403;
          enforcement = "blocked";
        }
      }
    } catch (e) {
      notify(e);
      enforcement = "failed";
      if (options.enforce && options.failureMode !== "open") stop = 503;
    }
    res.setHeader("x-proximus-request-id", id);
    res.once("finish", () => {
      try {
        const outcome: TrafficEvent = {
          ...event,
          phase: "response",
          event_id: requestId(),
          occurred_at: new Date().toISOString(),
          enforcement,
          status: res.statusCode,
          duration_ms: Math.round(performance.now() - start),
          signals: options.signals?.(res),
        };
        if (options.queue) {
          if (!options.queue.enqueue(outcome)) notify(new ProximusError("Queue rejected outcome.", "DELIVERY_FAILED"));
        } else
          void monitor
            .report([outcome])
            .then(([r]) => {
              if (!r?.ok) notify(new ProximusError("Outcome rejected.", "DELIVERY_FAILED"));
            })
            .catch(notify);
      } catch (e) {
        notify(e);
      }
    });
    if (stop) {
      res.statusCode = stop;
      res.end();
      return;
    }
    next();
  };
}
