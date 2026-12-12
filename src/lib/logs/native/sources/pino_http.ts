/**
 * Node.js application request log written by pino-http (card: docs/log-schemas/app-pino-http.md).
 *
 * pino writes one JSON object per line: its own keys `level` (30 info, 40 warn, 50 error), `time`, `pid`, `hostname`,
 * `msg`, and pino-http adds `req` (id, method, url, query, params, headers, remoteAddress, remotePort), `res`
 * (statusCode, headers) and `responseTime` in milliseconds; "request completed" is its default message for a finished
 * request. https://github.com/pinojs/pino-http (README: example output, serializers, customProps);
 * https://getpino.io/#/docs/api (level, time, pid, hostname, msg, timestamp option).
 * `time` is epoch milliseconds by default; a service that sets `timestamp: pino.stdTimeFunctions.isoTime` writes an
 * ISO string, and the module keeps whichever form the row was authored with.
 * Properties the service adds per request through pino-http's `customProps` (here the GraphQL operation summary)
 * are its own: they sit at the top level under the name the service chose.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { KindSchema, NativeCtx, NativeLog, NativeSource, UseCase } from "../types";

type Rec = Record<string, unknown>;

const KIND: KindSchema = {
  required: ["level", "time", "pid", "hostname", "req.id", "req.method", "req.url", "res.statusCode", "responseTime", "msg"],
  optional: ["req.query", "req.params", "req.remoteAddress", "req.remotePort", "req.headers", "res.headers", "err"],
  openPrefixes: ["req.headers", "res.headers", "req.query", "req.params", "err", "graphql"],
};

export function kindOf(r: Rec): string | null {
  return typeof r.level === "number" && r.req && typeof r.req === "object" && r.res && typeof r.res === "object" ? "request" : null;
}
export function isPinoHttp(ev: TelemetryEvent): boolean { return (ev.source as string) === "app_log" && /pino/i.test(ev.vendor ?? ""); }

/** "a.b.c": v → { a: { b: { c: v } } }, merged into `into`. */
function setPath(into: Rec, path: string[], v: unknown): void {
  let o = into;
  for (const k of path.slice(0, -1)) { if (!o[k] || typeof o[k] !== "object") o[k] = {}; o = o[k] as Rec; }
  o[path[path.length - 1]] = v;
}

function fromTelemetry(ev: TelemetryEvent, _ctx: NativeCtx): NativeLog | null {
  if (!isPinoHttp(ev)) return null;
  const r = (ev.raw ?? {}) as Rec;
  const timeMs = Date.parse(ev.ts);
  if (!Number.isFinite(timeMs)) return null;
  const record: Rec = {};
  // req.headers.<name> keys: the header name is one key (it may hold dots in theory, never here).
  for (const [k, v] of Object.entries(r)) {
    if (v === undefined || v === null) continue;
    const m = /^(req|res)\.headers\.(.+)$/.exec(k);
    if (m) { setPath(record, [m[1], "headers", m[2]], v); continue; }
    if (k.startsWith("graphql.errors.")) { setPath(record, ["graphql", "errors", k.slice("graphql.errors.".length)], v); continue; }
    setPath(record, k.split("."), v);
  }
  const req = (record.req ?? {}) as Rec, res = (record.res ?? {}) as Rec;
  if (req.method === undefined && ev.network?.method) req.method = ev.network.method;
  if (req.url === undefined && ev.network?.url) { try { const u = new URL(ev.network.url); req.url = u.pathname + u.search; } catch { /* keep none */ } }
  if (res.statusCode === undefined && ev.network?.status !== undefined) res.statusCode = ev.network.status;
  record.req = req; record.res = res;
  // The row's clock (the shift rebases it), in the form it was authored in.
  record.time = typeof r.time === "number" ? timeMs : new Date(timeMs).toISOString();
  // The forwarded client address follows the row's (re-homed) source address.
  if (ev.src_ip && (req.headers as Rec | undefined)?.["x-forwarded-for"]) (req.headers as Rec)["x-forwarded-for"] = ev.src_ip;
  for (const k of KIND.required) {
    const v = k.split(".").reduce<unknown>((o, p) => (o && typeof o === "object" ? (o as Rec)[p] : undefined), record);
    if (v === undefined) return null;
  }
  return { sourceId: "pino_http", kind: "request", format: "ndjson", record, rawLine: JSON.stringify(record), timeMs };
}

const useCases: UseCase[] = [
  {
    id: "pino_http.server-errors", title: "Requests the service logged at warn or error",
    sourceId: "pino_http", severity: "low", mitre: ["T1190"],
    description: "pino-http logs a request at level 40 (warn) or 50 (error) when the service marks it so (a 4xx / 5xx by default, or an application error carried in a 200). A run of them from one forwarded address is probing.",
    logic: "// LogQL (Loki)\n{app=\"graphql\"} | json | level >= 40 | line_format \"{{.req_headers_x_forwarded_for}} {{.req_url}} {{.res_statusCode}}\"",
    match: { field: "level", op: "gte", value: 40 },
    falsePositives: ["A client release with a bug that sends malformed requests"],
  },
  {
    id: "pino_http.graphql-alias-batch", title: "GraphQL document with many aliases in one request",
    sourceId: "pino_http", severity: "medium", mitre: ["T1110"],
    description: "The service's own operation summary (customProps) shows a document that repeated one operation under dozens of aliases: one HTTP request, many guesses. Rate limits that count requests never see it.",
    logic: "// LogQL (Loki)\n{app=\"graphql\"} | json | graphql_aliasCount > 20",
    match: { field: "graphql.aliasCount", op: "gt", value: 20 },
    falsePositives: ["A dashboard page that loads many widgets in one batched query (aliases of read operations, no errors)"],
  },
];

export const source: NativeSource = {
  schema: { sourceId: "pino_http", category: "app_log", card: "app-pino-http.md", product: "Node.js service log (pino-http)", format: "ndjson",
    vendorMatch: ["pino"], telemetrySources: ["app_log"], kinds: { request: KIND } },
  fromTelemetry,
  useCases,
};
