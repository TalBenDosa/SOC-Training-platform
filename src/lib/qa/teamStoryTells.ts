/**
 * The tell check: does a Team Training story's attack row differ from its look-alike rows and from the feed's
 * ordinary rows in a way that has nothing to do with the attack?
 *
 * Three blind test rounds on one story each found a tell of this kind, every one made by a fix to the round before:
 * access key ids ending EXAMPLE only on story rows, a console user missing only on story rows, a console location
 * block only on rows with a foreign address. A trainee who spots such a mark sorts the feed without reading a record.
 *
 * For one built team timeline and one pinned story, per data source (the row's vendor), three groups are compared:
 *   attack      the story's rows a trainee must flag
 *   twin        the story's own look-alike and context rows
 *   background  the feed's ordinary rows (noise and tickets; other attacks are left out, they are nobody's baseline)
 * in two layers the trainee reads, the console fields of the public body and the paths of the native record, and in
 * one the trainee does not read but that is on the wire (the raw block; reported, never failed: a pool row written
 * years ago carries fewer raw keys than an emitter's row, and the native module fills the record in either way).
 *
 * A field fails when it is on attack rows and on no twin and no background row ("attack only"), when it is on every
 * twin and on nine background rows in ten but on no attack row ("missing on attack"), or when it is on story rows and
 * on no background row although the source has background rows ("story only"). What an operation carries in its own
 * request and response is not compared here: the round tests compare that between two rows of one operation.
 *
 * Value shapes, for the tells already met: the suffix class of access key ids, the length class of a user agent of a
 * family both sides use, and the console severity of one operation on the attack side and on the benign side (every
 * product whose record names its operation: CloudTrail, GuardDuty, Cloud Audit Logs, Kubernetes audit, Azure logs).
 *
 * Blind spots: one seed per story and company (a background field the seed did not draw reads as absent); values are
 * compared only for the shapes listed; a story with no twin and no background row of a source cannot be compared and
 * is reported as such.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { nativeView, stackFor } from "@/lib/logs/native";
import type { TimelineEntry } from "@/lib/team/buildTimeline";

export type TellGroup = "attack" | "twin" | "background";
export type TellLayer = "console" | "native" | "raw" | "shape";
export interface TellFinding {
  source: string; layer: TellLayer; field: string;
  rule: "attack only" | "missing on attack" | "story only" | "missing on story" | "key suffix" | "user agent length" | "severity";
  /** rows that carry the field, of rows in the group */
  counts: Record<TellGroup, [number, number]>;
  detail?: string;
}
/**
 * A difference that is allowed to stand. "by design": the field differs because of what the attack does, in the
 * product's own shape. "owed": a real mark that this check found and that is not the story's to fix (a pool row, an
 * engine generator); it stays listed until its owner fixes it, and the test prints it.
 */
export interface TellAllow { source: string; layer: TellLayer; field: string | RegExp; kind: "by design" | "owed"; reason: string; /** The vendor's own page that states it (a product claim), or the engine file (an engine rule). */ url: string }

type R = Record<string, unknown>;
const ALWAYS = new Set(["id", "ts", "tier", "description", "severity", "source", "vendor", "event_type", "raw"]);
/** What an operation carries of its own: compared between two rows of one operation, not across a source. */
const PAYLOAD = /^(requestParameters|responseElements|additionalEventData|serviceEventDetails|resources|detail\.resource|resource|detail\.service\.additionalInfo|service\.additionalInfo)(\.|$)/;
const RAW_PAYLOAD = /^(aws\.cloudtrail\.(requestParameters|request_parameters|responseElements|response_elements|additionalEventData|additional_event_data|resources|flattened)|aws\.guardduty\.resource|servicenow)(\.|$)/;

const isObj = (v: unknown): v is R => !!v && typeof v === "object" && !Array.isArray(v);
function paths(v: unknown, p = "", out: string[] = []): string[] {
  if (Array.isArray(v)) { if (v.some(isObj)) for (const x of v) paths(x, `${p}[]`, out); else out.push(p); }
  else if (isObj(v)) { const ks = Object.keys(v); if (!ks.length) out.push(p); for (const k of ks) paths(v[k], p ? `${p}.${k}` : k, out); }
  else if (v !== undefined && v !== null) out.push(p);
  return out;
}
const collapse = (ps: string[], payload: RegExp) => [...new Set(ps.map(x => { const m = payload.exec(x); return m ? m[1] : x.replace(/\.\d+(?=\.|$)/g, ".N"); }))];

interface Row { group: TellGroup; source: string; console: string[]; native: string[]; raw: string[]; record: R | null; body: R; op?: string; ua?: string }

/**
 * The operation a record is about: the call a CloudTrail record names, the type of a finding, the method of a Cloud
 * Audit Logs entry, the verb and resource of a Kubernetes audit event, the operation of an Azure Activity Log or
 * resource log record.
 */
function opOf(record: R | null): string | undefined {
  const r = (isObj(record?.detail) ? record!.detail : record) as R | null;
  const proto = isObj(r?.protoPayload) ? (r!.protoPayload as R) : null;
  const ref = isObj(r?.objectRef) ? (r!.objectRef as R) : null;
  const k8s = typeof r?.verb === "string" && ref ? [r.verb, ref.resource, ref.subresource].filter(x => typeof x === "string" && x).join(" ") : undefined;
  // An endpoint product's streamed record names its delivery ("Publish"), not what the machine did.
  const azure = typeof r?.category === "string" && r.category.startsWith("AdvancedHunting-") ? undefined : r?.operationName ?? r?.OperationName;
  const v = r?.eventName ?? r?.type ?? proto?.methodName ?? k8s ?? azure;
  return typeof v === "string" ? v : undefined;
}

function rowsOf(timeline: TimelineEntry[], storyEventIds: Set<string>, companyId: string): Row[] {
  const stack = stackFor(companyId);
  const out: Row[] = [];
  for (const entry of timeline) {
    if (entry.channel !== "feed") continue;
    const a = (entry.answer ?? {}) as R, body = entry.body as R;
    const original = String(a.original_id ?? "").replace(/__\d+$/, "");
    const mine = storyEventIds.has(original) && a.origin === "story";
    const verdict = String(a.expected_verdict ?? "benign");
    const group: TellGroup | null = mine ? (verdict === "tp" || verdict === "escalate" ? "attack" : "twin")
      : a.origin === "noise" || a.origin === "itsm" ? "background" : null;
    if (!group) continue;
    const view = nativeView(body as unknown as TelemetryEvent, companyId, stack);
    const record = (view?.log.record ?? null) as R | null;
    const cons = Object.keys(body).filter(k => !ALWAYS.has(k)).flatMap(k => isObj(body[k]) ? [k, ...Object.keys(body[k] as R).map(x => `${k}.${x}`)] : [k]);
    const ua = (isObj(record) && typeof record.userAgent === "string" ? record.userAgent : undefined);
    out.push({
      group, source: String(body.vendor ?? body.source ?? "?"), console: cons, body,
      native: record && typeof record === "object" ? collapse(paths(record), PAYLOAD) : [],
      raw: collapse(Object.keys((body.raw ?? {}) as R), RAW_PAYLOAD), record, op: opOf(record), ua,
    });
  }
  return out;
}

const KEY_ID = /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g;
const suffixClass = (k: string) => (k.endsWith("EXAMPLE") ? "EXAMPLE" : "other");
const uaFamily = (ua: string) => ua.split(/[\/\s]/)[0].toLowerCase();
const uaLength = (ua: string) => (ua.length <= 40 ? "short" : "long");

export interface TellReport { findings: TellFinding[]; info: TellFinding[]; groups: Record<string, Record<TellGroup, number>>; notCompared: string[] }

/** Compare one pinned story's rows with their twins and with the feed's ordinary rows. */
export function findTells(timeline: TimelineEntry[], storyEventIds: Set<string>, companyId: string): TellReport {
  const rows = rowsOf(timeline, storyEventIds, companyId);
  const findings: TellFinding[] = [], info: TellFinding[] = [], notCompared: string[] = [];
  const groups: Record<string, Record<TellGroup, number>> = {};
  const sources = [...new Set(rows.filter(r => r.group === "attack").map(r => r.source))];
  for (const source of sources) {
    const of = (g: TellGroup) => rows.filter(r => r.source === source && r.group === g);
    const A = of("attack"), T = of("twin"), B = of("background");
    groups[source] = { attack: A.length, twin: T.length, background: B.length };
    if (!T.length && !B.length) { notCompared.push(source); continue; }
    for (const layer of ["console", "native", "raw"] as const) {
      const has = (set: Row[], f: string) => set.filter(r => r[layer].includes(f)).length;
      for (const f of new Set([...A, ...T, ...B].flatMap(r => r[layer]))) {
        const a = has(A, f), t = has(T, f), b = has(B, f);
        const counts = { attack: [a, A.length], twin: [t, T.length], background: [b, B.length] } as TellFinding["counts"];
        const rule: TellFinding["rule"] | null =
          a > 0 && t === 0 && b === 0 ? "attack only"
          : a === 0 && t === T.length && B.length >= 3 && b / B.length >= 0.9 ? (T.length ? "missing on attack" : "missing on story")
          : a === 0 && T.length > 0 && t === T.length && !B.length ? "missing on attack"
          : a + t > 0 && b === 0 && B.length >= 3 && t > 0 && a > 0 ? "story only"
          : a === 0 && t === 0 && B.length >= 3 && b / B.length >= 0.9 ? "missing on story"
          : null;
        // A native path that the story's attack rows and look-alike rows share and this seed's background lacks sorts no
        // attack row from a look-alike (a service's own AssumeRole, an instance's session): reported, not failed. On the
        // console layer the same pattern fails: console fields are the engine's, and a field only story rows carry is a mark.
        if (rule) (layer === "raw" || (layer === "native" && rule === "story only") ? info : findings).push({ source, layer, field: f, rule, counts });
      }
    }
    // Access key ids: one suffix class on the story's rows and another on the feed's is a mark on the story.
    const keys = (set: Row[]) => new Set(set.flatMap(r => JSON.stringify(r.record ?? r.body).match(KEY_ID) ?? []).map(suffixClass));
    const kS = keys([...A, ...T]), kA = keys(A), kT = keys(T), kB = keys(B);
    const disjoint = (x: Set<string>, y: Set<string>) => x.size > 0 && y.size > 0 && ![...x].some(v => y.has(v));
    const count = (set: Row[], cls: string): [number, number] => [set.filter(r => (JSON.stringify(r.record ?? r.body).match(KEY_ID) ?? []).some(k => suffixClass(k) === cls)).length, set.length];
    if (disjoint(kS, kB) || disjoint(kA, kT)) {
      const cls = [...kA][0] ?? [...kS][0];
      findings.push({ source, layer: "shape", field: "access key id suffix", rule: "key suffix", counts: { attack: count(A, cls), twin: count(T, cls), background: count(B, cls) }, detail: `attack ${[...kA]}, twin ${[...kT]}, background ${[...kB]}` });
    }
    // A client family both sides use, in a length only the attack side shows (a short hand-typed string against the real long one).
    const uaOf = (set: Row[]) => { const m = new Map<string, Set<string>>(); for (const r of set) if (r.ua) m.set(uaFamily(r.ua), (m.get(uaFamily(r.ua)) ?? new Set()).add(uaLength(r.ua))); return m; };
    const uA = uaOf(A), uO = uaOf([...T, ...B]);
    for (const [family, lens] of uA) {
      const other = uO.get(family);
      if (!other) continue;
      const odd = [...lens].filter(l => !other.has(l));
      if (odd.length) findings.push({ source, layer: "shape", field: `user agent ${family}`, rule: "user agent length", counts: { attack: [A.filter(r => r.ua && uaFamily(r.ua) === family).length, A.length], twin: [T.filter(r => r.ua && uaFamily(r.ua) === family).length, T.length], background: [B.filter(r => r.ua && uaFamily(r.ua) === family).length, B.length] }, detail: `attack ${odd}, others ${[...other]}` });
    }
    // One operation, one console severity: the attack row's level is a level a benign row of the same operation shows.
    for (const op of new Set(A.map(r => r.op).filter((x): x is string => !!x))) {
      const sev = (set: Row[]) => new Set(set.filter(r => r.op === op).map(r => String(r.body.severity)));
      const sA = sev(A), sT = sev(T), sB = sev(B);
      const against = sT.size ? sT : sB;
      if (!against.size) continue;
      const odd = [...sA].filter(s => !against.has(s));
      if (odd.length) findings.push({ source, layer: "shape", field: `severity of ${op}`, rule: "severity", counts: { attack: [A.filter(r => r.op === op).length, A.length], twin: [T.filter(r => r.op === op).length, T.length], background: [B.filter(r => r.op === op).length, B.length] }, detail: `attack ${[...sA]}, ${sT.size ? "twin" : "background"} ${[...against]}` });
    }
  }
  return { findings, info, groups, notCompared };
}

export function allowed(f: TellFinding, allow: TellAllow[]): TellAllow | undefined {
  return allow.find(x => x.source === f.source && x.layer === f.layer && (typeof x.field === "string" ? x.field === f.field : x.field.test(f.field)));
}
