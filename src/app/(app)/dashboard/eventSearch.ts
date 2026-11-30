/**
 * Free-text SIEM search for the Live Event Feed.
 *
 * Complements (never replaces) the dropdown filters: an event is shown only if
 * it passes the dropdowns AND matches the search query (AND semantics - the
 * dropdown pass lives in EventFeed's `filtered` memo, this file owns the text
 * match).
 *
 * Search reads only what the analyst can see (TOOL-001 / NOISE-002, 2026-11-29). A real
 * SIEM searches the stored record, never an answer key, so:
 *  - the authored `description` (on a story row it states the conclusion) is never read when
 *    the row shows its own `displayDescription` (every live row does);
 *  - the ATT&CK technique / tactic is read only where the row shows it (mitreVisible: a
 *    detection); a raw log carries no technique in any product, and reading the hidden tag
 *    let `mitre:t` or `t1` list the attack's rows;
 *  - in `raw`, keys that carry the technique or tactic are skipped on rows that hide it.
 * When the caller passes the page's native renderer, the blob is the native record the
 * analyst reads (plus its wire line) instead of `raw`.
 *
 * Matching rules
 *  - Case-insensitive SUBSTRING across that flattened representation.
 *  - Optional `field:value` tokens (e.g. `source:okta`, `host:FIN-WS-11`) match
 *    a single field instead of the whole blob. Unknown prefixes fall back to a
 *    plain substring, so a stray colon in normal text never breaks the search.
 *  - Multiple whitespace-separated tokens are AND-ed together.
 *
 * Performance: the flattened blob is cached per event object in a WeakMap so a
 * re-render never re-stringifies, keeping the feed's filter pass O(n).
 */
import type { LiveEvent } from "./useLiveEvents";
import type { TelemetryEvent } from "@/lib/sim/types";
import { mitreVisible } from "@/lib/sim/mitreVisible";
import { nativeRows, type NativeRenderer } from "@/lib/logs/native/NativeLogContext";

/** The technique / tactic only where the row itself shows one (a detection). */
const shownTechnique = (ev: LiveEvent) => (mitreVisible(ev) ? ev.mitre_technique : undefined);
const shownTactic = (ev: LiveEvent) => (mitreVisible(ev) ? ev.mitre_tactic : undefined);

// `field:value` search keys → how to read that one field off an event.
const FIELD_ACCESSORS: Record<string, (ev: LiveEvent) => string | undefined> = {
  source:   (ev) => ev.feed_source ?? ev.source,
  host:     (ev) => ev.hostname,
  hostname: (ev) => ev.hostname,
  user:     (ev) => ev.user_email ?? ev.user?.email,
  ip:       (ev) => ev.src_ip,
  src:      (ev) => ev.src_ip,
  dst:      (ev) => ev.dst_ip,
  mitre:    shownTechnique,
  tactic:   shownTactic,
  rule:     (ev) => ev.ruleId,
  vendor:   (ev) => ev.vendor,
  event:    (ev) => ev.event_type,
  severity: (ev) => ev.severity,
};

/** Field keys the `field:value` syntax understands - exported for UI hints. */
export const SEARCH_FIELD_KEYS = Object.keys(FIELD_ACCESSORS);

/** Raw keys that hold an ATT&CK mapping (vendor technique / tactic fields, ECS threat.*). */
const MITRE_RAW_KEY = /technique|tactic|mitre|attack\.id|threat\.framework/i;

/** The values of `raw` a search may read: every leaf, minus the ATT&CK keys on a row that hides them. */
function rawValues(ev: LiveEvent): string {
  const gate = !mitreVisible(ev);
  const out: string[] = [];
  const walk = (o: unknown, key: string, depth: number) => {
    if (o === null || o === undefined || depth > 6) return;
    if (typeof o === "object") {
      for (const [k, v] of Object.entries(o as Record<string, unknown>)) walk(v, key ? `${key}.${k}` : k, depth + 1);
      return;
    }
    if (gate && MITRE_RAW_KEY.test(key)) return;
    out.push(String(o));
  };
  walk(ev.raw ?? {}, "", 0);
  return out.join(" ");
}

/** The native record's values and wire line (what the detail panel and Raw view show). */
function nativeValues(ev: LiveEvent, render: NativeRenderer): string | null {
  let view: ReturnType<NativeRenderer> = null;
  try { view = render(ev as TelemetryEvent); } catch { view = null; }
  if (!view) return null;
  const parts: string[] = [];
  for (const l of [view.log, ...(view.related ?? [])]) {
    for (const [k, v] of nativeRows(l.record)) parts.push(`${k} ${v}`);
    if (l.rawLine) parts.push(l.rawLine);
  }
  return parts.join(" ");
}

// Per-event cache of the lowercased flattened blob, one per renderer (null = no renderer).
// Keyed by the event object, so it is discarded automatically when the event leaves the feed.
const flatCache = new WeakMap<object, Map<NativeRenderer | null, string>>();

/** The lowercased text a free-text token is matched against (exported for tests). */
export function searchBlob(ev: LiveEvent, render?: NativeRenderer | null): string {
  const r = render ?? null;
  let per = flatCache.get(ev);
  const cached = per?.get(r);
  if (cached !== undefined) return cached;
  const parts: (string | undefined)[] = [
    // The description the detail panel shows (EventFeed: displayDescription ?? description). A
    // live row always has displayDescription, so a story row's authored text is never read; a
    // team log without one carries only its public description.
    ev.displayDescription ?? ev.description, ev.feed_source ?? ev.source, ev.hostname,
    ev.user_email, ev.user?.email, ev.user?.full_name,
    ev.src_ip, ev.dst_ip, ev.ruleId, shownTechnique(ev), shownTactic(ev),
    ev.vendor, ev.event_type,
  ];
  const record = (r ? nativeValues(ev, r) : null) ?? rawValues(ev);
  const text = `${parts.filter(Boolean).join(" ")} ${record}`.toLowerCase();
  if (!per) { per = new Map(); flatCache.set(ev, per); }
  per.set(r, text);
  return text;
}

/**
 * True if the event matches the free-text query. An empty/whitespace query
 * matches everything (search is inactive). `render` (the page's native renderer)
 * makes the free text search the native record the analyst reads.
 */
export function eventMatchesSearch(ev: LiveEvent, query: string, render?: NativeRenderer | null): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const tokens = q.split(/\s+/);
  let flat: string | null = null;
  for (const token of tokens) {
    const colon = token.indexOf(":");
    if (colon > 0) {
      const key = token.slice(0, colon);
      const val = token.slice(colon + 1);
      const accessor = FIELD_ACCESSORS[key];
      if (accessor) {
        if (!val) continue; // "source:" with no value yet → ignore this token
        const fieldVal = (accessor(ev) ?? "").toLowerCase();
        if (!fieldVal.includes(val)) return false;
        continue;
      }
      // Unknown prefix (e.g. a timestamp, a "T1071:x" fragment) → plain substring.
    }
    if (flat === null) flat = searchBlob(ev, render);
    if (!flat.includes(token)) return false;
  }
  return true;
}

/**
 * The MITRE dropdown's options: only techniques a row in the feed SHOWS (a detection's
 * technique). The tag a raw log hides must not become a filter option (TOOL-001).
 * A selected value stays listed so an applied saved search still reads in the control.
 */
export function visibleMitreOptions(events: readonly LiveEvent[], selected?: string): string[] {
  const set = new Set<string>();
  for (const e of events) { const t = shownTechnique(e); if (t) set.add(t); }
  if (selected && selected !== "all") set.add(selected);
  return [...set].sort();
}

/**
 * The page's MITRE dropdown as a search token: the feed then matches the technique only on
 * rows that show it (the `mitre:` accessor), never on a raw log's hidden tag.
 */
export function withMitreToken(search: string, mitreFilter: string): string {
  if (!mitreFilter || mitreFilter === "all") return search;
  const token = `mitre:${mitreFilter.toLowerCase()}`;
  return search.trim() ? `${search} ${token}` : token;
}
