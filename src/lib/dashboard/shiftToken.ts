/**
 * Stage B2 (dashboard review 2026-11-29, SEC-001/SEC-002): the server secret behind a solo training.
 *
 * - Opaque row ids: every feed row (attack and noise alike) gets an id derived from the shift seed and the
 *   row's place in the timeline through an HMAC with this secret, so ids look random, carry no prefix and
 *   cannot be predicted or told apart.
 * - Guest shifts: a guest's training has no database row. Its state travels as a signed token (HMAC-SHA256,
 *   short-lived) that carries only the company, level, seed, start time and the elapsed times at which the
 *   attacks were dealt. The stories themselves are derived on the server from the seed WITH this secret, so
 *   the token names no story and the browser cannot compute one.
 *
 * The secret is DASHBOARD_SHIFT_SECRET (at least 16 characters). Without it, a key derived from the
 * service-role key is used, so a deployment needs no new setting; without either (a local run with no
 * Supabase), a per-process random key (guest tokens then live as long as the process). Never imported
 * by client code (check-client-answer-leak.mjs, shiftTimeline.leak.test.ts).
 */
import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { SoloDifficulty } from "./soloShift";
import { GUEST_HISTORY_CAP, TAG_PREFIX, storyTag } from "./dealHistory";

/**
 * The fallback key lives on globalThis: route handlers can be loaded as separate module instances (Next dev
 * compiles each route on its own), and a module-level key would make a token minted by /shift fail in /rows.
 * Production must set DASHBOARD_SHIFT_SECRET or SUPABASE_SERVICE_ROLE_KEY: separate serverless instances never
 * share a random key, so without one every guest training would break after its first request.
 */
const KEY_SLOT = Symbol.for("hts.dashboardShiftKey");
type KeyHolder = { [KEY_SLOT]?: Buffer };

export function shiftSecret(): Buffer {
  const env = process.env.DASHBOARD_SHIFT_SECRET;
  if (env && env.length >= 16) return Buffer.from(env, "utf8");
  const sr = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (sr) return createHmac("sha256", sr).update("hts:dashboard-shift:v1").digest();
  if (process.env.NODE_ENV === "production") {
    throw new Error("DASHBOARD_SHIFT_SECRET (or SUPABASE_SERVICE_ROLE_KEY) must be set in production");
  }
  const g = globalThis as KeyHolder;
  return (g[KEY_SLOT] ??= randomBytes(32));
}

/** HMAC-SHA256 of a label under the shift secret, as hex. */
export const secretHex = (label: string): string => createHmac("sha256", shiftSecret()).update(label).digest("hex");

/** The opaque id of the n-th row of a shift's timeline: 16 hex characters, no prefix, the same on every rebuild. */
export const rowKey = (shiftSeed: string, n: number): string => secretHex(`row:${shiftSeed}:${n}`).slice(0, 16);

// ── Guest token ────────────────────────────────────────────────────────────────

/** A guest training is at most 30 minutes; the token outlives it by a margin for the end-of-training report. */
export const GUEST_TOKEN_TTL_MS = 3 * 60 * 60 * 1000;

/** One attack dealt in a guest training (elapsed ms of the shift's streamed time). */
export interface GuestDeal {
  /** Elapsed ms when it was dealt. */
  at: number;
  /** Elapsed ms of the passing report that credited it. */
  ce?: number;
  /** Reports graded against it. */
  n?: number;
  /** Best passing score. */
  b?: number;
  /** EDR calls made while this deal was the newest (CODE-301): [host, choice, elapsed]. One per host per training. */
  x?: [string, number, number][];
}

export interface GuestShift {
  v: 1;
  /** Company id. */
  c: string;
  d: SoloDifficulty;
  /** Random shift seed (stories are derived from it with the secret). */
  s: string;
  /** Wall-clock start (ms). */
  t: number;
  deals: GuestDeal[];
  /** The guest's recent story ids from earlier trainings (sealed: the browser cannot read them). */
  h?: string;
  /** Elapsed ms at which the training ended (/end): every guest route refuses an ended training (PRO-022). */
  e?: number;
  /** The feed engine the training was started on (CODE-306, shiftTimeline.ts SHIFT_ENGINE). */
  ev?: number;
  /** ENG-012: /next refused a further attack (it would open after minute 22): the training has no more attacks. */
  z?: 1;
}

const b64 = (b: Buffer) => b.toString("base64url");

export function encodeGuestToken(g: GuestShift): string {
  const body = b64(Buffer.from(JSON.stringify(g), "utf8"));
  const sig = b64(createHmac("sha256", shiftSecret()).update(`guest:${body}`).digest());
  return `${body}.${sig}`;
}

/** The guest shift a token carries, or null (malformed, forged, expired). */
export function decodeGuestToken(token: unknown, now = Date.now(), ttl = GUEST_TOKEN_TTL_MS): GuestShift | null {
  if (typeof token !== "string" || token.length > 4000) return null;
  const [body, sig, extra] = token.split(".");
  if (!body || !sig || extra !== undefined) return null;
  const want = createHmac("sha256", shiftSecret()).update(`guest:${body}`).digest();
  let got: Buffer;
  try { got = Buffer.from(sig, "base64url"); } catch { return null; }
  if (got.length !== want.length || !timingSafeEqual(got, want)) return null;
  let g: GuestShift;
  try { g = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as GuestShift; } catch { return null; }
  if (!g || g.v !== 1 || typeof g.c !== "string" || typeof g.s !== "string" || typeof g.t !== "number" || !Array.isArray(g.deals)) return null;
  if (g.d !== "easy" && g.d !== "medium" && g.d !== "hard") return null;
  if (now - g.t > ttl || g.t > now + 60_000) return null;
  return g;
}

/** A fresh random seed. */
export const newSeed = (): string => randomBytes(12).toString("hex");

// ── Sealed values (a guest's history travels inside the token, encrypted) ──────

/** First byte of a tag-list history (a history sealed before ENG-002 is JSON and starts with "["). */
const SEAL_V2 = 0x02;
const sealKey = () => createHmac("sha256", shiftSecret()).update("hts:dashboard-shift:seal").digest();

/**
 * A guest's deal history (newest first, one entry per deal), sealed. ENG-002: up to GUEST_HISTORY_CAP deals, each
 * kept as its three-byte story tag (dealHistory.ts storyTag), so the history fits inside the guest token.
 */
export function sealIds(ids: string[]): string {
  const tags = ids.slice(0, GUEST_HISTORY_CAP).map(storyTag);
  const plain = Buffer.concat([Buffer.from([SEAL_V2]), ...tags.map(t => Buffer.from(t.slice(TAG_PREFIX.length), "hex"))]);
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", sealKey(), iv);
  const body = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]).toString("base64url");
}

/**
 * The deals a sealed history holds, newest first: story tags ("#a1b2c3", soloShift.storyIdsOf names them), or
 * the plain story ids of a history sealed before ENG-002 (a JSON list of at most 12).
 */
export function openIds(sealed: unknown): string[] {
  if (typeof sealed !== "string" || !sealed) return [];
  try {
    const buf = Buffer.from(sealed, "base64url");
    const d = createDecipheriv("aes-256-gcm", sealKey(), buf.subarray(0, 12));
    d.setAuthTag(buf.subarray(12, 28));
    const plain = Buffer.concat([d.update(buf.subarray(28)), d.final()]);
    if (plain[0] === SEAL_V2) {
      const out: string[] = [];
      for (let i = 1; i + 3 <= plain.length && out.length < GUEST_HISTORY_CAP; i += 3) out.push(TAG_PREFIX + plain.subarray(i, i + 3).toString("hex"));
      return out;
    }
    const ids = JSON.parse(plain.toString("utf8"));
    return Array.isArray(ids) ? ids.filter((x): x is string => typeof x === "string").slice(0, GUEST_HISTORY_CAP) : [];
  } catch { return []; }
}
