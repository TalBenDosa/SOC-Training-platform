/**
 * CODE-013: a guest training's token never goes into storage. The /edr tab grades its decision with the token
 * the dashboard tab holds in memory, asked for over a BroadcastChannel (same origin, same browser, never
 * stored): the dashboard answers while its training runs; with no answer the EDR tab says so and grades
 * nothing. Client-safe (no server imports).
 *
 * CODE-107: every ask names the training it is for (the case's `decide.training`, a non-secret fingerprint the
 * server put in the case), and a dashboard tab answers only for its own training: with two guest trainings in
 * two tabs, a decision is never graded with the other training's token.
 */
export const SHIFT_TOKEN_CHANNEL = "hts-shift-token";
/** How long the EDR tab waits for the dashboard tab's answer. */
export const TOKEN_ASK_MS = 1_500;
/** Where the dashboard keeps the answer-free EDR case for the EDR tab (page.tsx refreshEdrCase). */
export const EDR_CASE_KEY = "edr_live_investigation";
/**
 * The host the EDR tab opens on, written by the dashboard when the analyst opens it: `{ host, nonce, pending }`.
 * `pending` until the fleet for that request is stored under EDR_CASE_KEY (the tab shows a loading state).
 */
export const EDR_FOCUS_KEY = "edr_live_focus";
/** The solo EDR tab's heartbeat (epoch ms), written while it is open: the dashboard stops following without it. */
export const EDR_ALIVE_KEY = "edr_tab_alive";
/** How often the EDR tab writes its heartbeat, and how stale one may be. */
export const EDR_ALIVE_MS = 10_000;
/** Is a solo EDR tab open (a heartbeat within three beats)? */
export function edrTabAlive(now = Date.now()): boolean {
  try {
    const at = Number(typeof localStorage !== "undefined" ? localStorage.getItem(EDR_ALIVE_KEY) : NaN);
    return Number.isFinite(at) && now - at < 3 * EDR_ALIVE_MS;
  } catch { return false; }
}

type Ask = { type: "ask"; nonce: string; training: string };
type Answer = { type: "answer"; nonce: string; training: string; token: string };
/** CODE-301: the EDR tab recorded a guest's call; the server returned the training's new token. */
type Update = { type: "update"; training: string; token: string };

const channel = (): BroadcastChannel | null =>
  typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel(SHIFT_TOKEN_CHANNEL);

/**
 * The dashboard tab: answer token requests for its own running guest training, and take the newer token the EDR
 * tab got back when it recorded a call (`onUpdate`, for this tab's own training only). Returns the cleanup.
 */
export function answerShiftTokenRequests(current: () => { token: string; training: string } | null | undefined, onUpdate?: (token: string) => void): () => void {
  const ch = channel();
  if (!ch) return () => {};
  ch.onmessage = (e: MessageEvent) => {
    const u = e.data as Partial<Update> | null;
    if (u && u.type === "update" && typeof u.token === "string" && u.token && typeof u.training === "string") {
      if (current()?.training === u.training) onUpdate?.(u.token);
      return;
    }
    const m = e.data as Partial<Ask> | null;
    if (!m || m.type !== "ask" || typeof m.nonce !== "string" || typeof m.training !== "string" || !m.training) return;
    const cur = current();
    if (cur?.token && cur.training === m.training) {
      ch.postMessage({ type: "answer", nonce: m.nonce, training: cur.training, token: cur.token } satisfies Answer);
    }
  };
  return () => ch.close();
}

/** The training fingerprint of the EDR case the dashboard stored (when the asker does not pass one). */
export function storedCaseTraining(): string | null {
  try {
    const raw = typeof localStorage !== "undefined" ? localStorage.getItem(EDR_CASE_KEY) : null;
    const v = raw ? JSON.parse(raw) as unknown : null;
    const inv = (Array.isArray(v) ? v[0] : v) as { decide?: { training?: unknown } } | null;
    return typeof inv?.decide?.training === "string" && inv.decide.training ? inv.decide.training : null;
  } catch { return null; }
}

/** The EDR tab: hand the dashboard tab running `training` the token the server returned after a call. */
export function publishShiftToken(training: string, token: string): void {
  const ch = channel();
  if (!ch) return;
  ch.postMessage({ type: "update", training, token } satisfies Update);
  ch.close();
}

/**
 * The EDR tab: ask the dashboard tab running `training` for its token (null when no dashboard of that training
 * answers in time, or when the training is not known).
 */
export function requestShiftToken(opts: number | { timeoutMs?: number; training?: string | null } = {}): Promise<string | null> {
  const o = typeof opts === "number" ? { timeoutMs: opts } : opts;
  const timeoutMs = o.timeoutMs ?? TOKEN_ASK_MS;
  const training = o.training ?? storedCaseTraining();
  const ch = training ? channel() : null;
  if (!ch || !training) return Promise.resolve(null);
  const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
  return new Promise(resolve => {
    const done = (v: string | null) => { clearTimeout(timer); ch.close(); resolve(v); };
    const timer = setTimeout(() => done(null), timeoutMs);
    ch.onmessage = (e: MessageEvent) => {
      const m = e.data as Partial<Answer> | null;
      if (m && m.type === "answer" && m.nonce === nonce && m.training === training && typeof m.token === "string") done(m.token);
    };
    ch.postMessage({ type: "ask", nonce, training } satisfies Ask);
  });
}
