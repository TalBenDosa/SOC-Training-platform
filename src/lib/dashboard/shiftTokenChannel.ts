/**
 * CODE-013: a guest training's token never goes into storage. The /edr tab grades its decision with the token
 * the dashboard tab holds in memory, asked for over a BroadcastChannel (same origin, same browser, never
 * stored): the dashboard answers while its training runs; with no answer the EDR tab says so and grades
 * nothing. Client-safe (no server imports).
 */
export const SHIFT_TOKEN_CHANNEL = "hts-shift-token";
/** How long the EDR tab waits for the dashboard tab's answer. */
export const TOKEN_ASK_MS = 1_500;

type Ask = { type: "ask"; nonce: string };
type Answer = { type: "answer"; nonce: string; token: string };

const channel = (): BroadcastChannel | null =>
  typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel(SHIFT_TOKEN_CHANNEL);

/** The dashboard tab: answer token requests with the running guest training's token. Returns the cleanup. */
export function answerShiftTokenRequests(current: () => string | null | undefined): () => void {
  const ch = channel();
  if (!ch) return () => {};
  ch.onmessage = (e: MessageEvent) => {
    const m = e.data as Partial<Ask> | null;
    if (!m || m.type !== "ask" || typeof m.nonce !== "string") return;
    const token = current();
    if (token) ch.postMessage({ type: "answer", nonce: m.nonce, token } satisfies Answer);
  };
  return () => ch.close();
}

/** The EDR tab: ask the dashboard tab for the guest training's token (null when no dashboard answers in time). */
export function requestShiftToken(timeoutMs = TOKEN_ASK_MS): Promise<string | null> {
  const ch = channel();
  if (!ch) return Promise.resolve(null);
  const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
  return new Promise(resolve => {
    const done = (v: string | null) => { clearTimeout(timer); ch.close(); resolve(v); };
    const timer = setTimeout(() => done(null), timeoutMs);
    ch.onmessage = (e: MessageEvent) => {
      const m = e.data as Partial<Answer> | null;
      if (m && m.type === "answer" && m.nonce === nonce && typeof m.token === "string") done(m.token);
    };
    ch.postMessage({ type: "ask", nonce } satisfies Ask);
  });
}
