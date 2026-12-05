import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * Paddle webhook signature check (Paddle Billing).
 *
 * Every notification carries `Paddle-Signature: ts=<unix seconds>;h1=<hex>`.
 * The signed string is `<ts>:<raw body>` and the digest is HMAC-SHA256 keyed
 * with the notification destination's secret. The body must be the bytes
 * exactly as received — parsing and re-serialising it changes the digest.
 * https://developer.paddle.com/webhooks/about/signature-verification
 *
 * More than one `h1` can be present while a secret is being rotated, so any
 * match is accepted. The timestamp is checked too: a captured request replayed
 * later is refused. Paddle's own SDKs allow 5 seconds; a slow cold start can
 * exceed that, so the window here is wider but still short.
 */
export const SIGNATURE_TOLERANCE_SECONDS = 300;

export type SignatureResult =
  | { ok: true }
  | { ok: false; reason: "missing" | "malformed" | "expired" | "mismatch" };

export function verifyPaddleSignature(args: {
  rawBody: string;
  header: string | null | undefined;
  secret: string;
  /** Unix seconds; injectable for tests. */
  now?: number;
  toleranceSeconds?: number;
}): SignatureResult {
  const { rawBody, header, secret } = args;
  if (!header) return { ok: false, reason: "missing" };

  let ts = "";
  const signatures: string[] = [];
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 1) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key === "ts") ts = value;
    else if (key === "h1") signatures.push(value.toLowerCase());
  }
  if (!/^\d{1,12}$/.test(ts) || signatures.length === 0) return { ok: false, reason: "malformed" };
  if (signatures.some(s => !/^[0-9a-f]{64}$/.test(s))) return { ok: false, reason: "malformed" };

  const now = args.now ?? Math.floor(Date.now() / 1000);
  const tolerance = args.toleranceSeconds ?? SIGNATURE_TOLERANCE_SECONDS;
  if (Math.abs(now - Number(ts)) > tolerance) return { ok: false, reason: "expired" };

  const expected = createHmac("sha256", secret).update(`${ts}:${rawBody}`, "utf8").digest();
  for (const s of signatures) {
    // Both buffers are 32 bytes (checked above), so timingSafeEqual cannot throw.
    if (timingSafeEqual(expected, Buffer.from(s, "hex"))) return { ok: true };
  }
  return { ok: false, reason: "mismatch" };
}
