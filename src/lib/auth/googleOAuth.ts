import "server-only";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Our own "Sign in with Google" (Tal, 2026-12-07). In production it signs in EXISTING accounts only:
 * registration stays an access code or an invitation (handle_new_user).
 *
 * Why not Supabase's hosted Google flow: there Google's account chooser says "continue to
 * <project>.supabase.co", a domain the learner has never heard of. Teaching people to sign in
 * through a strange domain is exactly what a phishing page relies on, so the platform runs the
 * OAuth leg itself: Google sends the learner back to OUR domain (/auth/google/callback), the
 * chooser names our domain (and, once Google has verified the brand, our name and logo), and
 * Supabase only receives the resulting Google ID token (auth.signInWithIdToken).
 *
 * Authorization code flow with PKCE (S256), a random `state` and a `nonce`, all kept in one
 * short-lived httpOnly cookie scoped to /auth/google. Google gets SHA-256(nonce); Supabase gets
 * the raw nonce and checks the ID token's claim against its hash. The client secret stays on the
 * server (env GOOGLE_OAUTH_CLIENT_SECRET); the client id must also be listed in the Supabase
 * Google provider ("Client IDs") so Supabase accepts tokens issued to it.
 */

export const GOOGLE_COOKIE = "hts_google_oauth";
export const GOOGLE_COOKIE_PATH = "/auth/google";
export const GOOGLE_COOKIE_MAX_AGE_S = 600;
const AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";

/**
 * Where to land after sign-in: a same-origin relative path only (no "//" or "/\", no control
 * characters or whitespace, which URL parsing would strip), else /welcome. Mirrors /auth/callback.
 */
export function safeAuthNext(raw: string | null | undefined): string {
  if (!raw || !/^\/(?![/\\])/.test(raw) || /[\s\u0000-\u001f\u007f]/.test(raw)) return "/welcome";
  return raw;
}

export type GoogleConfig = { clientId: string; clientSecret: string };

export function googleConfig(env: NodeJS.ProcessEnv = process.env): GoogleConfig | null {
  const clientId = (env.GOOGLE_OAUTH_CLIENT_ID ?? "").trim();
  const clientSecret = (env.GOOGLE_OAUTH_CLIENT_SECRET ?? "").trim();
  return clientId && clientSecret ? { clientId, clientSecret } : null;
}

/** What the start route remembers until Google sends the learner back. */
export type GoogleFlow = { state: string; nonce: string; verifier: string; next: string; enterprise: boolean; at: number };

const b64url = (b: Buffer) => b.toString("base64url");
const random = () => b64url(randomBytes(32));
export const sha256Hex = (s: string) => createHash("sha256").update(s).digest("hex");
const challengeOf = (verifier: string) => b64url(createHash("sha256").update(verifier).digest());

export function newFlow(next: string, enterprise: boolean, now = Date.now()): GoogleFlow {
  return { state: random(), nonce: random(), verifier: random(), next, enterprise, at: now };
}

export function encodeFlow(flow: GoogleFlow): string {
  return b64url(Buffer.from(JSON.stringify(flow), "utf8"));
}

/** Parses the cookie; anything malformed or older than the cookie's lifetime is null. */
export function decodeFlow(raw: string | undefined, now = Date.now()): GoogleFlow | null {
  if (!raw) return null;
  try {
    const f = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as Partial<GoogleFlow>;
    if (typeof f.state !== "string" || typeof f.nonce !== "string" || typeof f.verifier !== "string"
      || typeof f.next !== "string" || typeof f.enterprise !== "boolean" || typeof f.at !== "number") return null;
    if (now - f.at > GOOGLE_COOKIE_MAX_AGE_S * 1000 || f.at > now + 60_000) return null;
    return f as GoogleFlow;
  } catch {
    return null;
  }
}

/** Constant-time comparison of the state Google echoed with the one we stored. */
export function stateMatches(expected: string, got: string | null): boolean {
  if (!got) return false;
  const a = Buffer.from(expected), b = Buffer.from(got);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function googleAuthUrl(cfg: GoogleConfig, flow: GoogleFlow, redirectUri: string): string {
  const q = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid email profile",
    state: flow.state,
    nonce: sha256Hex(flow.nonce),
    code_challenge: challengeOf(flow.verifier),
    code_challenge_method: "S256",
    // Always the account chooser, so a shared lab PC never silently reuses the previous student's Google session.
    prompt: "select_account",
  });
  return `${AUTH_ENDPOINT}?${q}`;
}

/** Trades the one-time code for Google's ID token. Null on any failure (never throws). */
export async function exchangeGoogleCode(cfg: GoogleConfig, code: string, verifier: string, redirectUri: string, fetchImpl: typeof fetch = fetch): Promise<string | null> {
  try {
    const res = await fetchImpl(TOKEN_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        code,
        code_verifier: verifier,
        redirect_uri: redirectUri,
        grant_type: "authorization_code",
      }),
      signal: AbortSignal.timeout(10_000),
      cache: "no-store",
    });
    if (!res.ok) return null;
    const body = (await res.json()) as { id_token?: unknown };
    return typeof body.id_token === "string" && body.id_token ? body.id_token : null;
  } catch {
    return null;
  }
}
