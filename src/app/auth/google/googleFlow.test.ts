/**
 * "Sign in with Google" on our own domain (src/lib/auth/googleOAuth.ts): Google returns to OUR
 * callback, never <project>.supabase.co; state / PKCE / nonce hold; sign-in only (registration stays
 * closed), and never on a white-label domain.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { createHash } from "node:crypto";

const state = {
  idTokenCalls: [] as { provider: string; token: string; nonce: string }[],
  idTokenError: null as null | { message: string },
  tokenBody: { id_token: "google-id-token" } as object,
  tokenOk: true,
  tokenRequests: [] as URLSearchParams[],
};
vi.mock("@/lib/supabase/server", () => ({
  getSupabaseServerClient: async () => ({
    auth: {
      signInWithIdToken: async (c: { provider: string; token: string; nonce: string }) => {
        state.idTokenCalls.push(c);
        return state.idTokenError
          ? { data: { user: null, session: null }, error: state.idTokenError }
          : { data: { user: { id: "u-g" }, session: { access_token: "t" } }, error: null };
      },
    },
  }),
}));
vi.mock("@/lib/brand/server", () => ({
  brandForHost: async (host: string) => ({ whiteLabel: host === "learn.college.example" }),
}));

const start = (await import("./start/route")).GET;
const callback = (await import("./callback/route")).GET;
const { GOOGLE_COOKIE, decodeFlow, encodeFlow, newFlow, sha256Hex, safeAuthNext } = await import("@/lib/auth/googleOAuth");

const ORIGIN = "https://hackthesoc.app";

async function begin(query = "next=/welcome") {
  const res = await start(new NextRequest(`${ORIGIN}/auth/google/start?${query}`, { headers: { host: "hackthesoc.app" } }));
  const loc = new URL(res.headers.get("location")!);
  const cookie = res.cookies.get(GOOGLE_COOKIE)!;
  return { res, loc, cookie, flow: decodeFlow(cookie.value)! };
}

function finish(cookieValue: string | null, query: string) {
  const headers: Record<string, string> = { host: "hackthesoc.app" };
  if (cookieValue) headers.cookie = `${GOOGLE_COOKIE}=${cookieValue}`;
  return callback(new NextRequest(`${ORIGIN}/auth/google/callback?${query}`, { headers }));
}

beforeEach(() => {
  state.idTokenCalls = []; state.idTokenError = null;
  state.tokenBody = { id_token: "google-id-token" }; state.tokenOk = true; state.tokenRequests = [];
  vi.stubEnv("GOOGLE_OAUTH_CLIENT_ID", "client-123.apps.googleusercontent.com");
  vi.stubEnv("GOOGLE_OAUTH_CLIENT_SECRET", "test-secret-not-real");
  vi.stubGlobal("fetch", async (_url: string, init: { body: URLSearchParams }) => {
    state.tokenRequests.push(new URLSearchParams(init.body));
    return new Response(JSON.stringify(state.tokenBody), { status: state.tokenOk ? 200 : 400 });
  });
});

describe("/auth/google/start", () => {
  it("sends the browser to Google with OUR callback, PKCE S256, a hashed nonce and the account chooser", async () => {
    const { loc, cookie, flow } = await begin();
    expect(loc.origin + loc.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    const p = loc.searchParams;
    expect(p.get("redirect_uri")).toBe(`${ORIGIN}/auth/google/callback`);
    expect(p.get("redirect_uri")).not.toContain("supabase.co");
    expect(p.get("client_id")).toBe("client-123.apps.googleusercontent.com");
    expect(p.get("scope")).toBe("openid email profile");
    expect(p.get("prompt")).toBe("select_account");
    expect(p.get("state")).toBe(flow.state);
    expect(p.get("nonce")).toBe(sha256Hex(flow.nonce));
    expect(p.get("code_challenge_method")).toBe("S256");
    expect(p.get("code_challenge")).toBe(createHash("sha256").update(flow.verifier).digest("base64url"));
    expect(loc.toString()).not.toContain("test-secret-not-real");
    expect(cookie.httpOnly).toBe(true);
    expect(cookie.sameSite).toBe("lax");
    expect(cookie.path).toBe("/auth/google");
    expect(cookie.secure).toBe(true);
  });

  it("an outside `next` is replaced by /welcome", async () => {
    for (const bad of ["https://evil.example/", "//evil.example", "/\\evil.example", "/\tx"]) expect(safeAuthNext(bad)).toBe("/welcome");
    expect(safeAuthNext("/rooms")).toBe("/rooms");
    const { flow } = await begin(`next=${encodeURIComponent("//evil.example")}`);
    expect(flow.next).toBe("/welcome");
  });

  it("refuses on a white-label domain and when Google is not configured", async () => {
    const wl = await start(new NextRequest("https://learn.college.example/auth/google/start", { headers: { host: "learn.college.example" } }));
    expect(wl.headers.get("location")).toBe("https://learn.college.example/login?oauth=failed");
    vi.stubEnv("GOOGLE_OAUTH_CLIENT_SECRET", "");
    const off = await start(new NextRequest(`${ORIGIN}/auth/google/start`, { headers: { host: "hackthesoc.app" } }));
    expect(off.headers.get("location")).toBe(`${ORIGIN}/login?oauth=failed`);
  });
});

describe("/auth/google/callback", () => {
  it("trades the code with the verifier, gives Supabase the RAW nonce, and lands on `next`", async () => {
    const { cookie, flow } = await begin("next=/rooms");
    const res = await finish(cookie.value, `code=c1&state=${flow.state}`);
    expect(res.headers.get("location")).toBe(`${ORIGIN}/rooms`);
    const sent = state.tokenRequests[0];
    expect(sent.get("code")).toBe("c1");
    expect(sent.get("code_verifier")).toBe(flow.verifier);
    expect(sent.get("redirect_uri")).toBe(`${ORIGIN}/auth/google/callback`);
    expect(state.idTokenCalls).toEqual([{ provider: "google", token: "google-id-token", nonce: flow.nonce }]);
    expect(res.cookies.get(GOOGLE_COOKIE)?.value).toBe("");
  });

  it("refuses a wrong or missing state, or no cookie, before any exchange", async () => {
    const { cookie, flow } = await begin();
    expect((await finish(cookie.value, "code=c1&state=forged")).headers.get("location")).toBe(`${ORIGIN}/login?oauth=failed`);
    expect((await finish(cookie.value, "code=c1")).headers.get("location")).toBe(`${ORIGIN}/login?oauth=failed`);
    expect((await finish(null, `code=c1&state=${flow.state}`)).headers.get("location")).toBe(`${ORIGIN}/login?oauth=failed`);
    expect(state.tokenRequests).toHaveLength(0);
  });

  it("refuses an expired flow cookie", async () => {
    const old = newFlow("/welcome", false, Date.now() - 11 * 60_000);
    expect((await finish(encodeFlow(old), `code=c1&state=${old.state}`)).headers.get("location")).toBe(`${ORIGIN}/login?oauth=failed`);
  });

  it("Cancel on Google's page comes back as cancelled", async () => {
    const { cookie, flow } = await begin();
    expect((await finish(cookie.value, `error=access_denied&state=${flow.state}`)).headers.get("location")).toBe(`${ORIGIN}/login?oauth=cancelled`);
  });

  it("a failed code exchange is `failed`, and Supabase is never called", async () => {
    state.tokenOk = false;
    const { cookie, flow } = await begin();
    expect((await finish(cookie.value, `code=c1&state=${flow.state}`)).headers.get("location")).toBe(`${ORIGIN}/login?oauth=failed`);
    expect(state.idTokenCalls).toHaveLength(0);
  });

  it("a Google address with no account (registration closed in the database) is no_account", async () => {
    state.idTokenError = { message: "Database error saving new user" };
    const { cookie, flow } = await begin();
    expect((await finish(cookie.value, `code=c1&state=${flow.state}`)).headers.get("location")).toBe(`${ORIGIN}/login?oauth=no_account`);
  });
});
