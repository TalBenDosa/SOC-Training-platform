import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { getSupabaseServerClient } from "@/lib/supabase/server";
import { GOOGLE_COOKIE, GOOGLE_COOKIE_PATH, decodeFlow, exchangeGoogleCode, googleConfig, stateMatches } from "@/lib/auth/googleOAuth";

export const dynamic = "force-dynamic";

/**
 * "Sign in with Google", step 2 (src/lib/auth/googleOAuth.ts): Google sends the person back here on
 * our own domain. Check `state` against the cookie, trade the code (with the PKCE verifier) for
 * Google's ID token, and hand the token and the raw nonce to Supabase (auth.signInWithIdToken, which
 * sets the session cookie).
 *
 * Sign-in only, never sign-up: registration stays closed (an access code or an invitation, enforced
 * by the handle_new_user trigger). A Google address with no account here is refused by the database
 * ("Database error saving new user") and comes back to /login as no_account. An existing account
 * with the same verified email is linked by Supabase and signed in.
 *
 * Failures go back to /login with a short reason, never Google's or Supabase's raw text.
 */
export async function GET(req: NextRequest) {
  const { searchParams, origin } = new URL(req.url);
  const flow = decodeFlow(req.cookies.get(GOOGLE_COOKIE)?.value);
  const back = (reason: string) => done(NextResponse.redirect(`${origin}/login?oauth=${reason}`));

  if (!flow || !stateMatches(flow.state, searchParams.get("state"))) return back("failed");
  const oauthError = searchParams.get("error");
  if (oauthError) return back(oauthError === "access_denied" ? "cancelled" : "failed");

  const code = searchParams.get("code");
  const cfg = googleConfig();
  const supabase = await getSupabaseServerClient();
  if (!code || !cfg || !supabase) return back("failed");

  const idToken = await exchangeGoogleCode(cfg, code, flow.verifier, `${origin}/auth/google/callback`);
  if (!idToken) return back("failed");

  const { error } = await supabase.auth.signInWithIdToken({ provider: "google", token: idToken, nonce: flow.nonce });
  if (error) return back(/database error saving new user/i.test(error.message) ? "no_account" : "failed");

  return done(NextResponse.redirect(`${origin}${flow.next}`));
}

/** The flow cookie is single use: cleared on every way out. */
function done(res: NextResponse): NextResponse {
  res.cookies.set(GOOGLE_COOKIE, "", { path: GOOGLE_COOKIE_PATH, maxAge: 0 });
  res.headers.set("Cache-Control", "no-store");
  return res;
}
