import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { brandForHost } from "@/lib/brand/server";
import { hostOf } from "@/lib/brand/brand";
import { GOOGLE_COOKIE, GOOGLE_COOKIE_MAX_AGE_S, GOOGLE_COOKIE_PATH, encodeFlow, googleAuthUrl, googleConfig, newFlow, safeAuthNext } from "@/lib/auth/googleOAuth";

export const dynamic = "force-dynamic";

/**
 * "Sign in with Google", step 1 (src/lib/auth/googleOAuth.ts): remember state, nonce and the PKCE
 * verifier in a short-lived httpOnly cookie, then send the browser to Google's account chooser with
 * OUR callback as the return address.
 *
 * Not on a white-label organization's domain: Google only returns to addresses registered on the
 * platform's client, and the button is not shown there either.
 */
export async function GET(req: NextRequest) {
  const { searchParams, origin } = new URL(req.url);
  const cfg = googleConfig();
  const brand = await brandForHost(hostOf(req.headers.get("host")));
  if (!cfg || brand.whiteLabel) return NextResponse.redirect(`${origin}/login?oauth=failed`);

  const flow = newFlow(safeAuthNext(searchParams.get("next")), false);
  const res = NextResponse.redirect(googleAuthUrl(cfg, flow, `${origin}/auth/google/callback`));
  res.cookies.set(GOOGLE_COOKIE, encodeFlow(flow), {
    httpOnly: true,
    secure: origin.startsWith("https://"),
    // Lax: the cookie must come back on Google's top-level redirect to our callback.
    sameSite: "lax",
    path: GOOGLE_COOKIE_PATH,
    maxAge: GOOGLE_COOKIE_MAX_AGE_S,
  });
  res.headers.set("Cache-Control", "no-store");
  return res;
}
