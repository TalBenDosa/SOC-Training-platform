import { NextResponse } from "next/server";
import { getAuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { checkRateLimit } from "@/lib/security/rateLimit";
import { findOwnSubscription } from "@/lib/billing/ownSubscription";
import { createPortalUrl, PaddleConfigError } from "@/lib/billing/paddleServer";

/**
 * POST /api/billing/portal — a one-time link to Paddle's customer portal, where
 * the buyer updates their card, downloads invoices or cancels.
 *
 * Paddle is the merchant of record, so those actions happen on Paddle's own
 * pages; this route only proves who is asking. The link carries a temporary
 * token: it is minted per click, returned once, and never stored or logged.
 * Only the person who bought the subscription gets one (findOwnSubscription).
 *
 * Reachable while the environment is locked (LICENCE_EXEMPT_API in the
 * middleware) — a failed card is fixed from here.
 */
export const dynamic = "force-dynamic";

export async function POST() {
  const user = await getAuthedUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ error: "Billing is not configured." }, { status: 503 });

  if (!(await checkRateLimit(`billing-portal:${user.id}`, 10, 10 * 60_000)).ok) {
    return NextResponse.json({ error: "Too many attempts — wait a few minutes and try again." }, { status: 429 });
  }

  try {
    const sub = await findOwnSubscription(admin, user);
    if (!sub) return NextResponse.json({ error: "There is no subscription to manage on this account." }, { status: 404 });
    const url = await createPortalUrl(sub.customerId, sub.subscriptionId);
    return NextResponse.json({ url }, { headers: { "Cache-Control": "no-store" } });
  } catch (e) {
    console.error("[billing/portal]", e instanceof Error ? e.message : String(e));
    const status = e instanceof PaddleConfigError ? 503 : 502;
    return NextResponse.json({ error: "Couldn't open the billing portal right now — please try again." }, { status });
  }
}
