import { NextResponse } from "next/server";
import { getAuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { findOwnSubscription } from "@/lib/billing/ownSubscription";

/**
 * GET /api/billing/subscription — does the signed-in user pay for the
 * environment they are in, and what state is that subscription in?
 *
 * Drives the "Subscription" card on the Account page and the billing hint on
 * the "access paused" page. Returns { managed: false } for everyone who did not
 * buy their own seat (college students, staff, the super-admin) — the card is
 * simply not shown to them. No Paddle ids leave the server.
 */
export const dynamic = "force-dynamic";

export async function GET() {
  const user = await getAuthedUser();
  if (!user) return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ managed: false });

  try {
    const sub = await findOwnSubscription(admin, user);
    if (!sub) return NextResponse.json({ managed: false });
    return NextResponse.json({
      managed: true,
      status: sub.status,
      interval: sub.interval,
      renewsAt: sub.scheduledCancelAt ? null : sub.currentPeriodEndsAt,
      endsAt: sub.scheduledCancelAt,
    });
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    return NextResponse.json({ error: "Couldn't load your subscription — please try again." }, { status: 500 });
  }
}
