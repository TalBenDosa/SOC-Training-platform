import "server-only";
/**
 * The subscription the signed-in user may manage: the one that pays for their
 * ACTIVE environment, and only if they are the person who bought it.
 *
 * "Is a member of the organization" is not enough — the platform super-admin is
 * an org_admin of every environment, and a future multi-seat plan would have
 * members who did not pay. The buyer is identified by the address Paddle holds
 * for the customer (stored when the environment was provisioned), compared with
 * the session's own verified email.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import type { AuthedUser } from "@/lib/auth/apiGuard";

export interface OwnSubscription {
  subscriptionId: string;
  customerId: string;
  status: string;
  interval: string | null;
  currentPeriodEndsAt: string | null;
  scheduledCancelAt: string | null;
}

export async function findOwnSubscription(admin: SupabaseClient, user: AuthedUser): Promise<OwnSubscription | null> {
  const email = user.email?.trim().toLowerCase();
  if (!user.orgId || !email) return null;
  const { data, error } = await admin.from("billing_subscriptions")
    .select("paddle_subscription_id, paddle_customer_id, customer_email, status, billing_interval, current_period_ends_at, scheduled_cancel_at")
    .eq("org_id", user.orgId).eq("customer_email", email)
    .order("created_at", { ascending: false }).limit(1);
  if (error) throw new Error(`[billing] read own subscription failed: ${error.message}`);
  const row = data?.[0];
  if (!row) return null;
  return {
    subscriptionId: row.paddle_subscription_id as string,
    customerId: row.paddle_customer_id as string,
    status: row.status as string,
    interval: (row.billing_interval as string | null) ?? null,
    currentPeriodEndsAt: (row.current_period_ends_at as string | null) ?? null,
    scheduledCancelAt: (row.scheduled_cancel_at as string | null) ?? null,
  };
}
