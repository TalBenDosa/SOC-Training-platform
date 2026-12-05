import { NextResponse, after } from "next/server";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { emailOrigin } from "@/lib/http/siteOrigin";
import { sendEmail } from "@/lib/email/sendEmail";
import { subscriptionWelcomeEmail } from "@/lib/email/templates";
import { verifyPaddleSignature } from "@/lib/billing/signature";
import { parsePaddleEvent } from "@/lib/billing/events";
import { paddleWebhookSecret, PaddleConfigError } from "@/lib/billing/paddleServer";
import { syncSubscription, INVITE_DAYS } from "@/lib/billing/subscriptionSync";

/**
 * Paddle → HACK THE SOC notifications (Paddle Billing webhooks).
 *
 * PUBLIC by necessity (listed in the middleware's PUBLIC_API_PREFIXES): Paddle
 * has no session. Its authentication is the `Paddle-Signature` header — an HMAC
 * of the raw body keyed with this destination's secret (PADDLE_WEBHOOK_SECRET).
 * Nothing is read from the body, and nothing is written, before that check
 * passes. An unsigned or wrongly signed request learns nothing but "401".
 *
 * Answers:
 *   200  handled, already handled, or an event type we don't act on
 *   401  signature missing / wrong / too old
 *   503  billing isn't configured on this deployment
 *   500  a failure a retry can fix (Paddle redelivers; handling is idempotent)
 *
 * Node runtime: the signature check uses node:crypto.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** A notification is a few KB; refuse anything that is plainly not one. */
const MAX_BODY_BYTES = 256 * 1024;

export async function POST(req: Request) {
  const secret = paddleWebhookSecret();
  const admin = getSupabaseAdminClient();
  if (!secret || !admin) {
    return NextResponse.json({ error: "Billing is not configured." }, { status: 503 });
  }

  // The RAW body, exactly as sent — the signature is over these bytes.
  const rawBody = await req.text();
  if (rawBody.length > MAX_BODY_BYTES) return NextResponse.json({ error: "Payload too large." }, { status: 413 });

  const sig = verifyPaddleSignature({ rawBody, header: req.headers.get("paddle-signature"), secret });
  if (!sig.ok) {
    console.warn(`[billing/webhook] rejected: signature ${sig.reason}`);
    return NextResponse.json({ error: "Invalid signature." }, { status: 401 });
  }

  let json: unknown;
  try { json = JSON.parse(rawBody); } catch { return NextResponse.json({ error: "Invalid JSON." }, { status: 400 }); }
  const event = parsePaddleEvent(json);
  if (!event) return NextResponse.json({ error: "Not a Paddle notification." }, { status: 400 });

  // ── Idempotency: record the event id first ─────────────────────────────────
  const { error: seenErr } = await admin.from("billing_webhook_events")
    .insert({ event_id: event.eventId, event_type: event.eventType, occurred_at: event.occurredAt });
  if (seenErr && seenErr.code !== "23505") {
    console.error("[billing/webhook] could not record event:", seenErr.message);
    return NextResponse.json({ error: "Temporary failure." }, { status: 500 });
  }
  if (seenErr) {
    // Seen before. Finished → acknowledge. Unfinished → the earlier attempt
    // failed (or is still running): handle it again; every step is repeat-safe.
    const { data: prior } = await admin.from("billing_webhook_events")
      .select("processed_at").eq("event_id", event.eventId).maybeSingle();
    if (prior?.processed_at) return NextResponse.json({ ok: true, duplicate: true });
  }

  // Only subscription events change anything here. Everything else Paddle may
  // be configured to send is acknowledged so it is not retried for two days.
  if (!event.subscription) {
    await markProcessed(admin, event.eventId);
    return NextResponse.json({ ok: true, ignored: event.eventType });
  }

  try {
    const outcome = await syncSubscription(admin, event.subscription);
    await markProcessed(admin, event.eventId);

    if (outcome.welcome) {
      // The invitation is already saved, so the customer's access does not
      // depend on this send. It runs after the response: Paddle expects an
      // answer within five seconds and the mail provider can take longer.
      const { email, token, hasAccount } = outcome.welcome;
      const joinLink = `${emailOrigin(req)}/join?token=${encodeURIComponent(token)}`;
      const orgId = outcome.orgId;
      after(async () => {
        const mail = subscriptionWelcomeEmail({ joinLink, hasAccount, expiresInDays: INVITE_DAYS });
        const sent = await sendEmail({ to: email, subject: mail.subject, html: mail.html, text: mail.text });
        if (!sent.ok) {
          // Recoverable by hand: the invitation is listed on the organization's
          // page in the super-admin console, where it can be sent again.
          console.error(`[billing/webhook] CRITICAL: welcome email not sent for organization ${orgId} (${sent.skipped ? "email is not configured" : sent.error ?? "send failed"}). Resend the invitation from the super-admin console.`);
        }
      });
    }
    return NextResponse.json({ ok: true, result: outcome.result });
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    console.error(`[billing/webhook] ${event.eventType} ${event.eventId} failed: ${message}`);
    // Misconfiguration is ours to fix, but still a 5xx: Paddle keeps the event
    // and redelivers once the key is corrected.
    return NextResponse.json({ error: e instanceof PaddleConfigError ? "Billing is misconfigured." : "Temporary failure." }, { status: 500 });
  }
}

async function markProcessed(admin: NonNullable<ReturnType<typeof getSupabaseAdminClient>>, eventId: string): Promise<void> {
  const { error } = await admin.from("billing_webhook_events")
    .update({ processed_at: new Date().toISOString() }).eq("event_id", eventId);
  if (error) console.error("[billing/webhook] could not mark event processed:", error.message);
}
