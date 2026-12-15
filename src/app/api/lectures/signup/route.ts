import "server-only";
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { asObject } from "@/lib/http/body";
import { checkRateLimit } from "@/lib/security/rateLimit";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { validateLectureSignup, whatsappGroupUrl } from "@/lib/lectures/lectureSignup";

/**
 * POST /api/lectures/signup: a visitor of the public /lectures page signs up for the live lectures.
 *
 * Public by design (listed in the middleware's PUBLIC_API_PREFIXES): nobody is signed in. What protects it:
 *  - the middleware refuses a cross-site write (CSRF) before this runs, and rate-limits every API call;
 *  - its own budgets: 10 an hour per address, 5 a day per email, 2000 a day for the whole platform;
 *  - a honeypot field answered as success without storing, so a bot learns nothing;
 *  - every field validated, length-capped and stripped of line breaks (src/lib/lectures/lectureSignup.ts).
 * The sign-up is stored in public.lecture_signups (migration 0158, service role only), one row per email. The
 * answer carries the WhatsApp group invite from LECTURES_WHATSAPP_URL (server env). The email is never logged.
 */

export const runtime = "nodejs";

const IP_LIMIT = { max: 10, windowMs: 60 * 60_000 };
const EMAIL_LIMIT = { max: 5, windowMs: 24 * 60 * 60_000 };
const DAILY_BUDGET = { max: 2000, windowMs: 24 * 60 * 60_000 };

// Same trusted-source rule as src/middleware.ts: x-real-ip is set by the platform; the right-most
// x-forwarded-for hop only when it is absent.
function clientIp(req: NextRequest): string {
  const real = req.headers.get("x-real-ip");
  if (real) return real.trim();
  const xff = req.headers.get("x-forwarded-for");
  if (xff) { const hops = xff.split(","); return hops[hops.length - 1].trim(); }
  return "unknown";
}

const busy = () => NextResponse.json({ ok: false, error: "Too many requests. Please try again later." }, { status: 429 });
const closed = () => NextResponse.json({ ok: false, error: "Registration isn't open right now. Please try again later." }, { status: 503 });

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = asObject(await req.json());
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid request." }, { status: 400 });
  }
  const v = validateLectureSignup(body);
  if (!v.ok) return NextResponse.json({ ok: false, error: v.error, field: v.field }, { status: 400 });

  if (!(await checkRateLimit(`lectures-ip:${clientIp(req)}`, IP_LIMIT.max, IP_LIMIT.windowMs)).ok) return busy();

  const whatsapp = whatsappGroupUrl(process.env.LECTURES_WHATSAPP_URL);
  if (!whatsapp) {
    console.error("[lectures-signup] LECTURES_WHATSAPP_URL is missing or not a chat.whatsapp.com invite");
    return closed();
  }
  // A bot that filled the hidden field is told it worked; nothing is stored and no invite is handed out.
  if (v.bot) return NextResponse.json({ ok: true, whatsapp: null });
  if (!(await checkRateLimit(`lectures-email:${v.value.email}`, EMAIL_LIMIT.max, EMAIL_LIMIT.windowMs)).ok) return busy();
  if (!(await checkRateLimit("lectures-daily", DAILY_BUDGET.max, DAILY_BUDGET.windowMs)).ok) return busy();

  const db = getSupabaseAdminClient();
  if (!db) {
    console.error("[lectures-signup] SUPABASE_SERVICE_ROLE_KEY is not set: a sign-up could not be stored");
    return closed();
  }
  const { error } = await db.from("lecture_signups").upsert(
    { email: v.value.email, role: v.value.role, company: v.value.company, updated_at: new Date().toISOString() },
    { onConflict: "email" },
  );
  if (error) {
    console.error("[lectures-signup] insert failed:", error.code, error.message);
    return NextResponse.json({ ok: false, error: "We couldn't save your sign-up just now. Please try again in a few minutes." }, { status: 502 });
  }
  return NextResponse.json({ ok: true, whatsapp });
}
