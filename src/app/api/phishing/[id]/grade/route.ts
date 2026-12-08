import { NextResponse } from "next/server";
import { z } from "zod";
import { getPhishKey } from "@/lib/phishing/keys";
import { gradePhish } from "@/lib/phishing/grade";
import { INDICATOR_TYPES, RESPONSE_ACTIONS } from "@/lib/phishing/types";

// The answer key lives only here (server). The browser sends its findings and gets the
// grade and the debrief back; it never holds the key before it submits. Auth and rate
// limiting come from the middleware (default-deny for /api/*). No AI, no database write:
// progress is kept on the learner's device.
const Body = z.object({
  verdict: z.enum(["malicious", "spam", "legitimate"]),
  flags: z.array(z.object({
    spot: z.string().min(1).max(40),
    type: z.enum(Object.keys(INDICATOR_TYPES) as [keyof typeof INDICATOR_TYPES, ...(keyof typeof INDICATOR_TYPES)[]]),
  })).max(60),
  auth: z.object({
    sendingIp: z.string().max(64), envelopeDomain: z.string().max(255), fromDomain: z.string().max(255), dkimDomain: z.string().max(255),
    spfAuthorizes: z.boolean(), dkimValid: z.boolean(), spfAligned: z.boolean(), dkimAligned: z.boolean(), dmarcPass: z.boolean(),
    dmarcPolicy: z.enum(["none", "quarantine", "reject", "no record"]),
  }).partial().optional(),
  actions: z.array(z.enum(Object.keys(RESPONSE_ACTIONS) as [keyof typeof RESPONSE_ACTIONS, ...(keyof typeof RESPONSE_ACTIONS)[]])).max(20),
});

export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const key = getPhishKey(id);
  if (!key) return NextResponse.json({ error: "Not found." }, { status: 404 });
  let body: unknown;
  try { body = await req.json(); } catch { return NextResponse.json({ error: "Invalid JSON." }, { status: 400 }); }
  const parsed = Body.safeParse(body);
  if (!parsed.success) return NextResponse.json({ error: "Invalid submission." }, { status: 400 });
  const actions = [...new Set(parsed.data.actions)];
  return NextResponse.json(gradePhish(key, { ...parsed.data, actions }));
}
