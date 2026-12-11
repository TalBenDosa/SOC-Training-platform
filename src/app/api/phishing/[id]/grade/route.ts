import { NextResponse } from "next/server";
import { z } from "zod";
import { getPhishKey } from "@/lib/phishing/keys";
import { gradePhish, MAX_LABELS_PER_SPOT } from "@/lib/phishing/grade";
import { CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS } from "@/lib/phishing/types";

// The answer key lives only here (server). The browser sends its findings and gets the
// grade and the debrief back; it never holds the key before it submits. Auth and rate
// limiting come from the middleware (default-deny for /api/*). No AI, no database write:
// progress is kept on the learner's device.
const Spot = z.string().min(1).max(40);
const Body = z.object({
  verdict: z.enum(["malicious", "spam", "legitimate"]),
  // One entry per label; a spot may carry up to three different labels.
  flags: z.array(z.object({
    spot: Spot,
    type: z.enum(Object.keys(INDICATOR_TYPES) as [keyof typeof INDICATOR_TYPES, ...(keyof typeof INDICATOR_TYPES)[]]),
  })).max(120).superRefine((xs, ctx) => {
    const n = new Map<string, number>();
    const seen = new Set<string>();
    for (const x of xs) {
      const k = `${x.spot}\u0000${x.type}`;
      if (seen.has(k)) { ctx.addIssue({ code: "custom", message: "same label twice on a spot" }); return; }
      seen.add(k);
      n.set(x.spot, (n.get(x.spot) ?? 0) + 1);
      if (n.get(x.spot)! > MAX_LABELS_PER_SPOT) { ctx.addIssue({ code: "custom", message: "too many labels on a spot" }); return; }
    }
  }),
  clears: z.array(z.object({
    spot: Spot,
    reason: z.enum(Object.keys(CLEAR_REASONS) as [keyof typeof CLEAR_REASONS, ...(keyof typeof CLEAR_REASONS)[]]),
  })).max(60).optional(),
  auth: z.object({
    sendingIp: z.string().max(64), envelopeDomain: z.string().max(255), fromDomain: z.string().max(255), dkimDomain: z.string().max(255),
    spfAuthorizes: z.boolean(), dkimValid: z.boolean(), spfAligned: z.boolean(), dkimAligned: z.boolean(),
    dmarcPolicy: z.enum(["none", "quarantine", "reject", "no record"]),
    dmarcResult: z.enum(["pass", "fail", "none"]),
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
