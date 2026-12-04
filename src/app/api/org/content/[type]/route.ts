import { NextResponse } from "next/server";
import { asObject } from "@/lib/http/body";
import { requireOrgAdmin } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { isOrgContentType, ORG_CONTENT_TABLE, normalizeOrgContent } from "@/lib/content/orgContent";
import { splitAuthored } from "@/lib/scenarios/authored";
import { splitAuthoredRoom } from "@/lib/rooms/authored";
import { normalizeCompany } from "@/lib/dashboard/authoredCompany";

/**
 * Per-org, manually-authored content (Phase 2 — migration 0040).
 *
 * Mirrors /api/org/media and /api/org/assignments: service-role client, gated by
 * requireOrgAdmin, every query pinned to the caller's own org from their JWT
 * (never a request parameter), and the tenant boundary re-asserted with
 * .eq("org_id", orgId) because the service role bypasses RLS.
 *
 * Writes flow ONLY through here — the content tables grant no client write, so
 * the answer-bearing `content` jsonb can never be written from the browser. All
 * id namespacing + field allowlisting happens in normalizeOrgContent().
 */

export const runtime = "nodejs";

// ── GET — list this org's authored items of `type` (all statuses, for the editor)
export async function GET(_req: Request, { params }: { params: Promise<{ type: string }> }) {
  const gate = await requireOrgAdmin("org.content.list");
  if ("error" in gate) return gate.error;
  const orgId = gate.user.orgId;
  if (!orgId) return NextResponse.json({ error: "No organization in session." }, { status: 400 });

  const { type } = await params;
  if (!isOrgContentType(type)) return NextResponse.json({ error: "Unknown content type." }, { status: 404 });

  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ error: "Server not configured." }, { status: 503 });

  const { data, error } = await admin
    .from(ORG_CONTENT_TABLE[type])
    .select("id, status, content, created_at, updated_at")
    .eq("org_id", orgId)
    .order("updated_at", { ascending: false });
  if (error) { console.error("[org content]", error.message); return NextResponse.json({ error: "Something went wrong on our side — please try again." }, { status: 500 }); }

  // 0136 (SEC-008): an authored company's attack story lives in content_company_stories (service role only).
  // The org's own staff edit it, so the editor gets it back here.
  if (type === "companies" && data?.length) {
    const ids = (data as { id: string }[]).map(r => r.id);
    const { data: stories, error: sErr } = await admin.from("content_company_stories").select("company_id, story").in("company_id", ids);
    if (!sErr && stories) {
      const byId = new Map((stories as { company_id: string; story: unknown }[]).map(r => [r.company_id, r.story]));
      return NextResponse.json({ items: (data as { id: string; content: Record<string, unknown> }[]).map(r => (byId.has(r.id) ? { ...r, content: { ...r.content, story: byId.get(r.id) } } : r)) });
    }
  }
  return NextResponse.json({ items: data ?? [] });
}

// ── POST — create or update an item (org staff only, own org) ─────────────────
export async function POST(req: Request, { params }: { params: Promise<{ type: string }> }) {
  const gate = await requireOrgAdmin("org.content.write");
  if ("error" in gate) return gate.error;
  const orgId = gate.user.orgId;
  if (!orgId) return NextResponse.json({ error: "No organization in session." }, { status: 400 });

  const { type } = await params;
  if (!isOrgContentType(type)) return NextResponse.json({ error: "Unknown content type." }, { status: 404 });

  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ error: "Server not configured." }, { status: 503 });

  let body: Record<string, unknown>;
  try { body = asObject(await req.json()); } catch { return NextResponse.json({ error: "Invalid JSON." }, { status: 400 }); }
  const status = body.status === "published" ? "published" : "draft";

  // Scenarios use the two-projection split: the client-safe content goes in
  // content_scenarios, the answer key in the service-role-only key table.
  if (type === "scenarios") {
    const split = splitAuthored(orgId, body);
    if (!split.ok) return NextResponse.json({ error: split.error }, { status: 422 });

    const existing = await admin.from("content_scenarios").select("org_id").eq("id", split.id).maybeSingle();
    if (existing.data && existing.data.org_id !== orgId) {
      return NextResponse.json({ error: "That item belongs to another environment." }, { status: 409 });
    }

    // Content and answer key are two writes (the key row has an FK to the content
    // row, so content must exist first). Write the content as a DRAFT, then the
    // key, and only then apply the requested status: if the key write fails the
    // item stays a draft (invisible to students) instead of going live with a
    // missing or stale answer key.
    const { error } = await admin
      .from("content_scenarios")
      .upsert({ id: split.id, org_id: orgId, status: "draft", content: split.safeContent, created_by: gate.user.id }, { onConflict: "id" });
    if (error) { console.error("[org content]", error.message); return NextResponse.json({ error: "Something went wrong on our side — please try again." }, { status: 500 }); }

    const { error: keyErr } = await admin
      .from("content_scenario_keys")
      .upsert({ id: split.id, org_id: orgId, answer_key: split.answerKey }, { onConflict: "id" });
    if (keyErr) return NextResponse.json({ error: "The answer key could not be saved — the item was kept as a draft. Please save again." }, { status: 500 });

    const { data, error: statusErr } = await admin
      .from("content_scenarios")
      .update({ status })
      .eq("id", split.id).eq("org_id", orgId)
      .select("id, status, content, created_at, updated_at")
      .single();
    if (statusErr) return NextResponse.json({ error: "Saved as a draft, but the status could not be applied — please try again." }, { status: 500 });

    return NextResponse.json({ item: data });
  }

  // Rooms use the same two-projection split (content_rooms + content_room_keys).
  if (type === "rooms") {
    const split = splitAuthoredRoom(orgId, body);
    if (!split.ok) return NextResponse.json({ error: split.error }, { status: 422 });

    const existing = await admin.from("content_rooms").select("org_id").eq("id", split.id).maybeSingle();
    if (existing.data && existing.data.org_id !== orgId) {
      return NextResponse.json({ error: "That item belongs to another environment." }, { status: 409 });
    }

    // Content and answer key are two writes (the key row has an FK to the content
    // row, so content must exist first). Write the content as a DRAFT, then the
    // key, and only then apply the requested status: if the key write fails the
    // item stays a draft (invisible to students) instead of going live with a
    // missing or stale answer key.
    const { error } = await admin
      .from("content_rooms")
      .upsert({ id: split.id, org_id: orgId, status: "draft", content: split.safeContent, created_by: gate.user.id }, { onConflict: "id" });
    if (error) { console.error("[org content]", error.message); return NextResponse.json({ error: "Something went wrong on our side — please try again." }, { status: 500 }); }

    const { error: keyErr } = await admin
      .from("content_room_keys")
      .upsert({ id: split.id, org_id: orgId, answer_key: split.answerKey }, { onConflict: "id" });
    if (keyErr) return NextResponse.json({ error: "The answer key could not be saved — the item was kept as a draft. Please save again." }, { status: 500 });

    const { data, error: statusErr } = await admin
      .from("content_rooms")
      .update({ status })
      .eq("id", split.id).eq("org_id", orgId)
      .select("id, status, content, created_at, updated_at")
      .single();
    if (statusErr) return NextResponse.json({ error: "Saved as a draft, but the status could not be applied — please try again." }, { status: 500 });

    return NextResponse.json({ item: data });
  }

  // Companies (live-feed environments) — single content table, no key split.
  if (type === "companies") {
    const cn = normalizeCompany(orgId, body);
    if (!cn.ok) return NextResponse.json({ error: cn.error }, { status: 422 });
    const existing = await admin.from("content_companies").select("org_id").eq("id", cn.id).maybeSingle();
    if (existing.data && existing.data.org_id !== orgId) {
      return NextResponse.json({ error: "That item belongs to another environment." }, { status: 409 });
    }
    const { data, error } = await admin
      .from("content_companies")
      .upsert({ id: cn.id, org_id: orgId, status, content: cn.content, created_by: gate.user.id }, { onConflict: "id" })
      .select("id, status, content, created_at, updated_at")
      .single();
    if (error) { console.error("[org content]", error.message); return NextResponse.json({ error: "Something went wrong on our side — please try again." }, { status: 500 }); }
    // From 0136 a trigger moves the story to content_company_stories; the editor still gets the whole document.
    const saved = data as { content?: Record<string, unknown> } | null;
    return NextResponse.json({ item: saved ? { ...saved, content: { ...(saved.content ?? {}), story: (cn.content as { story?: unknown }).story } } : saved });
  }

  const norm = normalizeOrgContent(type, orgId, body);
  if (!norm.ok) return NextResponse.json({ error: norm.error }, { status: 422 });

  // Defence-in-depth: if this id already exists, it MUST belong to this org.
  // (Cross-org collision is impossible by construction — ids carry the owner's
  // org prefix — but re-assert anyway, since the service role bypasses RLS.)
  const existing = await admin.from(ORG_CONTENT_TABLE[type]).select("org_id").eq("id", norm.id).maybeSingle();
  if (existing.data && existing.data.org_id !== orgId) {
    return NextResponse.json({ error: "That item belongs to another environment." }, { status: 409 });
  }

  const { data, error } = await admin
    .from(ORG_CONTENT_TABLE[type])
    .upsert(
      { id: norm.id, org_id: orgId, status, content: norm.content, created_by: gate.user.id },
      { onConflict: "id" },
    )
    .select("id, status, content, created_at, updated_at")
    .single();
  if (error) { console.error("[org content]", error.message); return NextResponse.json({ error: "Something went wrong on our side — please try again." }, { status: 500 }); }

  return NextResponse.json({ item: data });
}
