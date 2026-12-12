import type { SupabaseClient } from "@supabase/supabase-js";
import type { AuthedUser } from "@/lib/auth/apiGuard";

/**
 * Add the company to the learner's secured companies (service role; from 0136 the browser cannot write it).
 * Throws when it could not be written (CODE-012), so the caller never says "secured" for a company it did not
 * record. A new row is created under the training's organisation (CODE-008).
 */
export async function secureCompany(admin: SupabaseClient, user: AuthedUser, companyId: string, orgId: string | null) {
  const { data, error } = await admin.from("user_progress").select("cleared_companies").eq("user_id", user.id).maybeSingle();
  if (error) throw new Error(error.message);
  const cur = (data as { cleared_companies?: unknown } | null)?.cleared_companies;
  const list = Array.isArray(cur) ? cur.filter((x): x is string => typeof x === "string") : [];
  if (list.includes(companyId)) return;
  const next = [...list, companyId];
  if (data) {
    const { error: upErr } = await admin.from("user_progress").update({ cleared_companies: next }).eq("user_id", user.id);
    if (upErr) throw new Error(upErr.message);
  } else if (orgId) {
    const { error: insErr } = await admin.from("user_progress").insert({ user_id: user.id, org_id: orgId, cleared_companies: next });
    if (insErr) throw new Error(insErr.message);
  } else {
    throw new Error("no organization to record the secured company under");
  }
}
