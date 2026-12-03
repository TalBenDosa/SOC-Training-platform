// Tal (2026-12-02): a student registers once and stays enrolled; the 100-day
// renewal (0028) is retired. These checks keep it from coming back.
import { describe, it, expect } from "vitest";
import { readFileSync, existsSync } from "fs";

const read = (p: string) => readFileSync(p, "utf8");

describe("enrollment never expires", () => {
  it("the app layout no longer diverts anyone to /renew", () => {
    const src = read("src/app/(app)/layout.tsx");
    expect(src).not.toMatch(/affiliationExpired|redirect\("\/renew"\)/);
    expect(existsSync("src/lib/org/affiliationGate.ts")).toBe(false);
  });

  it("an old /renew link goes to the dashboard", () => {
    expect(read("src/app/(auth)/renew/page.tsx")).toMatch(/redirect\("\/dashboard"\)/);
  });

  it("no join path sets an affiliation expiry", () => {
    for (const p of ["src/app/api/account/join-environment/route.ts", "src/app/api/org/members/route.ts"]) {
      expect(read(p), p).toMatch(/p_affiliation_expires: null/);
    }
  });

  it("the migration clears existing expiries and keeps the column null", () => {
    const sql = read("supabase/migrations/0137_enrolment_never_expires.sql");
    expect(sql).toMatch(/set affiliation_expires_at = null/);
    expect(sql).toMatch(/new\.affiliation_expires_at := null/);
    expect(sql).toMatch(/before insert or update of affiliation_expires_at on public\.org_members/);
  });

  it("no learner or admin screen still promises a 100-day enrollment", () => {
    for (const p of ["src/app/(app)/manage/page.tsx", "src/app/(app)/superadmin/orgs/[id]/page.tsx", "src/lib/email/templates.ts"]) {
      expect(read(p), p).not.toMatch(/100 days/);
    }
  });
});
