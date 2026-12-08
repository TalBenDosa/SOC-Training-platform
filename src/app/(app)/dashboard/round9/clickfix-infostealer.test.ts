// Round 9, family clickfix-infostealer: one Team Training story (team only, foundation), Defender-side telemetry only.
import { describe, expect, it } from "vitest";
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { buildTeamTimeline, teamStoryFilter, teamStoryPool } from "@/lib/team/buildTimeline";
import { TENANT_TEMPLATE } from "@/lib/team/tenant";
import { storyCategory, storyThemes } from "@/lib/team/storyCategory";
import type { TelemetryEvent } from "@/lib/sim/types";
import { ROUND9_CLICKFIX_STORIES } from "./clickfix-infostealer";

const S = ROUND9_CLICKFIX_STORIES[0];
const reg = () => ATTACK_STORIES.find(s => s.id === S.id)!;
const render = (c: string) => instantiateStory(reg(), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r9-${S.id}-${c}` });
const isPrivate = (ip: string) => /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(ip);
const attack = (evs: TelemetryEvent[]) => evs.filter(e => !e.is_baseline && e.expected_verdict !== "fp");

describe("round 9 clickfix-infostealer", () => {
  it("is one Team Training story, registered team only, foundation, endpoint with an identity theme, one incident", () => {
    expect(ROUND9_CLICKFIX_STORIES).toHaveLength(1);
    expect(S.mode).toBe("team");
    expect(S.complexity).toBe("foundation");
    expect(reg().teamOnly).toBe(true);
    expect(reg().family).toBe("clickfix-infostealer");
    expect(storyCategory(S.id)).toBe("endpoint");
    expect(storyThemes(S.id)).toEqual(["endpoint", "identity"]);
    expect(new Set(S.events.map(e => e.incident_id)).size).toBe(1);
  });

  it("carries no command line content and no pasted text anywhere", () => {
    const text = JSON.stringify(S);
    expect(text).not.toMatch(/-OutFile|Start-Process|iwr |iex|Invoke-|-enc|-w h|-nop|-Command|https?:\/\/[^"]*\s#/i);
    for (const e of S.events) {
      const cmd = String((e.process as { command_line?: string } | undefined)?.command_line ?? (e.raw as Record<string, unknown> | undefined)?.["crowdstrike.CommandLine"] ?? "");
      expect(cmd.replace(/"/g, "").trim().split(/\s+/).length, e.id).toBeLessThanOrEqual(1);
    }
  });

  for (const c of S.companies) {
    it(`renders natively and validly on ${c}`, () => {
      const out = render(c);
      const stack = stackFor(c);
      const bad: string[] = [];
      let native = 0;
      for (const e of out.events) {
        const v = nativeView(applyStack(e, c, stack), c, stack);
        if (!v) continue;
        native++;
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad).toEqual([]);
      expect(native).toBe(out.events.length);
    });
  }

  it("is offered to a named organization on the default environment at easy and medium", () => {
    const env = { platforms: ["azure", "linux"] as ("azure" | "linux")[], industry: "general" as const };
    for (const d of ["easy", "medium"] as const) {
      const ids = teamStoryPool(TENANT_TEMPLATE, d, env, {}).filter(teamStoryFilter(TENANT_TEMPLATE, {}, env)).map(s => s.id);
      expect(ids, d).toContain(S.id);
    }
  }, 240_000);

  it("plays out whole in a pinned named-organization timeline, natively", () => {
    const env = { platforms: ["azure", "linux"] as ("azure" | "linux")[], industry: "general" as const };
    const stack = stackFor(TENANT_TEMPLATE);
    const tl = buildTeamTimeline(TENANT_TEMPLATE, "medium", `r9-pin-${S.id}`, S.id, undefined, {}, null, env);
    const mine = new Set(S.events.map(x => x.id));
    const rows = tl.filter(t => t.channel === "feed" && mine.has(String(t.answer?.original_id).replace(/__\d+$/, ""))).map(t => t.body as unknown as TelemetryEvent);
    expect(rows.length).toBe(S.events.length);
    for (const ev of rows) {
      const v = nativeView(applyStack(ev, TENANT_TEMPLATE, stack), TENANT_TEMPLATE, stack);
      expect(v, ev.id).toBeTruthy();
      expect(validateNative(v!.log, NATIVE_SOURCES[v!.log.sourceId]!.schema), ev.id).toEqual([]);
    }
  }, 240_000);

  it("pivots: one session ID across the morning sign-in, the replay and the mailbox reads", () => {
    const sid = (e: TelemetryEvent) => String((e.raw as Record<string, unknown>)["azure.signinlogs.properties.sessionId"] ?? (e.raw as Record<string, unknown>)["data.office365.SessionId"] ?? "");
    const ids = new Set(S.events.filter(e => /^r9cf(01|05|06|20|21|22)$/.test(e.id)).map(sid));
    expect([...ids]).toEqual(["5e81c2d4-7a39-4f06-b8d2-c41e9a7f3b60"]);
  });

  it("no long dash, no telling names, documentation addresses only, time order, look-alikes, descriptions", () => {
    expect(JSON.stringify(S).includes(String.fromCharCode(0x2014))).toBe(false);
    expect(JSON.stringify(S.events.map(e => e.raw)).replace(/Malicious Copy and Paste/g, "")).not.toMatch(/attacker|evil|backdoor|exfil|malicious/i);
    for (const e of attack(S.events)) for (const ip of [e.src_ip, e.dst_ip]) if (ip && !isPrivate(ip)) expect(ip, e.id).toMatch(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./);
    expect(S.events.filter(e => e.expected_verdict === "fp" && !!e.fp_explanation).length).toBeGreaterThanOrEqual(4);
    for (const e of S.events) expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
    const ts = S.events.map(e => Date.parse(e.ts));
    expect([...ts].sort((a, b) => a - b)).toEqual(ts);
  });
});
