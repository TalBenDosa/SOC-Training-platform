/**
 * R5 playtest (2026-12-13): choice lists hold real identifiers with at least one wrong option, the
 * new labels and actions are wired through the keys, and the address bar shows an IDN host as a
 * browser does.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { PHISH_CASES } from "./cases";
import { scopeCandidates, targetCandidates } from "./collect";
import { clientCase } from "./clientCase";
import { gradePhish, GRADING_RULES, SCOPE_KINDS } from "./grade";
import { INDICATOR_TYPES, RESPONSE_ACTIONS, type PhishKey } from "./types";
import { addressBarText } from "./urlTools";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const byId = (id: string) => clientCase(PHISH_CASES.find(c => c.id === id)!);

describe("scope and target choices", () => {
  it("no account is made up from a cloud user id, a code-hosting handle or a CI account", () => {
    const acc = scopeCandidates(byId("sso-session-page")).accounts;
    expect(acc).toContain("t.salmi@pakkasranta.com");
    expect(acc.some(a => /^[0-9a-f]{8}-|tsalmi_pakkasranta@|buildbot_pakkasranta@/.test(a))).toBe(false);
  });
  it("voicemail offers a clicker who is not affected, as account, host and target", () => {
    const c = byId("voicemail-notification");
    const sc = scopeCandidates(c), tc = targetCandidates(c);
    expect(sc.accounts).toContain("r.lauber@brunnmatt-broker.ch");
    expect(sc.hosts).toContain("IPH-BB-0310");
    expect(tc.host).toContain("IPH-BB-0310");
    expect(keys.get("voicemail-notification")!.scope!.hosts).toEqual(["WKS-BB-033"]);
  });
  it("the scope help says how connected-app identities are handled", () => {
    expect(SCOPE_KINDS.find(s => s.key === "accounts")!.help).toMatch(/directory accounts.*response actions/);
  });
});

describe("labels and actions", () => {
  it("check_clicks names replies and the no-link case", () => {
    expect(RESPONSE_ACTIONS.check_clicks.label).toMatch(/replied/);
    expect(RESPONSE_ACTIONS.check_clicks.does).toMatch(/no link/);
  });
  it("the new labels and actions exist and are used by a key", () => {
    for (const t of ["data_accessed", "unverified_app", "info_elicitation"] as const) {
      expect(INDICATOR_TYPES[t]).toBeDefined();
      expect([...keys.values()].some(k => k.indicators.some(i => i.type === t || i.accept?.includes(t)))).toBe(true);
    }
    for (const a of ["rotate_secrets", "revoke_cloud_credentials", "disable_oauth_app", "reimage_device", "bank_revoke_access", "escalate_legal"] as const) {
      expect(RESPONSE_ACTIONS[a]).toBeDefined();
      expect([...keys.values()].some(k => k.actions.required.some(s => (typeof s === "string" ? s : s.action) === a))).toBe(true);
    }
  });
  it("contest-vote-text: credential_request on the 'real person' line earns the bonus", () => {
    const k = keys.get("contest-vote-text")!;
    const r = gradePhish(k, { verdict: "malicious", flags: [{ spot: "s8", type: "credential_request" }], actions: [] }, "intermediate");
    expect(r.flags.find(f => f.spot === "s8")!.outcome).toBe("bonus");
  });
  it("the Decide panel explains blocking a forged sender, purging and the forged From label", () => {
    const all = GRADING_RULES.join(" ");
    expect(all).toMatch(/forged in From/);
    expect(all).toMatch(/nothing to purge/);
    expect(all).toMatch(/failing DMARC result/);
  });
});

describe("address bar", () => {
  it("shows an internationalised host in Unicode and leaves ASCII hosts alone", () => {
    expect(addressBarText("https://login.xn--pakkasrnta-kj3e.com/signin")).toBe("https://login.pakkasr\u1ea1nta.com/signin");
    expect(addressBarText("http://198.51.100.20/login.php")).toBe("http://198.51.100.20/login.php");
  });
});

describe("sender's local time", () => {
  it("shows the Date header in the sender's stated place", async () => {
    const { fmtInZone, parseMailDate } = await import("./timezone");
    const utc = parseMailDate("Mon, 7 Dec 2026 23:41:07 +0000")!;
    expect(fmtInZone(utc, "CET/CEST (Europe/Amsterdam)")).toBe("2026-12-08 00:41:07 CET");
    expect(fmtInZone(Date.UTC(2026, 6, 1, 9), "GMT/BST (Europe/London)")).toBe("2026-07-01 10:00:00 BST");
    const m = PHISH_CASES.find(c => c.id === "maritime-briefing-request")!.artifact;
    expect(m.kind === "email" && m.senderLocation?.place).toBe("The Hague");
  });
});
