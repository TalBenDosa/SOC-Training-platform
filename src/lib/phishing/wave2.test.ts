import { describe, expect, it } from "vitest";
import { gradePhish, type PhishSubmission } from "./grade";
import { clientCase, mergeStamp } from "./clientCase";
import { PHISH_CASES } from "./cases";
import { scopeCandidates, targetCandidates, urlToolEntries } from "./collect";
import { phishXp } from "./xp";
import type { EmailArtifact, PhishCase, PhishKey } from "./types";

const base: PhishKey = {
  id: "t", verdict: "malicious", summary: "s", reference: "r", skills: ["x"],
  indicators: [{ spots: ["from"], type: "lookalike_domain", weight: "required", explain: "x".repeat(40) }],
  actions: { required: ["purge_mailboxes"], wrong: ["release_message"] },
};
const hit: PhishSubmission = { verdict: "malicious", actions: ["purge_mailboxes"], flags: [{ spot: "from", type: "lookalike_domain" }] };

describe("W2-5 scope step and the rebalance", () => {
  const key: PhishKey = { ...base, scope: { recipients: ["a@x.example", "b@x.example"], accounts: ["a@x.example"], hosts: [] } };
  it("web or SMS with scope: verdict 25, indicators 40, scope 15, actions 20", () => {
    const r = gradePhish(key, { ...hit, scope: { recipients: ["a@x.example", "B@x.example "], accounts: ["a@x.example"], hosts: [] } });
    expect(r.max).toEqual({ verdict: 25, indicators: 40, scope: 15, actions: 20 });
    expect(r.parts.scope).toBe(15);
    expect(r.score).toBe(100);
  });
  it("email with worksheet and scope: verdict 20, indicators 30, worksheet 15, scope 15, actions 20", () => {
    const auth = { sendingIp: "203.0.113.9", envelopeDomain: "x.example", fromDomain: "x.example", dkimDomain: "none", spfAuthorizes: false, dkimValid: false,
      spfAligned: true, dkimAligned: false, dmarcPolicy: "reject" as const, dmarcResult: "fail" as const };
    const r = gradePhish({ ...key, auth: { ...auth, explain: "e" } }, { ...hit, auth, scope: { recipients: ["a@x.example", "b@x.example"], accounts: ["a@x.example"] } });
    expect(r.max).toEqual({ verdict: 20, indicators: 30, auth: 15, scope: 15, actions: 20 });
    expect(r.parts.auth).toBe(15);
    expect(r.score).toBe(100);
  });
  it("a wrong pick costs half a share; a miss earns nothing", () => {
    const r = gradePhish(key, { ...hit, scope: { recipients: ["a@x.example"], accounts: ["c@x.example"], hosts: ["WKS-1"] } });
    // expected 3; 1 right, 2 wrong: (1 - 1) / 3 = 0
    expect(r.parts.scope).toBe(0);
    expect(r.scope?.filter(s => !s.expected)).toHaveLength(2);
  });
  it("an empty expected scope is full marks only when nothing is picked", () => {
    const k2: PhishKey = { ...base, scope: { recipients: [], accounts: [], hosts: [] } };
    expect(gradePhish(k2, hit).parts.scope).toBe(15);
    expect(gradePhish(k2, { ...hit, scope: { accounts: ["a"] } }).parts.scope).toBe(7.5);
  });
  it("no scope in the key keeps the old split", () => {
    expect(gradePhish(base, hit).max).toEqual({ verdict: 35, indicators: 45, actions: 20 });
  });
});

describe("W2-4 actions with targets", () => {
  const key: PhishKey = { ...base, actions: {
    required: ["purge_mailboxes", { action: "block_url", targets: ["https://pages.example.net/p/abc"], wrongTargets: ["pages.example.net"] },
      { action: "reset_credentials", targets: ["a@x.example", "b@x.example"] }],
    wrong: ["release_message"],
  } };
  it("the share of an action with targets is the share of its targets named", () => {
    const r = gradePhish(key, { ...hit, actions: ["purge_mailboxes", { action: "block_url", targets: ["https://pages.example.net/p/abc/"] }, { action: "reset_credentials", targets: ["a@x.example"] }] });
    expect(r.parts.actions).toBeCloseTo(20 / 3 + 20 / 3 + 10 / 3, 0);
  });
  it("a wrong target costs like a wrong action", () => {
    const r = gradePhish(key, { ...hit, actions: ["purge_mailboxes", { action: "block_url", targets: ["pages.example.net"] }] });
    expect(r.parts.actions).toBeCloseTo(20 / 3 - 5, 0);
    expect(r.actions.find(a => a.action === "block_url")?.targets?.find(t => t.value === "pages.example.net")?.expected).toBe("wrong");
  });
  it("plain ids still grade (beginner and intermediate keys)", () => {
    expect(gradePhish(base, hit).parts.actions).toBe(20);
  });
});

describe("W2-3 bulk marketing cites a spam verdict", () => {
  it("a right bulk_marketing flag is evidence for spam", () => {
    const key: PhishKey = { ...base, verdict: "spam", indicators: [{ spots: ["h3"], type: "bulk_marketing", weight: "required", explain: "x".repeat(40) }],
      clears: [{ spots: ["h1"], reason: "consented_sender", explain: "e".repeat(40) }], actions: { required: [], wrong: [] } };
    const r = gradePhish(key, { verdict: "spam", actions: [], flags: [{ spot: "h3", type: "bulk_marketing" }] });
    expect(r.guessed).toBe(false);
  });
});

describe("W2-1 gateway stamp by level", () => {
  const email = PHISH_CASES.find(c => c.artifact.kind === "email")!;
  const a = email.artifact as EmailArtifact;
  const lines = a.rawHeaders.split("\n");
  const mxLine = lines.find(l => /^Received: from .* by /.test(l)) ?? lines.find(l => l.startsWith("Received:"))!;
  const gateway = { mxHop: mxLine.slice(10, 40), stamp: "Authentication-Results: mx.example; spf=pass smtp.mailfrom=x.example\nReceived-SPF: Pass (mx.example: domain of x.example designates 203.0.113.9 as permitted sender)" };
  const withStamp = (level: PhishCase["level"]): PhishCase => ({ ...email, level, artifact: { ...a, gateway } });
  it("inserts the stamp right above our MX hop", () => {
    const merged = mergeStamp(a.rawHeaders, gateway)!;
    const i = merged.split("\n").findIndex(l => l.startsWith("Authentication-Results:"));
    expect(merged.split("\n")[i + 2]).toContain(gateway.mxHop);
  });
  it("puts a Gmail stamp where Gmail writes it: SPF and AR below the mx.google.com hop, the ARC set above Return-Path", () => {
    const raw = ["Delivered-To: a@x.example", "X-Received: by 2002:a17::1 with SMTP id q1;", "        Tue, 08 Dec 2026 00:15:31 -0800 (PST)",
      "Return-Path: <b@y.example>", "Received: from m.y.example (m.y.example. [198.51.100.9])", "        by mx.google.com with ESMTPS id abc123", "        Tue, 08 Dec 2026 00:15:31 -0800 (PST)",
      "DKIM-Signature: v=1; d=y.example", "From: b@y.example", "", "body"].join("\n");
    const stamp = ["ARC-Seal: i=1; a=rsa-sha256; d=google.com; s=arc-20240605;", "        b=AAA", "ARC-Message-Signature: i=1; d=google.com;", "ARC-Authentication-Results: i=1; mx.google.com;", "       spf=pass",
      "Authentication-Results: mx.google.com;", "       spf=pass smtp.mailfrom=y.example", "Received-SPF: pass (google.com: domain of b@y.example designates 198.51.100.9 as permitted sender) client-ip=198.51.100.9;"].join("\n");
    const out = mergeStamp(raw, { mxHop: "by mx.google.com with ESMTPS id abc123", authservId: "mx.google.com", stamp })!.split("\n");
    const at = (p: string) => out.findIndex(l => l.startsWith(p));
    expect(at("ARC-Seal:")).toBeLessThan(at("Return-Path:"));
    expect(at("ARC-Authentication-Results:")).toBeLessThan(at("Return-Path:"));
    expect(at("Return-Path:")).toBe(at("Received: from m.y.example") - 1);
    expect(at("Received-SPF:")).toBe(at("Received: from m.y.example") + 3);
    expect(at("Authentication-Results:")).toBe(at("Received-SPF:") + 1);
    expect(at("DKIM-Signature:")).toBeGreaterThan(at("Authentication-Results:"));
  });
  it("ships the stamp at beginner and intermediate, never at advanced and expert, and never the gateway object", () => {
    for (const lv of ["beginner", "intermediate"] as const) {
      const s = clientCase(withStamp(lv)).artifact as EmailArtifact;
      expect(s.rawHeaders).toContain("Authentication-Results: mx.example");
      expect(s.stampView).toBe("shown");
      expect("gateway" in s).toBe(false);
    }
    for (const lv of ["advanced", "expert"] as const) {
      const s = clientCase(withStamp(lv));
      expect(JSON.stringify(s)).not.toContain("mx.example");
      expect((s.artifact as EmailArtifact).stampView).toBe("hidden");
    }
  });
  it("drops header spots that only exist in a hidden stamp", () => {
    const c = { ...withStamp("expert"), artifact: { ...a, gateway, headerSpots: [...(a.headerSpots ?? []), { spot: "hz", header: "Authentication-Results", match: "spf=pass" }] } };
    expect((clientCase(c).artifact as EmailArtifact).headerSpots?.some(h => h.spot === "hz")).toBe(false);
    expect((clientCase({ ...c, level: "beginner" }).artifact as EmailArtifact).headerSpots?.some(h => h.spot === "hz")).toBe(true);
  });
});

describe("candidates come from the shipped case only", () => {
  it("every case yields its URL rows, scope and target candidates without throwing", () => {
    for (const c of PHISH_CASES) {
      const s = clientCase(c);
      expect(urlToolEntries(s).length).toBeGreaterThanOrEqual(c.tools.urls.length > 0 ? 1 : 0);
      const sc = scopeCandidates(s), tc = targetCandidates(s);
      expect(Array.isArray(sc.accounts) && Array.isArray(tc.domain)).toBe(true);
    }
  });
});

describe("W2-6 XP", () => {
  it("scales with the level and the first score, clamped", () => {
    expect(phishXp("beginner", 100)).toBe(30);
    expect(phishXp("expert", 50)).toBe(50);
    expect(phishXp("advanced", 140)).toBe(75);
    expect(phishXp("intermediate", -5)).toBe(0);
  });
});

describe("every tool row is flaggable (PRO-002)", () => {
  it("gives every proxy, sign-in, endpoint, mail and record row a unique spot", () => {
    for (const c of PHISH_CASES) {
      const t = c.tools;
      const rows: { spot?: string }[] = [...(t.proxyLogs ?? []), ...(t.signInLog?.rows ?? []), ...(t.endpointEvents?.rows ?? []), ...(t.mailboxSearch?.rows ?? []), ...(t.businessRecords ?? [])];
      expect(rows.every(r => !!r.spot), c.id).toBe(true);
      const ids = rows.map(r => r.spot);
      expect(new Set(ids).size, c.id).toBe(ids.length);
    }
  });
});
