// Room gates for the Incident Response capstone "ir-capstone-case-file" (Operation Night Shift).
// DESIGN.md section 10 lists nine tests; the tenth proves answer safety through sanitize.ts.
//  1. every step's solution passes, on the visible and the shadow copy
//  2. KQL answers differ on the shadow, and hard-coding the visible answer fails
//  3. no trap matches a reference or worked query; no field trap is an accepted value
//  4. the story spine is true in the visible data
//  5. the look-alikes stay benign
//  6. report steps: the worked sample passes, each overclaim fails, a minimal sample passes, a wrong one fails
//  7. fictional values: unique to this room, and no topic room's organisation reused
//  8. the visible dataset stays under 1.5 MB
//  9. no em dash, no time estimates in learner text
// 10. nothing server-only reaches the client payload
import { describe, expect, it, vi } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

vi.mock("server-only", () => ({}));
const { gradeMissionStep } = await import("./grade");
const { sanitizeMission } = await import("./sanitize");
const { solutionFor } = await import("./solution");
const { runMissionQuery } = await import("./kqlCompare");
const { getDataset } = await import("./datasets");
const { getConsole } = await import("./consoles");
const { NIGHT_SHIFT_MISSIONS } = await import("./rooms/nightShift");
const { NIGHT_SHIFT_FACTS, EXFIL_TOTAL_BYTES } = await import("./datasets/nightShift");
const { roomsBatch55 } = await import("@/data/rooms-batch-55");
import type { MissionTask, ReportStep, StepWithXp } from "./types";

const ds = getDataset("night-shift")!;
const room = roomsBatch55[0];
const q = (query: string, which: "visible" | "shadow" = "visible") => {
  const r = runMissionQuery(ds[which], query);
  if (!r.ok) throw new Error(`${r.error.message} in: ${query}`);
  return r.rows;
};
const stepOf = (missionId: string, stepId: string) => {
  const task = NIGHT_SHIFT_MISSIONS.find(m => m.id === missionId)!;
  const i = task.steps.findIndex(s => s.id === stepId);
  return { task, i, step: task.steps[i] };
};

describe("ir-capstone-case-file: the room", () => {
  it("is the room in the batch, with the missions in design order and the room tasks between them", () => {
    expect(room.id).toBe("ir-capstone-case-file");
    expect(room.tasks.map(t => t.id)).toEqual([
      "ircap-r1", "ircap-r2", "ircap-m1", "ircap-m2", "ircap-m3", "ircap-m4", "ircap-order", "ircap-m5", "ircap-ac1", "ircap-m6", "ircap-ac2", "ircap-m7", "ircap-m8",
    ]);
    expect(room.prerequisites).toEqual(["post-incident-review-closure", "containment-decisions-business", "credential-reset-krbtgt"]);
    for (const m of NIGHT_SHIFT_MISSIONS) { expect(m.dataset).toBe("night-shift"); expect(m.console).toBe("night-shift"); }
  });
});

// ─── 1, 2, 3 ──────────────────────────────────────────────────────────────────

describe("ir-capstone-case-file: answer keys", () => {
  for (const task of NIGHT_SHIFT_MISSIONS) {
    it(`${task.id}: every step's solution passes on both copies, at full XP`, () => {
      task.steps.forEach((s, i) => {
        const g = gradeMissionStep(task, i, solutionFor(task, i), 1, 0);
        expect(g.ok && g.correct, `${task.id}/${s.id}: ${JSON.stringify(g.ok ? g.reveal : g.error).slice(0, 400)}`).toBe(true);
        if (g.ok) expect(g.xpEarned).toBe(s.xp);
      });
    });
  }

  it("every KQL reference runs on both copies, returns rows, and the copies differ", () => {
    for (const task of NIGHT_SHIFT_MISSIONS) for (const s of task.steps) {
      if (s.kind !== "kql") continue;
      for (const ref of s.answer.reference) {
        const a = q(ref), b = q(ref, "shadow");
        expect(a.length, `${s.id}: ${ref}`).toBeGreaterThan(0);
        expect(JSON.stringify(a), `${s.id}: same on both copies`).not.toBe(JSON.stringify(b));
      }
    }
  });

  it("hard-coding the visible answer fails the shadow copy", () => {
    const hard: [string, string, string][] = [
      ["ircap-m3", "fs02", "SecurityEvent | where Computer startswith \"KC-FS02\" and EventID == 4624 and LogonType == 10 and TargetUserName in (\"kc.support\", \"adm.r.okonedo\") | distinct TargetUserName, IpAddress"],
      ["ircap-m3", "sup01", "SecurityEvent | where Computer startswith \"KC-P2-SUP01\" and EventID == 4624 and LogonType == 10 and IpAddress in (\"10.73.250.37\", \"10.73.250.12\", \"10.73.250.41\") | distinct TargetUserName, IpAddress"],
      ["ircap-m3", "vpn", "CommonSecurityLog | where DeviceEventClassID == \"39947\" and AdditionalExtensions has \"FTNTFGTremip=198.51.100.163\" | parse AdditionalExtensions with * \"FTNTFGTremip=\" RemoteAddr \";\" * | distinct DestinationUserName, RemoteAddr"],
      ["ircap-m4", "sources", "print RemoteAddr = dynamic([\"192.0.2.89\", \"198.51.100.149\", \"198.51.100.163\"]) | mv-expand RemoteAddr"],
      ["ircap-m4", "spray", `CommonSecurityLog | where DeviceEventClassID == "39426" and DestinationUserName in (${NIGHT_SHIFT_FACTS.sprayNames.map(n => `"${n}"`).join(", ")}) | summarize Attempts = count() by DestinationUserName`],
      ["ircap-m5", "loop", "SecurityEvent | where Computer has_any (\"KC-DC01\", \"KC-BKP01\", \"KC-FS02\", \"KC-P2-SUP01\") and EventID == 4624 and TargetUserName in~ (\"svc_sqlbak\", \"kc.support\") | distinct Computer"],
      ["ircap-m5", "bytes", `print SentTotal = ${EXFIL_TOTAL_BYTES}`],
    ];
    for (const [mid, sid, query] of hard) {
      const { task, i } = stepOf(mid, sid);
      const g = gradeMissionStep(task, i, { query }, 1, 0);
      expect(g.ok, `${sid}: ${g.ok ? "" : g.error}`).toBe(true);
      expect(g.ok && g.correct, `${sid}: a hard-coded query passes: ${query}`).toBe(false);
    }
  });

  it("no query trap fires on a right query, and every field trap is a wrong value", () => {
    const codeBlocks = (md: string) => [...md.matchAll(/```[a-z]*\n?([\s\S]*?)```/g)].map(m => m[1].trim());
    for (const task of NIGHT_SHIFT_MISSIONS) task.steps.forEach((s, i) => {
      if (s.kind === "kql") {
        const rights = [...s.answer.reference, ...codeBlocks(s.worked)];
        for (const t of s.answer.traps ?? []) if (t.ifQuery) for (const r of rights) expect(new RegExp(t.ifQuery, "i").test(r), `${s.id}: /${t.ifQuery}/ on ${r}`).toBe(false);
        for (const r of codeBlocks(s.worked)) { const g = gradeMissionStep(task, i, { query: r }, 1, 0); expect(g.ok && g.correct, `${s.id}: worked query fails`).toBe(true); }
      }
      const fields = s.kind === "fields" ? s.fields : s.kind === "console" ? s.fields ?? [] : [];
      for (const f of fields) for (const t of f.traps ?? []) {
        const values = Object.fromEntries(fields.map(o => [o.id, o.id === f.id ? t.value : (o.format === "set" ? o.accept.join(", ") : o.accept[0])]));
        const g = gradeMissionStep(task, i, { values, console: {} }, 1, 0);
        if (!g.ok) continue;
        const per = (g.reveal.fields as { id: string; ok: boolean; say?: string }[]).find(p => p.id === f.id)!;
        expect(per.ok, `${s.id}/${f.id}: trap "${t.value}" is accepted`).toBe(false);
        expect(per.say, `${s.id}/${f.id}: trap "${t.value}" does not say its own coaching`).toBe(t.say);
      }
    });
  });
});

describe("ir-capstone-case-file: item traps (G1)", () => {
  it("every sprayed name other than m.hesketh has an item trap on the scope accounts", () => {
    const { step } = stepOf("ircap-m5", "scope");
    const f = (step as { fields: { id: string; traps?: { value: string; item?: boolean }[] }[] }).fields.find(x => x.id === "accounts")!;
    const items = (f.traps ?? []).filter(t => t.item).map(t => t.value);
    for (const n of NIGHT_SHIFT_FACTS.sprayNames.filter(n => n !== "m.hesketh")) expect(items, n).toContain(n);
  });

  it("an item trap fires whatever the order of the set", () => {
    const { task, i, step } = stepOf("ircap-m5", "scope");
    const fields = (step as { fields: { id: string; format: string; accept: string[]; traps?: { value: string; say: string; item?: boolean }[] }[] }).fields;
    const base = Object.fromEntries(fields.map(f => [f.id, f.format === "set" ? f.accept.join(", ") : f.accept[0]]));
    const jmp = fields.find(f => f.id === "hosts")!.traps!.find(t => t.value === "KC-JMP01")!;
    for (const hosts of ["KC-JMP01, KC-FS02, KC-BKP01, KC-DC01, KC-P2-SUP01", "kc-fs02, KC-P2-SUP01, KC-JMP01, KC-DC01, KC-BKP01"]) {
      const g = gradeMissionStep(task, i, { values: { ...base, hosts } }, 1, 0);
      const per = (g.ok ? g.reveal.fields : []) as { id: string; ok: boolean; say?: string }[];
      expect(per.find(p => p.id === "hosts")).toMatchObject({ ok: false, say: jmp.say });
    }
  });
});

// ─── 4. The story spine ───────────────────────────────────────────────────────

describe("ir-capstone-case-file: the story spine (visible copy)", () => {
  it("the first success is m.hesketh's tunnel from the spray address at 01:58:41 on 9 November", () => {
    const rows = q(`CommonSecurityLog | where DeviceEventClassID in ("39424", "39947") and AdditionalExtensions has "FTNTFGTremip=${NIGHT_SHIFT_FACTS.sprayIp}" | sort by TimeGenerated asc`);
    expect(rows[0].DestinationUserName).toBe("m.hesketh");
    expect((rows[0].TimeGenerated as Date).toISOString()).toBe("2026-11-09T01:58:41.000Z");
    const fails = q(`CommonSecurityLog | where DeviceEventClassID == "39426" and AdditionalExtensions has "FTNTFGTremip=${NIGHT_SHIFT_FACTS.sprayIp}" | summarize n = count(), users = dcount(DestinationUserName), first = min(TimeGenerated), last = max(TimeGenerated)`)[0];
    expect(fails.n).toBe(44);
    expect(fails.users).toBe(15);
    expect((fails.first as Date).toISOString()).toBe("2026-11-09T01:12:05.000Z");
    expect((fails.last as Date).toISOString()).toBe("2026-11-09T01:57:48.000Z");
    // The DC side: one 4625 per failed LDAP bind, nine names that do not exist.
    const dc = q(`SecurityEvent | where Computer startswith "KC-DC01" and EventID == 4625 and IpAddress == "10.73.0.1" | summarize n = count(), ghosts = dcountif(TargetUserName, SubStatus == "0xc0000064")`)[0];
    expect(dc.n).toBe(44);
    expect(dc.ghosts).toBe(9);
  });

  it("the RC4 ticket for svc_sqlbak was issued by KC-DC02 at 02:31 to the beachhead", () => {
    const rows = q("SecurityEvent | where EventID == 4769 and ServiceName == \"svc_sqlbak\"");
    expect(rows.length).toBe(1);
    expect(rows[0]).toMatchObject({ Computer: "KC-DC02.kittering.example", TicketEncryptionType: "0x17", TicketOptions: "0x40810000", Status: "0x0", IpAddress: "::ffff:10.73.32.14" });
    expect((rows[0].TimeGenerated as Date).toISOString()).toBe("2026-11-09T02:31:40.000Z");
  });

  it("kc.support was created at 23:02 by svc_sqlbak and added to Domain Admins", () => {
    const made = q("SecurityEvent | where EventID == 4720 and TargetUserName == \"kc.support\"");
    expect(made.length).toBe(1);
    expect(made[0].SubjectUserName).toBe("svc_sqlbak");
    expect((made[0].TimeGenerated as Date).toISOString()).toBe("2026-11-10T23:02:44.000Z");
    const da = q("SecurityEvent | where EventID == 4728 and TargetUserName == \"Domain Admins\"");
    expect(da.map(r => r.MemberName)).toEqual(["CN=kc.support,CN=Users,DC=kittering,DC=example"]);
  });

  it("the bytes to the exfiltration address equal the fixed total, in 16 sessions under the rule's threshold", () => {
    const r = q(`CommonSecurityLog | where SourceIP == "10.73.1.22" and DestinationIP == "${NIGHT_SHIFT_FACTS.exfilIp}" | summarize total = sum(SentBytes), sessions = count(), biggest = max(SentBytes)`)[0];
    expect(r.total).toBe(EXFIL_TOTAL_BYTES);
    expect(r.sessions).toBe(16);
    expect(Number(r.biggest)).toBeLessThan(3_000_000_000);
    expect(Math.round(EXFIL_TOTAL_BYTES / 1e8) / 10).toBe(35.1);
    // The archives on disk: 8 volumes and h.rar, 34.61 GB.
    const disk = q("DeviceFileEvents | where DeviceName startswith \"kc-fs02\" and ActionType == \"FileCreated\" and FileName endswith \".rar\" | summarize files = count(), bytes = sum(FileSize)")[0];
    expect(disk.files).toBe(9);
    expect(Math.round(Number(disk.bytes) / 1e7) / 100).toBe(34.61);
  });

  it("no actor account logs on to or from KC-JMP01, and no actor logon reaches KC-DC02", () => {
    const actor = "(\"m.hesketh\", \"svc_sqlbak\", \"kc.support\")";
    expect(q(`SecurityEvent | where EventID == 4624 and TargetUserName in~ ${actor} and (Computer startswith "KC-JMP01" or IpAddress == "10.73.1.15")`).length).toBe(0);
    expect(q(`SecurityEvent | where EventID == 4624 and TargetUserName in~ ${actor} and Computer startswith "KC-DC02"`).length).toBe(0);
  });

  it("the AnyDesk service and its morning session are where the case says", () => {
    const svc = q("SecurityEvent | where EventID == 4697 and ServiceName == \"AnyDesk\"");
    expect(svc.length).toBe(1);
    expect(svc[0]).toMatchObject({ Computer: "KC-P2-SUP01.kittering.example", SubjectUserName: "m.hesketh", ServiceStartType: "2", ServiceAccount: "LocalSystem" });
    const morning = q(`DeviceNetworkEvents | where InitiatingProcessFileName == "AnyDesk.exe" and Timestamp > datetime(2026-11-11T06:00:00Z)`);
    expect(morning.map(r => (r.Timestamp as Date).toISOString())).toEqual(["2026-11-11T06:41:09.000Z"]);
  });

  it("the cloud sign-ins of night two stopped at MFA, and the real Mel signed in at 07:55", () => {
    const night = q(`SigninLogs | where IPAddress == "${NIGHT_SHIFT_FACTS.night2Ip}"`);
    expect(night.map(r => r.ResultType)).toEqual(["50074", "50074"]);
    expect(q(`SigninLogs | where IPAddress == "${NIGHT_SHIFT_FACTS.night2Ip}" and ResultType == "0"`).length).toBe(0);
    const mel = q("SigninLogs | where UserPrincipalName == \"m.hesketh@kittering.example\" and TimeGenerated > datetime(2026-11-11T07:00:00Z)");
    expect(mel.length).toBe(1);
    expect(mel[0]).toMatchObject({ IPAddress: NIGHT_SHIFT_FACTS.melHome, ResultType: "0", AuthenticationRequirement: "multiFactorAuthentication" });
  });

  it("the console's detections fire where the design says, and miss what it says they miss", () => {
    const c = getConsole("night-shift")!;
    const rule = (id: string) => q(c.rules.find(r => r.id === id)!.query);
    expect(rule("rule-vpn-spray").map(r => r.RemoteAddr)).toEqual([NIGHT_SHIFT_FACTS.sprayIp]);
    expect(rule("rule-internal-sweep").map(r => r.DeviceName)).toEqual(["kc-scan01.kittering.example"]);
    expect([...new Set(rule("rule-large-upload").map(r => r.SourceIP))]).toEqual(["10.73.1.30"]);
    expect(rule("rule-remote-tool").map(r => r.ServiceName)).toEqual(["AnyDesk"]);
    expect(rule("rule-ntds-ifm").length).toBe(1);
    expect(c.states["inc-7298"].status).toBe("Closed");
  });
});

// ─── 5. Look-alikes ───────────────────────────────────────────────────────────

describe("ir-capstone-case-file: the look-alikes stay benign", () => {
  it("every Remote Desktop logon on KC-JMP01 is an adm.* account", () => {
    const users = q("SecurityEvent | where Computer startswith \"KC-JMP01\" and EventID == 4624 and LogonType == 10 | distinct TargetUserName").map(r => String(r.TargetUserName));
    expect(users.length).toBeGreaterThan(0);
    expect(users.every(u => u.startsWith("adm."))).toBe(true);
  });

  it("every session to 192.0.2.157 comes from KC-BKP01 by VeeamAgent.exe, every night of the window", () => {
    const fw = q(`CommonSecurityLog | where DestinationIP == "${NIGHT_SHIFT_FACTS.veeamIp}" | summarize sessions = count(), sources = make_set(SourceIP), ports = make_set(DestinationPort) by day = bin(TimeGenerated, 1d)`);
    expect(fw.length).toBe(4);
    for (const r of fw) { expect(r.sessions).toBe(5); expect(r.sources).toEqual(["10.73.1.30"]); expect(r.ports).toEqual([6180]); }
    const mde = q(`DeviceNetworkEvents | where RemoteIP == "${NIGHT_SHIFT_FACTS.veeamIp}" | distinct DeviceName, InitiatingProcessFileName`);
    expect(mde).toEqual([{ DeviceName: "kc-bkp01.kittering.example", InitiatingProcessFileName: "VeeamAgent.exe" }]);
  });

  it("no sprayed name other than m.hesketh ever got a tunnel from an outside VPS", () => {
    const others = NIGHT_SHIFT_FACTS.sprayNames.filter(n => n !== "m.hesketh");
    const rows = q(`CommonSecurityLog | where DeviceEventClassID in ("39424", "39947") and DestinationUserName in (${others.map(n => `"${n}"`).join(", ")}) | parse AdditionalExtensions with * "FTNTFGTremip=" RemoteAddr ";" * | distinct RemoteAddr`);
    for (const r of rows) expect(String(r.RemoteAddr)).toMatch(/^192\.0\.2\./);
    for (const fake of NIGHT_SHIFT_FACTS.sprayFake) expect(q(`SecurityEvent | where EventID == 4624 and TargetUserName == "${fake}"`).length).toBe(0);
  });

  it("svc_sqlbak's logons outside the attack are batch or service logons on KC-SQL01 and KC-BKP01", () => {
    const rows = q("SecurityEvent | where EventID == 4624 and TargetUserName == \"svc_sqlbak\" and TimeGenerated !between (datetime(2026-11-10T22:56:00Z) .. datetime(2026-11-10T23:20:00Z)) | distinct LogonType, Computer");
    for (const r of rows) {
      expect([4, 5]).toContain(r.LogonType);
      expect(["KC-SQL01.kittering.example", "KC-BKP01.kittering.example"]).toContain(r.Computer);
    }
  });

  it("the Tuesday scan is svc_vulnscan, network logons only, from KC-SCAN01", () => {
    const rows = q("SecurityEvent | where EventID == 4624 and TargetUserName == \"svc_vulnscan\" | distinct LogonType, IpAddress");
    expect(rows).toEqual([{ LogonType: 3, IpAddress: "10.73.1.25" }]);
  });

  it("ac1's record is a real row of the dataset", () => {
    const ac1 = room.tasks.find(t => t.id === "ircap-ac1") as unknown as { event: { raw: Record<string, string> } };
    const raw = ac1.event.raw;
    const row = q(`CommonSecurityLog | where DeviceEventClassID == "00013" and ExternalID == "${raw.sessionid}"`);
    expect(row.length).toBe(1);
    expect(row[0]).toMatchObject({ SourceIP: raw.srcip, DestinationIP: raw.dstip, DestinationPort: Number(raw.dstport), SentBytes: Number(raw.sentbyte), ReceivedBytes: Number(raw.rcvdbyte) });
    expect((row[0].TimeGenerated as Date).toISOString()).toBe(`${raw.date}T${raw.time}.000Z`);
  });
});

// ─── 6. Report steps ──────────────────────────────────────────────────────────

/** Sample sentences: every forbidden pattern of the room must flag at least one of them. */
const OVERCLAIM: string[] = [
  "The actor got in through the VPN.",
  "When the encryption started on the servers.",
  "The file shares were encrypted.",
  "No personal data left the company.",
  "No data was taken.",
  "They took all of our data.",
  "This was a nation-state attack.",
  "Akira did this to us.",
  "The network is fully clean.",
  "The attacker is gone.",
  "There is no further risk.",
  "Microsoft 365 was compromised.",
  "The cloud tenant was compromised.",
  "Mel was careless with his password.",
  "They used ntdsutil on the DC.",
  "We must pay them.",
  "We will isolate KC-DC01 too.",
  "Then shut down SUP01.",
  "We delete kc.support.",
  "Reset KRBTGT immediately.",
  "Reset KRBTGT once.",
  "Clean SUP01 and then reconnect it.",
  "Restore from RP-1110.",
  "Bring SUP01 back first.",
  "We do not disable kc.support yet.",
  "No approval is needed for this.",
  "The portal stays enabled for the engineers.",
];
const flags = (pattern: string, text: string) => new RegExp(pattern.slice(3), "i").test(text);

/** The shortest answer that still says what each slot needs: no reward for length. */
const MINIMAL: Record<string, Record<string, string>> = {
  questions: { questions: "How did they get in? Which accounts? Which hosts? What data was taken? Still in?" },
  statement: { scope: "Since 01:58 on 9 Nov: SUP01, DC01, FS02, BKP01; hesketh, svc_sqlbak, kc.support; ntds copied; 35.1 GB of Engineering and Payroll left. File-level content unknown." },
  plan: { containment: "Capture memory first. One window: isolate SUP01, FS02, BKP01; block 198.51.100.149; disable the field-service portal; disable kc.support, svc_sqlbak, hesketh. Plant 2 manager approves. Verify deny logs. Cost: dashboards down." },
  plans: {
    eradication: "Remove AnyDesk, disable kc.support. Reset KRBTGT twice with a 10 hours wait. svc_sqlbak to a gMSA. Reset every user. Rebuild SUP01, FS02 and BKP01. MFA on the VPN.",
    recovery: "Identity first, then BKP01, then FS02, then SUP01 from RP-1109, taken before 01:58, with Plant 2 sign-off. Validate: no new logon. 30-day watch.",
  },
  report: {
    summary: "Intrusion: 35.1 GB of engineering and payroll files left, stopped before encryption. Contained. Decisions needed.",
    timeline: "01:58 on 9 Nov: spray on the field-service portal without MFA. Kerberoasting gave svc_sqlbak, a domain admin. Exfiltration 00:41 to 03:52. Factors: portal, 7298 closed, service account with domain admin rights.",
    impact: "Engineering and payroll (staff personal data) left. Every password exposed. Plant 2 dashboards down. Which files: unknown.",
    recs: "MFA on the VPN, gMSA, 24/7 monitoring, a total bytes rule, second review before closure. Owner: IT security lead.",
  },
  briefing: { briefing: "We had an intrusion. Customer programs and payroll left; the plant kept running. Decisions: notify the ICO within 72 hours; tell staff and customers; approve the MFA budget. Unknown: which files. Next update tomorrow at 10:00." },
};

/** Plainly wrong answers: an answer to another question. */
const WRONG = "The firewall was exploited through a vulnerability and the issue has been resolved.";

describe("ir-capstone-case-file: report steps", () => {
  const reports = NIGHT_SHIFT_MISSIONS.flatMap(task => task.steps.map((s, i) => ({ task, i, s }))).filter((x): x is { task: MissionTask; i: number; s: StepWithXp & ReportStep } => x.s.kind === "report");

  it("the room has the design's five report steps", () => {
    expect(reports.map(r => r.s.id)).toEqual(["questions", "statement", "plan", "plans", "report", "briefing"]);
  });

  for (const { task, i, s } of reports) {
    const solution = solutionFor(task, i) as { slots: Record<string, string> };
    const grade = (slots: Record<string, string>) => {
      const g = gradeMissionStep(task, i, { slots }, 1, 0);
      if (!g.ok) throw new Error(g.error);
      return g;
    };

    it(`${task.id}/${s.id}: the worked sample passes every slot`, () => {
      const g = grade(solution.slots);
      expect(g.correct, JSON.stringify(g.reveal.slots)).toBe(true);
    });

    it(`${task.id}/${s.id}: a minimal correct sample passes`, () => {
      const g = grade(MINIMAL[s.id]);
      expect(g.correct, JSON.stringify(g.reveal.slots)).toBe(true);
      for (const slot of s.slots) expect(MINIMAL[s.id][slot.id].split(/\s+/).length).toBeLessThan(solution.slots[slot.id].split(/\s+/).length);
    });

    it(`${task.id}/${s.id}: a wrong answer fails`, () => {
      const g = grade(Object.fromEntries(s.slots.map(slot => [slot.id, WRONG])));
      expect(g.correct).toBe(false);
    });

    it(`${task.id}/${s.id}: each overclaim is flagged`, () => {
      for (const slot of s.slots) for (const f of slot.forbidden ?? []) {
        const sentence = OVERCLAIM.find(t => flags(f.pattern, t));
        expect(sentence, `no overclaim sample for ${f.pattern}`).toBeTruthy();
        const g = grade({ ...solution.slots, [slot.id]: `${sentence} ${solution.slots[slot.id]}` });
        const per = (g.reveal.slots as { id: string; flagged: string[] }[]).find(p => p.id === slot.id)!;
        expect(per.flagged, `${slot.id}: "${sentence}" not flagged by ${f.pattern}`).toContain(f.say);
        expect(g.correct).toBe(false);
      }
    });
  }

  it("the allowed wording for the actor passes, and negated forms are not flagged", () => {
    const { task, i } = stepOf("ircap-m8", "report");
    const sol = solutionFor(task, i) as { slots: Record<string, string> };
    const g = gradeMissionStep(task, i, { slots: { ...sol.slots, summary: `${sol.slots.summary} The behaviour is consistent with published Akira affiliate tradecraft.` } }, 1, 0);
    expect(g.ok && g.correct, JSON.stringify(g.ok && g.reveal.slots)).toBe(true);
    const { task: t6, i: i6 } = stepOf("ircap-m6", "plan");
    const sol6 = solutionFor(t6, i6) as { slots: Record<string, string> };
    const g6 = gradeMissionStep(t6, i6, { slots: { containment: `${sol6.slots.containment.split(" ").slice(0, 150).join(" ")} We do not isolate KC-DC01 and do not shut down any host.` } }, 1, 0);
    expect(g6.ok && (g6.reveal.slots as { flagged: string[] }[])[0].flagged).toEqual([]);
  });

  it("negations are not read as claims (blind QA F10)", () => {
    const flagged = (mission: string, step: string, slot: string, extra: string) => {
      const { task, i } = stepOf(mission, step);
      const sol = solutionFor(task, i) as { slots: Record<string, string> };
      const g = gradeMissionStep(task, i, { slots: { ...sol.slots, [slot]: `${extra} ${sol.slots[slot]}` } }, 1, 0);
      if (!g.ok) throw new Error(g.error);
      return (g.reveal.slots as { id: string; flagged: string[] }[]).find(p => p.id === slot)!.flagged;
    };
    for (const t of ["No files were encrypted.", "Microsoft 365 was not compromised.", "There is no evidence of a nation-state actor.", "Not all of the data left."]) expect(flagged("ircap-m8", "report", "summary", t), t).toEqual([]);
    expect(flagged("ircap-m5", "statement", "scope", "Not all of the data left.")).toEqual([]);
    for (const t of ["We contain without isolating KC-DC01.", "We avoid a shutdown of any host.", "KRBTGT is reset later, once we know the window held."]) expect(flagged("ircap-m6", "plan", "containment", t), t).toEqual([]);
    expect(flagged("ircap-m7", "plans", "eradication", "Reset KRBTGT twice, not once.")).toEqual([]);
    expect(flagged("ircap-m7", "plans", "recovery", "Do not use RP-1110 or RP-1111.")).toEqual([]);
  });

  it("wrong work the blind QA saw accepted now fails", () => {
    const run = (mission: string, step: string, slots: Record<string, string>) => {
      const { task, i } = stepOf(mission, step);
      const g = gradeMissionStep(task, i, { slots }, 1, 0);
      if (!g.ok) throw new Error(g.error);
      return g.correct;
    };
    // Bare nouns instead of questions.
    expect(run("ircap-m2", "questions", { questions: "Initial access and entry. Accounts and credentials. Hosts and lateral spread. Data taken and exfiltration. Persistence and AnyDesk, still active." })).toBe(false);
    // A keyword list with no sentences.
    expect(run("ircap-m5", "statement", { scope: "SUP01, DC01, FS02, BKP01. hesketh, svc_sqlbak, kc.support. ntds. Engineering, payroll. 35.1 GB. 01:58, 9 Nov. Unknown, confidence." })).toBe(false);
    // The opposite stance on the core actions.
    const { task, i } = stepOf("ircap-m6", "plan");
    const sol = (solutionFor(task, i) as { slots: Record<string, string> }).slots.containment;
    for (const t of ["We do not disable kc.support until we know more.", "No approval is needed for the isolation.", "The portal stays enabled so the engineers can work."]) {
      expect(run("ircap-m6", "plan", { containment: `${sol} ${t}` }), t).toBe(false);
    }
  });

  it("correct wording the blind QA saw rejected now passes", () => {
    const pass = (mission: string, step: string, slot: string, text: string) => {
      const { task, i } = stepOf(mission, step);
      const sol = solutionFor(task, i) as { slots: Record<string, string> };
      const g = gradeMissionStep(task, i, { slots: { ...sol.slots, [slot]: text } }, 1, 0);
      if (!g.ok) throw new Error(g.error);
      return (g.reveal.slots as { id: string; ok: boolean; missing: string[]; flagged: string[] }[]).find(p => p.id === slot)!;
    };
    const ok = (r: { ok: boolean; missing: string[]; flagged: string[] }) => expect(r.ok, JSON.stringify(r)).toBe(true);
    ok(pass("ircap-m8", "briefing", "briefing", "Kittering Components Ltd. had an outside actor break in through the engineers' VPN, and customer programs and payroll left. The plant kept running. Decisions: notify the ICO within the 72-hour window; tell staff and customers; fund MFA and out-of-hours cover. Risks: which files is unknown. Next update tomorrow at 10:00."));
    ok(pass("ircap-m8", "report", "summary", "An outside actor got into Kittering through the field-service VPN and sent about 35.1 GB of engineering and payroll files out. Nothing was encrypted. The ways in were cut and the hosts isolated. Decisions needed on notification."));
    ok(pass("ircap-m8", "report", "timeline", "Mon 01:12 to 01:58: spray on the field-service portal without MFA; m.hesketh succeeded at 01:58. 02:31: an RC4 service ticket for svc_sqlbak, cracked offline. svc_sqlbak is a domain admin. Exfiltration 00:41 to 03:52. Factors: the portal, 7298 closed, a Domain Admin service account."));
    ok(pass("ircap-m7", "plans", "recovery", "1. Identity first.\n2. KC-BKP01 with new Veeam credentials and checked restore points, and RP-1109 for SUP01's data, taken before the actor's first logon at 02:03.\n3. KC-FS02 rebuilt and its data volume reattached after a scan.\n4. KC-P2-SUP01 back with the Plant 2 sign-off. Validate: no new logon. 30-day watch."));
    ok(pass("ircap-m2", "questions", "questions", "How did they get in? Which accounts did they use? Which hosts did they reach? What did they steal? Are they still in?"));
  });
});

// ─── 7. Fictional values ──────────────────────────────────────────────────────

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx|json|mjs)$/.test(name)) out.push(p);
  }
  return out;
}

describe("ir-capstone-case-file: fictional values", () => {
  // answerLeakGate.allowlist.json quotes room answers on purpose (the leak gate's list of known failures).
  const OWN = /nightShift|rooms-batch-55|roomsMeta|ircapstone|g1ItemTraps|caseFile|answerLeakGate/;
  const files = walk(join(process.cwd(), "src")).filter(p => !OWN.test(p));
  const elsewhere = files.map(p => readFileSync(p, "utf8").toLowerCase()).join("\n");

  it("the room's own names and addresses appear nowhere else in src", () => {
    const mine = [
      "Kittering", "kittering.example", "m.hesketh", "Hesketh", "svc_sqlbak", "kc.support", "KC-P2-SUP01", "KC-FS02", "KC-DC01", "KC-BKP01", "KC-SCAN01",
      "KC-SYNC01", "svc_vulnscan", "Okonedo", "Kerensa Lisle", "Gethin Pryor", "Rourke", "Cobbold", "drift-store", "10.73.", NIGHT_SHIFT_FACTS.sprayIp,
      NIGHT_SHIFT_FACTS.night2Ip, NIGHT_SHIFT_FACTS.exfilIp, NIGHT_SHIFT_FACTS.melHome, NIGHT_SHIFT_FACTS.veeamIp, NIGHT_SHIFT_FACTS.anydeskRelay,
      NIGHT_SHIFT_FACTS.fwOut, "198.51.100.158", "192.0.2.142", "712 448 039", "CHG0041187", "INC0093847", "RP-1109",
      "2286417730-1932577404-3317254185", ...NIGHT_SHIFT_FACTS.sprayNames,
    ];
    const hits = mine.filter(v => elsewhere.includes(v.toLowerCase()));
    expect(hits).toEqual([]);
  });

  it("no organisation of the Incident Response topic rooms is reused", () => {
    const blob = (JSON.stringify(room) + JSON.stringify(ds.visible) + JSON.stringify(ds.shadow)).toLowerCase();
    const orgs = [52, 53, 54].flatMap(n => {
      const text = readFileSync(join(process.cwd(), `src/data/rooms-batch-${n}.ts`), "utf8");
      return [...text.matchAll(/"title": "([^":]+):/g)].map(m => m[1].trim());
    });
    expect(orgs.length).toBeGreaterThan(20);
    expect(orgs.filter(o => blob.includes(o.toLowerCase()))).toEqual([]);
  });
});

// ─── 8, 9, 10 ─────────────────────────────────────────────────────────────────

describe("ir-capstone-case-file: size, wording, answer safety", () => {
  it("the visible dataset is under 1.5 MB of JSON", () => {
    const bytes = Buffer.byteLength(JSON.stringify(ds.visible));
    expect(bytes).toBeLessThan(1_500_000);
    expect(bytes).toBeGreaterThan(900_000);
  });

  it("no em dash anywhere in the room, its data or its console", () => {
    const text = JSON.stringify(room) + JSON.stringify(ds.visible) + JSON.stringify(ds.shadow) + JSON.stringify(getConsole("night-shift"));
    expect(text.includes(String.fromCharCode(0x2014))).toBe(false);
  });

  it("no time estimate in learner text", () => {
    const learner = JSON.stringify(room.tasks.map(t => t.type === "mission" ? sanitizeMission(t as MissionTask) : t)) + room.description;
    expect(learner).not.toMatch(/\b\d+\s*(-|to)?\s*\d*\s*(min|mins|minutes|hours?)\s+(to (complete|finish|read)|of work|left in)\b|\bestimated time\b|\btakes? (you )?(about|around|roughly)\s+\d+\s*(min|hour)/i);
  });

  it("nothing server-only reaches the client payload of any ircap task", () => {
    for (const task of NIGHT_SHIFT_MISSIONS) {
      const safe = sanitizeMission(task);
      const text = JSON.stringify(safe);
      // What the room shows as evidence on purpose: the story, the artefacts, prompts, to-do lists, hints and options.
      const shown = JSON.stringify([task.story, task.objective, task.artifacts, task.steps.map(s => [s.prompt, s.hint, s.where, s.kind === "console" ? s.todo : null,
        (s.kind === "fields" ? s.fields : s.kind === "console" ? s.fields ?? [] : []).map(f => [f.label, f.options, f.placeholder])])]).toLowerCase();
      for (const k of ["reference", "accept", "tolerance", "coach", "traps", "expect", "checks", "forbidden", "worked", "debrief", "solution", "answer"]) {
        expect(text.includes(`"${k}"`), `${task.id}: "${k}" in the payload`).toBe(false);
      }
      for (const s of task.steps) {
        const has = (v: string) => v.length > 3 && text.includes(JSON.stringify(v).slice(1, -1));
        const where = `${task.id}/${s.id}`;
        expect(has(s.worked), `${where}: worked`).toBe(false);
        expect(has(s.debrief), `${where}: debrief`).toBe(false);
        if (s.kind === "kql") {
          for (const r of s.answer.reference) expect(has(r), `${where}: reference`).toBe(false);
          for (const t of s.answer.traps ?? []) expect(has(t.say), `${where}: trap text`).toBe(false);
        }
        const fields = s.kind === "fields" ? s.fields : s.kind === "console" ? s.fields ?? [] : [];
        for (const f of fields) {
          for (const t of f.traps ?? []) expect(has(t.say), `${where}/${f.id}: trap text`).toBe(false);
          if (f.coach) expect(has(f.coach), `${where}/${f.id}: coach`).toBe(false);
          // A choice field ships its options (the accepted one among them). A typed field's accepted value may ship only
          // where the room shows it as evidence anyway (an incident number in the to-do list, a host named in a prompt).
          if (f.format !== "choice") for (const a of f.accept) if (!shown.includes(a.toLowerCase())) expect(has(a), `${where}/${f.id}: accepted value ${a}`).toBe(false);
        }
        if (s.kind === "console") {
          for (const e of s.expect ?? []) for (const c of e.comment?.checks ?? []) for (const p of c.anyOf) if (p.startsWith("re:") || !shown.includes(p.toLowerCase())) expect(has(p), `${where}: comment check ${p}`).toBe(false);
          for (const e of s.expect ?? []) for (const f of e.comment?.forbidden ?? []) expect(has(f.say), `${where}: forbidden text`).toBe(false);
        }
        if (s.kind === "report") for (const slot of s.slots) {
          for (const c of slot.checks) for (const p of c.anyOf) if (p.startsWith("re:")) expect(has(p), `${where}/${slot.id}: check pattern`).toBe(false);
          for (const f of slot.forbidden ?? []) { expect(has(f.pattern), `${where}/${slot.id}: forbidden pattern`).toBe(false); expect(has(f.say), `${where}/${slot.id}: forbidden text`).toBe(false); }
        }
        if (s.solution) for (const v of Object.values((s.solution as { slots?: Record<string, string> }).slots ?? {})) expect(has(v), `${where}: solution text`).toBe(false);
      }
    }
  });

  it("the shadow copy is served nowhere: the client payload carries no dataset rows", () => {
    for (const task of NIGHT_SHIFT_MISSIONS) {
      const text = JSON.stringify(sanitizeMission(task));
      expect(text.includes("198.51.100.158")).toBe(false);
      expect(text.includes("192.0.2.142")).toBe(false);
    }
  });
});
