// The Remittance Thread case, checked end to end on the workstation itself:
//  - the evidence is realistic and self-consistent (Exchange's MIME and stamps on the raw message,
//    readpst's layout in the export, one Network Message ID across the headers, Safe Links and the
//    clicks, the thread's Message-IDs resolving inside the mailbox, times in order);
//  - the attachment is a static form and nothing else: no script, every host under .example;
//  - the commands a learner would run (emldump.py, grep, decode, base64, cut) produce exactly the
//    answers the missions accept, and the traps are what the classic mistakes give;
//  - every mission's report solution passes its own checklist;
//  - the image is fictional and inert (documentation/private addresses, .example hosts, no em dashes).
import { describe, it, expect } from "vitest";
import { buildRemittanceThread, REMITTANCE_THREAD_INTERNAL as RI } from "./remittanceThread";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import { emlParts, decodedPayload } from "@/lib/machine/tools/emldump";
import { sha256 } from "@/lib/machine/bytes";
import { REMITTANCE_THREAD_M1, REMITTANCE_THREAD_M2, REMITTANCE_THREAD_M3, REMITTANCE_THREAD_M4, REMITTANCE_THREAD_M5, RT } from "../rooms/remittanceThread";
import type { MissionField, MissionTask, ReportStep } from "../types";
import { gradeMissionStep } from "../grade";
import { sanitizeMission } from "../sanitize";

const image = buildRemittanceThread();
const BASE = "/cases/remittance-thread";
const EML = "message/NF-2026-4471_reported.eml";
const CSV = "clicks/UrlClickEvents_20261118.csv";
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const raw = image.files[`${BASE}/${EML}`].content;
const box = (folder: string, n: number) => image.files[`${BASE}/mailbox/${folder}/${n}.eml`].content;
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const accepts = (task: MissionTask, step: string, id: string, v: string) => field(task, step, id).accept.includes(v);
const traps = (task: MissionTask, step: string, id: string) => (field(task, step, id).traps ?? []).map(t => t.value);

describe("remittance-thread image: realism and consistency", () => {
  it("is registered and deterministic, with the case tools", () => {
    expect(machineIds()).toContain("remittance-thread");
    expect(JSON.stringify(getMachine("remittance-thread"))).toBe(JSON.stringify(buildRemittanceThread()));
    expect(image.tools).toEqual(["emldump.py", "decode"]);
  });

  it("the raw message is Exchange's MIME: mixed > related > alternative, inline logo, attachment, sizes that match", () => {
    const rows = emlParts(raw);
    expect(rows.map(r => `${r.index}:${r.multipart ? "M" : ""}:${r.type}:${r.filename ?? ""}`)).toEqual([
      "1:M:multipart/mixed:", "2:M:multipart/related:", "3:M:multipart/alternative:", "4::text/plain:", "5::text/html:",
      "6::image/png:image001.png", "7::text/html:Remittance_NF-2026-4471.htm",
    ]);
    // Content-Disposition size= is Exchange's stored attachment size (PR_ATTACH_SIZE): larger than the
    // decoded length, as in Microsoft's Graph MIME sample (size=408 on 186 bytes).
    for (const r of rows.filter(x => x.filename)) {
      const size = Number(new RegExp(`filename="${r.filename!.replace(/\./g, "\\.")}"; size=(\\d+);`).exec(raw)![1]);
      expect(size).toBeGreaterThan(r.length!);
      expect(size).toBeLessThan(r.length! + 400);
    }
    expect(raw).toMatch(/creation-date="Wed, 18 Nov 2026 08:47:13 GMT";/);
    // Exchange's boundaries come from the Message-ID: letters and digits, last label dropped, at most 54.
    expect(raw).toContain('boundary="_005_5b0e7c2a9d414f638a1e2c7d4b9f0e36nordfrachtspeditlon_"');
    expect(raw).toContain('boundary="_000_5b0e7c2a9d414f638a1e2c7d4b9f0e36nordfrachtspeditlon_"');
    // Quoted-printable bodies: the URL is not findable raw, it is after decoding.
    expect(raw.includes('href="https://eur02.safelinks')).toBe(false);
    expect(raw).toContain('href=3D"https://eur02.safelinks');
    expect(raw.split("\n").every(l => l.length <= 998)).toBe(true);
    expect(new TextDecoder().decode(decodedPayload(rows[6].part)!)).toBe(RI.ATTACHMENT);
    // The logo is byte-identical in the phish and the real invoice.
    const inv = emlParts(box("Inbox", 5));
    expect(sha256(decodedPayload(inv.find(r => r.filename === "image001.png")!.part)!)).toBe(sha256(decodedPayload(rows[5].part)!));
    expect(inv.find(r => r.type === "application/pdf")!.filename).toBe("NF-2026-4471.pdf");
  });

  it("the Received chain is Microsoft's on top, the sender's below; times are in order", () => {
    const top = raw.split("\n\n")[0];
    const received = [...top.matchAll(/^Received: [\s\S]*?(?=\n\S)/gm)].map(m => m[0].replace(/\n\s+/g, " "));
    expect(received).toHaveLength(5);
    expect(received[3]).toMatch(/^Received: from mail\.nordfracht-speditlon\.example \(203\.0\.113\.77\) by DB1PEPF[0-9A-F]+\.mail\.protection\.outlook\.com \(10\.167\.242\.\d+\) with Microsoft SMTP Server .* via Frontend Transport; Wed, 18 Nov 2026 08:47:13 \+0000$/);
    expect(received[4]).toMatch(/\(Postfix\) with ESMTPSA id \w+; Wed, 18 Nov 2026 09:47:10 \+0100 \(CET\)$/);
    expect(received[0]).toMatch(/with HTTPS; Wed, 18 Nov 2026 08:47:14 \+0000$/);
    expect(top).toMatch(/^Date: Wed, 18 Nov 2026 09:47:08 \+0100$/m);
    // Every folded header line stays within 78 characters, as Exchange folds them.
    for (const f of top.split(/\n(?=\S)/).filter(f => /^(Received|Authentication-Results|Received-SPF): /.test(f) && !f.includes("(Postfix)"))) {
      for (const l of f.split("\n")) expect(l.length, l).toBeLessThanOrEqual(78);
    }
  });

  it("one Network Message ID: the headers, the Safe Links data= of both copies, and the clicks", () => {
    expect(raw).toContain(`X-MS-Exchange-Organization-Network-Message-Id: ${RT.nmid}`);
    expect(raw).toContain(`X-MS-Office365-Filtering-Correlation-Id: ${RT.nmid}`);
    expect(raw).toContain(`X-MS-Exchange-CrossTenant-Network-Message-Id: ${RT.nmid}`);
    const html = new TextDecoder().decode(decodedPayload(emlParts(raw)[4].part)!);
    expect(html).toContain(`%7C${RT.nmid.replace(/-/g, "")}%7C`);
    expect(html).toContain("f.albers%40globallogis.example");
    expect(html).toContain(`originalsrc="${RT.portal}"`);
    const csv = image.files[`${BASE}/${CSV}`].content.trim().split("\n");
    expect(csv[0]).toBe("Timestamp,AccountUpn,ActionType,Url,Workload,NetworkMessageId,IPAddress,IsClickedThrough,ThreatTypes,ReportId");
    const times = csv.slice(1).map(l => Date.parse(l.split(",")[0]));
    expect([...times].sort((a, b) => a - b)).toEqual(times);
    expect(csv.slice(1).every(l => l.split(",").length === 10)).toBe(true);
    // The click time is after delivery, and Frauke's answer comes after her clicks.
    expect(RI.T_CLICK1).toBeGreaterThan(RI.T_PHISH);
    expect(RI.T_REPLY).toBeGreaterThan(RI.T_CLICK2);
  });

  it("the thread resolves inside the export, and readpst's layout is kept", () => {
    expect(raw).toContain(`In-Reply-To: ${RI.G2_ID}`);
    expect(box("Sent Items", 3)).toContain(`Message-Id: ${RI.G2_ID}`);
    expect(box("Inbox", 5)).toContain(`Message-ID: ${RI.G1_ID}`);
    expect(box("Inbox", 8)).toContain(`In-Reply-To: ${RI.G2_ID}`);
    for (const [path, f] of Object.entries(image.files).filter(([p]) => p.includes("/mailbox/"))) {
      expect(f.content, path).toMatch(/\nMIME-Version: 1\.0\nContent-Type: multipart\/mixed;\n\tboundary="--boundary-LibPST-iamunique-\d+_-_-"\n/);
      expect(f.content.match(/^MIME-Version:/gm), path).toHaveLength(1);
      // readpst 0.6.76 writes attachments with an 8-space indent under "attachment; ".
      if (f.content.includes("filename*=")) expect(f.content, path).toMatch(/\nContent-Disposition: attachment; \n {8}filename\*=utf-8''[^\n]+;\n {8}filename="[^"]+"\n\n/);
    }
    // Every boundary number differs (rand()), and each fits in a C int.
    const nums = Object.entries(image.files).filter(([p]) => p.includes("/mailbox/")).map(([, f]) => Number(/iamunique-(\d+)_/.exec(f.content)![1]));
    expect(new Set(nums).size).toBe(nums.length);
    for (const n of nums) expect(n).toBeLessThanOrEqual(2147483647);
    // The HTML part keeps the charset its <meta> names: the phish says us-ascii.
    expect(box("Inbox", 11)).toContain('Content-Type: text/html; charset="us-ascii"');
    // Thread-Index: 32 characters for the invoice; the supplier's reply extends the same header by 5 bytes.
    const ti = (s: string) => /^Thread-Index: (\S+)$/m.exec(s)![1];
    expect(ti(box("Inbox", 5))).toMatch(/^AQH[A-Za-z0-9+/]{27}==$/);
    expect(ti(box("Inbox", 8))).toHaveLength(36);
    expect(ti(box("Inbox", 8)).slice(0, 28)).toBe(ti(box("Inbox", 5)).slice(0, 28));
    // Sent items: "Status: RO" first, then the headers readpst builds: display-name To, UTC Date, no thread headers.
    const sent = box("Sent Items", 5);
    expect(sent.split("\n").slice(0, 6)).toEqual([
      "Status: RO",
      "From: Frauke Albers <f.albers@globallogis.example>",
      "Subject: RE: Invoice NF-2026-4471 / shipment HAM-OSL-44871",
      "To: Svenja Kroll",
      "Date: Wed, 18 Nov 2026 09:06:12 +0000",
      `Message-Id: ${RI.REPLY_ID}`,
    ]);
    expect(sent).not.toMatch(/^(In-Reply-To|References|Received):/m);
    // The real supplier's mail and the look-alike's come from different places.
    expect(box("Inbox", 5)).toContain("Received: from mx-out1.nordfracht-spedition.example (198.51.100.40) by");
    expect(box("Inbox", 11)).toContain("Received: from mail.nordfracht-speditlon.example (203.0.113.77) by");
  });

  it("the attachment is a static form and the image is fictional and inert", () => {
    expect(RI.ATTACHMENT).not.toMatch(/<script|javascript:|on\w+=/i);
    expect(RI.ATTACHMENT).toContain(`action="${RT.form}"`);
    const blob = Object.values(image.files).map(f => f.content).join("\n");
    expect(blob).not.toMatch(/—/);
    for (const ip of blob.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) ?? []) {
      expect(ip, ip).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\.|^10\.|^15\.20\.|^0\.0\.0\.|^1\.0\.0\.|^\d+\.\d+\.\d+\.\d+$/);
    }
    const hosts = new Set((blob.match(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|de|nl|io)\b/gi) ?? []).map(h => h.toLowerCase()));
    for (const h of hosts) expect(h, h).toMatch(/(outlook\.com|office365\.com)$/);
    // No labels in the evidence (the click export's ThreatTypes column is Microsoft's own verdict field).
    const noCsv = Object.entries(image.files).filter(([p]) => !p.endsWith(".csv")).map(([, f]) => f.content).join("\n");
    expect(noCsv).not.toMatch(/malicious|phish(?!ing)|attacker|look-?alike/i);
    // The phish was delivered as clean (it passed every check): SCL 1, SFV:NSPM.
    expect(raw).toMatch(/^X-MS-Exchange-Organization-SCL: 1$/m);
    expect(raw).toContain("SFV:NSPM;H:mail.nordfracht-speditlon.example;");
  });
});

describe("remittance-thread: the learner's commands give the accepted answers", () => {
  it("m1: the trusted hop, its time, the sender, the Reply-To and the verdicts", () => {
    const hops = sh(`grep -n -A4 '^Received:' ${EML}`);
    expect(hops).toContain("Received: from mail.nordfracht-speditlon.example (203.0.113.77) by");
    expect(hops).toContain("via Frontend Transport; Wed, 18 Nov 2026 08:47:13 +0000");
    expect(hops).toContain("Received: from [10.8.0.6] (unknown [203.0.113.140])");
    expect(accepts(REMITTANCE_THREAD_M1, "hop", "ip", "203.0.113.77")).toBe(true);
    expect(traps(REMITTANCE_THREAD_M1, "hop", "ip")).toEqual(expect.arrayContaining(["203.0.113.140", "10.8.0.6", RT.eopInternal]));
    expect(hops).toContain(`(${RT.eopInternal})`);
    const who = sh(`grep -E '^(From|Reply-To|Return-Path):' ${EML}`);
    expect(who).toBe([
      "From: Svenja Kroll <s.kroll@nordfracht-speditlon.example>",
      "Reply-To: Svenja Kroll <nf.debitoren@postbox-mail.example>",
      "Return-Path: s.kroll@nordfracht-speditlon.example",
    ].join("\n"));
    expect(sh(`grep -A3 '^Authentication-Results:' ${EML}`)).toBe([
      "Authentication-Results: spf=pass (sender IP is 203.0.113.77)",
      " smtp.mailfrom=nordfracht-speditlon.example; dkim=pass (signature was",
      " verified) header.d=nordfracht-speditlon.example;dmarc=pass action=none",
      " header.from=nordfracht-speditlon.example;compauth=pass reason=100",
    ].join("\n"));
  });

  it("m2: emldump lists seven parts, hashes the attachment, and its form posts for Frauke", () => {
    expect(sh(`emldump.py ${EML}`)).toBe([
      "Warning: the first block contains lines that are not a field.",
      "1: M         multipart/mixed",
      "2: M         multipart/related",
      "3: M         multipart/alternative",
      "4:      1282 text/plain",
      "5:      1849 text/html",
      "6:      4797 image/png (image001.png)",
      "7:      1335 text/html (Remittance_NF-2026-4471.htm)",
    ].join("\n"));
    const hashed = sh(`emldump.py -E '%SHA256%' ${EML}`).split("\n").slice(1);
    expect(hashed[6].endsWith(RT.attSha256)).toBe(true);
    expect(hashed[4].endsWith(RT.bodySha256)).toBe(true);
    expect(hashed[5].endsWith(RT.logoSha256)).toBe(true);
    expect(sh(`emldump.py -s 7 -d ${EML} | sha256sum`)).toBe(`${RT.attSha256}  -`);
    expect(sh(`emldump.py -s text/html -d ${EML} | sha256sum`)).toBe(`${RT.bodySha256}  -`);
    expect(traps(REMITTANCE_THREAD_M2, "parts", "sha")).toContain(RT.bodySha256);
    const form = sh(`emldump.py -s 7 -d ${EML} | grep -n -i '<form\\|<input'`);
    expect(form).toContain(`20:<form method="post" action="${RT.form}">`);
    expect(form).toContain('21:<input type="hidden" name="u" value="Zi5hbGJlcnNAZ2xvYmFsbG9naXMuZXhhbXBsZQ==">');
    expect(sh("echo Zi5hbGJlcnNAZ2xvYmFsbG9naXMuZXhhbXBsZQ== | base64 -d")).toBe("f.albers@globallogis.example");
    expect(accepts(REMITTANCE_THREAD_M2, "form", "mailbox", "f.albers@globallogis.example")).toBe(true);
  });

  it("m3: In-Reply-To resolves to Frauke's own message; the logo matches; her answer and its address", () => {
    const id = RT.inReplyTo.slice(1, RT.inReplyTo.indexOf("@"));
    expect(sh(`grep -rl '${id}' mailbox`).split("\n").sort()).toEqual(["mailbox/Inbox/11.eml", "mailbox/Inbox/8.eml", "mailbox/Sent Items/3.eml"]);
    expect(sh("grep -E '^(Date|Message-Id):' 'mailbox/Sent Items/3.eml'")).toBe(`Date: Fri, 13 Nov 2026 10:02:44 +0000\nMessage-Id: ${RT.inReplyTo}`);
    expect(accepts(REMITTANCE_THREAD_M3, "thread", "when", "2026-11-13 10:02")).toBe(true);
    // The first References entry is the invoice (the trap), and the real supplier's mail comes from 198.51.100.40.
    expect(sh(`grep -A1 '^References' ${EML}`).split("\n")[0]).toBe(`References: ${RI.G1_ID}`);
    expect(box("Inbox", 5)).toMatch(/^Date: Tue, 10 Nov 2026 10:13:59 \+0100$/m);
    expect(sh("grep -c '198.51.100.40' mailbox/Inbox/5.eml")).not.toBe("0");
    expect(sh(`emldump.py -E '%SHA256%' ${EML} | grep image`)).toBe(`6:      4797 image/png (image001.png) ${RT.logoSha256}`);
    expect(sh("emldump.py -E '%SHA256%' mailbox/Inbox/5.eml | grep image")).toBe(`5:      4797 image/png (image001.png) ${RT.logoSha256}`);
    const dates = sh("grep -H '^Date:\\|^To:' mailbox/Sent\\ Items/*.eml");
    expect(dates).toContain("mailbox/Sent Items/5.eml:Date: Wed, 18 Nov 2026 09:06:12 +0000");
    expect(dates).toContain("mailbox/Sent Items/5.eml:To: Svenja Kroll");
    expect(sh("grep -l 'NF-2026-4471' mailbox/Sent\\ Items/*.eml")).toContain("mailbox/Sent Items/5.eml");
    expect(sh("sed -n 1,20p 'mailbox/Sent Items/5.eml'")).toContain("signed in with my GlobalLogis account");
    expect(box("Sent Items", 6)).toContain("left the old account in the run");
  });

  it("m4: Safe Links unwraps to the portal; the Network Message ID filters the clicks", () => {
    expect(sh(`emldump.py -s 5 -d ${EML} | grep -o 'href="[^"]*"' | grep -o 'url=[^&]*' | cut -d= -f2 | decode url-decode`)).toBe(RT.portal);
    expect(sh(`emldump.py -s text/html -d ${EML} | grep -o 'href="[^"]*"' | grep -o 'url=[^&]*' | cut -d= -f2 | decode url-decode`)).toBe(RT.portal);
    expect(sh(`grep -i 'network-message-id' ${EML}`)).toBe(`X-MS-Exchange-Organization-Network-Message-Id: ${RT.nmid}\nX-MS-Exchange-CrossTenant-Network-Message-Id: ${RT.nmid}`);
    expect(sh(`grep ${RT.nmid} ${CSV} | cut -d, -f1-3,9`)).toBe([
      "2026-11-18T08:58:31.4472340Z,f.albers@globallogis.example,ClickAllowed,",
      "2026-11-18T08:59:47.1123601Z,f.albers@globallogis.example,ClickAllowed,",
      "2026-11-18T10:14:05.8060973Z,m.yilmaz@globallogis.example,ClickBlocked,Phish",
    ].join("\n"));
    expect(sh(`grep ${RT.nmid} ${CSV} | cut -d, -f4 | sort -u`)).toBe(RT.portal);
  });
});

describe("remittance-thread: every command chip runs and prints something", () => {
  it("each step's try commands work on the bench", () => {
    for (const task of [REMITTANCE_THREAD_M1, REMITTANCE_THREAD_M2, REMITTANCE_THREAD_M3, REMITTANCE_THREAD_M4]) {
      for (const step of task.steps as { id: string; try?: string[] }[]) {
        for (const cmd of step.try ?? []) {
          state = createShell(image);
          const out = sh(cmd);
          expect(out.trim().length, `${task.id}/${step.id}: ${cmd}`).toBeGreaterThan(0);
          expect(out, `${task.id}/${step.id}: ${cmd}`).not.toMatch(/No such file|command not found|invalid option|unrecognized option|Usage:/);
        }
      }
    }
  });
});

describe("remittance-thread: grading", () => {
  const ok = (g: ReturnType<typeof gradeMissionStep>) => g.ok && g.correct;
  const say = (g: ReturnType<typeof gradeMissionStep>, id: string) => (g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(f => f.id === id)!.say : "") ?? "";

  it("the accepted answers pass, refanged and in other case", () => {
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M1, 0, { values: { ip: "203.0.113[.]77", time: "2026-11-18 08:47" } }, 1, 0))).toBe(true);
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M1, 1, { values: { domain: "Nordfracht-Speditlon[.]example", reply: "NF.Debitoren@postbox-mail.example", auth: field(REMITTANCE_THREAD_M1, "who", "auth").accept[0] } }, 1, 0))).toBe(true);
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M2, 0, { values: { index: "7", name: "remittance_nf-2026-4471.htm", sha: RT.attSha256.toUpperCase() } }, 1, 0))).toBe(true);
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M2, 1, { values: { action: "hxxps://docview-secure[.]example/nf/r.php", mailbox: "f.albers@globallogis.example", asks: field(REMITTANCE_THREAD_M2, "form", "asks").accept[0] } }, 1, 0))).toBe(true);
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M3, 0, { values: { when: "2026-11-13 10:02", author: field(REMITTANCE_THREAD_M3, "thread", "author").accept[0], realip: "198.51.100.40" } }, 1, 0))).toBe(true);
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M3, 2, { values: { when: "2026-11-18 09:06", to: RT.replyTo, said: field(REMITTANCE_THREAD_M3, "reply", "said").accept[0] } }, 1, 0))).toBe(true);
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M4, 0, { values: { url: RT.portal, nmid: RT.nmid.toUpperCase() } }, 1, 0))).toBe(true);
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M4, 1, { values: { first: "2026-11-18 08:58", count: "2", action: "ClickAllowed", mehmet: "ClickBlocked" } }, 1, 0))).toBe(true);
    expect(ok(gradeMissionStep(REMITTANCE_THREAD_M5, 0, { values: { purge: "M.Yilmaz@globallogis.example, f.albers@globallogis.example", holder: "J.Hartmann@globallogis.example", status: field(REMITTANCE_THREAD_M5, "stop", "status").accept[0], callback: field(REMITTANCE_THREAD_M5, "stop", "callback").accept[0] } }, 1, 0))).toBe(true);
  });

  it("the classic mistakes are coached", () => {
    expect(say(gradeMissionStep(REMITTANCE_THREAD_M1, 0, { values: { ip: "203.0.113.140", time: "2026-11-18 09:47" } }, 1, 0), "ip")).toMatch(/sender's own Postfix/);
    expect(say(gradeMissionStep(REMITTANCE_THREAD_M1, 0, { values: { ip: "203.0.113.77", time: "2026-11-18 09:47" } }, 1, 0), "time")).toMatch(/local time/);
    expect(say(gradeMissionStep(REMITTANCE_THREAD_M1, 1, { values: { domain: RT.real, reply: RT.replyTo, auth: "x" } }, 1, 0), "domain")).toMatch(/letter by letter/);
    expect(say(gradeMissionStep(REMITTANCE_THREAD_M2, 0, { values: { index: "5", name: "x", sha: RT.bodySha256 } }, 1, 0), "index")).toMatch(/FIRST part/);
    expect(say(gradeMissionStep(REMITTANCE_THREAD_M3, 0, { values: { when: "2026-11-10 09:14", author: "x", realip: "1.1.1.1" } }, 1, 0), "when")).toMatch(/References/);
    expect(say(gradeMissionStep(REMITTANCE_THREAD_M3, 2, { values: { when: "2026-11-18 09:06", to: "s.kroll@nordfracht-speditlon.example", said: "x" } }, 1, 0), "to")).toMatch(/Reply-To/);
    expect(say(gradeMissionStep(REMITTANCE_THREAD_M4, 1, { values: { first: "2026-11-18 08:59", count: "2", action: "ClickAllowed", mehmet: "ClickBlocked" } }, 1, 0), "first")).toMatch(/second click/);
    expect(say(gradeMissionStep(REMITTANCE_THREAD_M5, 0, { values: { purge: "f.albers@globallogis.example", holder: "x", status: "x", callback: field(REMITTANCE_THREAD_M5, "stop", "callback").options![1] } }, 1, 0), "callback")).toMatch(/copied the real signature/);
  });

  it("each report's own solution passes its checklist and trips no forbidden claim", () => {
    const step = REMITTANCE_THREAD_M5.steps[1] as unknown as ReportStep & { solution: { slots: Record<string, string> } };
    const g = gradeMissionStep(REMITTANCE_THREAD_M5, 1, { slots: step.solution.slots }, 1, 0);
    expect(g.ok && g.correct, JSON.stringify(g.ok ? g.reveal : g)).toBe(true);
    const bad = gradeMissionStep(REMITTANCE_THREAD_M5, 1, { slots: { ...step.solution.slots, what: "False positive: DMARC=fail on a supplier invoice." } }, 1, 0);
    expect(bad.ok && bad.correct).toBe(false);
  });

  it("what reaches the browser (story, prompts, hints, command chips) names no typed answer", () => {
    const tasks = [REMITTANCE_THREAD_M1, REMITTANCE_THREAD_M2, REMITTANCE_THREAD_M3, REMITTANCE_THREAD_M4, REMITTANCE_THREAD_M5];
    const safe = tasks.map(t => JSON.stringify(sanitizeMission(t))).join("\n");
    for (const t of tasks) for (const s of t.steps) for (const f of (s as { fields?: MissionField[] }).fields ?? []) {
      if (f.format === "choice") continue;
      for (const a of f.accept) if (a.length >= 4) expect(safe.includes(a), `${t.id}/${s.id}/${f.id}: ${a}`).toBe(false);
    }
    // The attachment's part number must not be handed over in a command either.
    expect(safe).not.toMatch(/-s 7\b/);
  });
});
