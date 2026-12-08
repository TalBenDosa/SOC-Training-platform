/**
 * email-protocols-forensics, wave 2 signature: alignment by hand on three reported messages at Saffron
 * Road Imports. The learner reads each message's Return-Path, DKIM-Signature d=, From and Exchange
 * Online's Authentication-Results (with ARC on the forwarded one), works out which identifier aligns
 * with the header From, finds the one real spoof and writes the ticket note. Applies email-r3 (the
 * Received chain), email-r4 to email-r6 (SPF, DKIM, DMARC and ARC).
 *
 * Header formats follow Exchange Online: Authentication-Results with compauth and reason, and ARC
 * headers in the i=1 set written by the list server. All domains are .example and every address is in
 * a documentation range.
 */
import type { MissionTask } from "../types";

const MSG1 = [
  "Received: from DU2PR04MB8822.eurprd04.prod.outlook.com (2603:10a6:10:2b1::9) by AM9PR04MB8410.eurprd04.prod.outlook.com with HTTPS; Tue, 17 Nov 2026 07:42:19 +0000",
  "Received: from o3.mail.sendrelay.example (198.51.100.31) by DB5PEPF00014B8A.mail.protection.outlook.com (10.167.8.236) with Microsoft SMTP Server id 15.20.9320.14 via Frontend Transport; Tue, 17 Nov 2026 07:42:17 +0000",
  "Authentication-Results: spf=pass (sender IP is 198.51.100.31) smtp.mailfrom=mail.sendrelay.example; dkim=pass (signature was verified) header.d=kestrelfreight.example; dmarc=pass action=none header.from=kestrelfreight.example; compauth=pass reason=100",
  "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=kestrelfreight.example; s=s1; h=from:to:subject:date:message-id; bh=Qm9keUhhc2hPbmU...; b=Rk1zaWduYXR1cmVPbmU...",
  "Return-Path: bounces+8812-4f1c@mail.sendrelay.example",
  "From: Kestrel Freight Billing <invoices@kestrelfreight.example>",
  "To: ap@saffronroad.example",
  "Subject: Invoice KF-77214 for shipment SRI-2209",
  "Date: Tue, 17 Nov 2026 07:42:11 +0000",
].join("\n");

const MSG2 = [
  "Received: from DU2PR04MB8822.eurprd04.prod.outlook.com (2603:10a6:10:2b1::9) by AM9PR04MB8410.eurprd04.prod.outlook.com with HTTPS; Tue, 17 Nov 2026 09:15:52 +0000",
  "Received: from mx.kfreight-notify.example (203.0.113.61) by DB5PEPF00014B8B.mail.protection.outlook.com (10.167.8.237) with Microsoft SMTP Server id 15.20.9320.14 via Frontend Transport; Tue, 17 Nov 2026 09:15:50 +0000",
  "Authentication-Results: spf=pass (sender IP is 203.0.113.61) smtp.mailfrom=kfreight-notify.example; dkim=pass (signature was verified) header.d=kfreight-notify.example; dmarc=fail action=quarantine header.from=kestrelfreight.example; compauth=fail reason=000",
  "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=kfreight-notify.example; s=default; h=from:to:subject:date; bh=Qm9keUhhc2hUd28...; b=Rk1zaWduYXR1cmVUd28...",
  "Return-Path: noreply@kfreight-notify.example",
  "From: Kestrel Freight Billing <invoices@kestrelfreight.example>",
  "Reply-To: kestrel.billing@postbox-mail.example",
  "To: ap@saffronroad.example",
  "Subject: URGENT: updated remittance details for KF-77214",
  "Date: Tue, 17 Nov 2026 09:15:44 +0000",
  "X-MS-Exchange-Organization-SCL: 5",
].join("\n");

const MSG3 = [
  "Received: from DU2PR04MB8822.eurprd04.prod.outlook.com (2603:10a6:10:2b1::9) by AM9PR04MB8410.eurprd04.prod.outlook.com with HTTPS; Tue, 17 Nov 2026 11:03:08 +0000",
  "Received: from lists.tradeassoc.example (192.0.2.44) by DB5PEPF00014B8C.mail.protection.outlook.com (10.167.8.238) with Microsoft SMTP Server id 15.20.9320.14 via Frontend Transport; Tue, 17 Nov 2026 11:03:06 +0000",
  "Authentication-Results: spf=pass (sender IP is 192.0.2.44) smtp.mailfrom=lists.tradeassoc.example; dkim=fail (body hash did not verify) header.d=spiceroutes.example; dmarc=fail action=none header.from=spiceroutes.example; compauth=pass reason=130",
  "ARC-Seal: i=1; a=rsa-sha256; d=tradeassoc.example; s=arc1; cv=none; b=QVJDc2VhbE9uZQ...",
  "ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=tradeassoc.example; s=arc1; h=from:to:subject:date; bh=QVJDYmg...; b=QVJDbXNn...",
  "ARC-Authentication-Results: i=1; lists.tradeassoc.example; spf=pass smtp.mailfrom=spiceroutes.example; dkim=pass header.d=spiceroutes.example; dmarc=pass header.from=spiceroutes.example",
  "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=spiceroutes.example; s=news; h=from:to:subject:date; bh=Qm9keUhhc2hUaHJlZQ...; b=Rk1zaWduYXR1cmVUaHJlZQ...",
  "Return-Path: importers-bounces@lists.tradeassoc.example",
  "From: Spice Routes Weekly <editor@spiceroutes.example>",
  "To: importers@lists.tradeassoc.example",
  "Subject: [Importers] Saffron harvest outlook, week 47",
  "List-Id: Importers forum <importers.lists.tradeassoc.example>",
  "Date: Tue, 17 Nov 2026 10:58:30 +0000",
].join("\n");

const ALIGN = [
  "SPF and DKIM both align with the From domain",
  "Only DKIM aligns with the From domain",
  "Only SPF aligns with the From domain",
  "Neither aligns with the From domain",
];

const WHY3 = [
  "The list added its footer and broke the DKIM body hash; the ARC set shows DKIM and DMARC passed before that",
  "The newsletter's DKIM key was revoked, and Exchange Online fell back to SPF",
  "SPF passed for the list, and Exchange Online accepts any SPF pass from a list",
  "The message is a spoof of spiceroutes.example that the filter missed",
];

const SPOOF = ["Message 1 (invoice KF-77214)", "Message 2 (updated remittance details)", "Message 3 (Spice Routes Weekly)"];

export const EMAIL_ALIGNMENT: MissionTask = {
  type: "mission",
  id: "email-mx1",
  heading: "Alignment by Hand: Three Reported Messages",
  mentor: "Ikaika Moretti, Email Forensics Analyst, Saffron Road Imports",
  story: "Accounts Payable reported three messages this morning, all of them \"looks odd\". Ikaika exports the headers of each from the quarantine and the mailbox. \"Two of these are fine and one is not, and the word pass is in all three. Work out what each check actually checked, which domain aligns with the From, and only then call it.\"",
  objective: "For each message, find the domains SPF and DKIM checked, decide which one aligns with the header From, then name the spoof and write the ticket note.",
  artifacts: [
    { id: "m1", title: "Message 1: Invoice KF-77214", format: "mono", body: MSG1 },
    { id: "m2", title: "Message 2: Updated remittance details", format: "mono", body: MSG2 },
    { id: "m3", title: "Message 3: Spice Routes Weekly", format: "mono", body: MSG3 },
  ],
  steps: [
    {
      kind: "fields",
      id: "align",
      xp: 35,
      prompt: "1. For each message, read the From domain, the smtp.mailfrom domain SPF checked, and the DKIM d= domain.\n2. Compare each with the From domain under relaxed alignment.\n3. Fill in what you found, then name the spoof.",
      artifactIds: ["m1", "m2", "m3"],
      fields: [
        {
          id: "a1", label: "Message 1: what aligns", format: "choice", options: ALIGN, accept: [ALIGN[1]],
          coach: "SPF checked the sending service's bounce domain. Which domain signed?",
          traps: [{ value: ALIGN[3], say: "The Return-Path is the mail service's, so SPF does not align, but the DKIM signature is d=kestrelfreight.example: that aligns, and one aligned pass is enough." }],
        },
        {
          id: "spf2", label: "Message 2: the domain SPF passed for", format: "domain", accept: ["kfreight-notify.example"],
          coach: "smtp.mailfrom in Authentication-Results, or the Return-Path domain.",
          traps: [{ value: "kestrelfreight.example", say: "That is the From domain the reader sees. SPF checked the envelope sender, which is a different domain." }],
        },
        {
          id: "a2", label: "Message 2: what aligns", format: "choice", options: ALIGN, accept: [ALIGN[3]],
          coach: "Both checks passed. For which domain, and is it the From domain or its parent?",
          traps: [{ value: ALIGN[0], say: "Both passed, but for kfreight-notify.example. That is a different organizational domain from kestrelfreight.example, so neither aligns: the dmarc=fail says the same." }],
        },
        {
          id: "why3", label: "Message 3: why DMARC failed and the message was still delivered", format: "choice", options: WHY3, accept: [WHY3[0]],
          coach: "Read dkim= in Authentication-Results, then the ARC-Authentication-Results the list wrote, and compauth's reason.",
          traps: [{ value: WHY3[3], say: "The ARC set from the list records DKIM and DMARC passing for spiceroutes.example before the list changed the message. compauth reason 130 is Exchange Online honoring that ARC result." }],
        },
        {
          id: "spoof", label: "The spoof", format: "choice", options: SPOOF, accept: [SPOOF[1]],
          coach: "The one whose passing checks were all for someone else's domain.",
        },
      ],
      hint: "SPF checks smtp.mailfrom, DKIM checks d=, and alignment asks whether either of those is the From domain or shares its organizational domain.",
      where: "Authentication-Results (smtp.mailfrom, header.d, header.from, compauth), DKIM-Signature d=, Return-Path, and the ARC-Authentication-Results line.",
      worked: "Message 1: SPF passed for mail.sendrelay.example (the sending service), DKIM passed for kestrelfreight.example: **only DKIM aligns**, which is enough, so DMARC passes. Message 2: SPF and DKIM both passed for **kfreight-notify.example**, a look-alike: **neither aligns** with kestrelfreight.example, dmarc=fail, compauth=fail, and a Reply-To on a free-mail box. Message 3: the list added its footer and broke the body hash; **the ARC set shows DKIM and DMARC passed before that**, and compauth reason 130 is Exchange Online trusting that chain. The spoof is **Message 2**.",
      debrief: "\"pass\" means a check passed for some domain. Alignment asks whether that domain is the one the reader sees. A sending service, a mailing list and a look-alike can all produce a pass; only alignment, and ARC for the list, tell them apart.",
    },
    {
      kind: "report",
      id: "note",
      xp: 25,
      prompt: "Write the ticket note for the spoof. One slot per part; the checklist reads for facts, not length.",
      slots: [
        {
          id: "verdict", label: "Verdict and evidence", maxWords: 60, placeholder: "What it is, and the header facts that prove it.",
          checks: [
            { label: "a spoof or phish of Kestrel Freight", anyOf: ["spoof", "phish", "impersonat", "true positive"] },
            { label: "SPF and DKIM passed for kfreight-notify.example, not the From domain", anyOf: ["kfreight-notify"] },
            { label: "DMARC failed (not aligned) or compauth failed", anyOf: ["dmarc=fail", "dmarc fail", "not aligned", "no alignment", "does not align", "compauth"] },
          ],
          forbidden: [{ pattern: "re:\\bspf (=|is |was )?fail", say: "SPF passed. It passed for the attacker's own domain, which is exactly why alignment matters." }],
        },
        {
          id: "action", label: "Actions", maxWords: 60, placeholder: "The message, the domain, the payment, the vendor.",
          checks: [
            { label: "block the look-alike domain (and the Reply-To box)", anyOf: ["block"] },
            { label: "remove or keep the message quarantined in every mailbox", anyOf: ["purge", "remove", "quarantin", "delete"] },
            { label: "confirm the remittance details with Kestrel on a number on file", anyOf: ["call", "phone", "number on file", "known number", "verify", "confirm"] },
          ],
        },
      ],
      hint: "Verdict from the three headers that decide it; actions for the message, the domain and the payment request.",
      where: "Message 2's Authentication-Results, DKIM-Signature, Return-Path and Reply-To.",
      worked: "Verdict: true positive, a spoof of Kestrel Freight. SPF and DKIM passed for the look-alike kfreight-notify.example, so neither aligns with kestrelfreight.example: dmarc=fail and compauth=fail; replies go to a free-mail box. Actions: block kfreight-notify.example and the Reply-To address, keep the message quarantined and purge any copies, and confirm any remittance change with Kestrel on the number already on file.",
      debrief: "The note names the domain each check passed for, because that is what the next analyst needs to see the pattern: a look-alike that authenticates perfectly as itself.",
      solution: {
        slots: {
          verdict: "True positive, a spoof of Kestrel Freight: SPF and DKIM passed for kfreight-notify.example, so dmarc=fail and compauth=fail.",
          action: "Block kfreight-notify.example and the Reply-To box, purge any copies from mailboxes, and confirm remittance details with Kestrel on the number on file.",
        },
      },
    },
  ],
};
