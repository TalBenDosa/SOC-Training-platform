/**
 * email-security, signature exercise (room review wave 2): "Work the Reported Message".
 * A user reports a supplier payment-change email. The learner reads the whole header from the
 * submission, reaches the alignment verdict, then decides the response: which mailboxes to purge
 * (by delivery location) and what to block without cutting off a real supplier.
 * Replaces email-sec-q1, email-sec-q2 and email-sec-q3 (one header fragment per question).
 * Split from email-protocols-forensics (SIMILARITY.md section 5): that room owns alignment by
 * hand on raw .eml with emldump; this one owns the reported-phish workflow to verdict and action.
 *
 * Sources: RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC identifier alignment, p=none);
 * Microsoft Learn, "Anti-spam message headers in Microsoft 365" (Authentication-Results, compauth,
 * X-Forefront-Antispam-Report), "EmailEvents table" (DeliveryAction, LatestDeliveryLocation),
 * "Remediate malicious email in Microsoft Defender for Office 365" (soft delete, quarantine).
 */
import type { MissionTask } from "../types";

const HEADER = [
  "Received: from DM6PR11MB4170.namprd11.prod.outlook.com (2603:10b6:5:1c0::14) by SA1PR11MB8296.namprd11.prod.outlook.com with HTTPS; Wed, 14 May 2025 08:42:19 +0000",
  "Received: from BN9PR03CA0412.namprd03.prod.outlook.com (2603:10b6:408:111::27) by DM6PR11MB4170.namprd11.prod.outlook.com (2603:10b6:5:1c0::14) with Microsoft SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8722.22; Wed, 14 May 2025 08:42:18 +0000",
  "Received: from BN2PEPF000044A1.namprd02.prod.outlook.com (2603:10b6:408:111:cafe::4c) by BN9PR03CA0412.outlook.office365.com (2603:10b6:408:111::27) with Microsoft SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.8722.30 via Frontend Transport; Wed, 14 May 2025 08:42:18 +0000",
  "Received: from mta-07.invoicecloud-mail.example (203.0.113.88) by BN2PEPF000044A1.mail.protection.outlook.com (10.167.243.152) with Microsoft SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8722.9 via Frontend Transport; Wed, 14 May 2025 08:42:17 +0000",
  "Received: from [10.12.4.31] (unknown [198.51.100.140]) by mta-07.invoicecloud-mail.example (Postfix) with ESMTPSA id 4ZxQ2b1Lk9z3; Wed, 14 May 2025 08:42:15 +0000",
  "Authentication-Results: spf=pass (sender IP is 203.0.113.88) smtp.mailfrom=invoicecloud-mail.example; dkim=pass (signature was verified) header.d=mailrelay-hub.example; dmarc=fail action=none header.from=haldensteel.example; compauth=fail reason=001",
  "Received-SPF: Pass (protection.outlook.com: domain of invoicecloud-mail.example designates 203.0.113.88 as permitted sender) receiver=protection.outlook.com; client-ip=203.0.113.88; helo=mta-07.invoicecloud-mail.example;",
  "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mailrelay-hub.example; s=s2025; h=from:reply-to:to:subject:date:message-id; bh=Zq3cW1u9m8Tz2y0gk5Jx6c1N8VbYp4sQ0rL2eH7aD9o=; b=kR7mQ2...",
  "Return-Path: bounce-7781@invoicecloud-mail.example",
  "From: \"Halden Steel Billing\" <billing@haldensteel.example>",
  "Reply-To: billing@haldensteel-payments.example",
  "To: t.osei@rivermead.example",
  "Cc: m.carver@rivermead.example, p.lindqvist@rivermead.example, r.baptiste@rivermead.example, s.haddad@rivermead.example",
  "Subject: Updated remittance details for May invoices",
  "Date: Wed, 14 May 2025 08:42:11 +0000",
  "Message-ID: <20250514084211.4ZxQ2b1Lk9z3@mta-07.invoicecloud-mail.example>",
  "X-MS-Exchange-Organization-Network-Message-Id: 5f0c2a9e-1b7d-4c39-a2e8-08dd92b1c7a4",
  "X-Forefront-Antispam-Report: CIP:203.0.113.88;CTRY:;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta-07.invoicecloud-mail.example;PTR:mta-07.invoicecloud-mail.example;CAT:NONE;SFS:;DIR:INB;",
  "",
  "Dear Accounts Payable team,",
  "Following our bank migration, please update our remittance details before paying the May invoices.",
  "New account details are in the attached letter. Kindly confirm by reply once updated.",
  "Halden Steel Billing",
].join("\n");

export const EMAIL_SEC_REPORTED: MissionTask = {
  type: "mission",
  id: "email-sec-m1",
  heading: "Work the Reported Message: Halden Steel's New Bank Details",
  mentor: "Hannah Cole",
  story: "Rivermead's payables clerk t.osei used the Report button on an email from a steel supplier: new bank details, please confirm by reply. Rivermead pays Halden Steel every month, so it does not look strange at first sight. Hannah opens the submission and the delivery records. \"Read the whole header before you decide anything. Then tell me who still has it and what we block. Blocking the wrong domain stops our steel deliveries.\"",
  objective: "Reach a verdict from the full header, then set the purge scope and the block that stop this campaign without cutting off a real supplier.",
  artifacts: [
    { id: "es-m1-sub", title: "User-reported message: submitted by t.osei@rivermead.example, Wed 14 May 2025 09:05 UTC, reported as phishing (full header and body)", format: "mono", body: HEADER },
    {
      id: "es-m1-dmarc", title: "DNS: DMARC record of the From domain", format: "mono",
      body: "$ dig +short TXT _dmarc.haldensteel.example\n\"v=DMARC1; p=none; rua=mailto:dmarc@haldensteel.example\"",
    },
    {
      id: "es-m1-trace", title: "EmailEvents for NetworkMessageId 5f0c2a9e-1b7d-4c39-a2e8-08dd92b1c7a4 (after delivery, before any action)", format: "mono",
      body: [
        "Timestamp            RecipientEmailAddress        DeliveryAction  LatestDeliveryLocation  ThreatTypes",
        "2025-05-14 08:42:17  t.osei@rivermead.example     Delivered       Inbox/folder",
        "2025-05-14 08:42:17  m.carver@rivermead.example   Delivered       Inbox/folder",
        "2025-05-14 08:42:17  p.lindqvist@rivermead.example Delivered      Deleted items",
        "2025-05-14 08:42:17  r.baptiste@rivermead.example Junked          Junk folder             Spam",
        "2025-05-14 08:42:17  s.haddad@rivermead.example   Blocked         Quarantine              Phish",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "header", xp: 30,
      prompt: "1. In Received, find the hop that YOUR mail service (outlook.com servers) recorded when the message arrived from outside. That address is the one you can trust.\n2. In Authentication-Results, read which domain SPF checked (smtp.mailfrom) and which domain signed with DKIM (header.d).\n3. Compare both with the From domain: does either one align?\n4. Read where a reply would go.",
      artifactIds: ["es-m1-sub", "es-m1-dmarc"],
      fields: [
        { id: "ip", label: "Address of the server that handed the message to Microsoft 365", format: "ip", placeholder: "IP address", accept: ["203.0.113.88"], coach: "Find the Received line whose 'by' server is a mail.protection.outlook.com server: the address in brackets after 'from' is what your service saw. Lines below it were written by servers you do not control.", traps: [{ value: "198.51.100.140", say: "That hop was written by the sender's own relay, so you cannot verify it. The last hop you can trust is the one your service recorded." }] },
        { id: "spfdom", label: "Domain SPF checked (envelope MAIL FROM)", format: "domain", placeholder: "domain", accept: ["invoicecloud-mail.example"], coach: "smtp.mailfrom in Authentication-Results, also the domain in Return-Path." },
        { id: "dkimdom", label: "Domain that signed with DKIM", format: "domain", placeholder: "domain", accept: ["mailrelay-hub.example"], coach: "header.d in Authentication-Results, the same as d= in DKIM-Signature." },
        {
          id: "align", label: "Does SPF or DKIM align with the From domain?", format: "choice",
          options: ["SPF aligns", "DKIM aligns", "Both align", "Neither aligns"],
          accept: ["Neither aligns"],
          coach: "Alignment compares each passing domain with the domain in From. A pass for some other domain proves nothing about the From domain.",
        },
        { id: "reply", label: "Where would a reply go?", format: "email", placeholder: "address", accept: ["billing@haldensteel-payments.example"], coach: "Reply-To overrides From when the user presses Reply." },
      ],
      hint: "Both checks passed, for domains that are not haldensteel.example. That is why DMARC failed.",
      where: "Received (the line with mail.protection.outlook.com), Authentication-Results, Reply-To.",
      worked: "Microsoft 365 received it from 203.0.113.88. SPF passed for invoicecloud-mail.example and DKIM passed for mailrelay-hub.example; neither is haldensteel.example, so neither aligns and DMARC fails. Halden Steel publishes p=none, so the message was delivered anyway. Replies go to billing@haldensteel-payments.example, a look-alike.",
      debrief: "spf=pass and dkim=pass look reassuring, and both are true: for the sender's own domains. DMARC asks the only question that matters to the reader: did a domain that passed match the From line? Here none did, the supplier's p=none let it through, and Reply-To quietly moves the conversation to a look-alike domain.",
    },
    {
      kind: "fields", id: "action", xp: 30,
      prompt: "1. Give the verdict.\n2. In EmailEvents, list every recipient whose mailbox still holds a copy. Remember that Junk and Deleted Items are folders inside the mailbox; Quarantine is not.\n3. Choose what to block, keeping in mind that Rivermead pays the real Halden Steel every month.",
      artifactIds: ["es-m1-trace", "es-m1-sub"],
      fields: [
        {
          id: "verdict", label: "Verdict", format: "choice",
          options: [
            "Phishing: a supplier impersonation asking to change payment details (a BEC attempt)",
            "Legitimate: SPF and DKIM passed, so the supplier sent it",
            "Spam: unwanted bulk mail with no risk",
            "Cannot tell without opening the attached letter",
          ],
          accept: ["Phishing: a supplier impersonation asking to change payment details (a BEC attempt)"],
          coach: "Weigh the header: no aligned domain, a look-alike Reply-To, and a request to change bank details.",
        },
        {
          id: "purge", label: "Mailboxes to purge (addresses, comma separated)", format: "set", item: "email", placeholder: "a@rivermead.example, b@...",
          accept: ["t.osei@rivermead.example", "m.carver@rivermead.example", "p.lindqvist@rivermead.example", "r.baptiste@rivermead.example"],
          coach: "Every recipient whose LatestDeliveryLocation is a folder in their mailbox: Inbox, Junk and Deleted Items all count.",
          traps: [
            { value: "s.haddad@rivermead.example", say: "s.haddad's copy was blocked and sits in Quarantine, outside the mailbox. Leave it there; do not release it.", item: true },
          ],
        },
        {
          id: "block", label: "What do you block?", format: "choice",
          options: [
            "The look-alike Reply-To domain and the sending relay; keep haldensteel.example open and call the supplier on a known number",
            "haldensteel.example, the domain in From",
            "Nothing: the supplier's DMARC policy is none, so it allows this mail",
            "Only the user who reported it, to stop more reports",
          ],
          accept: ["The look-alike Reply-To domain and the sending relay; keep haldensteel.example open and call the supplier on a known number"],
          coach: "Block what the attacker controls. The From domain belongs to a real supplier that the attacker only spoofed.",
        },
      ],
      hint: "Four copies are still in mailboxes, in three different folders.",
      where: "LatestDeliveryLocation per recipient; Reply-To and the first trusted Received hop for the block.",
      worked: "Phishing, a supplier impersonation (BEC attempt). Purge t.osei, m.carver, p.lindqvist (Deleted Items) and r.baptiste (Junk). s.haddad's copy is already in Quarantine. Block haldensteel-payments.example and the relay invoicecloud-mail.example / 203.0.113.88; keep haldensteel.example open and verify the bank change with the supplier by phone on a number you already hold.",
      debrief: "Purge scope comes from where each copy is now, not from who was on the To line: a deleted message is still in Deleted Items and can be recovered by the user, and a junked one is one click from the Inbox. Block decisions have a business side: blocking a spoofed supplier's real domain stops real invoices and does nothing against the attacker's look-alike.",
    },
  ],
};
