import type { PhishCase } from "../types";

const INFO = "https://lists.lumetram.org/mailman3/lists/fare-ops.lists.lumetram.org/";
const SITE = "https://www.halvemere-tramways.co.uk/";
const SUBJECT = "[fare-ops] Validator firmware 7.4.0: contactless declines after the 1 December key change";
const SUBJECT_M2 = "[fare-ops] Notes from the 24 November call";
const MSG_ID = "<3f9c2a71-58d4-4b0e-9e1a-6c27d4b80f15@halvemere-tramways.co.uk>";
const MSG_ID_M2 = "<b72e0d4c-19af-4c63-8d05-f4a1e93c6b28@halvemere-tramways.co.uk>";
const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];

export const case_: PhishCase = {
  id: "fare-systems-list-post",
  title: "Message from an operators' list",
  channel: "email",
  level: "expert",
  org: { name: "Dopravní podnik Korvany", sector: "City public transport operator (trams and buses)", country: "Czechia", size: "about 1,100 staff", mailPlatform: "Exchange Online (EU region)", domain: "dpkorvany.cz" },
  brief:
    "t.vesela (Fare Systems Engineer) used the Report button in the mail client at 10:58. In the ticket she writes: \"I joined this list after the Lumetram meeting in November. " +
    "This one is from someone at a UK tram operator I have never been in touch with, and he asks for our validator numbers and rollout dates. Before I answer, can you check that it really comes from him?\" " +
    "Work the report and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Owen Tredwell",
    fromAddress: "owen.tredwell@halvemere-tramways.co.uk",
    fromSpot: "s1",
    to: "fare-ops@lists.lumetram.org",
    date: "Tue 08/12/2026 10:42",
    senderLocation: { place: "the UK", tz: "GMT/BST (Europe/London)" },
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "External email: this message came from outside Dopravní podnik Korvany. Check the sender before you open links or attachments." },
    ],
    body: [
      { t: "p", inl: ["Hi all,"] },
      { t: "p", inl: [{ t: "spot", spot: "s5", text: "A heads-up from us after the 24 November call. Since the payment acquirer rotated its card-reader keys on 1 December, our validators on firmware 7.4.0 have been declining a small share of contactless cards (about 0.6% of taps, mostly older debit cards). Validators still on 7.3.2 are not affected." }] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "What we did: we rolled 140 validators back to 7.3.2 on Friday night, and declines have been back to normal since Saturday morning. The supplier has confirmed the fault in 7.4.0 and expects 7.4.1 on 14 December." }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "If you run 7.4.0 and see the same, it would help to hear from you before Thursday so we can give the supplier one list. Reply to me or to the list with your validator count and rollout date. No need to send logs yet." }] },
      { t: "p", inl: ["Thanks,", { t: "spot", spot: "s8", text: " Owen" }] },
      { t: "p", inl: [{ t: "spot", spot: "s9", text: "Owen Tredwell | Fare Systems Lead | Halvemere Tramways" }] },
      { t: "p", inl: [{ t: "link", spot: "s10", text: "halvemere-tramways.co.uk", href: SITE }] },
      { t: "small", inl: [{ t: "spot", spot: "s11", text: "_______________________________________________" }] },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "fare-ops mailing list -- fare-ops@lists.lumetram.org" }] },
      { t: "small", inl: [{ t: "spot", spot: "s13", text: "To unsubscribe send an email to fare-ops-leave@lists.lumetram.org" }] },
      { t: "small", inl: ["List information and archive: ", { t: "link", spot: "s14", text: INFO, href: INFO }] },
    ],
    headerSpots: [
      { spot: "h9", header: "Authentication-Results", match: "spf=pass (sender IP is 192.0.2.245)" },
      { spot: "h1", header: "ARC-Seal", match: "d=lumetram.org; s=arc2026" },
      { spot: "h2", header: "ARC-Authentication-Results", match: "dmarc=pass (policy=reject)" },
      { spot: "h3", header: "DKIM-Signature", match: "d=halvemere-tramways.co.uk" },
      { spot: "h4", header: "DKIM-Signature", match: "d=lumetram.org;" },
      { spot: "h5", header: "Return-Path", match: "fare-ops-bounces@lists.lumetram.org" },
      { spot: "h6", header: "Received", match: "mx2.halvemere-tramways.co.uk [192.0.2.246]" },
      { spot: "h7", header: "List-Id", match: "fare-ops.lists.lumetram.org" },
      { spot: "h8", header: "X-Mailman-Version", match: "3.3.10" },
    ],
    reportedBy: "t.vesela@dpkorvany.cz via the Report button in the mail client, Tue 08/12/2026 10:58",
    rawHeaders: `Received: from PA4PR03MB7130.eurprd03.prod.outlook.com (::1) by
 AS8PR03MB9046.eurprd03.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 09:42:02
 +0000
Received: from DU2PR04CA0217.eurprd04.prod.outlook.com (2603:10a6:10:2b1::12)
 by PA4PR03MB7130.eurprd03.prod.outlook.com (2603:10a6:102:f3::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10398.14; Tue, 8 Dec
 2026 09:42:01 +0000
Received: from DB1PEPF000509F3.eurprd03.prod.outlook.com
 (2603:10a6:10:2b1:cafe::4d) by DU2PR04CA0217.outlook.office365.com
 (2603:10a6:10:2b1::12) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10398.14 via Frontend Transport; Tue,
 8 Dec 2026 09:42:01 +0000
Received: from mail.lists.lumetram.org (192.0.2.245) by
 DB1PEPF000509F3.mail.protection.outlook.com (10.167.242.70) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10398.14
 via Frontend Transport; Tue, 8 Dec 2026 09:42:00 +0000
Received: from mail.lists.lumetram.org (localhost [IPv6:::1])
	by mail.lists.lumetram.org (Postfix) with ESMTP id 4jkDWp5DHPz9vRt;
	Tue,  8 Dec 2026 10:41:58 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=lumetram.org;
	s=lm2026; t=1796722918;
	h=from:to:subject:date:message-id:list-id:list-archive:list-post:list-unsubscribe;
	bh=f6LjFl6nxHJ4Z8ClDjJbGzurAx6J1tN2knUoqW2z3Zk=;
	b=k/Nc0y+6Vl7C9/F8gcM0qS8JaK51Wf75i1YHJwnTIWNMZhDT8EoyxoZ5sU/l
	 EDuFy4384i3GN3lTo0eBZKtP9eIcb04MZo+Hb3/1qY17Hhnqs817seppbjrkeu97fYsqT4cT
	 T55wJErmLGAjJobGsWVkR+ci1tJiY3kFDt22qHHcD0DMIzEH3Q1NALBbeiDn7eatytWfhXlE
	 9ahp6emBj0esBMsA6Ov4wYA7qcElacPk3fsSPWg4qi3izaT6e+AyMyoDxjms6hdQeU6pMEH5
	 RyNMOj7H4v6Kh18ehVuRPrp5UTBB4SQfUJtNL5ZfYhb3JwjBIIqxRfJzbPcjSr2o1w==
ARC-Seal: i=1; cv=none; a=rsa-sha256; d=lumetram.org; s=arc2026;
	t=1796722917;
	b=8lsc1c/a42o0/y9fXWbuLT5U8T03WjZigxWNikQ/+QcYjyu3ZfYtpL59cSd1
	 x3eNGFzu+FJ4rBOefR/cr1RpyrP3XzX/22ccYMur2ezckdS7Ugkf5zCP2tPSkdXJfnztPk/E
	 3qtRbOv5Lkcm9fkmIcoD0T5NQbFD3HXgL0LuQR1BVkUmA4QZnXk53WvBwuJ3OLo9QWZtd4BQ
	 be/vhHqXsCPMZpgjKNNODTBdmN9IcbniRzP6SZJRGYdbulRaeevsE9rx2CcAMk5mRrRZMT5H
	 beI6boMl0pRzQmt83WoaiQOkdEDbXLDRHetlNXzadNWacpGCBKbuPYjY+h66yLkerQ==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=lumetram.org; s=arc2026;
	t=1796722917;
	h=from:to:subject:date:message-id:content-type:mime-version:list-id:list-post:list-unsubscribe;
	bh=f6LjFl6nxHJ4Z8ClDjJbGzurAx6J1tN2knUoqW2z3Zk=;
	b=XcuJtvlKKZRdbayGWtl5VwJr1+t29dX5DsKSM9yon450HieQNqo40vVhoKP9
	 6ElAUNakltgMe1ww+08s34b1c5RMoIBlSZomC3hl2HLxqBqjO7o6T79Hw032yRp6Suf56r/W
	 WTl8GqzYBSW7lZ6Gg3Nb1vNGbUNVo7SmvS0BIvDLYUeMT6MBzQDKFH3YI+5heeRwGtSo5Dnc
	 MdR38sMH2Eulwm86UAmJGjRMGD+dwN6rJFLS1KIGMuFjpbBMza0+UDkW4lnsp/jZIPjUyAw6
	 m+c5L7Nj6tvSZ6w06qbKUCwQcDtBHnsoMjHIrv7p2GFQwxyWs+5aqvVCgBX7TKwIvA==
ARC-Authentication-Results: i=1; lists.lumetram.org;
	dkim=pass header.d=halvemere-tramways.co.uk header.s=hm2025 header.b=0D2nXS1f;
	spf=pass (lists.lumetram.org: domain of owen.tredwell@halvemere-tramways.co.uk
	 designates 192.0.2.246 as permitted sender)
	 smtp.mailfrom=owen.tredwell@halvemere-tramways.co.uk;
	dmarc=pass (policy=reject) header.from=halvemere-tramways.co.uk
Received: from mx2.halvemere-tramways.co.uk (mx2.halvemere-tramways.co.uk [192.0.2.246])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)
	 key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256)
	(No client certificate requested)
	by mail.lists.lumetram.org (Postfix) with ESMTPS id 4jkDVx20Cbz9vRs
	for <fare-ops@lists.lumetram.org>; Tue,  8 Dec 2026 10:41:13 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=halvemere-tramways.co.uk;
	s=hm2025; t=1796722872;
	bh=/fCh8tID/NYMCtfpsxbfQz2bN2OmBIMUHS9i+XVik1w=;
	h=Date:To:From:Subject:From;
	b=0D2nXS1f/RJDZof79V+0fa+ZLwCZiG2k1Wbvdqb2TccL823gxrc0V02e16iE
	 JQaifYycea8c55t33DUkNkqpxeua9XobKAxg8n6u4zj9Slu7Az2SFTey2vUPMNaanLIoCjOs
	 1RJvni8vT6letYcq/l4ucC75a4hzm6pKe31pFOXsnGQPvJIYiDvUFHAYE/rvLr6PqCdGTjcM
	 o2Lcy0QhZ5ZdoOvJr0NH7CBoyzftNmp3i5jrjp2U60O0VVVmQAWo9ZW0yZs9gjd67t+o3x01
	 FLEOZ51vmHrbKXHGFwHDDkTNFJa8DavMppyNYi/L3lGLVQppfU0C2cRq4TY/vATPIg==
Received: from [10.40.2.31] (unknown [10.40.2.31])
	(Authenticated sender: owen.tredwell)
	by mx2.halvemere-tramways.co.uk (Postfix) with ESMTPSA id 4jkDVw6wJzz1bWp
	for <fare-ops@lists.lumetram.org>; Tue,  8 Dec 2026 09:41:12 +0000 (GMT)
Message-ID: <3f9c2a71-58d4-4b0e-9e1a-6c27d4b80f15@halvemere-tramways.co.uk>
Date: Tue, 8 Dec 2026 09:41:10 +0000
MIME-Version: 1.0
User-Agent: Mozilla Thunderbird
Content-Language: en-GB
To: fare-ops@lists.lumetram.org
From: Owen Tredwell <owen.tredwell@halvemere-tramways.co.uk>
Subject: [fare-ops] Validator firmware 7.4.0: contactless declines after the
 1 December key change
Content-Type: text/plain; charset=UTF-8; format=flowed
Content-Transfer-Encoding: 7bit
Message-ID-Hash: SIDV6HLFDWW6YVHOH54UDAX6MI2BZCZD
X-Message-ID-Hash: SIDV6HLFDWW6YVHOH54UDAX6MI2BZCZD
X-MailFrom: owen.tredwell@halvemere-tramways.co.uk
X-Mailman-Rule-Misses: dmarc-mitigation; no-senders; approved; emergency; loop;
 banned-address; member-moderation; nonmember-moderation; administrivia;
 implicit-dest; max-recipients; max-size; news-moderation; no-subject; digests;
 suspicious-header
X-Mailman-Version: 3.3.10
Precedence: list
List-Id: Fare systems operations <fare-ops.lists.lumetram.org>
Archived-At:
 <https://lists.lumetram.org/archives/list/fare-ops@lists.lumetram.org/message/SIDV6HLFDWW6YVHOH54UDAX6MI2BZCZD/>
List-Archive:
 <https://lists.lumetram.org/archives/list/fare-ops@lists.lumetram.org/>
List-Help: <mailto:fare-ops-request@lists.lumetram.org?subject=help>
List-Owner: <mailto:fare-ops-owner@lists.lumetram.org>
List-Post: <mailto:fare-ops@lists.lumetram.org>
List-Subscribe: <mailto:fare-ops-join@lists.lumetram.org>
List-Unsubscribe: <mailto:fare-ops-leave@lists.lumetram.org>
Return-Path: <fare-ops-bounces@lists.lumetram.org>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 09:42:00.6231
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 8c903cb3-7bed-44e1-bb3c-08df550f81c5
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 0c74758a-2547-47ac-82d1-18a4fe196b7d:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 DB1PEPF000509F3:EE_|PA4PR03MB7130:EE_|AS8PR03MB9046:EE_
X-MS-Exchange-Organization-AuthSource:
 DB1PEPF000509F3.eurprd03.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 8c903cb3-7bed-44e1-bb3c-08df550f81c5
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|82310400026|376014;
X-Forefront-Antispam-Report:
 CIP:192.0.2.245;CTRY:BE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.lists.lumetram.org;PTR:mail.lists.lumetram.org;CAT:NONE;SFS:(13230040)(1800799024)(82310400026)(376014);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 09:42:00.4417
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 8c903cb3-7bed-44e1-bb3c-08df550f81c5
X-MS-Exchange-CrossTenant-Id: 0c74758a-2547-47ac-82d1-18a4fe196b7d
X-MS-Exchange-CrossTenant-AuthSource:
 DB1PEPF000509F3.eurprd03.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: PA4PR03MB7130
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.9218804
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10398.014
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "DB1PEPF000509F3.mail.protection.outlook.com",
      stamp: `ARC-Seal: i=2; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=pass;
 b=YaMgvHEBsPW7djTkzPDTMT8mocjoPO7pxj8+XphVuK8xkr82IfH3cLIBtnYp
	 RTBPCgUuJz+ta1z/+H3SZ18mSpJAx2gD0af8UUp20bvDLeei2dtH2hIM15gAL3YLuooVb1PJ
	 +TzzKoCZPmlOu5q1cfRRh62+JkZq0thuAq0QOu0iQ6pwzgUuUjDfmg0yyytvq/ovNrn04Vt5
	 GB6hbKYZT6VoSwcVhBzu2fs78+KksyYgzOL1hiuKygId+knh5foZ0+kSF5h89WNpmUgLg59C
	 LjZXbu1F7HQ/4zk1Vwzs5tdmnCJ/3wuhh0f/O6/X0b3flqlDgtEbUkvhb13hDtOFVA==
ARC-Message-Signature: i=2; a=rsa-sha256; c=relaxed/relaxed; d=microsoft.com;
 s=arcselector10001;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-AntiSpam-MessageData-ChunkCount:X-MS-Exchange-AntiSpam-MessageData-0:X-MS-Exchange-AntiSpam-MessageData-1;
 bh=f6LjFl6nxHJ4Z8ClDjJbGzurAx6J1tN2knUoqW2z3Zk=;
 b=CLUY9DhuBesZSce6qrRbGdlw5rwP39Umui4v650ATlKmKloqWNQic9tYvrFz
	 InIqR8CITLbejsR1bbDr5nEeEInVaio33xAc9nJu5U7aunIjmcZdJ+9F1qCKPkDuMGAP8HxM
	 r6MNKXZVVvJOWlT7N+XghA4nglBRBxwxL1MdHrkngoI04aUHUTivufhKi3b5qD3/uNF/RX7X
	 qDgmxJh4EHZuqkW9yauImUPKrxOGGUGid9EJ5ONpOvZMhZrz5qK9KyQE2KmrOZvQKhPwdH0j
	 fgOifQ36j1KPUQXOS9lLbt8v4sf9F3R867XrnYIjENd1OxDrJEahbGLzZlOqxVauZw==
ARC-Authentication-Results: i=2; mx.microsoft.com 1; spf=pass (sender ip is
 192.0.2.245) smtp.rcpttodomain=dpkorvany.cz smtp.mailfrom=lists.lumetram.org;
 dmarc=fail (p=reject sp=reject pct=100) action=none
 header.from=halvemere-tramways.co.uk; dkim=pass (signature was verified)
 header.d=lumetram.org; dkim=fail (body hash did not verify)
 header.d=halvemere-tramways.co.uk; arc=pass (0 oda=1 ltdi=1
 spf=[1,1,smtp.mailfrom=halvemere-tramways.co.uk]
 dkim=[1,1,header.d=halvemere-tramways.co.uk]
 dmarc=[1,1,header.from=halvemere-tramways.co.uk])
Authentication-Results: spf=pass (sender IP is 192.0.2.245)
 smtp.mailfrom=lists.lumetram.org; dkim=pass (signature was verified)
 header.d=lumetram.org;dkim=fail (body hash did not verify)
 header.d=halvemere-tramways.co.uk;dmarc=fail action=none
 header.from=halvemere-tramways.co.uk;compauth=pass reason=130
Received-SPF: Pass (protection.outlook.com: domain of lists.lumetram.org
 designates 192.0.2.245 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.245; helo=mail.lists.lumetram.org; pr=C`,
    },
    verify: [
      { header: "DKIM-Signature", d: "lumetram.org", s: "lm2026", result: "pass", lines: [
        "a=rsa-sha256, c=relaxed/relaxed",
        "key: RSA public key found at lm2026._domainkey.lumetram.org",
        "body hash: the computed hash of the body matches bh=",
        "signature b=: verifies with this key",
      ] },
      { header: "DKIM-Signature", d: "halvemere-tramways.co.uk", s: "hm2025", result: "fail", lines: [
        "a=rsa-sha256, c=relaxed/simple",
        "key: RSA public key found at hm2025._domainkey.halvemere-tramways.co.uk",
        "signed headers (h=): Date, To, From, Subject, From",
        "body hash: the computed hash of the body does not match bh=",
        "signature b=: not reached (body hash failed)",
      ] },
      { header: "ARC-Seal", d: "lumetram.org", s: "arc2026", i: 1, result: "pass", lines: [
        "instance i=1, sealed by d=lumetram.org s=arc2026, cv=none (first hop of the chain)",
        "key: RSA public key found at arc2026._domainkey.lumetram.org",
        "ARC-Seal b=: verifies with this key",
      ] },
      { header: "ARC-Message-Signature", d: "lumetram.org", s: "arc2026", i: 1, result: "pass", lines: [
        "instance i=1, a=rsa-sha256, c=relaxed/relaxed",
        "body hash: the computed hash of the body matches bh=",
        "signature b=: verifies with this key",
        "ARC-Authentication-Results i=1 (what the sealer recorded): dkim=pass header.d=halvemere-tramways.co.uk header.s=hm2025 header.b=0D2nXS1f; spf=pass smtp.mailfrom=owen.tredwell@halvemere-tramways.co.uk (192.0.2.246); dmarc=pass (policy=reject) header.from=halvemere-tramways.co.uk",
      ] },
    ],
  },
  tools: {
    people: [
      { user: "t.vesela", role: "Fare systems engineer (reported the message)" },
      { user: "k.benes", role: "Microsoft 365 administrator (IT)" },
      { user: "m.hrubes", role: "Fare systems engineer" },
      { user: "l.kratochvil", role: "Ticketing operations manager" },
    ],
    urls: [
      {
        url: INFO,
        finalUrl: INFO,
        finalTitle: "fare-ops - Fare systems operations - lists.lumetram.org",
        httpRequests: [
          { method: "GET", url: INFO, status: 200, note: "text/html, 18 KB; Server: nginx" },
          { method: "GET", url: "https://lists.lumetram.org/mailman3/static/postorius/css/style.css", status: 200, note: "text/css, 9 KB" },
        ],
        screenshotNote: "List information page of fare-ops on lists.lumetram.org: description 'Operational exchange between the fare-system teams of Lumetram member operators', 212 members, links to the archive and to a subscription form (email address only, no password field).",
      },
      {
        url: SITE,
        finalUrl: SITE,
        finalTitle: "Halvemere Tramways | Timetables, fares and service updates",
        httpRequests: [
          { method: "GET", url: SITE, status: 200, note: "text/html, 54 KB" },
          { method: "GET", url: "https://www.halvemere-tramways.co.uk/assets/main.css", status: 200, note: "text/css, 31 KB" },
        ],
        screenshotNote: "Operator home page with a journey planner, fares, service updates and a 'Contact us' link. Password fields: 0. Files downloaded: 0.",
      },
    ],
    domains: [
      {
        domain: "halvemere-tramways.co.uk",
        registered: "2009-06-22",
        registrar: "Key-Systems GmbH",
        registrant: "Halvemere Tramways Ltd",
        nameServers: ["ns1.halvemere-tramways.co.uk", "ns2.halvemere-tramways.co.uk"],
        mx: ["10 mx1.halvemere-tramways.co.uk", "10 mx2.halvemere-tramways.co.uk"],
        spf: "v=spf1 ip4:192.0.2.246 -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r; rua=mailto:dmarc-reports@halvemere-tramways.co.uk",
        dkim: [{ selector: "hm2025", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnXww5YGGQCwdG2GtvusdaPjQztdIrTyXYSjEyV7TDxteRBqShAm7xU1KpNRmuypQ5VhamSmQI5lMeTj1OVk6x7ZisvcqD9Ccl97GM0ZC72GrPT42DCP8G9V3HJUM/jlgharEZpYkGebY4pi1W/Uu44XHZQ6f8l9qAz9lNJ9tFOilgtLwL1IHyWpZMGIZhbeX6asPONHoUXSgJM7atrnd5UPUrXTIQylKnK2uOtIJFIQmkZQiLcDq/q6PRdEBDRxVy5dyf1s6s/EF8bSieb5tANNvpbyJ55QmeqoWHMnl64OdbQRZzg4ficxXIIv8oNha3xxYMirTe8Lsei1Mc13w0QIDAQAB" }],
        a: ["192.0.2.248"],
        asn: "AS64681 (Brackfield Networks Ltd, GB)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Transportation"],
        firstSeen: "2009-07-03",
        cert: {
          issuer: "Sectigo RSA Domain Validation Secure Server CA",
          subject: "CN=halvemere-tramways.co.uk",
          san: ["halvemere-tramways.co.uk", "www.halvemere-tramways.co.uk"],
          notBefore: "2026-09-14",
          notAfter: "2027-03-31",
          ctFirstSeen: "2026-09-14",
        },
      },
      {
        domain: "lumetram.org",
        registered: "2011-05-17",
        registrar: "Gandi SAS",
        registrant: "Lumetram AISBL",
        nameServers: ["ns1.lumetram.org", "ns2.lumetram.org"],
        mx: ["10 mail.lists.lumetram.org"],
        spf: "v=spf1 ip4:192.0.2.245 ip4:192.0.2.247 -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@lumetram.org",
        dkim: [
          { selector: "lm2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt154HiDdpDTqoJ2htZSmD8TJdwT67tDRC15SRnwGYKZrYIGMM0MbnXqikClN0STq6Cs4zKNkEC6xDlMQNv5JYiz11acqnRrvyYrk8I8bxthkbPaUWGS2LOq/jOYcqkzP8Ff9UeWxRswsA32dJUhHu+AFEbzZBZ+S2hBCIcjwQnz91v3tipnGo28UaJ9d6CJw+iJHHZmJHwUi8Fp+ir4V+Eh8lXGsMlwQWEMFXQuNMDrc9wVC2CnD7nBLdRDQ1qgPKX4vufViR6F/8pJHtmhu55fDZ394Bv29vws18gKT5HarLYFvbi1MLwErNf7u5tUiXAQCf1iOg65OgmAIplpHzQIDAQAB" },
          { selector: "arc2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApj29JKFJWyYBQHTL5XpI7YqZz/jXly8BrlvAnn/VmX6QuGOocohbbbBuE3iee7M1YyRuIRxayQYhBqf1DLTxski6/kriIYjljmCWkc4k9AkAhBNNsh0mj8XLUnjEph77ZHYwbXXQknWWHabCQE66tOg8edfRqgg9zG2pl45IFSfcnemUzXn6APb9dT3drOJV9tRxueM8JRqlGBhvsVZP7W5FYZwLp+A8Mc55h80ivBNSlQFd9uu2hvma2dS86KI4QSHd/R4xf6Eh9oLvq2S7+ePYmM43EbBq4BJSERRuHMdrZLVaBHKbCEJfW5nqot+2aM0YqX9U/zAskO4QfUzatwIDAQAB" },
        ],
        a: ["192.0.2.247"],
        asn: "AS64680 (Senneveld Hosting SRL, BE)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Associations", "Transportation"],
        firstSeen: "2011-06-01",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=lumetram.org",
          san: ["lumetram.org", "www.lumetram.org", "lists.lumetram.org"],
          notBefore: "2026-11-02",
          notAfter: "2027-01-31",
          ctFirstSeen: "2026-11-02",
        },
      },
      {
        domain: "lists.lumetram.org",
        mx: ["10 mail.lists.lumetram.org"],
        spf: "v=spf1 ip4:192.0.2.245 -all",
        a: ["192.0.2.245"],
        asn: "AS64680 (Senneveld Hosting SRL, BE)",
        firstSeen: "2011-06-01", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Mailing lists"],
      },
    ],
    ips: [
      { ip: "192.0.2.245", asn: "AS64680 (Senneveld Hosting SRL)", country: "Belgium", rdns: "mail.lists.lumetram.org", category: "Hosting", sharedDomains: 1, reputation: CLEAN },
      { ip: "192.0.2.246", asn: "AS64681 (Brackfield Networks Ltd)", country: "United Kingdom", rdns: "mx2.halvemere-tramways.co.uk", category: "Business network", sharedDomains: 0, reputation: CLEAN },
    ],
    messageTrace: { recipients: 3, delivered: 3 },
    mailboxSearch: {
      tz: "CET/CEST (Europe/Prague)",
      rows: [
        { spot: "e1", time: "2026-12-08 10:42:01", recipient: "t.vesela@dpkorvany.cz", sender: "owen.tredwell@halvemere-tramways.co.uk", subject: SUBJECT, status: "Delivered (Inbox)", messageId: MSG_ID },
        { spot: "e2", time: "2026-12-08 10:42:01", recipient: "m.hrubes@dpkorvany.cz", sender: "owen.tredwell@halvemere-tramways.co.uk", subject: SUBJECT, status: "Delivered (Inbox)", messageId: MSG_ID },
        { spot: "e3", time: "2026-12-08 10:42:02", recipient: "l.kratochvil@dpkorvany.cz", sender: "owen.tredwell@halvemere-tramways.co.uk", subject: SUBJECT, status: "Delivered (Inbox)", messageId: MSG_ID },
        { spot: "e4", time: "2026-12-01 16:07:22", recipient: "t.vesela@dpkorvany.cz", sender: "owen.tredwell@halvemere-tramways.co.uk", subject: SUBJECT_M2, status: "Delivered (Inbox)", messageId: MSG_ID_M2, open: "m2" },
        { spot: "e5", time: "2026-12-01 16:07:22", recipient: "m.hrubes@dpkorvany.cz", sender: "owen.tredwell@halvemere-tramways.co.uk", subject: SUBJECT_M2, status: "Delivered (Inbox)", messageId: MSG_ID_M2 },
        { spot: "e6", time: "2026-11-26 15:12:40", recipient: "t.vesela@dpkorvany.cz", sender: "fare-ops-request@lists.lumetram.org", subject: "Welcome to the \"Fare systems operations\" mailing list", status: "Delivered (Inbox)", messageId: "<179570235821.4127.9318620447152034418@lists.lumetram.org>", open: "m1" },
        { spot: "e7", time: "2025-03-11 09:14:05", recipient: "m.hrubes@dpkorvany.cz", sender: "owen.tredwell@halvemere-tramways.co.uk", subject: "[fare-ops] Tap-on tap-off pilot: first month", status: "Junk", messageId: "<5c1e8a93-2d47-4f0b-b6e2-0a9d3f71c845@halvemere-tramways.co.uk>" },
      ],
      messages: [
        {
          id: "m1",
          from: "fare-ops-request@lists.lumetram.org",
          to: "t.vesela@dpkorvany.cz",
          date: "Thu 26/11/2026 15:12",
          subject: "Welcome to the \"Fare systems operations\" mailing list",
          rawHeaders: `Received: from VI1PR03MB6588.eurprd03.prod.outlook.com (::1) by
 AS8PR03MB9046.eurprd03.prod.outlook.com with HTTPS; Thu, 26 Nov 2026 14:12:41
 +0000
Received: from VI1PR04CA0103.eurprd04.prod.outlook.com (2603:10a6:803:64::44)
 by VI1PR03MB6588.eurprd03.prod.outlook.com (2603:10a6:802:2e::17) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10398.14; Thu, 26 Nov 2026 14:12:41 +0000
Received: from DB1PEPF000509E8.eurprd03.prod.outlook.com
 (2603:10a6:803:64:cafe::51) by VI1PR04CA0103.outlook.office365.com
 (2603:10a6:803:64::44) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10398.14 via Frontend Transport; Thu, 26 Nov 2026 14:12:40 +0000
Authentication-Results: spf=pass (sender IP is 192.0.2.245)
 smtp.mailfrom=lists.lumetram.org; dkim=pass (signature was verified)
 header.d=lumetram.org;dmarc=pass action=none
 header.from=lists.lumetram.org;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of lists.lumetram.org
 designates 192.0.2.245 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.245; helo=mail.lists.lumetram.org; pr=C
Received: from mail.lists.lumetram.org (192.0.2.245) by
 DB1PEPF000509E8.mail.protection.outlook.com (10.167.242.61) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10398.14
 via Frontend Transport; Thu, 26 Nov 2026 14:12:40 +0000
Received: from mail.lists.lumetram.org (localhost [IPv6:::1])
	by mail.lists.lumetram.org (Postfix) with ESMTP id 4jZz5f37YRz9vRb
	for <t.vesela@dpkorvany.cz>; Thu, 26 Nov 2026 15:12:38 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=lumetram.org;
	s=lm2026; t=1795702358;
	h=from:to:subject:date:message-id;
	bh=LLpVdQZ6xl+E4wPyXyN/XxlnioBGnfLEjDOb8tiDs4k=;
	b=gBIV+DCC24jb2pBvs+XvOLytLZx2yS3HszznFmWuZA24QKzfsYLdJOC+ra1Y
	 zyEcXjViq5ykagvYlHfu4eM22ApMTYsunVUryjhehs5xhvrV0fIvD+Fz9qOEn3WJzXwKUwD8
	 FzGaVlQpxXtvrW5cvRvGbOiiX18hY/qjXUoS/N6fN9KkMa70Gbe/6beTBgeuhtrCzDyvbSdg
	 MZvs6Ds70ymq5u7U59gm6KdwC2YBdUn8Ql7BSVqOc9YbTZshkO6D9LUXteivwdWMMoRaIccO
	 lW3W83wzgWYyW8GzJPnp82XF+O2NWvSnr97HQYlHAnsWrj7bBt/KWhy3FJJFhGfUvQ==
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
Subject: Welcome to the "Fare systems operations" mailing list
From: fare-ops-request@lists.lumetram.org
To: t.vesela@dpkorvany.cz
Date: Thu, 26 Nov 2026 14:12:38 -0000
Message-ID: <179570235821.4127.9318620447152034418@lists.lumetram.org>
Precedence: bulk
X-Mailman-Version: 3.3.10
Return-Path: <fare-ops-bounces@lists.lumetram.org>
X-MS-Exchange-Organization-AuthAs: Anonymous
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|82310400026|376014;
X-Forefront-Antispam-Report:
 CIP:192.0.2.245;CTRY:BE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.lists.lumetram.org;PTR:mail.lists.lumetram.org;CAT:NONE;SFS:(13230040)(1800799024)(82310400026)(376014);DIR:INB;`,
          body:
            "Welcome to the \"Fare systems operations\" mailing list!\n\n" +
            "To post to this list, send your message to:\n\n  fare-ops@lists.lumetram.org\n\n" +
            "You can unsubscribe or make adjustments to your options via email by sending a message to:\n\n  fare-ops-request@lists.lumetram.org\n\n" +
            "with the word 'help' in the subject or body (don't include the quotes), and you will get back a message with instructions. " +
            "You will need your password to change your options, but for security purposes, this password is not included here. " +
            "If you have forgotten your password you will need to reset it via the web UI.",
        },
        {
          id: "m2",
          from: "Owen Tredwell <owen.tredwell@halvemere-tramways.co.uk>",
          to: "fare-ops@lists.lumetram.org",
          date: "Tue 01/12/2026 16:07",
          subject: SUBJECT_M2,
          rawHeaders: `Received: from VI1PR03MB6588.eurprd03.prod.outlook.com (::1) by
 AS8PR03MB9046.eurprd03.prod.outlook.com with HTTPS; Tue, 1 Dec 2026 15:07:23
 +0000
Received: from VI1PR04CA0088.eurprd04.prod.outlook.com (2603:10a6:803:3b::44)
 by VI1PR03MB6588.eurprd03.prod.outlook.com (2603:10a6:802:2e::17) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10398.14; Tue, 1 Dec 2026 15:07:23 +0000
Received: from DB1PEPF000509E8.eurprd03.prod.outlook.com
 (2603:10a6:803:3b:cafe::51) by VI1PR04CA0088.outlook.office365.com
 (2603:10a6:803:3b::44) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10398.14 via Frontend Transport; Tue, 1 Dec 2026 15:07:22 +0000
ARC-Seal: i=2; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=pass;
 b=TzR7O8IGVrkrw5Bk4ailqg0ksPQTDis7jU1PkHe/D8SLu1XAB38tTcLBwEsg
	 rUvILVr3WJCV6o+h0Gyq98cWRQAE2aGUCuVkh54/i7erit7qGwSJuz5X3WcQXdUlOzv0BQP7
	 I2tfDLoyNrEa+f/u8K4GvsPoR/HXJdgPhsnJP0mK34MzcB2dQjNta3qqfYBto5EUKoaRqBEI
	 vTQYh9u4NSGZ9U2/jaQIFumte1cVl9Y/BP80YccHoT0cVjqhwOgoEoYsDtbhWkonow8dL8Ut
	 55bgUiY4VFxZDkgZV5S9fR7Fltho42RSOjXvZgTBntmhTNrK0RgE5P8LnEGuai6iDw==
ARC-Message-Signature: i=2; a=rsa-sha256; c=relaxed/relaxed; d=microsoft.com;
 s=arcselector10001;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-AntiSpam-MessageData-ChunkCount:X-MS-Exchange-AntiSpam-MessageData-0:X-MS-Exchange-AntiSpam-MessageData-1;
 bh=ZRRXY0m8IPBz8wAqM0Zsoc6HFV+N+ukDRYrBLETA/74=;
 b=ulBjGLUfqJvq5xgM38eQeNaARnJNPruyvK+4uism4tkdi4djQIUxd0JeTzJA
	 prZH97A8xODti2qNxZ7Tc0rHODu0vvx7xxdsOsTAVneRRcb1qw6ki3XVc5rh73KNFDkxprQt
	 bVuT2MtOWzI1C03CQbO4UPQmJvGHcQ4xDmqhIJshG1lpO3QpmTgQHxH33ncb4dfsDfFBtvAN
	 +ZElNGp/KU91M5VgamK3Mh25bhYt4crHLkeuT/hyw6nrqE1dsSTrFYQLadmdNQfZQZ6yi58S
	 7tIyqTaCHls+ozV8lN9Vwe3Y9n6qSlrIRDRv7SlIkrpMv9hg2RzOj5ODWY/5Z584Tg==
ARC-Authentication-Results: i=2; mx.microsoft.com 1; spf=pass (sender ip is
 192.0.2.245) smtp.rcpttodomain=dpkorvany.cz smtp.mailfrom=lists.lumetram.org;
 dmarc=fail (p=reject sp=reject pct=100) action=none
 header.from=halvemere-tramways.co.uk; dkim=pass (signature was verified)
 header.d=lumetram.org; dkim=fail (body hash did not verify)
 header.d=halvemere-tramways.co.uk; arc=pass (0 oda=1 ltdi=1
 spf=[1,1,smtp.mailfrom=halvemere-tramways.co.uk]
 dkim=[1,1,header.d=halvemere-tramways.co.uk]
 dmarc=[1,1,header.from=halvemere-tramways.co.uk])
Authentication-Results: spf=pass (sender IP is 192.0.2.245)
 smtp.mailfrom=lists.lumetram.org; dkim=pass (signature was verified)
 header.d=lumetram.org;dkim=fail (body hash did not verify)
 header.d=halvemere-tramways.co.uk;dmarc=fail action=none
 header.from=halvemere-tramways.co.uk;compauth=pass reason=130
Received-SPF: Pass (protection.outlook.com: domain of lists.lumetram.org
 designates 192.0.2.245 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.245; helo=mail.lists.lumetram.org; pr=C
Received: from mail.lists.lumetram.org (192.0.2.245) by
 DB1PEPF000509E8.mail.protection.outlook.com (10.167.242.61) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10398.14
 via Frontend Transport; Tue, 1 Dec 2026 15:07:21 +0000
Received: from mail.lists.lumetram.org (localhost [IPv6:::1])
	by mail.lists.lumetram.org (Postfix) with ESMTP id 4jf44R72fbz9vRm;
	Tue,  1 Dec 2026 16:07:19 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=lumetram.org;
	s=lm2026; t=1796137639;
	h=from:to:subject:date:message-id:list-id:list-archive:list-post:list-unsubscribe;
	bh=ZRRXY0m8IPBz8wAqM0Zsoc6HFV+N+ukDRYrBLETA/74=;
	b=312nPXNn+F91ydV5eG789ZYS1eZZRS0W9v4ByApZgMkQKyc5tmaGKqaAbWWH
	 kKwkH6C0tYbMiyRdtT65wbZJywZQP7YMFNiHdVCPclZAkap7Q+b2GZb3toS2+kdcy2QMKLCe
	 vYaGM04Po2XZULd6mvwl4mUrocvVWJHr4QM4DOeZrbhU8caiZj03gS/jTj8I3N1IFDsMHGvL
	 X1e9b2196GWQ0gfiqC8n0UPS2tTxLu3oVgU3lBQ0ffTxLgWzjbJG7Nuoy0HXZr5T675L1ixD
	 ALO5JruMkyeEc58wigp4qFO710Aa2LV1h5Jv/omKnCHfIo1Xubj/paTGpA0gMqZjjQ==
ARC-Seal: i=1; cv=none; a=rsa-sha256; d=lumetram.org; s=arc2026;
	t=1796137638;
	b=X7lUpH6S53vjZnjj7L1tjSGAVD7AkM7/WE5J20+HgVlXobUjQdnOYEg+sTH1
	 JKFu1jZT91ef1HeWYDA2l3ZabjoTE/FkSRj9wr5NMU+KgVJY+4SxSl+97OIlDz2/SxeyXP0v
	 fbzMycjXWELINK5tKUtOVTgLRF+d0LnDRF2pi0FroDKcj2ResLRk9z5gxBQc9/Iwti2pDUYS
	 bHvIzJiZ7YIiuPQiAw9kbzRRsW1h/ZrtJxXtfUyPx0ddZy2LUP/xSk+hMB2laUoTz5s4YvUp
	 3tmBEyB6gv8jb0de/ulIJUhiGaF/mWCZ40rgFotf0hkObFdBBMAofv5mJEILv3OVLw==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=lumetram.org; s=arc2026;
	t=1796137638;
	h=from:to:subject:date:message-id:content-type:mime-version:list-id:list-post:list-unsubscribe;
	bh=ZRRXY0m8IPBz8wAqM0Zsoc6HFV+N+ukDRYrBLETA/74=;
	b=ghaAyhIaKeumiOpABeLpP/Bvrwt4lY0tHht8t2otjtGjVXbXWyiSF2tQ5FJ6
	 k5yXph5Sgg9fPpftmJ/sonTHTml5lJQBhuyxYKoX7KqRfODmVgPcJzEQvTN+b8dEdVUtauH8
	 GLVcvumOY1R0kYQCYfWrcMbi8Iv4NIUFuZvl10VPWo/W5iaXnndsoB2Snw9bz4+2sNsow/ME
	 vCl3YKRHgZo3dPYahyggrRhYe7SIeJk3KYt549oEQ6HJ9jtASihS3wR3Q/36+CIetXAlqEml
	 LZkOjdhqUaZ5X+VqvDhHygH7U7lWEDFWznKH/qc58VM/GhH+syEqzSv0bs8E3O+yFw==
ARC-Authentication-Results: i=1; lists.lumetram.org;
	dkim=pass header.d=halvemere-tramways.co.uk header.s=hm2025 header.b=WHKrmYw0;
	spf=pass (lists.lumetram.org: domain of owen.tredwell@halvemere-tramways.co.uk
	 designates 192.0.2.246 as permitted sender)
	 smtp.mailfrom=owen.tredwell@halvemere-tramways.co.uk;
	dmarc=pass (policy=reject) header.from=halvemere-tramways.co.uk
Received: from mx2.halvemere-tramways.co.uk (mx2.halvemere-tramways.co.uk [192.0.2.246])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)
	 key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256)
	(No client certificate requested)
	by mail.lists.lumetram.org (Postfix) with ESMTPS id 4jf43X2Hfqz9vRk
	for <fare-ops@lists.lumetram.org>; Tue,  1 Dec 2026 16:06:32 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=halvemere-tramways.co.uk;
	s=hm2025; t=1796137591;
	bh=kQ3onk05rEf9+qLzeHiXx15RDgjPbOb/aGUAYBbILJg=;
	h=Date:To:From:Subject:From;
	b=WHKrmYw0t/heTpzJsPZ8JYEvSybdVOUSx/k7/r9wGtwAUTO2ODJkEkFd634o
	 auKYNm8Svs3xbebD93Oja/TxUm6MzqhXaw+bV9rXU5BMGNo0Grn89W18af+IjMkqnhMJXMsG
	 wWMcM+UtTyH5AztcC/fhm/r7Pakohp7v/uMVXALA8H6Eg7geFbGuV6H5LB//cM2n7Wc2f0Sd
	 tR3r8hpzzIFPJGA5pnT9eHpd/HKoD4d/Y8joqC1P4F+avlysphU/5CfvHRMne5retpTAn5ig
	 WmM2g0Fi1RpiDfUfyL4pxjNYpYh0+x4ORCy6qDcTjTo4r8cAbtCFcaRWTYgOXLgSjw==
Received: from [10.40.2.31] (unknown [10.40.2.31])
	(Authenticated sender: owen.tredwell)
	by mx2.halvemere-tramways.co.uk (Postfix) with ESMTPSA id 4jf43W27Bfz1bWm
	for <fare-ops@lists.lumetram.org>; Tue,  1 Dec 2026 15:06:31 +0000 (GMT)
Message-ID: <b72e0d4c-19af-4c63-8d05-f4a1e93c6b28@halvemere-tramways.co.uk>
Date: Tue, 1 Dec 2026 15:06:29 +0000
MIME-Version: 1.0
User-Agent: Mozilla Thunderbird
Content-Language: en-GB
To: fare-ops@lists.lumetram.org
From: Owen Tredwell <owen.tredwell@halvemere-tramways.co.uk>
Subject: [fare-ops] Notes from the 24 November call
Content-Type: text/plain; charset=UTF-8; format=flowed
Content-Transfer-Encoding: 7bit
Message-ID-Hash: 5EYIUREUVVCFQTPFTXACO4QNH3S2RSPO
X-Message-ID-Hash: 5EYIUREUVVCFQTPFTXACO4QNH3S2RSPO
X-MailFrom: owen.tredwell@halvemere-tramways.co.uk
X-Mailman-Version: 3.3.10
Precedence: list
List-Id: Fare systems operations <fare-ops.lists.lumetram.org>
List-Unsubscribe: <mailto:fare-ops-leave@lists.lumetram.org>
Return-Path: <fare-ops-bounces@lists.lumetram.org>
X-MS-Exchange-Organization-AuthAs: Anonymous
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|82310400026|376014;
X-Forefront-Antispam-Report:
 CIP:192.0.2.245;CTRY:BE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.lists.lumetram.org;PTR:mail.lists.lumetram.org;CAT:NONE;SFS:(13230040)(1800799024)(82310400026)(376014);DIR:INB;`,
          body:
            "Hi all,\n\nNotes from the 24 November call, as promised. Nine operators joined.\n\n" +
            "1. Payment acquirer key rotation on 1 December: every operator who spoke has the new keys loaded. Watch decline rates in the first week.\n" +
            "2. Validator firmware: three operators run 7.4.0, the rest 7.3.x. No open issues reported on the call.\n" +
            "3. Next call: 19 January, same time. Agenda items to me or to the list.\n\n" +
            "Owen\n\nOwen Tredwell | Fare Systems Lead | Halvemere Tramways\n\n" +
            "_______________________________________________\nfare-ops mailing list -- fare-ops@lists.lumetram.org\nTo unsubscribe send an email to fare-ops-leave@lists.lumetram.org",
          verify: [
            { header: "DKIM-Signature", d: "lumetram.org", s: "lm2026", result: "pass", lines: [
              "a=rsa-sha256, c=relaxed/relaxed",
              "key: RSA public key found at lm2026._domainkey.lumetram.org",
              "body hash: the computed hash of the body matches bh=",
              "signature b=: verifies with this key",
            ] },
            { header: "DKIM-Signature", d: "halvemere-tramways.co.uk", s: "hm2025", result: "fail", lines: [
              "a=rsa-sha256, c=relaxed/simple",
              "key: RSA public key found at hm2025._domainkey.halvemere-tramways.co.uk",
              "body hash: the computed hash of the body does not match bh=",
              "signature b=: not reached (body hash failed)",
            ] },
            { header: "ARC-Seal", d: "lumetram.org", s: "arc2026", i: 1, result: "pass", lines: [
              "instance i=1, sealed by d=lumetram.org s=arc2026, cv=none (first hop of the chain)",
              "key: RSA public key found at arc2026._domainkey.lumetram.org",
              "ARC-Seal b=: verifies with this key",
            ] },
            { header: "ARC-Message-Signature", d: "lumetram.org", s: "arc2026", i: 1, result: "pass", lines: [
              "instance i=1, a=rsa-sha256, c=relaxed/relaxed",
              "body hash: the computed hash of the body matches bh=",
              "signature b=: verifies with this key",
              "ARC-Authentication-Results i=1 (what the sealer recorded): dkim=pass header.d=halvemere-tramways.co.uk header.s=hm2025 header.b=WHKrmYw0; spf=pass smtp.mailfrom=owen.tredwell@halvemere-tramways.co.uk (192.0.2.246); dmarc=pass (policy=reject) header.from=halvemere-tramways.co.uk",
            ] },
          ],
        },
      ],
    },
    businessRecords: [
      {
        spot: "e8",
        system: "Exchange Online: email authentication settings (ARC tab)",
        title: "Trusted ARC sealers",
        fields: [
          { k: "Identity", v: "Default" },
          { k: "ArcTrustedSealers", v: "lumetram.org" },
          { k: "Last changed", v: "2025-03-18 14:22 CET" },
          { k: "Changed by", v: "k.benes@dpkorvany.cz (Microsoft 365 administrator)" },
          { k: "Change reference", v: "CHG0012947" },
        ],
      },
      {
        spot: "e9",
        system: "IT service management: change register",
        title: "CHG0012947: add a trusted ARC sealer in Exchange Online",
        fields: [
          { k: "Requested by", v: "m.hrubes@dpkorvany.cz (Head of Fare Collection)" },
          { k: "Reason", v: "Posts to the Lumetram fare-ops list from members whose domains publish DMARC p=reject arrive in Junk (compauth=fail reason=000)." },
          { k: "Value", v: "lumetram.org, taken from the d= of the ARC-Seal header of a list message received 2025-03-11" },
          { k: "Approved", v: "IT security, 2025-03-17" },
          { k: "Implemented", v: "2025-03-18 by k.benes@dpkorvany.cz" },
          { k: "Last review", v: "2026-03-20, kept" },
        ],
      },
      {
        spot: "e10",
        system: "Procurement: association memberships",
        title: "Lumetram (association of European tram and light-rail operators)",
        fields: [
          { k: "Member since", v: "2019" },
          { k: "Annual fee 2026", v: "Paid 2026-02-09, invoice 2026/0388" },
          { k: "Staff mailing lists", v: "fare-ops (fare systems operations) at lists.lumetram.org" },
          { k: "Events 2026", v: "Autumn members' meeting, 18-19 November; t.vesela and m.hrubes attended" },
        ],
      },
    ],
  },
};
