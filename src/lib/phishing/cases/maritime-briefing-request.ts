import type { PhishCase } from "../types";

const SUBJECT = "A short request ahead of our January briefing";
const M1_SUBJECT = "Invitation: Indo-Pacific maritime dialogue, Canberra, 24 November";

const VEL_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0J36ih7QuUsuCD4NjZq1oTiXC5iMSGfuBKikvYQ7gAYO7ZXoy0XVOEiDdrdtmlghiOicl6vrVjipUURQM0Ed+au/3sBIBc9BTl9QHEYSXfu7E/MFkTVMih93S5VdenxwCp2p8kzdLGxRujgVIfbcGFfzK3rW7Nlqy25ePPaDZEgXLtstsoig5FJaIb2A5DN17kG2ZMifSiPfu3z1Zd+JjmcWuzpkMRQ71oCQyqX4Bip+N+Ev6+qD3xUQintUwTYv8LzAIFJPbtUBmyg0r4dcrC1TtnZ4I9QJbjPm2woQpoQGRXeq+azWXP7epd5dl+lMtY6UaxoELnRR90NPKYObfQIDAQAB";

const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];

export const case_: PhishCase = {
  id: "maritime-briefing-request",
  title: "Request from an outside research contact",
  channel: "email",
  level: "intermediate",
  org: { name: "Carrowmere Institute", sector: "Policy research institute (Indo-Pacific security and foreign policy)", country: "Australia", size: "about 55 staff", mailPlatform: "Google Workspace", domain: "carrowmere.org.au" },
  brief:
    "t.westgarth (Senior Research Fellow) used the Report button at 11:05 on a message from an outside contact. Her note: 'Maren and I worked together on the maritime dialogue last month. " +
    "Before I write up my views for her, can you check this is all right?' Decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Maren Oudekerk",
    fromAddress: "m.oudekerk@velmont-institute.org",
    fromSpot: "s1",
    to: "t.westgarth@carrowmere.org.au",
    date: "Tue 08/12/2026 10:41",
    senderLocation: { place: "The Hague", tz: "CET/CEST (Europe/Amsterdam)" },
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s4", text: "Dear Tamsin," }] },
      { t: "p", inl: [
        "I hope the end of the year is being kind to you. ",
        { t: "spot", spot: "s5", text: "Thank you again for your remarks at the maritime dialogue in Canberra last month; several colleagues are still quoting your point about coast guard cooperation." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s6", text: "I am preparing a short closed-door briefing for our Asia Security Programme in mid-January" },
        " on how regional governments are likely to read the new maritime surveillance arrangements announced last week. Before I put anything on paper I would value your view on three questions:",
      ] },
      { t: "list", items: [
        [{ t: "spot", spot: "s7", text: "How do you expect Canberra and Tokyo to present the arrangements to their domestic audiences?" }],
        [{ t: "spot", spot: "s8", text: "Which parts are most likely to draw a response from Pyongyang or Beijing in the first half of 2027?" }],
        [{ t: "spot", spot: "s9", text: "Where do you see room for the smaller Pacific states to shape the next round?" }],
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s10", text: "A few paragraphs by email before 18 December would be ideal." },
        " Nothing will be attributed to you without your agreement, and I am glad to share the briefing once it is done.",
      ] },
      { t: "p", inl: ["With best wishes,"] },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "Maren" }] },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "Dr. Maren Oudekerk | Senior Fellow, Asia Security Programme" }] },
      { t: "small", inl: [{ t: "spot", spot: "s13", text: "Velmont Institute of International Affairs, The Hague" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "dmarc=fail (p=NONE sp=NONE dis=NONE)" },
      { spot: "h2", header: "Reply-To", match: "maren.oudekerk.vi@orbimail.io" },
      { spot: "h3", header: "Received", match: "vps-17.tarnhollow-host.net. [203.0.113.17]" },
      { spot: "h4", header: "X-Mailer", match: "PHPMailer 6.9.3" },
      { spot: "h5", header: "Return-Path", match: "m.oudekerk@velmont-institute.org" },
      { spot: "h6", header: "Date", match: "23:41:07 +0000" },
      { spot: "h7", header: "Message-ID", match: "@vps-17.tarnhollow-host.net" },
    ],
    reportedBy: "t.westgarth@carrowmere.org.au via the Report button in Gmail, Tue 08/12/2026 11:05",
    rawHeaders: `Delivered-To: t.westgarth@carrowmere.org.au
Received: by 2002:a05:7208:51c4:b0:a3:7e21:4d90 with SMTP id m9csp4410286rbh;
        Mon, 7 Dec 2026 15:41:09 -0800 (PST)
X-Google-Smtp-Source: AGHT+IHq3vN8kR2mZ5tL7wX0pB4cY9dF6gJ1sE8aU3iO2rK7nQ5vM0x
X-Received: by 2002:a05:6000:4b1a:b0:42f:8d1e:3c07 with SMTP id ffacd0b85a97d-43a2e91c4d7mr18834502f8f.12.1796686869022;
        Mon, 07 Dec 2026 15:41:09 -0800 (PST)
Return-Path: <m.oudekerk@velmont-institute.org>
Received: from vps-17.tarnhollow-host.net (vps-17.tarnhollow-host.net. [203.0.113.17])
        by mx.google.com with ESMTPS id 5b1f17b1804b1-47a8c3e91d2si2207718f8f.611.2026.12.07.15.41.08
        for <t.westgarth@carrowmere.org.au>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 07 Dec 2026 15:41:08 -0800 (PST)
Date: Mon, 7 Dec 2026 23:41:07 +0000
To: Tamsin Westgarth <t.westgarth@carrowmere.org.au>
From: Maren Oudekerk <m.oudekerk@velmont-institute.org>
Reply-To: Maren Oudekerk <maren.oudekerk.vi@orbimail.io>
Subject: ${SUBJECT}
Message-ID: <SK6VflkPgMLFSQcosFcKUIPRen50pg3GcywUv6kmWU@vps-17.tarnhollow-host.net>
X-Mailer: PHPMailer 6.9.3 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8
Content-Transfer-Encoding: 8bit`,
    gateway: {
      mxHop: "by mx.google.com with ESMTPS id 5b1f17b1804b1-47a8c3e91d2si2207718f8f",
      authservId: "mx.google.com",
      stamp: `ARC-Seal: i=1; a=rsa-sha256; t=1796686868; cv=none;
        d=google.com; s=arc-20240605;
        b=78Hh3RTtEp9dORNfwcIDmSCmjIrNeEf0KRExzi0x58ISjjVU0QrHjijaIU/n
	 b7vTxrbLvwkvVdPraXkrntpLRwkSFS/IampADSwHoaydgMeqQS8VF5tQpiDMa38ssbl0d6o2
	 VoUiGHTRA6H88d2KqJBmCahfifgyxxmq/k40qi+DddTJr4PjuwFJMdFFi5R7hb0JMmNQ2gZT
	 1nS8pkScKHFx2C+Csc5BH1Ux8ecvpZtbd/9MqZx9dkEoJ7bOd1f7vZdT0fxOfGvUVayugy//
	 JBdRg5lasXyUXaafmAfnsqR/lTxOGeU7QDy+VSndYjv39c7G0k0JvR2G2BZckzAsxg==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=content-transfer-encoding:mime-version:message-id:reply-to:subject
         :from:to:date;
        bh=QtB/2gtAF1F7FbtWgGT/u3+j3u4UlyBNM5cUlasSasI=;
        fh=ZOB4PUrGac5WHGF0+/rPtWkezb66jDlYVlXn8CTElyE=;
        b=538WpNo8Rgbb2ptq6OZYb1P5MTKghwtAan72Czguzvtpq94qzEDYi7yGwQ11
	 nfrWAzAla3agiBU6AVM4LwqfUbh/Wx+gXUe6EU4le4NxD6c6rBkHZ1InvAxNkCs0Q/mTSUEy
	 STdnOcixBikObW/cxZFDzIocf0nVFxm/xXdy1GX9TnWf0bcaCrAxGn5OxwNVB0pLfckbtOlA
	 0j4EKgpuy9Ty/Y8yeVeC7bXC8QrtlFf9v0QNSlIqetFTvnUiso83+hfqupu9T3azTPKZ2029
	 tutY4m9YELApE6fNIbZNhn4CJXKxx9JkDGSR4KsVp9wNEPPiV0p/DdgNUn7LcyfwqQ==
ARC-Authentication-Results: i=1; mx.google.com;
       spf=softfail (google.com: domain of transitioning m.oudekerk@velmont-institute.org does not designate 203.0.113.17 as permitted sender) smtp.mailfrom=m.oudekerk@velmont-institute.org;
       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=velmont-institute.org
Received-SPF: softfail (google.com: domain of transitioning m.oudekerk@velmont-institute.org does not designate 203.0.113.17 as permitted sender) client-ip=203.0.113.17;
Authentication-Results: mx.google.com;
       spf=softfail (google.com: domain of transitioning m.oudekerk@velmont-institute.org does not designate 203.0.113.17 as permitted sender) smtp.mailfrom=m.oudekerk@velmont-institute.org;
       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=velmont-institute.org`,
    },
  },
  tools: {
    people: [
      { user: "t.westgarth", role: "Senior research fellow (reported the message)" },
      { user: "m.oudekerk", role: "Outside our directory: the Velmont Institute address the message gives" },
    ],
    urls: [],
    domains: [
      {
        domain: "velmont-institute.org",
        registered: "2008-03-14",
        registrar: "Tucows Domains Inc.",
        registrant: "Velmont Institute of International Affairs",
        nameServers: ["ns1.velmont-institute.org", "ns2.velmont-institute.org"],
        mx: ["10 mail.velmont-institute.org"],
        spf: "v=spf1 ip4:198.51.100.162 ~all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc-reports@velmont-institute.org",
        dkim: [{ selector: "vel2025", record: `v=DKIM1; k=rsa; p=${VEL_KEY}` }],
        a: ["198.51.100.163"],
        asn: "AS64741 (Duinmark Hosting B.V., NL)",
        reputation: CLEAN,
        categories: ["Government and politics", "Education"],
        firstSeen: "2008-04-02",
      },
      {
        domain: "orbimail.io",
        registered: "2011-04-19",
        registrar: "MarkMonitor Inc.",
        registrant: "Orbimail GmbH",
        nameServers: ["ns1.orbimail.io", "ns2.orbimail.io"],
        mx: ["10 mx1.orbimail.io", "10 mx2.orbimail.io"],
        spf: "v=spf1 include:_spf.orbimail.io -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@orbimail.io",
        dkim: [{ selector: "pm2024", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvYyHRI85mqxomQWyBSvHT8rrw73yXbQu69JlaV1cj4wbIRmKMirYCKQlzctCa6e3VorlLE70NmjaLHNOayJ6YkxZGX5RLfFUNoxDoSIqSyBBTh44qvvSL9cbPlJP8c+/J/29lNhFYqphwnzSBhwYFOXtkmBvsXwORKyw9n4+YfcCIoofGAo1YeiknoUgFW1y99OfHAmCov3iTLtznTc5SlNC1K+O1JPEUw7AGVuHyIgDB53ZznE6AYpzWn5SAAElbUR/MmwLrKJod1lK+gIwRAu/GCHgEGNTvUE28bul+CxRtqKqUmwiUCV+tkhV8ZRCrcHFRXawwQkanMz8WDOhhwIDAQAB" }],
        a: ["198.51.100.212"],
        asn: "AS64610 (Orbimail GmbH, DE)",
        reputation: CLEAN,
        categories: ["Free webmail"],
        cert: {
          issuer: "Sectigo RSA Domain Validation Secure Server CA",
          subject: "CN=orbimail.io",
          san: ["orbimail.io", "www.orbimail.io", "mail.orbimail.io"],
          notBefore: "2026-09-15",
          notAfter: "2027-04-02",
          ctFirstSeen: "2026-09-15",
        },
      },
      {
        domain: "carrowmere.org.au",
        registered: "2006-08-21",
        registrar: "Synergy Wholesale Pty Ltd",
        registrant: "Carrowmere Institute Ltd",
        nameServers: ["ns-cloud-c1.googledomains.com", "ns-cloud-c2.googledomains.com"],
        mx: ["1 smtp.google.com"],
        spf: "v=spf1 include:_spf.google.com ~all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@carrowmere.org.au",
        reputation: CLEAN,
        categories: ["Government and politics", "Education"],
        firstSeen: "2006-09-12",
      },
    ],
    ips: [
      {
        ip: "203.0.113.17",
        asn: "AS64740 (Tarnhollow Hosting LLC)",
        country: "United States",
        rdns: "vps-17.tarnhollow-host.net",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated", note: "VPS hosting range; address leased 2026-12-02" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious", note: "Outbound SMTP from this address first seen 2026-12-03" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "198.51.100.162",
        asn: "AS64741 (Duinmark Hosting B.V.)",
        country: "Netherlands",
        rdns: "mail.velmont-institute.org",
        reputation: CLEAN,
      },
    ],
    messageTrace: { recipients: 1, delivered: 1 },
    mailboxSearch: {
      tz: "AEDT (UTC+11)",
      rows: [
        { spot: "e1", time: "2026-12-08 10:41:09", recipient: "t.westgarth@carrowmere.org.au", sender: "m.oudekerk@velmont-institute.org", subject: SUBJECT, status: "Delivered (Inbox); reported 11:05", messageId: "<SK6VflkPgMLFSQcosFcKUIPRen50pg3GcywUv6kmWU@vps-17.tarnhollow-host.net>" },
        { spot: "e2", time: "2026-11-13 20:18:46", recipient: "t.westgarth@carrowmere.org.au", sender: "m.oudekerk@velmont-institute.org", subject: M1_SUBJECT, status: "Delivered (Inbox)", messageId: "<0f4f65c2-364e-42ee-bae7-9b8f888897e3@velmont-institute.org>", open: "m1" },
        { spot: "e3", time: "2026-11-14 08:57:20", recipient: "m.oudekerk@velmont-institute.org", sender: "t.westgarth@carrowmere.org.au", subject: `RE: ${M1_SUBJECT}`, status: "Sent", messageId: "<CAF3kXq9Rt2wLp7mZ4vN8bY1cH6dJ0sQ5aE3uG9iK2oT7rW4xPn@mail.gmail.com>" },
        { spot: "e4", time: "2026-11-26 21:40:13", recipient: "t.westgarth@carrowmere.org.au", sender: "m.oudekerk@velmont-institute.org", subject: "Thank you, and the dialogue summary", status: "Delivered (Inbox)", messageId: "<8b629eb3-a2a3-472e-a51e-aa2fe100d287@velmont-institute.org>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Maren Oudekerk <m.oudekerk@velmont-institute.org>",
          to: "Tamsin Westgarth <t.westgarth@carrowmere.org.au>",
          date: "Fri, 13 Nov 2026 10:18:42 +0100",
          subject: M1_SUBJECT,
          rawHeaders: `Delivered-To: t.westgarth@carrowmere.org.au
Received: by 2002:a05:7208:51c4:b0:a3:7e21:4d90 with SMTP id m9csp2208417rbh;
        Fri, 13 Nov 2026 01:18:46 -0800 (PST)
X-Received: by 2002:a05:6000:2a07:b0:42c:91f4:6e18 with SMTP id ffacd0b85a97d-43a0c1f28b5mr7720914f8f.31.1794561526118;
        Fri, 13 Nov 2026 01:18:46 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1794561525; cv=none;
        d=google.com; s=arc-20240605;
        b=Srkv4OnwZutAnchNBafMJYb6Lxd6fiZHipGm+mma/7W/kCVUObrNyGSyJhj1
	 1rTgN1SNF0/uqfs8VT8u0PupXWFiZjQX2EIIZKCMA51GwBAy8hNZsKlZndP1dkhFd2f/N6t2
	 bTlhWWvNqTXURYJn25KRuC/7joKFgYNB6O/n+WY1791JIq9QMd13q4Rp5g9i6Q2vr8L02eDx
	 H0blL+uZhxZ4aXIDP/oCgPIPOdfN9mcH2owSuIacYOVyGyXwcNHbZ1aDnzuKjxwjT/7oI7MQ
	 znTRnHyq8Z4DRlhMHpArH1vKVMqbZsrgy8HiLLb9AMg9LzgLPtDhUKZQfKrB5QUyJQ==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=content-transfer-encoding:subject:from:to:content-language
         :user-agent:mime-version:date:message-id:dkim-signature;
        bh=JE5aMDjnOIuqJxatrMKT6Xde4LcKu0PdaS/reTikf5I=;
        fh=TZa+EWNvVweNngu7D+mbRG2bcFD3+7XzRadOLn2IU1Y=;
        b=OQi2PINniZQuw/SV1OJ53KfC/7YtL2jooFXTSCshBmbyUUNnbVBZ7f83TxtS
	 j1pl3i1sXxByekVmppMdGdMPMDpRWxKw36/kSCjEr9EfeNlzbrTgivB+8xCd6IHnrgTPxahH
	 sJnLeHLJZYVeq+NX68woz2OCMp1PKhejIqdSBadhnH8hVNIxqIDIG+ws513Zub6KXB4RvDC1
	 UVKxnZHMqZqF1pKkrt7nl48vLP3taqMgL8+AdMvRvfm62sLllY8CRK9XAVPSpUEztNVJlsK5
	 uU/L3H5+XzcIZc5URs6l3+BkBK5GJUSu3FvW7Xyizv5TWLMl5BW6ccnrgk0fFlYdnQ==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@velmont-institute.org header.s=vel2025 header.b=a+fh39Py;
       spf=pass (google.com: domain of m.oudekerk@velmont-institute.org designates 198.51.100.162 as permitted sender) smtp.mailfrom=m.oudekerk@velmont-institute.org;
       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=velmont-institute.org
Return-Path: <m.oudekerk@velmont-institute.org>
Received: from mail.velmont-institute.org (mail.velmont-institute.org. [198.51.100.162])
        by mx.google.com with ESMTPS id ffacd0b85a97d-43a0b7e51c2si1170493f8f.214.2026.11.13.01.18.45
        for <t.westgarth@carrowmere.org.au>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Fri, 13 Nov 2026 01:18:45 -0800 (PST)
Received-SPF: pass (google.com: domain of m.oudekerk@velmont-institute.org designates 198.51.100.162 as permitted sender) client-ip=198.51.100.162;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@velmont-institute.org header.s=vel2025 header.b=a+fh39Py;
       spf=pass (google.com: domain of m.oudekerk@velmont-institute.org designates 198.51.100.162 as permitted sender) smtp.mailfrom=m.oudekerk@velmont-institute.org;
       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=velmont-institute.org
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=velmont-institute.org;
	s=vel2025; t=1794561522;
	bh=JE5aMDjnOIuqJxatrMKT6Xde4LcKu0PdaS/reTikf5I=;
	h=Date:From:To:Subject:Message-ID:MIME-Version:Content-Type;
	b=a+fh39PyBXpRH+ZL+uFjZdUgaoyCsLfEmvrp845gSG39DSaj1k89kO5O2wqO
	 k+mM6gOqNWs7c8o80WtB0NOsE9aw9tmtfRJu6XyoDLZQKi8BTdu89lgR55/rYciBb3Kkyr9G
	 gbuiCX3NkJRzcrjnrU8BigN1h8F0V5L/kOIbNWn+Z9c+MidenOitWt7qde/80wu7cAhstkD1
	 iS1Tmt9PPy+bQ3hJrVfNtQP/cXNlrvzrKIXRHVIcFIdin8ZbXcaRlsfcmrvTUqDrGtWHEroS
	 5b5oYoaBWC8rq5tf1L31kp2ipcvdIS7yUj+O++qjpzm7Md1wNJIbmLtvAbecVX86Og==
Received: from [10.40.2.57] (unknown [10.40.2.57])
	(Authenticated sender: m.oudekerk)
	by mail.velmont-institute.org (Postfix) with ESMTPSA id 4F2A81C07B
	for <t.westgarth@carrowmere.org.au>; Fri, 13 Nov 2026 10:18:43 +0100 (CET)
Message-ID: <0f4f65c2-364e-42ee-bae7-9b8f888897e3@velmont-institute.org>
Date: Fri, 13 Nov 2026 10:18:42 +0100
MIME-Version: 1.0
User-Agent: Mozilla Thunderbird
Content-Language: en-GB
To: Tamsin Westgarth <t.westgarth@carrowmere.org.au>
From: Maren Oudekerk <m.oudekerk@velmont-institute.org>
Subject: ${M1_SUBJECT}
Content-Type: text/plain; charset=UTF-8; format=flowed
Content-Transfer-Encoding: 7bit`,
          body:
            "Dear Tamsin,\n\n" +
            "Following our call, I am delighted to confirm your place as a discussant in the session on coast guard cooperation at the Indo-Pacific maritime dialogue on Tuesday 24 November in Canberra. " +
            "The session runs from 14:00 to 15:30; the speakers' list goes on the public programme page next week.\n\n" +
            "Could you send me two or three lines of biography by Wednesday? If anything changes on your side, my mobile is in the programme pack that our events team will send.\n\n" +
            "With best wishes,\nMaren\n\n" +
            "Dr. Maren Oudekerk | Senior Fellow, Asia Security Programme\nVelmont Institute of International Affairs, The Hague",
        },
      ],
    },
  },
};
