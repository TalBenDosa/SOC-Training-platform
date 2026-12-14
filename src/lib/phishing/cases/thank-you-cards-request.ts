import type { PhishCase } from "../types";

const KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmn9DDFYBUkBiFl3FZIC3Wb7dNzPSyFLEZqXXbnT0SLP+sdMafZnqTDocbG91N2rKTrn2+cjKuI2mn9NGliK8Laq3st9nyrq5h7M0tl+Icmnd1mzcIHY5WRN/Xs6hP17p9eURohVs6pT6LpCskM49d1bJ+/f4HyvF2YhU89fFlrTyqU8pSSkxgXghM1c5JmYGZA33DIuNYqzO6w/BJm9UrYBac/flXxDQEGDgsYwqqY1H53NaGlI5K1B30kvejbEnf+z2jnPddRg8BuwMFiWL8ajjw2UAnEgkXHJcobzfr/8L1/TFfYrzIWKmygTsyQht0pXsR0WvkR4ALdLObQrTowIDAQAB";
const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];
const SUBJECT = "Client thank-you cards";
const MSG_ID = "<CAqNTACJ7hEkztxEh8izHDz8hO6TATZRKO0NTb4nFA5cEJo6@mail.gmail.com>";
const OWEN = "owen.stallard@tollmere.co.uk";
const PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Gmail/7.2611.0";
const TRAIN = { asn: "AS64788 (Corvane Mobile Ltd)", location: "Taunton, GB" };
const SIGNIN = "Login success (login_type google_password)";
const PHONE_DEVICE = "Device: TS-IPH-007 (company-owned iPhone, endpoint verification)";

export const case_: PhishCase = {
  id: "thank-you-cards-request",
  title: "Gift cards for a client thank-you",
  channel: "email",
  level: "beginner",
  org: { name: "Tollmere Surveyors", sector: "Chartered building surveyors", country: "United Kingdom", size: "about 45 staff", mailPlatform: "Google Workspace", domain: "tollmere.co.uk" },
  brief:
    "l.harker (Office Coordinator) forwarded a message to the security mailbox at 08:20 and wrote: \"Should I go ahead and buy the cards?\" " +
    "Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Owen Stallard",
    fromAddress: OWEN,
    fromSpot: "s1",
    to: "l.harker@tollmere.co.uk",
    date: "Tue 08/12/2026 07:52",
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hi Leah," }] },
      { t: "p", inl: [
        { t: "spot", spot: "s7", text: "Are you in the office this morning?" },
        " ",
        { t: "spot", spot: "s9", text: "I'm on the train to London until about 10 and then straight into the Hallowford review." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s19", text: "I'd like to give the Hallowford and Brindlecote teams a small thank-you for this year" },
        ", so could you pick up ",
        { t: "spot", spot: "s10", text: "eight £50 Cartwell gift cards", bold: true },
        " on your way in and put them on your expenses? ",
        { t: "spot", spot: "s12", text: "I'll approve the claim today." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s11", text: "Reply with the card codes once you have them" },
        " ",
        { t: "spot", spot: "s8", text: "so I can write them into the thank-you cards on the train, before the 11:30 meeting." },
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s18", text: "Thanks," }] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Owen" }] },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Owen Stallard | Chief Executive Officer | Tollmere Surveyors Ltd." }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Sent from my mobile" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=tollmere.co.uk" },
      { spot: "h2", header: "Authentication-Results", match: "spf=pass (google.com: domain of owen.stallard@tollmere.co.uk designates 209.85.220.41 as permitted sender)" },
      { spot: "h3", header: "DKIM-Signature", match: "d=tollmere.co.uk" },
      { spot: "h4", header: "Return-Path", match: OWEN },
      { spot: "h5", header: "Received", match: "mail-sor-f41.google.com. [209.85.220.41]" },
      { spot: "h6", header: "Message-ID", match: "@mail.gmail.com" },
    ],
    reportedBy: "l.harker@tollmere.co.uk, forwarded as an attachment to security@tollmere.co.uk, Tue 08/12/2026 08:20",
    rawHeaders: `Delivered-To: l.harker@tollmere.co.uk
Received: by 2002:a05:7208:3c91:b0:a1f:5e02:84c7 with SMTP id e17csp3318204rbb;
        Mon, 7 Dec 2026 23:52:19 -0800 (PST)
X-Received: by 2002:a05:6000:2a8e:b0:431:7c22:9e14 with SMTP id ffacd0b85a97d-4329a1f3c58mr1840327f8f.27.1796716339118;
        Mon, 07 Dec 2026 23:52:19 -0800 (PST)
Return-Path: <${OWEN}>
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])
        by mx.google.com with SMTPS id ffacd0b85a97d-43297b0d6e1sor1027744f8f.5.2026.12.07.23.52.18
        for <l.harker@tollmere.co.uk>
        (Google Transport Security);
        Mon, 07 Dec 2026 23:52:19 -0800 (PST)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
        d=tollmere.co.uk; s=google; t=1796716338; x=1797321138;
        h=to:subject:message-id:date:from:mime-version:from:to:cc:subject
         :date:message-id:reply-to;
        bh=TF8j3+I+xy5SMn1giFpyrnCP9iNjhVl5U+tCDlmKndQ=;
        b=grv5A+XSvf/hTdzicrxNILgJkqFN4M97humeXkBXPk+3vS2fZHGWFVTSkt/F537g4x
	 FS/7mxow1dlX9yWJjBaI0n0/mzkf/F4A6t/KDS4NUc9neR9ed4jf8QdZZPAZOnlxE2vimrTx
	 ZtDRx0enQJDG6cEIcGPM/bq7QLXv7SojH+XgLVw3Pxn5TbEnSsaFACN4/CZ6kCB47v29XqnO
	 /B5Jq6fDmHvZimrmUH+VY0JXxdVSGIHfu1fPR59F+ZRAIgGelUsNmNx1tw4ktFYYaJY+jgVY
	 OHsk0j/StTt1pQu123xlNL4XJuLB1WmXTtJTHch8jS9Nns+6f9LuynYsTr/A==
X-Google-DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
        d=1e100.net; s=20230601; t=1796716338; x=1797321138;
        h=to:subject:message-id:date:from:mime-version:x-gm-message-state
         :from:to:cc:subject:date:message-id:reply-to;
        bh=TF8j3+I+xy5SMn1giFpyrnCP9iNjhVl5U+tCDlmKndQ=;
        b=rPHMbqZ25HjdzWf05nTAz49W9w0g2Jb4HJ+AONX6HGWZj+EIa3sAGoKara8E6s6B0s
	 EQM2GbXWR2+fr1t8jRMxlVUnwD4z7GtLYncT9yC7CTVQYz7W/FyG6JqCejMgPT5kU8vY+Ogr
	 HUzFJZ4lT0ESIgvqBHLRTX5atx1m7b9NkZLKCZxBWhFEUzPu6DIaA4eDMb3NLOr8cZK1zbXQ
	 kL4Vr9q7C9FD0t8SoqqAaJJKHhJhf97k3LRpcLbX0dmgrXnR0fORFrO69O0eX7Kbrfe+R8nX
	 4AsIdCNVZeXpKP3JHySSF33LeP3M3OvrGO8XnvaQYpBaAPYXz4g06GfuvCZg==
X-Gm-Message-State: AOJu0Yx7kQm2LwRn8TvPd4HsZcXe1VbN6qAoF3jKyUiG0tE9rWpS5DhL
	mB3vNq7KcT9xRe
X-Google-Smtp-Source: AGHT+IHq4Tz8Wm1KcVb7NpLx3Rd9YsFg2QeJ6uAoZt5MkX0hCiPwBnE8yDrSl3fGvUaTqOjWzK1mNb
X-Received: by 2002:a5d:6b02:0:b0:430:e81c:2d97 with SMTP id ffacd0b85a97d-4329a1f2b61mr1207718f8f.9.1796716338506;
        Mon, 07 Dec 2026 23:52:18 -0800 (PST)
MIME-Version: 1.0
From: Owen Stallard <${OWEN}>
Date: Tue, 8 Dec 2026 07:52:18 +0000
Message-ID: ${MSG_ID}
Subject: ${SUBJECT}
To: Leah Harker <l.harker@tollmere.co.uk>
Content-Type: multipart/alternative; boundary="000000000000a3c95e0619b2d417"`,
    gateway: {
      mxHop: "by mx.google.com with SMTPS id ffacd0b85a97d-43297b0d6e1sor1027744f8f",
      authservId: "mx.google.com",
      stamp: `ARC-Seal: i=1; a=rsa-sha256; t=1796716339; cv=none;
        d=google.com; s=arc-20240605;
        b=HbumnR2GZEV0k1PynwK2YCMQUE1/SwMtON+5Im0zisp06AFVbu81jITCedRsBDBMLO
	 5wLJErD87pVNfLMvccW3C8+pZMrJzgK2C0/WVWGyphBz/el1sXtPS7yY4gdSNB5IG0t0ArPC
	 8hdqMRBrc+HcStf4Got0MR+iTNDRnY7WBaH+/fpvIAU7CI91Cho9U7q7B4aaDQgpSkH2fU/h
	 8+wiZx6X+dqgmq9UMen19Ci3uDnwDmP41blkWv+lvcKwrMSUXUU26h4ob0g2w6JIxJu+KnOm
	 UggiSiiQjMYWhQJK9WL79G4J92Hbg+kqcJd2do/4VLOCvJKZG6rkaHnBmdag==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=to:subject:message-id:date:from:mime-version:dkim-signature;
        bh=TF8j3+I+xy5SMn1giFpyrnCP9iNjhVl5U+tCDlmKndQ=;
        fh=Wd7Kq2Pz9Vn4Lb1Rx6Tc3Ym8Hs0Ej5Gu2Fa7No4Ki9Q=;
        b=saeh9xDH+Xy9GVOC5QvvMX1K3ueqPSdJ9uxSdLZhEeoDQyWJmqKZt7bxdSirnIiIY/
	 i42wQYQM+nEKMb8XMj98cBycxvGAcLwaC7I09PDKKxUTCIOCs+kIhKa0K/svnbybHm7T9noZ
	 BNeGIjgLLg7rKfbq7d3+Onl+c4xRXjygyQqlLjNdM8H2eDsYXWktySpyOzf2uiSfAoWObHR5
	 Xm2+Ssb2eS8KIb0B1uK/vQKKiZRF/P/BCiEC8xCzw/hxZugwBmh0QduPCx2MXUSmTSAc+BBj
	 LxxiwZK80KwUCPaED1gXW/kdSVnUOq7LezgrjpAuf2LxjbGdTYeYyNYRsOmQ==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@tollmere.co.uk header.s=google header.b=grv5A+XS;
       spf=pass (google.com: domain of ${OWEN} designates 209.85.220.41 as permitted sender) smtp.mailfrom=${OWEN};
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=tollmere.co.uk
Received-SPF: pass (google.com: domain of ${OWEN} designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@tollmere.co.uk header.s=google header.b=grv5A+XS;
       spf=pass (google.com: domain of ${OWEN} designates 209.85.220.41 as permitted sender) smtp.mailfrom=${OWEN};
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=tollmere.co.uk`,
    },
  },
  tools: {
    people: [
      { user: "l.harker", role: "Office coordinator (forwarded the message)" },
      { user: "o.stallard", role: "Chief Executive Officer" },
    ],
    urls: [],
    domains: [
      {
        domain: "tollmere.co.uk",
        registered: "2011-04-12",
        registrar: "Nominet UK registrar member",
        registrant: "Tollmere Surveyors Ltd.",
        nameServers: ["ns1.brackenhost-dns.co.uk", "ns2.brackenhost-dns.co.uk"],
        mx: ["1 smtp.google.com"],
        spf: "v=spf1 include:_spf.google.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@tollmere.co.uk",
        a: ["192.0.2.214"],
        asn: "AS64655 (Brackenhost Ltd, GB)",
        firstSeen: "2011-04-20", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Business", "Real estate"],
        dkim: [{ selector: "google", record: `v=DKIM1; k=rsa; p=${KEY}` }],
      },
      {
        domain: "_spf.google.com",
        spf: "v=spf1 ip4:74.125.0.0/16 ip4:192.178.47.0/24 ip4:192.179.92.0/22 ip4:209.85.128.0/17 ip6:2001:4860:4864::/56 ip6:2404:6800:4864::/56 ip6:2607:f8b0:4864::/56 ip6:2800:3f0:4864::/56 ip6:2a00:1450:4864::/56 ip6:2c0f:fb50:4864::/56 ~all",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Email service provider"],
      },
    ],
    ips: [
      {
        ip: "209.85.220.41",
        asn: "AS15169 (Google LLC, US)",
        country: "United States",
        rdns: "mail-sor-f41.google.com",
        category: "Email service (shared relay)", sharedDomains: 0, reputation: CLEAN,
      },
    ],
    messageTrace: { recipients: 1, delivered: 1 },
    mailboxSearch: {
      tz: "GMT (UTC+0)",
      rows: [
        { spot: "e1", time: "2026-12-08 07:52:19", recipient: "l.harker@tollmere.co.uk", sender: OWEN, subject: SUBJECT, status: "Delivered", messageId: MSG_ID },
        { spot: "e2", time: "2026-12-07 17:36:44", recipient: "all-staff@tollmere.co.uk", sender: OWEN, subject: "Office closed 24 December to 1 January", status: "Delivered", messageId: "<CAa8r1H7RzhLFmpjkP0rsA2mGIDijENRbw0gcp8SnwfjgRkj@mail.gmail.com>" },
        { spot: "e3", time: "2025-12-09 07:49:32", recipient: "l.harker@tollmere.co.uk", sender: OWEN, subject: SUBJECT, status: "Delivered", messageId: "<CAjcwTFCP8DQbLZF7JF6bycvJUWf6IWMrl2GbBgFmQHLcgP1@mail.gmail.com>", open: "m1" },
      ],
      messages: [
        {
          id: "m1",
          from: `Owen Stallard <${OWEN}>`,
          to: "Leah Harker <l.harker@tollmere.co.uk>",
          date: "Tue, 9 Dec 2025 07:49:31 +0000",
          subject: SUBJECT,
          rawHeaders: `Delivered-To: l.harker@tollmere.co.uk
Received: by 2002:a05:7208:1e47:b0:9c2:41d8:6a15 with SMTP id q9csp2417718rbe;
        Mon, 8 Dec 2025 23:49:32 -0800 (PST)
Return-Path: <${OWEN}>
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])
        by mx.google.com with SMTPS id 5b1f17b1804b1-47a6c8e1d24sor2140517f8f.4.2025.12.08.23.49.31
        for <l.harker@tollmere.co.uk>
        (Google Transport Security);
        Mon, 08 Dec 2025 23:49:32 -0800 (PST)
Received-SPF: pass (google.com: domain of ${OWEN} designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@tollmere.co.uk header.s=google header.b=TApG6jqW;
       spf=pass (google.com: domain of ${OWEN} designates 209.85.220.41 as permitted sender) smtp.mailfrom=${OWEN};
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=tollmere.co.uk
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
        d=tollmere.co.uk; s=google; t=1765266571; x=1765871371;
        h=to:subject:message-id:date:from:mime-version:from:to:cc:subject
         :date:message-id:reply-to;
        bh=C1YzOSIHHYXc/hTw6TwCLv91F7n+GJnbkbaGAx/lw2s=;
        b=TApG6jqWamnOMwXok3uYiIupPqW7gVu5VOMwW8H6gvNQMSA6sqIrPwh2cYvotxOIdM
	 gMQRtE4W7/fuGxqOEIsIVfoZskKpRVB77Ro5awXn6Fy+ijVUq+pojt9+rGCF9rwf4CJlI9ol
	 3cyPLtAP7wGUtqsbdmSseqL4ZbuOYiPyotqBjlyweCP5g6Pz5zpy9hCe+bEUR+DThHJH+JxF
	 ZmHwnKO8BGWjJrXOtLFY9rvZa/FEsG4RD+hiShS36s+b+EdU3LZmRwE5Qi4XE3SaJ0acUHTH
	 dDtJmFnmPyXBH+Fc6QuemAg05GCy/+ms2JSn1f1d+9VdMorTygW+2l0ACbFw==
MIME-Version: 1.0
From: Owen Stallard <${OWEN}>
Date: Tue, 9 Dec 2025 07:49:31 +0000
Message-ID: <CAjcwTFCP8DQbLZF7JF6bycvJUWf6IWMrl2GbBgFmQHLcgP1@mail.gmail.com>
Subject: ${SUBJECT}
To: Leah Harker <l.harker@tollmere.co.uk>
Content-Type: multipart/alternative; boundary="000000000000d18e2a05f5c3b902"`,
          body:
            "Hi Leah,\n\nAre you in the office this morning? I'm on the train to London until about 10 and then straight into the Hallowford review.\n\n" +
            "I'd like to give the Hallowford and Brindlecote teams a small thank-you for this year, so could you pick up eight £50 Cartwell gift cards on your way in and put them on your expenses? I'll approve the claim today.\n\n" +
            "Reply with the card codes once you have them so I can write them into the thank-you cards on the train, before the 11:30 meeting.\n\n" +
            "Thanks,\nOwen\n\nOwen Stallard | Chief Executive Officer | Tollmere Surveyors Ltd.\nSent from my mobile",
        },
      ],
    },
    signInLog: {
      source: "Google Workspace audit and investigation, user log events (login), tollmere.co.uk, 2026-11-16 to 2026-12-08 08:30",
      tz: "GMT (UTC+0)",
      rows: [
        { spot: "e4", time: "2026-11-24 07:28:51", user: OWEN, app: "Gmail (iOS app)", eventType: SIGNIN, outcome: "Success; 2-Step Verification: Google prompt", ...TRAIN, clientIp: "203.0.113.163", userAgent: PHONE, details: PHONE_DEVICE },
        { spot: "e5", time: "2026-12-01 07:33:07", user: OWEN, app: "Gmail (iOS app)", eventType: SIGNIN, outcome: "Success; 2-Step Verification: Google prompt", ...TRAIN, clientIp: "203.0.113.151", userAgent: PHONE, details: PHONE_DEVICE },
        { spot: "e6", time: "2026-12-08 07:31:40", user: OWEN, app: "Gmail (iOS app)", eventType: SIGNIN, outcome: "Success; 2-Step Verification: Google prompt", ...TRAIN, clientIp: "203.0.113.148", userAgent: PHONE, details: PHONE_DEVICE },
        { spot: "e7", time: "2026-12-08 08:04:12", user: "l.harker@tollmere.co.uk", app: "Google Workspace (accounts.google.com)", eventType: SIGNIN, outcome: "Success; 2-Step Verification: Google prompt", clientIp: "198.51.100.37", asn: "AS64701 (Exe Valley Fibre Ltd)", location: "Exeter, GB", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", details: "Device: TS-WS-014 (company-owned, endpoint verification)" },
      ],
    },
    businessRecords: [
      {
        spot: "e8",
        system: "Directory (Google Workspace)",
        title: "Owen Stallard",
        fields: [
          { k: "Mail", v: OWEN },
          { k: "Job title", v: "Chief Executive Officer" },
          { k: "Office", v: "Exeter" },
          { k: "Mobile", v: "+44 7700 900583" },
          { k: "Other mail addresses", v: "none" },
        ],
      },
      {
        spot: "e9",
        system: "Finance policy (intranet)",
        title: "Client gifts and hospitality",
        fields: [
          { k: "Who buys", v: "Office Coordinator by company card, or any staff member on expenses" },
          { k: "Approval", v: "Budget holder approves the purchase order or the expense claim" },
          { k: "Gift cards", v: "Allowed for small thank-you gifts, up to £50 per person, with the receipt attached" },
        ],
      },
      {
        spot: "e10",
        system: "Expenses (finance system)",
        title: "Claims for gift cards, last 24 months",
        fields: [
          { k: "EXP-2025-0872", v: "Claimant l.harker, 9 Dec 2025: 8 x £50 Cartwell gift cards, 'thank-you cards for the Hallowford and Brindlecote teams, requested by O. Stallard by email 9 Dec, codes emailed to him'. Approver O. Stallard. Paid 11 Dec 2025" },
          { k: "EXP-2024-0617", v: "Claimant l.harker, 10 Dec 2024: 6 x £50 Cartwell gift cards, 'client thank-yous, codes sent to O. Stallard for the cards'. Approver O. Stallard. Paid 12 Dec 2024" },
          { k: "Other claims", v: "None" },
        ],
      },
      {
        spot: "e11",
        system: "Calendar (Google Workspace), Owen Stallard",
        title: "Tue 8 Dec 2026",
        fields: [
          { k: "07:04", v: "Train Exeter St Davids to London Paddington" },
          { k: "10:15", v: "Hallowford review (client office, London)" },
          { k: "11:30", v: "Brindlecote year-end meeting (client office, London)" },
        ],
      },
    ],
  },
};
