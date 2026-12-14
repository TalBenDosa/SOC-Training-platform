import type { PhishCase } from "../types";

const PORTAL_EC = "https://people.ardveigh-housing.org.uk/me/emergency-contacts";
const PORTAL_EC_LOGIN = "https://people.ardveigh-housing.org.uk/login?next=%2Fme%2Femergency-contacts";
const PORTAL_HOME = "https://people.ardveigh-housing.org.uk/";
const PORTAL_LOGIN = "https://people.ardveigh-housing.org.uk/login?next=%2F";
const STAFF_PRIVACY = "https://www.ardveigh.org.uk/privacy/staff";
const KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkZ5OYRuThQUPdiKvduHuikeYiCeIMXz3oMeL+9xew2NVqYurd0ITmO4vnJHX3CmbEe2WwocSkEKFZUoxj5IoT2DvsrB2aABX6OG7l5DEdMSVcYTgpd3rliA0VrfjjZtsqqbvFF98wlqg5Fxa0z7NZ1MHCnjczL3RNzz4SoX5L+3MQuA8lgVAMuNxrl9xHb2ygkw+75ff/XPMVC2gc6igrcCqY1A9r6OuTcEZIj9YUbWdev+6IzkMloS6isthZSlz7n3vPlKn5qt7iUfxsHrOTctfl4p4A4hzva4ZKsk4dvNI4SU+w2RKDnon6Bn8ZDnMUtwFrCQ2n8U6Yi6E5rBTDwIDAQAB";
const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];
const SUBJECT = "Action required: check your emergency contacts by Friday 11 December";

export const case_: PhishCase = {
  id: "emergency-contacts-check",
  title: "Staff record check",
  channel: "email",
  level: "beginner",
  org: { name: "Ardveigh Housing Association", sector: "Social housing provider", country: "United Kingdom", size: "about 380 staff", mailPlatform: "Google Workspace", domain: "ardveigh-housing.org.uk" },
  brief:
    "r.ashdown (Housing Officer) used the Report button in the mail client at 09:47 on a message that asks her to check her emergency contacts by Friday. " +
    "Reporting moved it out of her inbox. She says she does not remember a message like this before and does not want to type her password anywhere unless she has to. " +
    "Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Ardveigh People Team",
    fromAddress: "people@ardveigh-housing.org.uk",
    fromSpot: "s1",
    to: "r.ashdown@ardveigh-housing.org.uk",
    date: "Tue 08/12/2026 09:30",
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    theme: { page: "#f3f5f4", card: "#ffffff", text: "#1f2a24", muted: "#5f6b64", link: "#2F6B4F", font: "sans", width: 600, border: true, headerBar: "#2F6B4F" },
    body: [
      { t: "logo", spot: "s4", brand: "Ardveigh", color: "#2F6B4F", sub: "People Team" },
      { t: "banner", spot: "s5", tone: "warn", text: "Action required by Friday 11 December" },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hello Ruth," }] },
      { t: "p", inl: [
        "Once a year we ask everyone to check the emergency contacts we hold for them, so that we can reach the right person if you are taken ill or hurt at work. ",
        "This year's check runs from Monday 7 to Friday 11 December.",
      ] },
      { t: "p", inl: [
        "Please open your record in the People portal, check the names and phone numbers, and press ", { t: "b", text: "Confirm" }, ". ",
        { t: "spot", spot: "s7", text: "Please confirm by 5 pm on Friday 11 December.", bold: true },
      ] },
      { t: "button", spot: "s8", text: "Check my emergency contacts", href: PORTAL_EC, color: "#2F6B4F", shape: "rect" },
      { t: "p", inl: [
        "Or go to ", { t: "link", spot: "s9", text: "people.ardveigh-housing.org.uk", href: PORTAL_HOME },
        " and choose My details, then Emergency contacts. You sign in with your usual Ardveigh account, the same as for email.",
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s10", text: "If your record is not confirmed by Friday, your line manager will be asked to remind you next week." }] },
      { t: "p", inl: [
        "If you do not wish to name anyone, choose 'I do not wish to name a contact' and confirm. Questions: reply to this email or call the People Team on extension 2140.",
      ] },
      { t: "p", inl: ["Thank you,"] },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "Ardveigh People Team", bold: true }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "Ardveigh Housing Association, People Team. Sent to every member of staff." }, " How we use staff data: ", { t: "link", spot: "s13", text: "staff privacy notice", href: STAFF_PRIVACY }] },
    ],
    headerSpots: [
      { spot: "h5", header: "Authentication-Results", match: "mx.google.com" },
      { spot: "h1", header: "DKIM-Signature", match: "d=ardveigh-housing.org.uk" },
      { spot: "h2", header: "Return-Path", match: "people@ardveigh-housing.org.uk" },
      { spot: "h3", header: "Received", match: "mail-sor-f41.google.com. [209.85.220.41]" },
      { spot: "h4", header: "Message-ID", match: "@mail.gmail.com" },
    ],
    reportedBy: "r.ashdown@ardveigh-housing.org.uk via the Report button in the mail client, Tue 08/12/2026 09:47",
    rawHeaders: `Delivered-To: r.ashdown@ardveigh-housing.org.uk
Received: by 2002:a05:7300:5b14:b0:14c:2a1e:7d93 with SMTP id m20csp2214680dyb;
        Tue, 8 Dec 2026 01:30:13 -0800 (PST)
X-Received: by 2002:a05:6000:1a8c:b0:42f:8e1b:3c07 with SMTP id ffacd0b85a97d-4318b2c4e11mr2817744f8f.41.1796722213342;
        Tue, 08 Dec 2026 01:30:13 -0800 (PST)
Return-Path: <people@ardveigh-housing.org.uk>
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])
        by mx.google.com with SMTPS id ffacd0b85a97d-4318a7e3b52sor1406221f8f.8.2026.12.08.01.30.12
        for <r.ashdown@ardveigh-housing.org.uk>
        (Google Transport Security);
        Tue, 08 Dec 2026 01:30:13 -0800 (PST)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
        d=ardveigh-housing.org.uk; s=google; t=1796722212; x=1797327012;
        h=to:subject:message-id:date:from:mime-version:from:to:cc:subject
         :date:message-id:reply-to;
        bh=DhEfT/pT7q+1DAmRd8BWvuMaupacT5znmPsXyU3GuY8=;
        b=8Ym44qzjUXVcehA6RxA2BBxgtQunGb5/D9afeMffnRGhi9WoiDLXSAxHJttRqi
	 FESV/gqCnHnJKIgHdpPQatcTorMzt2jlFHLTzYO8rG6qW/TJZsxtsaqtooEAaxnuBnTG8wBH
	 Cp8yKDrQbpzIFlB9V+BOGhXadUiSQ+mw/MnJtKj1eBSek3LXJKeQmTokQJCOIX0dw5SnDfnT
	 foAG1xumqDe6r3NTgAZy/Lf6no0L3w0vZyb7iM6O4e+/6t2a3au+K4Chpp3uLoH0ftyKUmM/
	 +fKeMMhc43+L7Lyk5MGN4oMuawDl6HfidO57J+x0tHJOp9VM6H7GJT+S7Kf92x7w==
X-Google-DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
        d=1e100.net; s=20230601; t=1796722212; x=1797327012;
        h=to:subject:message-id:date:from:mime-version:x-gm-message-state
         :from:to:cc:subject:date:message-id:reply-to;
        bh=DhEfT/pT7q+1DAmRd8BWvuMaupacT5znmPsXyU3GuY8=;
        b=UC8u8b3dPz9JBFKp40v2JnNc+c9vIA8kOwOtPx3CAyNwLs/9Dv5OGINepTqRSp
	 RiHhSl53zvcadpnoJYI1EOcuhro4/QCr1l4G3m7PMMS7krQ6/MpdgUw8LfQgRfCs0BDRksgO
	 rtogxyD0Pyq9+I/Tj8tob+Oy6+w1LRxFBAkoJmIvVVHgONtVLmEGWKNb47nTN0XqSYaLXCye
	 npKAlYyLy1nuWFPGgnFf9UIlSZvdOkUVzdLIpLzdo5Dyh6utLJ3uedOdLBcakGuoBQrpUkHG
	 nXHsqxdN9+NLvWTHbj7ui61+o6b8FbxSyZe6QobPhjfR9SS85vMQppEYNb0PLqkg==
X-Gm-Message-State: AOJu0YvIL3/4Z7KhhDnTBMw5ZVZSTdHe9VX2mM/Si+rVPcTbUxakJt6R
	gf8E3KHy8APbou
X-Google-Smtp-Source: AGHT+I0qC9lw/R0unG57EMt0UVYFswqrjVpFiXRFF+zL2upoJX1SZmB+jebvgu/DwiddewbD0KRTSb
X-Received: by 2002:a5d:5f4c:0:b0:42f:c19a:51e2 with SMTP id ffacd0b85a97d-4318b2c47d9mr1734021f8f.18.1796722212694;
        Tue, 08 Dec 2026 01:30:12 -0800 (PST)
MIME-Version: 1.0
From: Ardveigh People Team <people@ardveigh-housing.org.uk>
Date: Tue, 8 Dec 2026 09:30:12 +0000
Message-ID: <CAGRoPKSSWC5W9hKSAs2C7gOQcVB8pKabO08xt44iVlye3BSkp@mail.gmail.com>
Subject: ${SUBJECT}
To: Ruth Ashdown <r.ashdown@ardveigh-housing.org.uk>
Content-Type: multipart/alternative; boundary="000000000000c27d5b0618e4a913"`,
    gateway: {
      mxHop: "by mx.google.com with SMTPS id ffacd0b85a97d-4318a7e3b52sor1406221f8f",
      authservId: "mx.google.com",
      stamp: `ARC-Seal: i=1; a=rsa-sha256; t=1796722213; cv=none;
        d=google.com; s=arc-20240605;
        b=gXSLBUQ9rjKy5sS2Cm3p/LzMQlVvLop+BXPBq+EsFicAuT3/C5gc78BxaVXWBJ
	 bFAHxMaPLuRuznndQhEhP2fJ+8y+KhQ48bdTQUanK6fLTVnC31qsMPUHGF1AUBsSMnCuef3P
	 A6VqYVqFZF/8G261MZkxyMmEkrGIsllllCC/ubtxbE+LCf2zoGVua5BwaJ4BVy8OoFG9Mksh
	 rQagc+pBG4Ay+Gpq290krHxK/fAegBAda6JYPQYMiFIALZas/qxNBKXKNW5QPrAjVN33Wyxp
	 JS/7V/zoMTEJxhqTQ8chtRb1jUb6hIthmGHoRXtinlyfz5Jg2ubAHv9VGA21k+Kw==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=to:subject:message-id:date:from:mime-version:dkim-signature;
        bh=DhEfT/pT7q+1DAmRd8BWvuMaupacT5znmPsXyU3GuY8=;
        fh=oKnTTe3ZnN2ErwiSzHieAV8V3bFHUr83DAzLqNuMZRM=;
        b=WFRhupTTWRlghFtbnRfu7fJa/Eazn6Jp/nSYV23uhTIxrsdIr9douII+GGYomA
	 8UJtOrsauJSWdhpvjzuVAnsRLx6YtaM9QMcPH53cD1a6uX2SjghU+/KuwaBRG/MlVPV2o1Kc
	 zZq/2J9+3caX0wwPgQGwiInh2h8bEog5bQe42+cmlel/8C9UclVgBS6mAfX1sWkofNufEU5p
	 k5EPaUYH2unm6nx6f38W/qMO3Fo8SY5vZlmpLtBMAVvNgRIB93U5O3ubi2GkDh8ZB2yioTOY
	 MsDfyW7moWbJw5TLJkyD+GDzQq1gqrmXcHDFGen20lYL9jGB7Xa1m1INF67LYXlw==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@ardveigh-housing.org.uk header.s=google header.b=8Ym44qzj;
       spf=pass (google.com: domain of people@ardveigh-housing.org.uk designates 209.85.220.41 as permitted sender) smtp.mailfrom=people@ardveigh-housing.org.uk;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=ardveigh-housing.org.uk
Received-SPF: pass (google.com: domain of people@ardveigh-housing.org.uk designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@ardveigh-housing.org.uk header.s=google header.b=8Ym44qzj;
       spf=pass (google.com: domain of people@ardveigh-housing.org.uk designates 209.85.220.41 as permitted sender) smtp.mailfrom=people@ardveigh-housing.org.uk;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=ardveigh-housing.org.uk`,
    },
  },
  tools: {
    people: [
      { user: "r.ashdown", role: "Housing officer (reported the message)" },
      { user: "k.mcgarry", role: "Housing officer" },
      { user: "d.oyelaran", role: "Repairs coordinator" },
    ],
    urls: [
      {
        url: PORTAL_EC,
        redirects: [
          { url: PORTAL_EC, status: 302 },
          { url: PORTAL_EC_LOGIN, status: 200 },
        ],
        finalUrl: PORTAL_EC_LOGIN,
        finalTitle: "Sign in | Ardveigh People",
        httpRequests: [
          { method: "GET", url: PORTAL_EC, status: 302, note: "No session cookie; Location: /login?next=%2Fme%2Femergency-contacts" },
          { method: "GET", url: PORTAL_EC_LOGIN, status: 200, note: "text/html, 14 KB" },
          { method: "GET", url: "https://people.ardveigh-housing.org.uk/static/portal.css", status: 200, note: "text/css, 22 KB" },
        ],
        screenshotNote:
          "A green and white page headed 'Ardveigh People' with one button, 'Sign in with your Ardveigh account'. The page has no username or password box of its own. " +
          "Every request went to people.ardveigh-housing.org.uk.",
      },
      {
        url: PORTAL_HOME,
        redirects: [
          { url: PORTAL_HOME, status: 302 },
          { url: PORTAL_LOGIN, status: 200 },
        ],
        finalUrl: PORTAL_LOGIN,
        finalTitle: "Sign in | Ardveigh People",
        httpRequests: [
          { method: "GET", url: PORTAL_HOME, status: 302, note: "No session cookie; Location: /login?next=%2F" },
          { method: "GET", url: PORTAL_LOGIN, status: 200, note: "text/html, 14 KB" },
        ],
        screenshotNote: "The same 'Ardveigh People' page with the 'Sign in with your Ardveigh account' button.",
      },
      {
        url: STAFF_PRIVACY,
        finalUrl: STAFF_PRIVACY,
        finalTitle: "Staff privacy notice | Ardveigh Housing",
        httpRequests: [{ method: "GET", url: STAFF_PRIVACY, status: 200, note: "text/html, 41 KB" }],
        screenshotNote: "A page of the association's public website: the staff privacy notice, last reviewed April 2026, listing emergency contacts among the data the People Team holds. No form, no sign-in.",
      },
    ],
    domains: [
      {
        domain: "ardveigh-housing.org.uk",
        registered: "2009-06-17",
        registrar: "Tucows Domains Inc.",
        registrant: "Ardveigh Housing Association",
        nameServers: ["ns1.calderbank-dns.co.uk", "ns2.calderbank-dns.co.uk"],
        mx: ["1 smtp.google.com"],
        spf: "v=spf1 include:_spf.google.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@ardveigh-housing.org.uk",
        a: ["192.0.2.202"],
        asn: "AS64650 (Calderbank Cloud Ltd, GB)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Non-profit organisations", "Real estate"],
        firstSeen: "2009-07-02",
        dkim: [{ selector: "google", record: `v=DKIM1; k=rsa; p=${KEY}` }],
      },
      {
        domain: "people.ardveigh-housing.org.uk",
        a: ["192.0.2.201"],
        asn: "AS64650 (Calderbank Cloud Ltd, GB)",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Business"],
        firstSeen: "2021-03-08",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=people.ardveigh-housing.org.uk",
          san: ["people.ardveigh-housing.org.uk"],
          notBefore: "2026-11-20T06:12:41Z",
          notAfter: "2027-02-18T06:12:40Z",
        },
      },
      {
        domain: "_spf.google.com",
        spf: "v=spf1 ip4:74.125.0.0/16 ip4:192.178.47.0/24 ip4:192.179.92.0/22 ip4:209.85.128.0/17 ip6:2001:4860:4864::/56 ip6:2404:6800:4864::/56 ip6:2607:f8b0:4864::/56 ip6:2800:3f0:4864::/56 ip6:2a00:1450:4864::/56 ip6:2c0f:fb50:4864::/56 ~all",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Email service provider"],
      },
      {
        domain: "ardveigh.org.uk",
        registered: "2021-02-24",
        registrar: "Tucows Domains Inc.",
        registrant: "Ardveigh Housing Association",
        nameServers: ["ns1.calderbank-dns.co.uk", "ns2.calderbank-dns.co.uk"],
        a: ["192.0.2.203"],
        asn: "AS64650 (Calderbank Cloud Ltd, GB)",
        firstSeen: "2021-02-27", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Non-profit organisations", "Real estate"],
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=ardveigh.org.uk",
          san: ["ardveigh.org.uk", "www.ardveigh.org.uk"],
          notBefore: "2026-10-30T04:51:09Z",
          notAfter: "2027-01-28T04:51:08Z",
        },
      },
    ],
    ips: [
      {
        ip: "209.85.220.41",
        asn: "AS15169 (Google LLC, US)",
        country: "United States",
        rdns: "mail-sor-f41.google.com",
        category: "Email service (shared relay)", sharedDomains: 0, reputation: [{ engine: "Arclight" }, { engine: "Vigilo" }, { engine: "Northwatch" }, { engine: "Kestrel", note: "Shared outbound mail relay; spam reports about other senders on this address" }, { engine: "Bastion" }],
      },
    ],
    messageTrace: { recipients: 384, delivered: 384 },
    mailboxSearch: {
      tz: "GMT (UTC+0)",
      total: 384,
      rows: [
        { spot: "e1", time: "2026-12-08 09:30:13", recipient: "r.ashdown@ardveigh-housing.org.uk", sender: "people@ardveigh-housing.org.uk", subject: SUBJECT, status: "Delivered", messageId: "<CAGRoPKSSWC5W9hKSAs2C7gOQcVB8pKabO08xt44iVlye3BSkp@mail.gmail.com>" },
        { spot: "e2", time: "2026-12-08 09:30:14", recipient: "k.mcgarry@ardveigh-housing.org.uk", sender: "people@ardveigh-housing.org.uk", subject: SUBJECT, status: "Delivered", messageId: "<CAYcrCBPTZyS6Tzakyh9Glielwc28LMDOKUv8DrfHSP0RSmVAl@mail.gmail.com>" },
        { spot: "e3", time: "2026-12-08 09:30:16", recipient: "d.oyelaran@ardveigh-housing.org.uk", sender: "people@ardveigh-housing.org.uk", subject: SUBJECT, status: "Delivered", messageId: "<CA0eTeNhY5wCkARSnNenK68tv4Kg1cbm2ZQNfUfcXoRgcnh28I@mail.gmail.com>" },
        { spot: "e4", time: "2026-12-01 10:05:41", recipient: "r.ashdown@ardveigh-housing.org.uk", sender: "people@ardveigh-housing.org.uk", subject: "Annual emergency contact check: 7 to 11 December", status: "Delivered", messageId: "<CAP9xpeLvlcS4MjXg5m1Nx83LBWSZwxeBjyrbw6ZcjlWzh0EKB@mail.gmail.com>", open: "m1" },
        { spot: "e5", time: "2026-12-04 15:12:09", recipient: "r.ashdown@ardveigh-housing.org.uk", sender: "comms@ardveigh-housing.org.uk", subject: "Staff bulletin: winter repairs rota, emergency contact check, carol service", status: "Delivered", messageId: "<CAV1oHB9LgRGILBMOUwoTWpt1Dm6Jh3b2NWpc4zRx9swKaRlw7@mail.gmail.com>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Ardveigh People Team <people@ardveigh-housing.org.uk>",
          to: "All staff <all-staff@ardveigh-housing.org.uk>",
          date: "Tue, 1 Dec 2026 10:05:40 +0000",
          subject: "Annual emergency contact check: 7 to 11 December",
          rawHeaders: `Delivered-To: r.ashdown@ardveigh-housing.org.uk
Received: by 2002:a05:7300:5b14:b0:14c:2a1e:7d93 with SMTP id m20csp1102937dyb;
        Tue, 1 Dec 2026 02:05:41 -0800 (PST)
X-Received: by 2002:a05:6000:4d2:b0:42c:9f31:8e60 with SMTP id ffacd0b85a97d-4307e1b9a42mr1190483f8f.22.1796119541208;
        Tue, 01 Dec 2026 02:05:41 -0800 (PST)
Return-Path: <all-staff+bncBCP4WJ6TQYGBBM2H5XLQMGQEQ8RW2DY@ardveigh-housing.org.uk>
Received: from mail-sor-f69.google.com (mail-sor-f69.google.com. [209.85.220.69])
        by mx.google.com with SMTPS id ffacd0b85a97d-4307d5c8e01sor902114f8f.3.2026.12.01.02.05.40
        for <r.ashdown@ardveigh-housing.org.uk>
        (Google Transport Security);
        Tue, 01 Dec 2026 02:05:41 -0800 (PST)
Received-SPF: pass (google.com: domain of all-staff+bncBCP4WJ6TQYGBBM2H5XLQMGQEQ8RW2DY@ardveigh-housing.org.uk designates 209.85.220.69 as permitted sender) client-ip=209.85.220.69;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@ardveigh-housing.org.uk header.s=google header.b=yvXR8WC5;
       spf=pass (google.com: domain of all-staff+bncBCP4WJ6TQYGBBM2H5XLQMGQEQ8RW2DY@ardveigh-housing.org.uk designates 209.85.220.69 as permitted sender) smtp.mailfrom=all-staff+bncBCP4WJ6TQYGBBM2H5XLQMGQEQ8RW2DY@ardveigh-housing.org.uk;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=ardveigh-housing.org.uk
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
        d=ardveigh-housing.org.uk; s=google; t=1796119540; x=1796724340;
        h=to:subject:message-id:date:from:mime-version:from:to:cc:subject
         :date:message-id:reply-to;
        bh=WBTAvfM3EYxTxgqw7Mzl60CVTt6D/dLUIQ29kPXUcKg=;
        b=yvXR8WC5HKE+ztJ1ZYrOeEdP1N/XFhRnToYakJQ0pne2O5HZALETRZuFNkZ7cK
	 QKtrFnu8oDdvchHEbxOXTKOIaenaxsjF3biiljRTXysTbyoykmsUfpqRMKiB7rbdpwzW0g1/
	 vUALVgkbmEMFK+CJLb0nSEem3sSpeTyx2F293hWn+Xg7baI5FxsMLaOgzO4UGeiUCJ12E4Ng
	 EsqBjTCYoT0GfIT+uISqORQHs3bmauaTcqN30Qknn3cJAUXly+8d6Z/gHCjJVhOFNwRl9TPS
	 es77HiEEEu3tJxPE1SbzdLBvyuSK5UbFDxM7A8n8psfd5HdUueP5t/8iTb7SCLdw==
MIME-Version: 1.0
From: Ardveigh People Team <people@ardveigh-housing.org.uk>
Date: Tue, 1 Dec 2026 10:05:40 +0000
Message-ID: <CAP9xpeLvlcS4MjXg5m1Nx83LBWSZwxeBjyrbw6ZcjlWzh0EKB@mail.gmail.com>
Subject: Annual emergency contact check: 7 to 11 December
To: All staff <all-staff@ardveigh-housing.org.uk>
X-Original-Sender: people@ardveigh-housing.org.uk
X-Original-Authentication-Results: mx.google.com;
       dkim=pass header.i=@ardveigh-housing.org.uk header.s=google;
       spf=pass (google.com: domain of people@ardveigh-housing.org.uk designates 209.85.220.41 as permitted sender) smtp.mailfrom=people@ardveigh-housing.org.uk;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=ardveigh-housing.org.uk
Precedence: list
Mailing-list: list all-staff@ardveigh-housing.org.uk; contact all-staff+owners@ardveigh-housing.org.uk
List-ID: <all-staff.ardveigh-housing.org.uk>
X-Spam-Checked-In-Group: all-staff@ardveigh-housing.org.uk
X-Google-Group-Id: 771390482615
List-Post: <https://groups.google.com/a/ardveigh-housing.org.uk/group/all-staff/post>, <mailto:all-staff@ardveigh-housing.org.uk>
List-Help: <https://support.google.com/a/ardveigh-housing.org.uk/bin/topic.py?topic=25838>, <mailto:all-staff+help@ardveigh-housing.org.uk>
List-Archive: <https://groups.google.com/a/ardveigh-housing.org.uk/group/all-staff/>
List-Unsubscribe: <mailto:googlegroups-manage+771390482615+unsubscribe@googlegroups.com>,
 <https://groups.google.com/a/ardveigh-housing.org.uk/group/all-staff/subscribe>
Content-Type: multipart/alternative; boundary="000000000000f81a3c0618a07d52"`,
          body:
            "Dear colleagues,\n\nOnce a year we check that the emergency contacts we hold for every member of staff are up to date. This year the check runs from Monday 7 to Friday 11 December.\n\n" +
            "On Tuesday 8 December each of you will get a personal email from people@ardveigh-housing.org.uk with a link to your own record in the People portal (people.ardveigh-housing.org.uk). " +
            "Open it, check the names and phone numbers, and press Confirm by Friday 11 December. If we have no confirmation by then, we will ask line managers to remind their teams the following week.\n\n" +
            "You sign in to the portal with your usual Ardveigh account, the same as for email, and you make any changes to your contacts in the portal itself.\n\n" +
            "If you would rather not use the link, open the portal from the 'People' tile on the intranet.\n\n" +
            "Thank you,\nArdveigh People Team",
        },
      ],
    },
  },
};
