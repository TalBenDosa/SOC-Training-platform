import type { PhishCase } from "../types";

const BTN = "https://paylio-alerts.com/account/review?ref=PL-7741-2026";
const SIGNIN = "https://paylio-alerts.com/signin?ref=PL-7741-2026&lang=en";
const POST = "https://brackwater-campsite.com/wp-content/uploads/2026/12/pl/next.php";
const CARD = "https://paylio-alerts.com/verify/card?ref=PL-7741-2026";

export const case_: PhishCase = {
  id: "wallet-activity-review",
  title: "Wallet account notice",
  channel: "email",
  level: "intermediate",
  org: { name: "Paekivi Studio", sector: "Architecture practice", country: "Estonia", size: "about 18 staff", mailPlatform: "Google Workspace", domain: "paekivi-studio.ee" },
  brief:
    "k.tamm (Office and Finance Manager) forwarded this message at 08:31 to soc@paekivi-studio.ee, the reporting address of the studio's managed SOC service. Paekivi Studio pays some freelance renderers through a Paylio business wallet that she manages. " +
    "Decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Paylio",
    fromAddress: "service@paylio-alerts.com",
    fromSpot: "s1",
    avatar: "paylio",
    to: "k.tamm@paekivi-studio.ee",
    date: "Tue 08/12/2026 08:14",
    dateSpot: "s3",
    subject: "Your Paylio account has been limited",
    subjectSpot: "s2",
    theme: { page: "#f5f7f6", card: "#ffffff", text: "#1a1a1a", muted: "#6b6b6b", link: "#05704F", font: "sans", width: 600, border: true },
    body: [
      { t: "brandmark", spot: "s4", brand: "paylio", size: 26 },
      { t: "h", inl: [{ t: "spot", spot: "s5", text: "We've limited what you can do with your account" }] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hello Paekivi Studio," }] },
      { t: "p", inl: [
        "We noticed ", { t: "spot", spot: "s7", text: "a login to your business wallet from a new device (Windows, Riga, Latvia)" },
        " and an attempted payout of ", { t: "spot", spot: "s15", text: "EUR 749.00" }, " to a recipient you haven't paid before. For your protection, sending and withdrawing are paused.",
      ] },
      { t: "p", inl: [
        "To restore full access, ", { t: "spot", spot: "s8", text: "please sign in and confirm your identity and the card linked to the wallet" },
        ". ", { t: "spot", spot: "s9", text: "If we don't hear from you within 72 hours", bold: true },
        ", ", { t: "spot", spot: "s10", text: "the payout will be released and the wallet will stay limited while we review it" }, ".",
      ] },
      { t: "button", spot: "s11", text: "Review activity", href: BTN, color: "#05704F", shape: "pill" },
      { t: "p", inl: [
        "Reference: ", { t: "spot", spot: "s12", text: "PL-7741-2026" }, ". ",
        { t: "spot", spot: "s13", text: "You can also see this alert in the Paylio app under Security." },
      ] },
      { t: "p", inl: ["Thanks,", " ", { t: "spot", spot: "s14", text: "Paylio Account Security" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s16", text: "Help", href: "https://www.paylio.money/help" },
        { spot: "s17", text: "Security Centre", href: "https://www.paylio.money/security" },
        { spot: "s18", text: "Privacy", href: "https://www.paylio.money/legal/privacy" },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "Paylio will never ask you for your password or full card number by email." }] },
      { t: "small", inl: [{ t: "spot", spot: "s20", text: "Paylio Payments Europe S.A., 7 rue Lumen, L-1350 Luxembourg." }] },
    ],
    headerSpots: [
      { spot: "h5", header: "Authentication-Results", match: "mx.google.com" },
      { spot: "h1", header: "From", match: "service@paylio-alerts.com" },
      { spot: "h2", header: "Return-Path", match: "bounce.paylio-alerts.com" },
      { spot: "h3", header: "DKIM-Signature", match: "d=paylio-alerts.com" },
      { spot: "h4", header: "Received", match: "mta205.sendrift.net. [198.51.100.205]" },
    ],
    reportedBy: "k.tamm@paekivi-studio.ee, forwarded as an attachment to soc@paekivi-studio.ee, Tue 08/12/2026 08:31",
    rawHeaders: `Delivered-To: k.tamm@paekivi-studio.ee
Received: by 2002:a05:7208:3c91:b0:9b:1f2a:7e44 with SMTP id k17csp1201377rbb;
        Mon, 7 Dec 2026 22:14:09 -0800 (PST)
X-Google-Smtp-Source: AGHT+IGx7kP2mQ9vR4tY1zW6nB3sL8eC0aD5uH2jK7oF4iT9xV1qMp3
X-Received: by 2002:a17:90b:4c47:b0:2ef:1d3a:8c21 with SMTP id np7-20020a17090b4c4700b002ef1d3a8c21mr40327712pjb.44.1796710449221;
        Mon, 07 Dec 2026 22:14:09 -0800 (PST)
Return-Path: <bounce-28817.pl@bounce.paylio-alerts.com>
Received: from mta205.sendrift.net (mta205.sendrift.net. [198.51.100.205])
        by mx.google.com with ESMTPS id 41be03b00d2f7-7f9a3c2d5e1si3118204a12.198.2026.12.07.22.14.08
        for <k.tamm@paekivi-studio.ee>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 07 Dec 2026 22:14:08 -0800 (PST)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=paylio-alerts.com;
        s=sr1; t=1796710447; h=from:to:subject:date:message-id:mime-version;
        bh=Bf8W8dvYT7yha+oTVfZs4lUXPZ5bUT3/R3MaWWnMIEc=;
        b=sf+sxfG60a0w9c3bP+f4XHthZeuWM7NdATxE0FgFmo2WAzMx8LBN0Jn3QFVU
	 pn9RVqouITcK98jaWB6xG5LaCSkQkb+eWiBBb56J4dyBTEqLgXr7cg5cOk9pixSsSA8sARoI
	 HLrWfxCopObQoI65SDryrKJFRvEtzOgvjKgZbAfD6VjO646n27sertyv1xbpTyYFY+Ax3Y+a
	 42vhyyDXwRwnJTiEaAooso7bOxt+dyD7ROsr4/H+gRr6rf1ZJVVssRXlUEdtuaRKFj8JWZsU
	 zqsgOVvLwKTL+T7eV44byV2YOiOrhHqjDIu7ac1RLuF9U6LQErwZDpFucMOIRWf1cQ==
Received: by mta205.sendrift.net id 9Rk4Tx0002Lp for <k.tamm@paekivi-studio.ee>;
        Tue, 8 Dec 2026 06:14:07 +0000 (UTC)
From: Paylio <service@paylio-alerts.com>
To: k.tamm@paekivi-studio.ee
Subject: Your Paylio account has been limited
Date: Tue, 08 Dec 2026 06:14:07 +0000
Message-ID: <9Rk4Tx0002Lp.acct-review.c1e7@sendrift.net>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="=_sr_93d0a7c1b5"
Feedback-ID: acct-review:paylio-alerts:sendrift
X-Sendrift-Campaign: acct-review`,
    gateway: {
      mxHop: "by mx.google.com with ESMTPS id 41be03b00d2f7",
      authservId: "mx.google.com",
      stamp: `ARC-Seal: i=1; a=rsa-sha256; t=1796710449; cv=none;
        d=google.com; s=arc-20240605;
        b=6SZ9v/PaUV2wN3y2NvG3UINthGCIKmpTU1pFSCQRB2uwxdvPysEny47IUIaF
	 okNwjsHajfZ6kvhzD12pxm+87xwG1/zDzZ5eWghLotGiDX0iA+qzWXOYf6EIaJOpq1nZOac2
	 3yQtj1Cw8XENBWnvcEfgaIlVr2Q1MUhVuPxVMqt7dt8o0mdI2ch9geZjxzIg4GYRUF8H0PUG
	 adMuDTC1/zjuGwB0YySm6FnYmBqQLy3yaISog2Jf/faG7jMsC0bsgO5QppScyHRwdyoylhiv
	 ixrkPzn1Bn6omoVgVYmSJbpy0Yffn+ei9Qs0D+KElAVnBAaWG6IjcKO7J7dSa/6+sg==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=mime-version:message-id:date:subject:to:from:dkim-signature;
        bh=Bf8W8dvYT7yha+oTVfZs4lUXPZ5bUT3/R3MaWWnMIEc=;
        fh=k7ngmRiD33ytAteE/JzGINkrw5Vr4mnqkRB5x8pFtsc=;
        b=qu0Ynue/WObm3tev7u2zOi0BJQdAjCLqehssMqX5R+sfQSHx0ZG22+6I0B18
	 EgrNlo0TrbnFROShb74iIdvdpmVAQxaan8l60MSON0vNF6lokJMEa9VlgDCjuTXnmjwqk1dj
	 BdO6khuplW9fpokRQVZmX2vNpq4qdiZoYk11ACTtS13imoFMKrqHtWhCskyfPTqKVKkkxMob
	 2h3mQCF48Di0fYFo4CtyewqCnZpTvIrOKaivN4DXIRR6CDGf/uGMpdJdzeV+5ivX+qFIQ/dN
	 7EdDRK01JB3sPhoRWxxqh+oe0sJSGWwYiFe44hoEUigLJtKKJhdcG0+xOy28zYOawA==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@paylio-alerts.com header.s=sr1 header.b=sf+sxfG6;
       spf=pass (google.com: domain of bounce-28817.pl@bounce.paylio-alerts.com designates 198.51.100.205 as permitted sender) smtp.mailfrom=bounce-28817.pl@bounce.paylio-alerts.com;
       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=paylio-alerts.com
Received-SPF: pass (google.com: domain of bounce-28817.pl@bounce.paylio-alerts.com designates 198.51.100.205 as permitted sender) client-ip=198.51.100.205;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@paylio-alerts.com header.s=sr1 header.b=sf+sxfG6;
       spf=pass (google.com: domain of bounce-28817.pl@bounce.paylio-alerts.com designates 198.51.100.205 as permitted sender) smtp.mailfrom=bounce-28817.pl@bounce.paylio-alerts.com;
       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=paylio-alerts.com`,
    },
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "k.tamm", role: "Office and finance manager, manages the Paylio business wallet (forwarded the message)" },
    ],
    urls: [
      {
        url: BTN,
        redirects: [
          { url: BTN, status: 302 },
          { url: SIGNIN, status: 200 },
        ],
        finalUrl: SIGNIN,
        finalTitle: "Log in to your Paylio account",
        httpRequests: [
          { method: "GET", url: BTN, status: 302, note: "Location: /signin?ref=PL-7741-2026&lang=en; Server: nginx" },
          { method: "GET", url: SIGNIN, status: 200, note: "text/html, 14.6 KB, Server: nginx" },
          { method: "GET", url: "https://paylio-alerts.com/static/pl-app.css", status: 200, note: "text/css, 8.8 KB" },
          { method: "GET", url: "https://paylio-alerts.com/static/pl-logo.svg", status: 200, note: "image/svg+xml, 2.1 KB" },
          { method: "POST", url: POST, status: 302, note: "Sandbox test values email=test@example.org, password=Test1234; Location: https://paylio-alerts.com/verify/card?ref=PL-7741-2026" },
          { method: "GET", url: CARD, status: 200, note: "text/html, 9.3 KB: fields cardholder, card number, expiry, CVV, date of birth" },
          { method: "POST", url: POST, status: 302, note: "Sandbox test card values; Location: https://www.paylio.money/" },
        ],
        formAction: POST,
        screenshotNote:
          "A white page with a green 'Paylio' wordmark and a green pill button 'Log in'. It asks for email and password, then on a second page for the full card number, expiry, CVV and date of birth, then loads www.paylio.money.",
      },
      {
        url: "https://www.paylio.money/help",
        finalUrl: "https://www.paylio.money/help",
        finalTitle: "Paylio Help",
        httpRequests: [
          { method: "GET", url: "https://www.paylio.money/help", status: 200, note: "text/html, 52 KB; Strict-Transport-Security: max-age=31536000" },
          { method: "GET", url: "https://static.paylio.money/web/help.2d71aa.js", status: 200, note: "application/javascript, 96 KB" },
        ],
        screenshotNote: "Paylio Help on the green-and-white site layout: 'Payments', 'Account limits', 'Report a problem'. A banner reads 'Got a message about your account? Open the Paylio app or type paylio.money yourself and look under Activity.'",
      },
      {
        url: "https://www.paylio.money/security",
        redirects: [
          { url: "https://www.paylio.money/security", status: 301 },
          { url: "https://www.paylio.money/security-centre", status: 200 },
        ],
        finalUrl: "https://www.paylio.money/security-centre",
        finalTitle: "Security Centre | Paylio",
        httpRequests: [
          { method: "GET", url: "https://www.paylio.money/security", status: 301, note: "Location: https://www.paylio.money/security-centre" },
          { method: "GET", url: "https://www.paylio.money/security-centre", status: 200, note: "text/html, 46 KB" },
        ],
        screenshotNote: "The Paylio Security Centre with an article 'Recognise messages that pretend to be from us' and a forward address for mail customers want checked.",
      },
      {
        url: "https://www.paylio.money/legal/privacy",
        finalUrl: "https://www.paylio.money/legal/privacy",
        finalTitle: "Privacy Statement | Paylio",
        httpRequests: [
          { method: "GET", url: "https://www.paylio.money/legal/privacy", status: 200, note: "text/html, 104 KB" },
        ],
        screenshotNote: "The Paylio Payments Europe S.A. privacy statement, Luxembourg address in the header. No form.",
      },
    ],
    domains: [
      {
        domain: "paylio-alerts.com",
        registered: "2026-12-05",
        registrar: "NameCheap, Inc.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["dns1.registrar-servers.com", "dns2.registrar-servers.com"],
        mx: ["10 mx.bounce.sendrift.net"],
        spf: "v=spf1 include:_spf.sendrift.net -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@paylio-alerts.com",
        dkim: [{ selector: "sr1", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkdGkXjbEk51nHFm1Iy5y4rY1Im/d7PPM4sWbiv45k0WPtukhFEF0Umbr1Km0tu0svmMHWGzel95bv67fuNA8WJBcsIiL5F34LV5K2Hpr78WalaQ6bbVtnlxmOHVuLjl+F6sGN3Yl1AmWo0Nev7HB71LZisaKgpqRRbPYdZcjjGrocUT1odiuuiCJXnBaiPMJePDDJGohrJG1Wkf3zXWlEwD+avyPDXLFmtrfefqQ7pGSzhuIrQEGoGKQmPnQUjDy/esSUhzgJoAXmlBrhdumJxaCGVwUhcErWLwraOIRr+GerV2N5spYUMc+Y67IHwNLronPgNgRRgaX3TYdVxv6fQIDAQAB" }],
        a: ["203.0.113.97"],
        asn: "AS64535 (Pentrel Cloud Ltd., GB)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Uncategorized"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=paylio-alerts.com",
          san: ["paylio-alerts.com", "www.paylio-alerts.com"],
          notBefore: "2026-12-05T19:12:07Z",
          notAfter: "2027-03-05T19:12:06Z",
          ctFirstSeen: "2026-12-05",
        },
      },
      {
        domain: "bounce.paylio-alerts.com",
        mx: ["10 mx.bounce.sendrift.net"],
        spf: "v=spf1 include:_spf.sendrift.net -all",
        asn: "AS64600 (Sendrift Ltd., IE)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Email service provider bounce domain"],
      },
      {
        domain: "_spf.sendrift.net",
        spf: "v=spf1 ip4:198.51.100.200/29 -all",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Email service provider"],
      },
      {
        domain: "brackwater-campsite.com",
        registered: "2014-04-22",
        registrar: "Tucows Domains Inc.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.tarnwick-dns.net", "ns2.tarnwick-dns.net"],
        mx: ["10 mail.brackwater-campsite.com"],
        spf: "v=spf1 a mx -all",
        a: ["203.0.113.176"],
        asn: "AS64656 (Tarnwick Hosting Ltd., GB)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "suspicious" },
        ],
        categories: ["Travel", "Camping and caravan sites"],
        firstSeen: "2014-05-03",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=brackwater-campsite.com",
          san: ["brackwater-campsite.com", "www.brackwater-campsite.com"],
          notBefore: "2026-10-30T04:11:52Z",
          notAfter: "2027-01-28T04:11:51Z",
          ctFirstSeen: "2026-10-30",
        },
      },
      {
        domain: "paylio.money",
        registered: "2015-03-02",
        registrar: "MarkMonitor Inc.",
        registrant: "Paylio Payments Europe S.A.",
        nameServers: ["ns1.paylio.money", "ns2.paylio.money", "ns3.paylio.money"],
        mx: ["10 mx1.paylio.money", "20 mx2.paylio.money"],
        spf: "v=spf1 include:em.paylio.money -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@paylio.money",
        dkim: [{ selector: "pl2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0nGrS5IA/BHyHDQLMjVrVlm2DhS7a3XVgelawqKO0qUYSIBmzAZAfqpI03fJxiSMDf3QliC3HSWtj57J/LKfQus1jkJdog0fMQkHsLKrP3dkb8vBvOAx/y+EQq3KGWTjMmHKDlkAQGHVlYoMB5e+DQ8UIAKprSzBjCjEnaOLQZEtkH9vx0qT9nNGYSaiJOoiqsbeISNtd6QwXP64GPLp5Q3aSiC8IeecSt6/Gq5KEVfPKNVN12Buu9MyPOF/MI2ILMbqXKkN8YdGPafMb6uOwbg2KDf+RftF9kHHaT2tTHzFwowCrccGQ+70GcHxDtsRNAWJYOU7HO9Oo3MReTNwrQIDAQAB" }],
        a: ["192.0.2.130"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Online payments"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.paylio.money, O=Paylio Payments Europe S.A., C=LU",
          san: ["*.paylio.money", "paylio.money"],
          notBefore: "2026-11-03",
          notAfter: "2027-05-21",
          ctFirstSeen: "2026-11-03",
        },
      },
      {
        domain: "www.paylio.money",
        nameServers: ["ns1.paylio.money", "ns2.paylio.money", "ns3.paylio.money"],
        a: ["192.0.2.130"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Online payments"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.paylio.money, O=Paylio Payments Europe S.A., C=LU",
          san: ["*.paylio.money", "paylio.money"],
          notBefore: "2026-11-03",
          notAfter: "2027-05-21",
          ctFirstSeen: "2026-11-03",
        },
      },
    ],
    ips: [
      {
        ip: "198.51.100.205",
        asn: "AS64600 (Sendrift Ltd.)",
        country: "Ireland",
        rdns: "mta205.sendrift.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean", note: "Shared sending pool of an email service provider" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.97",
        asn: "AS64535 (Pentrel Cloud Ltd.)",
        country: "United Kingdom",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated", note: "A record of paylio-alerts.com since 2026-12-05" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.176",
        asn: "AS64656 (Tarnwick Hosting Ltd.)",
        country: "United Kingdom",
        rdns: "shared14.tarnwick-dns.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean", note: "Shared web hosting, 212 domains on this address" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: { recipients: 3, delivered: 3 },
    mailboxSearch: {
      tz: "EET (UTC+2)",
      rows: [
        { spot: "e1", time: "2026-12-08 08:14:08", recipient: "k.tamm@paekivi-studio.ee", sender: "service@paylio-alerts.com", subject: "Your Paylio account has been limited", status: "Delivered (Inbox); forwarded to soc@ 08:31", messageId: "<9Rk4Tx0002Lp.acct-review.c1e7@sendrift.net>" },
        { spot: "e2", time: "2026-12-08 08:14:09", recipient: "info@paekivi-studio.ee", sender: "service@paylio-alerts.com", subject: "Your Paylio account has been limited", status: "Delivered (Inbox)", messageId: "<9Rk4Tx0002Lq.acct-review.c1e7@sendrift.net>" },
        { spot: "e3", time: "2026-12-08 08:14:11", recipient: "arved@paekivi-studio.ee", sender: "service@paylio-alerts.com", subject: "Your Paylio account has been limited", status: "Spam", messageId: "<9Rk4Tx0002Lr.acct-review.c1e7@sendrift.net>" },
        { spot: "e4", time: "2026-11-30 10:02:51", recipient: "k.tamm@paekivi-studio.ee", sender: "service@paylio.money", subject: "Your monthly business wallet statement", status: "Delivered (Inbox)", messageId: "<4dH6Qc2tPmz4nVb@mta-22.em.paylio.money>" },
      ],
    },
    businessRecords: [
      {
        spot: "e5",
        system: "Finance register (Paekivi Studio, payment providers)",
        title: "Paylio Business wallet",
        fields: [
          { k: "Account", v: "Paylio Business, Paekivi Studio OU" },
          { k: "Account owner", v: "k.tamm@paekivi-studio.ee" },
          { k: "Opened", v: "2023-03-14" },
          { k: "Used for", v: "Payouts to freelance renderers (EUR)" },
          { k: "Last payout", v: "2026-12-04, EUR 1,200.00" },
        ],
      },
    ],
  },
};
