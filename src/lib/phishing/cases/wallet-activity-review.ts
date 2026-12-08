import type { PhishCase } from "../types";

const SIGNIN = "https://paylio-resolution.com/signin?case=PL-7741-2026&lang=en";
const CARD = "https://paylio-resolution.com/verify/card?case=PL-7741-2026";

export const case_: PhishCase = {
  id: "wallet-activity-review",
  title: "Wallet account notice",
  channel: "email",
  level: "intermediate",
  company: "rocketstack",
  brief:
    "t.chen (Finance) forwarded this message to soc@rocketstack.io at 08:31. RocketStack pays some contractors through a Paylio business wallet that t.chen manages. " +
    "Decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Paylio",
    fromAddress: "service@paylio-resolution.com",
    fromSpot: "s1",
    avatar: "paylio",
    to: "t.chen@rocketstack.io",
    date: "Tue 08/12/2026 08:14",
    dateSpot: "s3",
    subject: "Your Paylio account has been limited",
    subjectSpot: "s2",
    theme: { page: "#f5f7f6", card: "#ffffff", text: "#1a1a1a", muted: "#6b6b6b", link: "#05704F", font: "sans", width: 600, border: true },
    body: [
      { t: "brandmark", spot: "s4", brand: "paylio", size: 26 },
      { t: "h", inl: [{ t: "spot", spot: "s5", text: "We've limited what you can do with your account" }] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hello Customer," }] },
      { t: "p", inl: [
        "We noticed ", { t: "spot", spot: "s7", text: "a login from a new device in Lagos, Nigeria" },
        " and an attempted payment of ", { t: "spot", spot: "s15", text: "EUR 749.00" }, " from your wallet. For your protection, sending and withdrawing are paused.",
      ] },
      { t: "p", inl: [
        "To restore full access, ", { t: "spot", spot: "s8", text: "please confirm your identity and your payment card" },
        ". ", { t: "spot", spot: "s9", text: "If we don't hear from you within 72 hours", bold: true },
        ", ", { t: "spot", spot: "s10", text: "your account will remain permanently limited and the balance held for 180 days" }, ".",
      ] },
      { t: "button", spot: "s11", text: "Confirm my identity", href: SIGNIN, color: "#05704F", shape: "pill" },
      { t: "p", inl: [
        "Reference: ", { t: "spot", spot: "s12", text: "PL-7741-2026" }, ". You can also go to ",
        { t: "link", spot: "s13", text: "paylio.money/resolution", href: SIGNIN }, ".",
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
      { spot: "h1", header: "From", match: "service@paylio-resolution.com" },
      { spot: "h2", header: "Return-Path", match: "bounce.paylio-resolution.com" },
      { spot: "h3", header: "DKIM-Signature", match: "d=paylio-resolution.com" },
      { spot: "h4", header: "Received", match: "mta205.sendrift.net. [198.51.100.205]" },
    ],
    reportedBy: "t.chen@rocketstack.io, forwarded as an attachment to soc@rocketstack.io, Tue 08/12/2026 08:31",
    rawHeaders: `Delivered-To: t.chen@rocketstack.io
Received: by 2002:a05:7208:3c91:b0:9b:1f2a:7e44 with SMTP id k17csp1201377rbb;
        Mon, 7 Dec 2026 22:14:09 -0800 (PST)
X-Google-Smtp-Source: AGHT+IGx7kP2mQ9vR4tY1zW6nB3sL8eC0aD5uH2jK7oF4iT9xV1qMp3
X-Received: by 2002:a17:90b:4c47:b0:2ef:1d3a:8c21 with SMTP id np7-20020a17090b4c4700b002ef1d3a8c21mr40327712pjb.44.1796710449221;
        Mon, 07 Dec 2026 22:14:09 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796710449; cv=none;
        d=google.com; s=arc-20240605;
        b=Rk8mQ2vZ6rX1pL9wN3sY5cB0eH7uJ4gA2oD8iF1kR5tV3xM9zP6wQ0yS2bE4nC7h
         J1gL5aO9iK3fQ6vT0xN4zM8pR2wY7sB1dE5uH9cJ3gA7oK4iF0lQ6vT2xN8zM5pR
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=mime-version:message-id:date:subject:to:from:dkim-signature;
        bh=Hc4pX9mW2kQ7vL1zT6nR0sY3bE8uJ5gA2oD7iF4lK9t=;
        fh=Wz6bN1xLq4Pr8Kd3wM7sT0yH2cE9uA5gJ4oF1iV6lBp=;
        b=Lm5Qp0VzX3kR8tW2mY4sB7dE1uH6cJ9gA3oK5iF0lQ4vT7xN2zM8pR6wY1sB4dE9u
         Hc3Jg7Ao0Ki5Fl8Qv2Tx6Nz1Mp4Rw9Ys7Bd3Eu5Hc0Jg8Ao2Ki6Fl1Qv4Tx9Nz3Mp
Return-Path: <bounce-28817.pl@bounce.paylio-resolution.com>
Received: from mta205.sendrift.net (mta205.sendrift.net. [198.51.100.205])
        by mx.google.com with ESMTPS id 41be03b00d2f7-7f9a3c2d5e1si3118204a12.198.2026.12.07.22.14.08
        for <t.chen@rocketstack.io>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 07 Dec 2026 22:14:08 -0800 (PST)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=paylio-resolution.com;
        s=sr1; t=1796710447; h=from:to:subject:date:message-id:mime-version;
        bh=Hc4pX9mW2kQ7vL1zT6nR0sY3bE8uJ5gA2oD7iF4lK9t=;
        b=Zq2Lk7PaR0nX3tV6mW8yB1dE5uH4cJ9gA7oK2iF6lQ0vT3xN8zM5pR1wY7sB0dE4uHc
         9Jg3Ao6Ki1Fl4Qv8Tx2Nz7Mp0Rw5Ys3Bd9Eu1Hc6Jg4Ao8Ki2Fl7Qv0Tx5Nz9Mp3Rw
Received: by mta205.sendrift.net id 9Rk4Tx0002Lp for <t.chen@rocketstack.io>;
        Tue, 8 Dec 2026 06:14:07 +0000 (UTC)
From: Paylio <service@paylio-resolution.com>
To: t.chen@rocketstack.io
Subject: Your Paylio account has been limited
Date: Tue, 08 Dec 2026 06:14:07 +0000
Message-ID: <9Rk4Tx0002Lp.acct-review.c1e7@sendrift.net>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="=_sr_93d0a7c1b5"
Feedback-ID: acct-review:paylio-resolution:sendrift
X-Sendrift-Campaign: acct-review`,
  },
  tools: {
    urls: [
      {
        url: SIGNIN,
        finalUrl: SIGNIN,
        finalTitle: "Log in to your Paylio account",
        httpRequests: [
          { method: "GET", url: SIGNIN, status: 200, note: "text/html, 14.6 KB, Server: nginx" },
          { method: "GET", url: "https://paylio-resolution.com/static/pl-app.css", status: 200, note: "text/css, 8.8 KB" },
          { method: "GET", url: "https://paylio-resolution.com/static/pl-logo.svg", status: 200, note: "image/svg+xml, 2.1 KB" },
          { method: "POST", url: "https://paylio-resolution.com/api/session", status: 302, note: "Sandbox test values email=test@example.org, password=Test1234; Location: /verify/card?case=PL-7741-2026" },
          { method: "GET", url: CARD, status: 200, note: "text/html, 9.3 KB: fields cardholder, card number, expiry, CVV, date of birth" },
        ],
        formAction: "https://paylio-resolution.com/api/session",
        screenshotNote:
          "A white page with a green 'Paylio' wordmark and a green pill button 'Log in'. It asks for email and password, then on a second page for the full card number, expiry, CVV and date of birth. " +
          "No request goes to paylio.money.",
      },
      {
        url: "https://www.paylio.money/help",
        finalUrl: "https://www.paylio.money/help",
        finalTitle: "Paylio Help",
        httpRequests: [
          { method: "GET", url: "https://www.paylio.money/help", status: 200, note: "text/html, 52 KB; Strict-Transport-Security: max-age=31536000" },
          { method: "GET", url: "https://static.paylio.money/web/help.2d71aa.js", status: 200, note: "application/javascript, 96 KB" },
        ],
        screenshotNote: "Paylio Help on the green-and-white site layout: 'Payments', 'Account limits', 'Report a problem'. A banner reads 'We will never ask for your password by email'.",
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
        screenshotNote: "The Paylio Security Centre with an article 'Recognise messages that pretend to be from us' and a forward address for suspicious mail.",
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
        domain: "paylio-resolution.com",
        registered: "2026-12-06",
        registrar: "NameCheap, Inc.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["dns1.registrar-servers.com", "dns2.registrar-servers.com"],
        mx: ["10 mx.bounce.sendrift.net"],
        spf: "v=spf1 include:_spf.sendrift.net -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@paylio-resolution.com",
        dkim: [{ selector: "sr1", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu4Kp7Wm2Qx9Rz5Tv1Ny8Sb3Ec6Uh0Ja4Go7Ki2Fl9Qv5Tx1Nz8Mp3Rw6Ys0Bd4Eu7Hc2Jg5Ao9Ki1Fl6QIDAQAB" }],
        a: ["203.0.113.97"],
        asn: "AS64535 (Pentrel Cloud Ltd., GB)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious", note: "Newly registered; contains a payments brand name" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt R10",
          subject: "CN=paylio-resolution.com",
          san: ["paylio-resolution.com", "www.paylio-resolution.com"],
          notBefore: "2026-12-06T21:40:15Z",
          notAfter: "2027-03-06T21:40:14Z",
          ctFirstSeen: "2026-12-06",
        },
      },
      {
        domain: "bounce.paylio-resolution.com",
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
        registrant: "Sendrift Ltd. (SPF include for customer bounce domains)",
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
        domain: "paylio.money",
        registered: "2015-03-02",
        registrar: "MarkMonitor Inc.",
        registrant: "Paylio Payments Europe S.A.",
        nameServers: ["ns1.paylio.money", "ns2.paylio.money", "ns3.paylio.money"],
        mx: ["10 mx1.paylio.money", "20 mx2.paylio.money"],
        spf: "v=spf1 include:em.paylio.money -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@paylio.money",
        dkim: [{ selector: "pl2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt5Rm8Kq2Vx4Pz9Ow1Lu6Tc3Hd0Ye7Jb2Ni5Gk8Fm1Qx4Sv7Zr0Bt3Cd6Ew9Hf2Ig5Kj8Lm1No4Pq7QIDAQAB" }],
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
          notBefore: "2026-04-14",
          notAfter: "2027-04-13",
          ctFirstSeen: "2026-04-14",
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
          { engine: "Kestrel", verdict: "suspicious", note: "A record of paylio-resolution.com since 2026-12-06" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: {
      recipients: 6,
      delivered: 6,
      note: "Google Workspace search: the same subject reached 6 RocketStack addresses (finance@, billing@ and four people in Finance). FortiGate: no RocketStack device has resolved paylio-resolution.com.",
    },
  },
  skills: ["Combo-squat domains with a correct logo", "WHOIS and certificate age", "Authentication that passes for the wrong domain", "Account-limitation lures"],
};
