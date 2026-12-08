import type { PhishCase } from "../types";

const BTN = "https://links.corvana.io/ls/click?upn=u001.Qm9fc2VjX3Nlc3Npb25zX2RfczIwMjYxMjA4-2BcvN7kXq9TzR1mW4pLs0Hf6aYe3Uo8iJd5gVb2nKc7";
const HELP = "https://links.corvana.io/ls/click?upn=u001.SGVscF9uZXdfZGV2aWNlX2FydGljbGVfMzYwMDQx-2Fq8LzP3vT6xNa1cR9mWe0sYb4Ku7hJg2Do5iFl8nQ";
const PRIVACY = "https://www.corvana.io/legal/privacy";

export const case_: PhishCase = {
  id: "crm-new-sign-in",
  title: "CRM sign-in notice",
  channel: "email",
  level: "expert",
  company: "rocketstack",
  brief:
    "d.shapira (Product) forwarded a security email from Corvana, the CRM that the product and sales teams sign in to through Okta, and asks whether her account was taken over. " +
    "She is working from the Tel Aviv office today and received a replacement MacBook from IT on Monday. Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Corvana",
    fromAddress: "security@notify.corvana.io",
    fromSpot: "s1",
    to: "d.shapira@rocketstack.io",
    date: "Tue 08/12/2026 09:42",
    dateSpot: "s3",
    subject: "New sign-in to your Corvana account",
    subjectSpot: "s2",
    theme: { page: "#f4f3fb", card: "#ffffff", text: "#1f2937", muted: "#6b7280", link: "#4b3fd1", font: "sans", width: 600, headerBar: "#4b3fd1" },
    body: [
      { t: "logo", spot: "s4", brand: "Corvana", color: "#4b3fd1", sub: "CRM" },
      { t: "h", inl: [{ t: "spot", spot: "s5", text: "New sign-in to your account" }] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hi Dana," }] },
      { t: "p", inl: [
        "We noticed a new sign-in to your Corvana account ", { t: "b", text: "d.shapira@rocketstack.io" },
        " from a device we haven't seen before.",
      ] },
      { t: "table", rows: [
        [["Device"], [{ t: "spot", spot: "s7", text: "Chrome 131 on macOS" }]],
        [["Location"], [{ t: "spot", spot: "s8", text: "Tel Aviv, Israel (approximate)" }]],
        [["IP address"], [{ t: "spot", spot: "s9", text: "198.51.100.220" }]],
        [["Time"], [{ t: "spot", spot: "s10", text: "8 December 2026, 09:41 (GMT+2)" }]],
        [["Signed in with"], [{ t: "spot", spot: "s11", text: "Single sign-on (rocketstack.io)" }]],
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "If this was you, you don't need to do anything." }] },
      { t: "p", inl: [
        "If you don't recognise this activity, ",
        { t: "spot", spot: "s13", text: "secure your account now", bold: true },
        ": your administrator can end all sessions, and you can review every device that is signed in.",
      ] },
      { t: "button", spot: "s14", text: "Review account activity", href: BTN, color: "#4b3fd1", shape: "pill" },
      { t: "p", inl: ["Thanks,"] },
      { t: "p", inl: [{ t: "spot", spot: "s15", text: "The Corvana Security Team", bold: true }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Corvana will never ask for your password, MFA code or payment details by email." }] },
      { t: "small", inl: [
        "You're receiving this security notice because you have a Corvana account. Security notices can't be turned off. ",
        { t: "link", spot: "s17", text: "Why did I get this?", href: HELP },
        " | ",
        { t: "link", spot: "s18", text: "Privacy", href: PRIVACY },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "Corvana Ltd., 12 Quayside Row, Dublin 2, D02 X285, Ireland" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "DKIM-Signature", match: "d=corvana.io" },
      { spot: "h2", header: "From", match: "security@notify.corvana.io" },
      { spot: "h3", header: "Received", match: "mta-02.notify.corvana.io. [192.0.2.66]" },
      { spot: "h5", header: "Return-Path", match: "bounce+8f2c1a@notify.corvana.io" },
      { spot: "h4", header: "X-Corvana-Template", match: "security.new_device.v4" },
    ],
    reportedBy: "d.shapira@rocketstack.io, forwarded as an attachment to soc@rocketstack.io, Tue 08/12/2026 09:47",
    rawHeaders: `Delivered-To: d.shapira@rocketstack.io
Received: by 2002:a05:7208:3c91:b0:9b:1f2a:7e44 with SMTP id k17csp1184521rbb;
        Mon, 7 Dec 2026 23:42:12 -0800 (PST)
X-Google-Smtp-Source: AGHT+IFq3w9kVb0xR2mZ8nT4yLp7cJ1sD6eH5uQ0aWkB7rXo2sPm9
X-Received: by 2002:a17:90b:4c47:b0:2ef:1d3a:8c21 with SMTP id np7-20020a17090b4c4700b002ef1d3a8c21mr40218839pjb.31.1796715732118;
        Mon, 07 Dec 2026 23:42:12 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796715732; cv=none;
        d=google.com; s=arc-20240605;
        b=Jx2kQv7LmP0dR8sT3wYb5NcE1uHf9GaZ6oKi4XjV2nBq8rLs0MtD7yWe3pCh5Fg1Ua
         Rz6NkI9oQ2vS4xTb7LmW1dE5yHc8fJg0Pa3KsU6nVr2BtX9qMo4ZiDl7We1Ny5Gh8Fj
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=feedback-id:mime-version:message-id:date:subject:to:from
         :dkim-signature;
        bh=4kq2Lz8pW0vN6xT1rY3sB9mE5uH7cJ2gA0oK8iD4fQs=;
        fh=Vt3bM9xLq2Pz7Kd1wN5sR8yH0cE6uA4gJ2oT9iF3lBk=;
        b=Nq3Lp8VzX1kR6tW0mY2sB5dE9uH4cJ7gA1oK3iF8lQ2vT5xN0zM6pR4wY9sB2dE7u
         Hc1Jg5Ao8Ki3Fl6Qv0Tx4Nz9Mp2Rw7Ys5Bd1Eu3Hc8Jg6Ao0Ki4Fl9Qv2Tx7Nz1Mp
Return-Path: <bounce+8f2c1a@notify.corvana.io>
Received: from mta-02.notify.corvana.io (mta-02.notify.corvana.io. [192.0.2.66])
        by mx.google.com with ESMTPS id 41be03b00d2f7-7f8c2a1b4d9si2841736a12.212.2026.12.07.23.42.11
        for <d.shapira@rocketstack.io>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 07 Dec 2026 23:42:11 -0800 (PST)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=corvana.io; s=cv2026;
        t=1796715730; h=from:to:subject:date:message-id:mime-version:feedback-id;
        bh=4kq2Lz8pW0vN6xT1rY3sB9mE5uH7cJ2gA0oK8iD4fQs=;
        b=Hq7Lk2PaR5nX8tV1mW3yB6dE0uH9cJ4gA2oK7iF1lQ5vT8xN3zM0pR6wY2sB5dE9uHc
         4Jg8Ao1Ki6Fl9Qv3Tx7Nz2Mp5Rw0Ys8Bd4Eu6Hc1Jg9Ao3Ki7Fl2Qv5Tx0Nz4Mp8Rw
Received: from cv-notify-worker-7 (unknown [10.40.3.17])
        by mta-02.notify.corvana.io (Postfix) with ESMTP id 4dQ8vT2kq1z3wNm
        for <d.shapira@rocketstack.io>; Tue,  8 Dec 2026 07:42:10 +0000 (UTC)
From: Corvana <security@notify.corvana.io>
To: d.shapira@rocketstack.io
Subject: New sign-in to your Corvana account
Date: Tue, 08 Dec 2026 07:42:10 +0000
Message-ID: <0101019a3f7c2b1e-6d2f9a41-ec7b-4c1e-9b0f-3a1d8e2c7f55-000000@notify.corvana.io>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="--=_cv_9f81b2c4e7"
Feedback-ID: security-notice:corvana:cv
X-Corvana-Template: security.new_device.v4`,
  },
  tools: {
    urls: [
      {
        url: BTN,
        redirects: [
          { url: BTN, status: 302 },
          { url: "https://app.corvana.io/settings/security/sessions?utm_source=security_email&utm_medium=email", status: 302 },
          { url: "https://app.corvana.io/login?next=%2Fsettings%2Fsecurity%2Fsessions", status: 200 },
        ],
        finalUrl: "https://app.corvana.io/login?next=%2Fsettings%2Fsecurity%2Fsessions",
        finalTitle: "Sign in | Corvana",
        httpRequests: [
          { method: "GET", url: BTN, status: 302, note: "Location: https://app.corvana.io/settings/security/sessions?utm_source=security_email&utm_medium=email" },
          { method: "GET", url: "https://app.corvana.io/settings/security/sessions?utm_source=security_email&utm_medium=email", status: 302, note: "No session cookie; Location: /login?next=%2Fsettings%2Fsecurity%2Fsessions" },
          { method: "GET", url: "https://app.corvana.io/login?next=%2Fsettings%2Fsecurity%2Fsessions", status: 200, note: "text/html, 18 KB" },
          { method: "GET", url: "https://static.corvana.io/app/login.4f2a91.js", status: 200, note: "application/javascript, 212 KB" },
        ],
        formAction: "https://app.corvana.io/login/sso",
        screenshotNote:
          "Sign-in page on app.corvana.io with one email box and a 'Continue with SSO' button. No password box. All requests went to corvana.io hosts.",
      },
      {
        url: HELP,
        redirects: [
          { url: HELP, status: 302 },
          { url: "https://help.corvana.io/hc/en-us/articles/360041-new-device-sign-in-emails", status: 200 },
        ],
        finalUrl: "https://help.corvana.io/hc/en-us/articles/360041-new-device-sign-in-emails",
        finalTitle: "Why did I get a new sign-in email? | Corvana Help Center",
        httpRequests: [
          { method: "GET", url: HELP, status: 302, note: "Location on help.corvana.io" },
          { method: "GET", url: "https://help.corvana.io/hc/en-us/articles/360041-new-device-sign-in-emails", status: 200, note: "text/html, 41 KB" },
        ],
        screenshotNote: "Help article: Corvana emails every user when a browser it has not seen before signs in, including after a cookie clear or a new laptop.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy Notice | Corvana",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 55 KB" }],
        screenshotNote: "Corvana privacy notice on the main website.",
      },
    ],
    domains: [
      {
        domain: "corvana.io",
        registered: "2013-06-04",
        registrar: "MarkMonitor Inc.",
        registrant: "Corvana Ltd.",
        nameServers: ["ns-1187.awsdns-20.org", "ns-402.awsdns-50.com"],
        mx: ["1 aspmx.l.google.com", "5 alt1.aspmx.l.google.com"],
        spf: "v=spf1 include:_spf.google.com -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@corvana.io",
        dkim: [{ selector: "cv2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAs7Lk2PaR5nX8tV1mW3yB6dE0uH9cJ4gA2oK7iF1lQ5vT8xN3zM0pR6wY2sB5dE9uHc4Jg8Ao1Ki6Fl9Qv3Tx7Nz2Mp5Rw0QIDAQAB" }],
        a: ["192.0.2.72"],
        asn: "AS64541 (Corvana Ltd.)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business software", "CRM"],
        firstSeen: "2013-06-11",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.corvana.io, O=Corvana Ltd., L=Dublin, C=IE",
          san: ["*.corvana.io", "corvana.io"],
          notBefore: "2026-09-14",
          notAfter: "2027-09-13",
          ctFirstSeen: "2026-09-14",
        },
      },
      {
        domain: "notify.corvana.io",
        registered: "2013-06-04",
        registrar: "MarkMonitor Inc.",
        registrant: "Corvana Ltd.",
        mx: ["10 mta-01.notify.corvana.io", "10 mta-02.notify.corvana.io"],
        spf: "v=spf1 ip4:192.0.2.64/28 -all",
        a: ["192.0.2.66"],
        asn: "AS64541 (Corvana Ltd.)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business software", "Transactional email"],
      },
    ],
    ips: [
      {
        ip: "192.0.2.66",
        asn: "AS64541 (Corvana Ltd.)",
        country: "Ireland",
        rdns: "mta-02.notify.corvana.io",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "198.51.100.220",
        asn: "AS64545 (Ilan Fiber Networks Ltd.)",
        country: "Israel",
        rdns: "198-51-100-220.biz.ilanfiber.net.il",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Static business line, Tel Aviv" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: {
      recipients: 1,
      delivered: 1,
      note:
        "Only d.shapira received this message. FortiGate: 198.51.100.220 is the NAT address of the Tel Aviv office. " +
        "Okta System Log: d.shapira signed in to the Corvana SAML app at 07:41:03 UTC from 198.51.100.220, device macOS 15 / Chrome 131, Okta Verify push approved; " +
        "the same device registered with Okta on Monday 07/12 after the MacBook swap.",
    },
  },
  skills: ["Reading a genuine security notice", "Correlating an alert IP with company egress", "Vendor click-tracking links", "DKIM alignment with a subdomain sender"],
};
