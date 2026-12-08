import type { PhishCase } from "../types";

const ENV = "https://app.inkpath.net/sign/e/7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3?t=eyJyIjoiby5rYXR6IiwiZSI6IjdmM2M5YTJlIn0.Xk2vQp9mR4tL";
const VERIFY = "https://app.inkpath.net/sign/e/7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3/access";
const HELP = "https://help.inkpath.net/signing/access-codes";
const PRIVACY = "https://www.inkpath.net/legal/privacy";
const REPORT = "https://www.inkpath.net/report?env=7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3";

export const case_: PhishCase = {
  id: "contract-signature-request",
  title: "Document signing request",
  channel: "email",
  level: "expert",
  company: "rocketstack",
  brief:
    "o.katz (Legal Counsel) used the Report button in the mail client at 10:24 on a request to sign a contract. She says she did not expect a document from Inkpath this morning, " +
    "and the page asks for an access code she does not have in writing. Work the report: decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Talverra Procurement via Inkpath",
    fromAddress: "sign@inkpath.net",
    fromSpot: "s1",
    replyTo: "procurement@talverra.eu",
    replyToSpot: "s2",
    avatar: "inkpath",
    to: "o.katz@rocketstack.io",
    date: "Tue 08/12/2026 10:15",
    dateSpot: "s3",
    subject: "Talverra Logistics sent you a document to review and sign: MSA renewal 2027",
    subjectSpot: "s4",
    theme: { page: "#f6f4f5", card: "#ffffff", text: "#1f2937", muted: "#6b7280", link: "#BE185D", font: "sans", width: 600, border: true, headerBar: "#BE185D" },
    body: [
      { t: "brandmark", spot: "s5", brand: "inkpath", size: 22 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Talverra Logistics sent you a document to review and sign." }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hello Orly Katz," }] },
      { t: "p", inl: [
        "Please review and sign ", { t: "b", text: "Talverra_RocketStack_MSA_Renewal_2027.pdf" }, " (4 pages). ",
        { t: "spot", spot: "s8", text: "The sender protected this envelope with an access code. They will give it to you separately." },
      ] },
      { t: "button", spot: "s9", text: "Review document", href: ENV, color: "#BE185D", shape: "rect" },
      { t: "p", inl: [
        "Message from the sender: ",
        { t: "spot", spot: "s10", text: "\"Dear Orly, as agreed, here is the renewal for 2027. The code follows by phone. Kind regards, Talverra Procurement\"" },
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "This envelope expires on 11 December 2026." }] },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "Envelope ID: 7F3C9A2E-41D8-4B6E-9C0A-2E5D81B4F7A3" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s13", text: "Do not share this email. It contains a secure link to Inkpath; anyone with the link and the access code could sign for you." }] },
      { t: "footerlinks", links: [
        { spot: "s14", text: "About access codes", href: HELP },
        { spot: "s15", text: "Privacy", href: PRIVACY },
        { spot: "s16", text: "Report this email", href: REPORT },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "Inkpath Systems Ltd., 9 Harbour Lane, Cork T12 X7K2, Ireland" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "DKIM-Signature", match: "d=inkpath.net" },
      { spot: "h2", header: "Reply-To", match: "procurement@talverra.eu" },
      { spot: "h3", header: "Received", match: "mta-03.mail.inkpath.net. [198.51.100.179]" },
      { spot: "h4", header: "Return-Path", match: "bounce-7f3c9a2e@mail.inkpath.net" },
      { spot: "h5", header: "X-Inkpath-Envelope", match: "7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3" },
    ],
    reportedBy: "o.katz@rocketstack.io via the Report button in the mail client, Tue 08/12/2026 10:24",
    rawHeaders: `Delivered-To: o.katz@rocketstack.io
Received: by 2002:a05:7208:3c91:b0:9b:1f2a:7e44 with SMTP id k17csp1201934rbb;
        Tue, 8 Dec 2026 00:15:31 -0800 (PST)
X-Google-Smtp-Source: AGHT+IGr7kPq2Xv9Lm4Tz0Nw8Sd3Hf6Ya1Ue5Jc2Bo7Ri4Kq9Wn0Mx3
X-Received: by 2002:a17:90b:4c47:b0:2ef:1d3a:8c21 with SMTP id np7-20020a17090b4c4700b002ef1d3a8c21mr40377214pjb.47.1796717731412;
        Tue, 08 Dec 2026 00:15:31 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796717731; cv=none;
        d=google.com; s=arc-20240605;
        b=Lw4mQx8KpT1dR7sV3yZb6NcF0uHg9JaY5oLj2XkW8nBr1qMs7PtD4yVe0pCi6Fh3Ub
         Ry5NlJ8oR1vT3xUb6KmW9dF4yHd7fKg2Pb0LsV5nWr8BuX1qNo3ZjEl6Wf9Ny2Gi4Fk
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=reply-to:mime-version:message-id:date:subject:to:from
         :dkim-signature;
        bh=9Tq4Lk7pV2mN0xW5rY8sC1dF3uJ6cH2gB9oL4iE7fRt=;
        fh=Wu5cN0yMr3Qa8Le2xO6tS9zI1dF7vB5hK3pU0jG4mCl=;
        b=Pr5Mq0WaY3lS8uX2nZ4tC7eF1vJ6dK9hB3pL5jG0mR4wU7yO2aN8qS6xZ1tC4eF9v
         Id3Kh7Bp0Lj5Gm8Rw2Uy6Oa1Nq4Sx9Zt7Ce3Fv5Id0Kh8Bp2Lj6Gm1Rw4Uy9Oa3Nq
Return-Path: <bounce-7f3c9a2e@mail.inkpath.net>
Received: from mta-03.mail.inkpath.net (mta-03.mail.inkpath.net. [198.51.100.179])
        by mx.google.com with ESMTPS id 41be03b00d2f7-7f9e4b1c3a8si3302917a12.144.2026.12.08.00.15.31
        for <o.katz@rocketstack.io>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Tue, 08 Dec 2026 00:15:31 -0800 (PST)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=inkpath.net; s=ip2026;
        t=1796717730; h=from:reply-to:to:subject:date:message-id:mime-version;
        bh=9Tq4Lk7pV2mN0xW5rY8sC1dF3uJ6cH2gB9oL4iE7fRt=;
        b=Kv8Mp3QbS6oY1uW4nA7tD0eG2vK5cJ9hC1pM6jH3mS8xV0zP4aO7rT2wZ5uD8eG1vJd
         6Lh0Cq3Mk8Hn1Sx4Vz7Pb2Or5Tw0Ya9Df3Gu6Je1Lh4Cq8Mk2Hn7Sx0Vz5Pb9Or3Tw
Received: from sign-mailer-12 (unknown [10.48.6.12])
        by mta-03.mail.inkpath.net (Postfix) with ESMTP id 4dR9Lm7Kq2z8vTx
        for <o.katz@rocketstack.io>; Tue,  8 Dec 2026 08:15:30 +0000 (UTC)
From: Talverra Procurement via Inkpath <sign@inkpath.net>
Reply-To: Talverra Procurement <procurement@talverra.eu>
To: Orly Katz <o.katz@rocketstack.io>
Subject: Talverra Logistics sent you a document to review and sign: MSA renewal 2027
Date: Tue, 08 Dec 2026 08:15:30 +0000
Message-ID: <4dR9Lm7Kq2z8vTx@mta-03.mail.inkpath.net>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="ip_alt_5c2e81d09b"
X-Inkpath-Envelope: 7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3
X-Inkpath-Template: envelope.sign_request.v7`,
  },
  tools: {
    urls: [
      {
        url: ENV,
        redirects: [
          { url: ENV, status: 302 },
          { url: VERIFY, status: 200 },
        ],
        finalUrl: VERIFY,
        finalTitle: "Enter access code | Inkpath",
        httpRequests: [
          { method: "GET", url: ENV, status: 302, note: "Token accepted for envelope 7f3c9a2e; Location: /sign/e/7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3/access" },
          { method: "GET", url: VERIFY, status: 200, note: "text/html, 22 KB; Strict-Transport-Security: max-age=63072000" },
          { method: "GET", url: "https://static.inkpath.net/sign/app.91c4e2.js", status: 200, note: "application/javascript, 244 KB" },
        ],
        formAction: "https://app.inkpath.net/sign/e/7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3/access",
        screenshotNote:
          "An Inkpath page with the magenta header: 'Talverra Logistics protected this document with an access code', one box for a 6-character code and a 'Continue' button. " +
          "No password or email box. The document is not shown before the code is entered. All requests went to inkpath.net hosts.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Access codes on envelopes | Inkpath Help",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 37 KB" }],
        screenshotNote:
          "Help article: a sender can protect an envelope with an access code; Inkpath never sends the code, the sender gives it to the signer by phone or another channel. Signers never need an Inkpath password to sign.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy Notice | Inkpath",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 61 KB" }],
        screenshotNote: "The Inkpath privacy notice, Inkpath Systems Ltd., Cork. No form.",
      },
      {
        url: REPORT,
        finalUrl: REPORT,
        finalTitle: "Report an envelope | Inkpath",
        httpRequests: [{ method: "GET", url: REPORT, status: 200, note: "text/html, 14 KB" }],
        screenshotNote: "A form to report an envelope to Inkpath's trust team, with the envelope ID already filled in and a reason list. It asks for nothing else.",
      },
    ],
    domains: [
      {
        domain: "inkpath.net",
        registered: "2010-08-17",
        registrar: "MarkMonitor Inc.",
        registrant: "Inkpath Systems Ltd.",
        nameServers: ["ns-611.awsdns-12.net", "ns-1302.awsdns-34.org"],
        mx: ["10 inbound.inkpath.net"],
        spf: "v=spf1 include:mail.inkpath.net -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@inkpath.net",
        dkim: [{ selector: "ip2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt4Kv8Mp3QbS6oY1uW4nA7tD0eG2vK5cJ9hC1pM6jH3mS8xV0zP4aO7rT2wZ5uD8eG1vJd6Lh0Cq3Mk8Hn1Sx4QIDAQAB" }],
        a: ["198.51.100.184"],
        asn: "AS64634 (Inkpath Systems Ltd., IE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business software", "Electronic signature"],
        firstSeen: "2010-09-02",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.inkpath.net, O=Inkpath Systems Ltd., L=Cork, C=IE",
          san: ["*.inkpath.net", "inkpath.net"],
          notBefore: "2026-08-21",
          notAfter: "2027-03-08",
          ctFirstSeen: "2026-08-21",
        },
      },
      {
        domain: "mail.inkpath.net",
        mx: ["10 mta-01.mail.inkpath.net", "10 mta-02.mail.inkpath.net"],
        spf: "v=spf1 ip4:198.51.100.176/29 -all",
        a: ["198.51.100.179"],
        asn: "AS64634 (Inkpath Systems Ltd., IE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Electronic signature", "Transactional email"],
      },
      {
        domain: "talverra.eu",
        registered: "2011-03-29",
        registrar: "EURid (registry)",
        registrant: "Talverra Logistics GmbH",
        nameServers: ["ns1.talverra.eu", "ns2.talverra.eu"],
        mx: ["10 mx1.talverra.eu", "20 mx2.talverra.eu"],
        spf: "v=spf1 mx -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@talverra.eu",
        a: ["198.51.100.92"],
        asn: "AS64635 (Talverra Logistics GmbH, AT)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Transportation and logistics"],
        firstSeen: "2011-04-14",
      },
    ],
    ips: [
      {
        ip: "198.51.100.179",
        asn: "AS64634 (Inkpath Systems Ltd.)",
        country: "Ireland",
        rdns: "mta-03.mail.inkpath.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Transactional mail of an e-signature service" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: {
      recipients: 1,
      delivered: 1,
      note:
        "Only o.katz received this message. Mailbox search: on Tue 01/12/2026 14:02 procurement@talverra.eu wrote to o.katz in the thread 'MSA renewal 2027': " +
        "'The renewal will come for signature through Inkpath next week. For security, our procurement lead will read you the access code by phone.' " +
        "o.katz's calendar has 'Call Talverra procurement' today at 10:30. CRM: Talverra Logistics GmbH is a customer since 2022; its current MSA ends on 31/12/2026.",
    },
  },
  skills: ["E-signature requests that are genuine", "Reply-To that is by design", "Access codes given out of band", "Correlating a request with the user's own thread history", "DKIM alignment with a sending subdomain"],
};
