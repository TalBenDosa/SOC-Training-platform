import type { PhishCase } from "../types";

const ENV = "https://app.inkpath.net/sign/e/7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3?t=eyJyIjoidC5tb2tvZW5hIiwiZSI6IjdmM2M5YTJlIn0.Xk2vQp9mR4tL";
const VERIFY = "https://app.inkpath.net/sign/e/7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3/access";
const HELP = "https://help.inkpath.net/signing/access-codes";
const PRIVACY = "https://www.inkpath.net/legal/privacy";
const REPORT = "https://www.inkpath.net/report?env=7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3";

export const case_: PhishCase = {
  id: "contract-signature-request",
  title: "Document signing request",
  channel: "email",
  level: "intermediate",
  org: { name: "Trekvault Telematics", sector: "Fleet telematics software", country: "South Africa", size: "about 320 staff", mailPlatform: "Google Workspace", domain: "trekvault.co.za" },
  brief:
    "t.mokoena (Legal Counsel) used the Report button in the mail client at 10:24 on a request to sign a contract. She says she did not expect a document from Inkpath this morning, " +
    "and the page asks for an access code she does not have in writing. Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Talverra Procurement via Inkpath",
    fromAddress: "sign@inkpath.net",
    fromSpot: "s1",
    replyTo: "procurement@talverra.eu",
    replyToSpot: "s2",
    avatar: "inkpath",
    to: "t.mokoena@trekvault.co.za",
    date: "Tue 08/12/2026 10:15",
    dateSpot: "s3",
    subject: "Talverra Logistics sent you a document to review and sign: MSA renewal 2027",
    subjectSpot: "s4",
    theme: { page: "#f6f4f5", card: "#ffffff", text: "#1f2937", muted: "#6b7280", link: "#BE185D", font: "sans", width: 600, border: true, headerBar: "#BE185D" },
    body: [
      { t: "brandmark", spot: "s5", brand: "inkpath", size: 22 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Talverra Logistics sent you a document to review and sign." }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hello Thandi Mokoena," }] },
      { t: "p", inl: [
        "Please review and sign ", { t: "b", text: "Talverra_Trekvault_MSA_Renewal_2027.pdf" }, " (4 pages). ",
        { t: "spot", spot: "s8", text: "The sender protected this envelope with an access code. They will give it to you separately." },
      ] },
      { t: "button", spot: "s9", text: "Review document", href: ENV, color: "#BE185D", shape: "rect" },
      { t: "p", inl: [
        "Message from the sender: ",
        { t: "spot", spot: "s10", text: "\"Dear Thandi, as agreed, here is the renewal for 2027. The code follows by phone. Kind regards, Talverra Procurement\"" },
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
      { spot: "h6", header: "Authentication-Results", match: "mx.google.com" },
      { spot: "h1", header: "DKIM-Signature", match: "d=inkpath.net" },
      { spot: "h2", header: "Reply-To", match: "procurement@talverra.eu" },
      { spot: "h3", header: "Received", match: "mta-03.mail.inkpath.net. [198.51.100.179]" },
      { spot: "h4", header: "Return-Path", match: "bounce-7f3c9a2e@mail.inkpath.net" },
      { spot: "h5", header: "X-Inkpath-Envelope", match: "7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3" },
    ],
    reportedBy: "t.mokoena@trekvault.co.za via the Report button in the mail client, Tue 08/12/2026 10:24",
    rawHeaders: `Delivered-To: t.mokoena@trekvault.co.za
Received: by 2002:a05:7208:3c91:b0:9b:1f2a:7e44 with SMTP id k17csp1201934rbb;
        Tue, 8 Dec 2026 00:15:31 -0800 (PST)
X-Google-Smtp-Source: AGHT+IGr7kPq2Xv9Lm4Tz0Nw8Sd3Hf6Ya1Ue5Jc2Bo7Ri4Kq9Wn0Mx3
X-Received: by 2002:a17:90b:4c47:b0:2ef:1d3a:8c21 with SMTP id np7-20020a17090b4c4700b002ef1d3a8c21mr40377214pjb.47.1796717731412;
        Tue, 08 Dec 2026 00:15:31 -0800 (PST)
Return-Path: <bounce-7f3c9a2e@mail.inkpath.net>
Received: from mta-03.mail.inkpath.net (mta-03.mail.inkpath.net. [198.51.100.179])
        by mx.google.com with ESMTPS id 41be03b00d2f7-7f9e4b1c3a8si3302917a12.144.2026.12.08.00.15.31
        for <t.mokoena@trekvault.co.za>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Tue, 08 Dec 2026 00:15:31 -0800 (PST)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=inkpath.net; s=ip2026;
        t=1796717730; h=from:reply-to:to:subject:date:message-id:mime-version;
        bh=0aaZ/7VFJmQRD09emrG1sy0X0qxDWK95EuG8abyqnMw=;
        b=udmb5TcsNmuMnIyEAYC5ejUjNV6rCQWkMSYLs8Jk1CdWgpcLQ6+ce1Z5C2kh
	 pwuaZWopUW5jEbG+5+uxR0rwjkUK/DrM/wKZlDKQ7hOxVh6MkOQjNpRCfV9dQyaS+d2AZQsl
	 qPDW7tzF4bD6GQ4fayCjSYt3DZLVN6HlSPjphzLrehHCIjZI3ceB7RW2BX5Q2fmtTz0xpzUX
	 YPI0NHv/70PYR+EorNt3ASv8BVpN6Jt/qPNetnbHUX4j08tR348q/vbUj0fZWwN8mG5dtJ2b
	 DP+NQjRnuts4xGKzqZ3qgw1sIvZEGsDb1jLkrajvN2nIDF9dBOtyY+yJ4GF2i7WTtg==
Received: from sign-mailer-12 (unknown [10.48.6.12])
        by mta-03.mail.inkpath.net (Postfix) with ESMTP id 4jkBc267Pqz8vTx
        for <t.mokoena@trekvault.co.za>; Tue,  8 Dec 2026 08:15:30 +0000 (UTC)
From: Talverra Procurement via Inkpath <sign@inkpath.net>
Reply-To: Talverra Procurement <procurement@talverra.eu>
To: Thandi Mokoena <t.mokoena@trekvault.co.za>
Subject: Talverra Logistics sent you a document to review and sign: MSA renewal 2027
Date: Tue, 08 Dec 2026 08:15:30 +0000
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="ip_alt_5c2e81d09b"
X-Inkpath-Envelope: 7f3c9a2e-41d8-4b6e-9c0a-2e5d81b4f7a3
X-Inkpath-Template: envelope.sign_request.v7
Message-Id: <4jkBc267Pqz8vTx@mta-03.mail.inkpath.net>`,
    gateway: {
      mxHop: "by mx.google.com with ESMTPS id 41be03b00d2f7-7f9e4b1c3a8si3302917a12",
      authservId: "mx.google.com",
      stamp: `ARC-Seal: i=1; a=rsa-sha256; t=1796717731; cv=none;
        d=google.com; s=arc-20240605;
        b=Uh9B67yv4CArAcWOHPQA9gz+n8l4BMHTHg1VmiaLk1DT7VVMiyXP1WjLcqsy
	 5GC1ClM0TmULGSLBHs2Ge6EfabDw6V6JIFhWL9la8mR9qZtdXSHkT+O5WaKU4oq73oy6hYkv
	 dlxGooiOvwzCPiF6jS1To4drBePVRQUA21HiiRiqA//L+ORL8zmlV32DeNv/J+oBM5YjesNn
	 7kpdityhq6IQi3lQqUViNiPY2mjsLmjycLSPJEAS9fKDyhTzOVTTy5O3oskaqKrUjtS0DUIA
	 iqArkLlL446JHl2uQFtJ9mNjZ7jwwG7HfSKgk+5irB6RpjN+5vZMTulnbPP9DKbyOQ==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=reply-to:mime-version:message-id:date:subject:to:from
         :dkim-signature;
        bh=0aaZ/7VFJmQRD09emrG1sy0X0qxDWK95EuG8abyqnMw=;
        fh=iTZNzY/boGv+sBZnVpVzd39v6ia4oUddWqw/yqHrueo=;
        b=eukIq0fn2fqNkc6OOeV7AaSfU8d77cMsjSj56aVYE6kWec0NW/a9WEnZ4Yx2
	 eR+2no6pIxBZKtMHFnT4rCeowMue4lmzmBnkOM9h/gsAT0z65aPUx+Ltu+1Zhnsy8AfjhTlx
	 aBqPGZYVFW6OsJPPyjrQcKBkPOaxRktkboozHQBm9TaUWGa+aIkvZFbRVq0Vsp1C4ab7nTSr
	 tCkOIHjOREKxolCe1pHHI5J+dHL6H8+N8tYvoG+NQSIcFO9fUQPKdcrRPdft9rMmStlCOt8P
	 7+NcdAQ51lfNlf1Akxvtll/0HzhQgeOeQsf8HjX6Hlh6Z2L+4nZ2OSyyvCrk+9U0cw==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@inkpath.net header.s=ip2026 header.b=udmb5Tcs;
       spf=pass (google.com: domain of bounce-7f3c9a2e@mail.inkpath.net designates 198.51.100.179 as permitted sender) smtp.mailfrom=bounce-7f3c9a2e@mail.inkpath.net;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=inkpath.net
Received-SPF: pass (google.com: domain of bounce-7f3c9a2e@mail.inkpath.net designates 198.51.100.179 as permitted sender) client-ip=198.51.100.179;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@inkpath.net header.s=ip2026 header.b=udmb5Tcs;
       spf=pass (google.com: domain of bounce-7f3c9a2e@mail.inkpath.net designates 198.51.100.179 as permitted sender) smtp.mailfrom=bounce-7f3c9a2e@mail.inkpath.net;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=inkpath.net`,
    },
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "t.mokoena", role: "Legal counsel (reported the message)" },
    ],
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
          "Help article: 'A sender can protect an envelope with an access code and give it to the signer by phone or another channel. To sign, open the envelope from the link in the Inkpath email, enter the access code if the sender set one, and sign in your browser. An Inkpath account is optional for signers.'",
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
        nameServers: ["ns-611.awsdns-12.net", "ns-1302.awsdns-34.org", "ns-1795.awsdns-32.co.uk", "ns-188.awsdns-23.com"],
        mx: ["10 inbound.inkpath.net"],
        spf: "v=spf1 include:mail.inkpath.net -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@inkpath.net",
        dkim: [{ selector: "ip2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA52Zzh2zDI3RejSE1+cj2wwpyL1vMFjORpCI2XrXYEtE5JpHt8b3v0qZ5ya+bXploJddW3nVXHQSLdJqJqzESwB5j9pW9MqMOj10djXRAozZDu67/5M801poymBHS6auFL79syUSQno5oCINvSO706rAzPrmfrYJoA7896wF4Ot/+pcLPhJGH+lFG/tdXxyJObKjW2tzitZL8W/vK+59mkti2hqtzmBgge87dYc/owl/FUx51cIqnahtcGfuCVHMZVIv2RMbVbalFSmGrIIhOUKLCFfMzSFv4405EPIGS0sULQR//tD6x4JLuicSLZKoy261i3mUNW01vFWMfitZN1QIDAQAB" }],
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
        registrar: "World4You Internet Services GmbH",
        registrant: "Not disclosed (.eu registry policy)",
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
    messageTrace: { recipients: 1, delivered: 1 },
    mailboxSearch: {
      tz: "SAST (UTC+2)",
      rows: [
        { spot: "e1", time: "2026-12-08 10:15:31", recipient: "t.mokoena@trekvault.co.za", sender: "sign@inkpath.net", subject: "Talverra Logistics sent you a document to review and sign: MSA renewal 2027", status: "Delivered (Inbox); reported 10:24", messageId: "<4jkBc267Pqz8vTx@mta-03.mail.inkpath.net>" },
        { spot: "e2", time: "2026-12-01 14:02:18", recipient: "t.mokoena@trekvault.co.za", sender: "procurement@talverra.eu", subject: "RE: MSA renewal 2027", status: "Delivered (Inbox)", messageId: "<ca3f3e28-fc49-4b81-93c1-988d63b9dc62@talverra.eu>", open: "m1" },
        { time: "2026-11-24 09:37:52", recipient: "procurement@talverra.eu", sender: "t.mokoena@trekvault.co.za", subject: "MSA renewal 2027", status: "Sent", messageId: "<CAKnPplAYCT0pKghZfgJSY6tUBocuQ4tzNgGTOqH2dnxj9vRRskc2lL@mail.gmail.com>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Talverra Procurement <procurement@talverra.eu>",
          to: "Thandi Mokoena <t.mokoena@trekvault.co.za>",
          date: "Tue, 1 Dec 2026 13:02:16 +0100",
          subject: "RE: MSA renewal 2027",
          rawHeaders: `Delivered-To: t.mokoena@trekvault.co.za
Return-Path: <procurement@talverra.eu>
Received: from mx1.talverra.eu (mx1.talverra.eu. [198.51.100.92])
        by mx.google.com with ESMTPS id 41be03b00d2f7-7f9e4a07c51si1182734a12.88.2026.12.01.04.02.17
        for <t.mokoena@trekvault.co.za>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Tue, 01 Dec 2026 04:02:17 -0800 (PST)
Received-SPF: pass (google.com: domain of procurement@talverra.eu designates 198.51.100.92 as permitted sender) client-ip=198.51.100.92;
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of procurement@talverra.eu designates 198.51.100.92 as permitted sender) smtp.mailfrom=procurement@talverra.eu;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=talverra.eu
From: Talverra Procurement <procurement@talverra.eu>
To: Thandi Mokoena <t.mokoena@trekvault.co.za>
Subject: RE: MSA renewal 2027
Date: Tue, 1 Dec 2026 13:02:16 +0100
Message-ID: <ca3f3e28-fc49-4b81-93c1-988d63b9dc62@talverra.eu>
In-Reply-To: <CAKnPplAYCT0pKghZfgJSY6tUBocuQ4tzNgGTOqH2dnxj9vRRskc2lL@mail.gmail.com>
MIME-Version: 1.0`,
          body: "Dear Thandi,\n\nThank you for the redlines. The renewal will come for signature through Inkpath next week. For security, our procurement lead will read you the access code by phone.\n\nKind regards,\nTalverra Procurement\nTalverra Logistics GmbH, Linz",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e3",
        system: "Calendar (t.mokoena)",
        title: "Tue 08/12/2026",
        fields: [
          { k: "10:30 to 10:45", v: "Call Talverra procurement (MSA renewal, access code)" },
          { k: "Organiser", v: "t.mokoena@trekvault.co.za" },
          { k: "Created", v: "2026-12-01 14:20" },
        ],
      },
      {
        spot: "e4",
        system: "CRM account",
        title: "Talverra Logistics GmbH",
        fields: [
          { k: "Relationship", v: "Customer since 2022" },
          { k: "Contract", v: "MSA, ends 31/12/2026; renewal in progress" },
          { k: "Contact", v: "procurement@talverra.eu" },
        ],
      },
    ],
  },
};
