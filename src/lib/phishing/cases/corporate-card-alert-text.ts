import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "corporate-card-alert-text",
  title: "Corporate card text thread",
  channel: "sms",
  level: "expert",
  org: { name: "Isarkant Bau", sector: "Construction firm", country: "Germany", size: "about 380 staff", mailPlatform: "Exchange Online (Germany region)", domain: "isarkant-bau.de" },
  brief:
    "c.lehner (Accounts Payable) brought her company iPhone to the SOC desk at 10:11. The thread is with Orvane Bank, which issues the Isarkant Bau corporate cards and runs the Business Online account she uses for supplier payments. " +
    "She did not make the payment in today's texts. At 10:07 a man called from +49 69 90009 770 about the held payment; she told him she was going into a meeting and would call back, and hung up. " +
    "Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "OrvaneBank",
    senderSpot: "s1",
    device: "ios",
    messages: [
      { from: "them", time: "Thu 3 Dec 14:12", inl: [
        "OrvaneBank: Card payment of ",
        { t: "spot", spot: "s2", text: "EUR 318.40 at RHEINRAIL FRANKFURT" },
        " with your ",
        { t: "spot", spot: "s12", text: "corporate card ending 4417" },
        ". Not you? Call ",
        { t: "spot", spot: "s3", text: "+49 69 90009 770" },
        " (also on the back of your card).",
      ] },
      { from: "them", time: "Thu 3 Dec 14:15", inl: [
        { t: "spot", spot: "s4", text: "OrvaneBank: 482 915 is your code to sign in to Orvane Business Online." },
        " ",
        { t: "spot", spot: "s13", text: "Never share this code. Orvane Bank staff will never ask you for it." },
      ] },
      { from: "them", time: "Today 10:02", inl: [
        "OrvaneBank: A payment of ",
        { t: "spot", spot: "s14", text: "EUR 2,480.00 to TRADEWAVE LTD" },
        " from your ",
        { t: "spot", spot: "s5", text: "corporate card ending 4417" },
        " ",
        { t: "spot", spot: "s6", text: "has been put on hold for review" },
        ". ",
        { t: "spot", spot: "s7", text: "If you did not request this payment, our fraud team will call you within 5 minutes to cancel it." },
      ] },
      { from: "them", time: "Today 10:05", inl: [
        "OrvaneBank: 731 604 is your code to ",
        { t: "spot", spot: "s8", text: "approve the new payee TRADEWAVE LTD in Orvane Business Online" },
        ". ",
        { t: "spot", spot: "s9", text: "Never share this code. Orvane Bank staff will never ask you for it." },
      ] },
    ],
  },
  tools: {
    urls: [],
    domains: [
      {
        domain: "orvanebank.de",
        registered: "2001-07-09",
        registrar: "DENIC eG (via Key-Systems GmbH)",
        registrant: "Orvane Bank AG",
        nameServers: ["ns1.orvanebank.de", "ns2.orvanebank.de"],
        mx: ["10 mx1.orvanebank.de", "20 mx2.orvanebank.de"],
        spf: "v=spf1 ip4:198.51.100.112/29 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@orvanebank.de",
        a: ["198.51.100.114"],
        asn: "AS64547 (Orvane Bank AG)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Banking"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.57",
        asn: "AS64537 (Prutline Hosting SRL)",
        country: "Moldova",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "Communicating files: 6 (Win64 EXE), each POSTing a ZIP body to /upload; first seen 2026-11-28" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Hosting range; TLS on 443 with a self-signed certificate" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.140",
        asn: "AS64532 (Kaskad Hosting Ltd)",
        country: "Bulgaria",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "ASN type: hosting. Address in the published server lists of 2 commercial VPN services" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "192.0.2.96",
        asn: "AS64583 (Hansenetz Fiber GmbH)",
        country: "Germany",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-03 14:14:52", user: "c.lehner", host: "IB-NB-0217", method: "GET", url: "https://business.orvanebank.de/login", status: 200, bytes: 41877, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Financial Services" },
      { spot: "e12", time: "2026-12-03 14:15:06", user: "c.lehner", host: "IB-NB-0217", method: "POST", url: "https://business.orvanebank.de/login", status: 302, bytes: 506, requestBytes: 86, location: "/login/otp", action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Financial Services" },
      { spot: "e2", time: "2026-12-03 14:15:31", user: "c.lehner", host: "IB-NB-0217", method: "POST", url: "https://business.orvanebank.de/login/otp", status: 302, bytes: 512, requestBytes: 41, location: "/payments/overview", action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Financial Services" },
      { spot: "e8", time: "2026-12-04 09:41:05", user: "c.lehner", host: "IB-NB-0217", method: "POST", url: "https://business.orvanebank.de/login", status: 302, bytes: 498, requestBytes: 86, location: "/payments/overview", action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Financial Services" },
      { spot: "e3", time: "2026-12-04 09:41:07", user: "c.lehner", host: "IB-NB-0217", method: "GET", url: "https://business.orvanebank.de/payments/payees", status: 200, bytes: 63210, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Financial Services" },
      { spot: "e9", time: "2026-12-07 16:20:44", user: "m.straub", host: "IB-NB-0233", method: "GET", url: "https://business.orvanebank.de/login", status: 200, bytes: 41877, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Financial Services" },
      { spot: "e10", time: "2026-12-08 07:52:18", user: "c.lehner", host: "IB-NB-0217", method: "GET", url: "https://intranet.isarkant-bau.de/", status: 200, bytes: 28114, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Business" },
      { spot: "e7", time: "2026-12-08 09:46:03", user: "c.lehner", host: "IB-NB-0217", method: "GET", url: "https://erp.isarkant-bau.de/ap/invoices?status=open", status: 200, bytes: 118402, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Business" },
      { spot: "e11", time: "2026-12-08 10:01:37", user: "c.lehner", host: "IB-NB-0217", method: "GET", url: "https://erp.isarkant-bau.de/ap/invoices/RE-2026-4471", status: 200, bytes: 52019, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Business" },
    ],
    endpointEvents: {
      source: "Microsoft Defender for Endpoint (device timeline)",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e13", time: "2026-12-05 17:41:56", host: "IB-NB-0217", user: "c.lehner", kind: "process", action: "ProcessCreated", process: "BPViewer.exe", parent: "explorer.exe", commandLine: "\"C:\\Users\\c.lehner\\Downloads\\Bauplan-Viewer-2.4\\BPViewer.exe\"", path: "C:\\Users\\c.lehner\\Downloads\\Bauplan-Viewer-2.4\\BPViewer.exe", sha256: "e83666061c68112daf5b4790d6e66015217df814c884c0b554d34143f741ecef" },
        { spot: "e14", time: "2026-12-05 17:42:03", host: "IB-NB-0217", user: "c.lehner", kind: "file", action: "SensitiveFileRead", process: "BPViewer.exe", path: "C:\\Users\\c.lehner\\AppData\\Local\\Google\\Chrome\\User Data\\Local State" },
        { spot: "e15", time: "2026-12-05 17:42:03", host: "IB-NB-0217", user: "c.lehner", kind: "file", action: "SensitiveFileRead", process: "BPViewer.exe", path: "C:\\Users\\c.lehner\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data" },
        { spot: "e16", time: "2026-12-05 17:42:04", host: "IB-NB-0217", user: "c.lehner", kind: "file", action: "SensitiveFileRead", process: "BPViewer.exe", path: "C:\\Users\\c.lehner\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies" },
        { spot: "e17", time: "2026-12-05 17:42:09", host: "IB-NB-0217", user: "c.lehner", kind: "network", action: "ConnectionSuccess", process: "BPViewer.exe", remote: "198.51.100.57:443" },
        { spot: "e18", time: "2026-12-08 07:49:31", host: "IB-NB-0217", user: "c.lehner", kind: "process", action: "ProcessCreated", process: "chrome.exe", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\"" },
      ],
    },
    businessRecords: [
      {
        spot: "e4",
        system: "Orvane Business Online (bank portal, user administration)",
        title: "Users of the Isarkant Bau account",
        fields: [
          { k: "c.lehner", v: "Payments: create and approve; approval code by SMS to +49 iPhone; trusted browsers: 1" },
          { k: "m.straub", v: "View only; trusted browsers: 1" },
          { k: "Pending payees", v: "TRADEWAVE LTD, awaiting SMS approval" },
        ],
      },
      {
        spot: "e5",
        system: "Orvane Business Online (bank portal, audit log export, user c.lehner, CET)",
        title: "Sign-ins and changes since 2026-12-01",
        fields: [
          { k: "2026-12-03 14:15:32", v: "Sign-in; password + SMS code; 192.0.2.96; Chrome 159 on Windows; 'Trust this browser' set (token tb-5c21e8)" },
          { k: "2026-12-04 09:41:05", v: "Sign-in; password + trusted browser tb-5c21e8; 192.0.2.96; Chrome 159 on Windows; payees viewed" },
          { k: "2026-12-08 09:58:40", v: "Sign-in; password + trusted browser tb-5c21e8; 203.0.113.140; Chrome 159 on Windows" },
          { k: "2026-12-08 10:04:51", v: "Payee added: TRADEWAVE LTD; 203.0.113.140; approval code sent by SMS" },
          { k: "2026-12-08 10:05:02", v: "Payment drafted: EUR 2,480.00 to TRADEWAVE LTD; status waiting for payee approval" },
        ],
      },
      {
        spot: "e19",
        system: "Orvane commercial card portal (card administration, CET)",
        title: "Corporate card ending 4417 (c.lehner): authorisations since 2026-12-01",
        fields: [
          { k: "2026-12-03 14:11:47", v: "Authorisation RHEINRAIL FRANKFURT, EUR 318.40, approved; posted 2026-12-04; matched to expense claim EC-2026-1142 (c.lehner, train Munich to Frankfurt and back, 3 Dec)" },
          { k: "2026-12-04 to 2026-12-07", v: "No authorisation requests" },
          { k: "2026-12-08 00:00 to 10:20", v: "No authorisation requests" },
          { k: "Card status", v: "Active" },
        ],
      },
      {
        spot: "e6",
        system: "Network inventory (IT)",
        title: "Internet egress, Isarkant Bau head office",
        fields: [
          { k: "Egress address (NAT for all office clients)", v: "192.0.2.96" },
          { k: "Provider", v: "Hansenetz Fiber GmbH" },
          { k: "Remote access", v: "VPN, full tunnel; remote users leave through 192.0.2.96" },
        ],
      },
    ],
  },
};
