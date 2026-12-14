import type { PhishCase } from "../types";

const LINK = "https://telvio-esim.com/b/7Q2KDX";
const LINK_2 = "https://telvio-esim.com/b/M4X9TQ";
const ASSET = "https://telvio-esim.com/b/assets/app.js";
const FORM = "https://telvio-esim.com/b/api/cancel";
const DONE = "https://telvio-esim.com/b/done?r=TR-58214";
const DATA_LINK = "https://telvio.eu/d?c=TB80";
const DATA_PAGE = "https://www.telvio.eu/business/usage?utm_source=sms&utm_medium=service&utm_campaign=TB80";
const PORTAL = "https://business.telvio.eu/";
const ANDROID_UA = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36";
const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const AF = "a.feltgen@kelsbour.lu";
const YB = "y.brosius@kelsbour.lu";
const LO = "l.olinger@kelsbour.lu";
const AF_PHONE = "KFS-MOB-0147";
const YB_PHONE = "KFS-MOB-0112";
const LO_LAPTOP = "KFS-NB-0031";

export const case_: PhishCase = {
  id: "line-transfer-text",
  title: "Work line text",
  channel: "sms",
  level: "intermediate",
  org: { name: "Kelsbour Fund Services", sector: "Fund administration (fund accounting and transfer agency)", country: "Luxembourg", size: "about 210 staff", mailPlatform: "Exchange Online (EU region)", domain: "kelsbour.lu" },
  brief:
    "a.feltgen (Treasury Officer) sent the service desk a screenshot of a text on her company Android phone (KFS-MOB-0147) at 08:24; it is ticket INC-2026-1182. Her words: " +
    "'This came from Telvio this morning. I never asked for an eSIM. Is someone moving my work number?' " +
    "The company's work lines are on a Telvio Business contract. Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "Telvio",
    senderSpot: "s1",
    device: "android",
    messages: [
      {
        from: "them",
        time: "Today 07:52",
        inl: [
          { t: "spot", spot: "s2", text: "Telvio:" },
          " ",
          { t: "spot", spot: "s3", text: "Your work number ending 47" },
          " ",
          { t: "spot", spot: "s4", text: "is being transferred to a new eSIM" },
          " ",
          { t: "spot", spot: "s9", text: "(request TR-58214, received today 07:49)." },
          " ",
          { t: "spot", spot: "s5", text: "If you did not ask for this, cancel it before 10:00 today." },
          " ",
          { t: "spot", spot: "s6", text: "After 10:00 your current SIM stops working" },
          " ",
          { t: "spot", spot: "s10", text: "and your calls and texts go to the new eSIM." },
          " ",
          { t: "spot", spot: "s11", text: "Cancel:" },
          " ",
          { t: "link", spot: "s7", text: LINK, href: LINK },
          " ",
          { t: "spot", spot: "s8", text: "Telvio Business service: 1244" },
        ],
      },
    ],
  },
  tools: {
    phoneLogs: "Texts are not logged on the phone or by IT; the carrier's fleet portal lists the texts Telvio itself sent to the line (Records), not texts from other senders. Web traffic from company phones goes through the proxy (Proxy logs).",
    people: [
      { user: "a.feltgen", role: "Treasury officer (sent the screenshot)" },
      { user: "y.brosius", role: "Transfer agency officer" },
      { user: "l.olinger", role: "Mobile fleet administrator (IT)" },
    ],
    urls: [
      {
        url: LINK,
        finalUrl: LINK,
        finalTitle: "Telvio | Number transfer",
        httpRequests: [
          { method: "GET", url: LINK, status: 200, note: "Android phone user agent: text/html, 11.6 KB" },
          { method: "GET", url: ASSET, status: 200, note: "application/javascript, 46 KB, called by the page" },
          { method: "GET", url: LINK, status: 404, note: "Repeated with a desktop user agent: text/html, 0.2 KB, 'Not Found'" },
          { method: "GET", url: FORM, status: 405, note: "Allow: POST" },
        ],
        formAction: FORM,
        screenshotNote:
          "Detonated with an Android phone user agent. A page in red and white with the Telvio wordmark: 'Number transfer request TR-58214. Your number ending 47 will move to a new eSIM today at 10:00. Status: pending.' " +
          "A button 'Cancel transfer' opens a form with three fields: 'Mobile number' (filled in, only the last two digits 47 shown), 'Telvio account number' and 'Account PIN (6 digits)'. " +
          "Under the form: 'To protect your line we confirm your identity with your account PIN.' Footer links Help, Privacy and Terms go to www.telvio.eu. The sandbox did not submit the form.",
      },
      {
        url: LINK_2,
        finalUrl: LINK_2,
        finalTitle: "Telvio | Number transfer",
        httpRequests: [
          { method: "GET", url: LINK_2, status: 200, note: "Android phone user agent: text/html, 11.6 KB" },
          { method: "GET", url: ASSET, status: 200, note: "application/javascript, 46 KB, called by the page" },
        ],
        formAction: FORM,
        screenshotNote:
          "The same page and form as for /b/7Q2KDX, with request TR-58231 and the number shown as ending 12. The sandbox did not submit the form.",
      },
      {
        url: DONE,
        finalUrl: DONE,
        finalTitle: "Telvio | Number transfer",
        httpRequests: [
          { method: "GET", url: DONE, status: 200, note: "text/html, 4.0 KB" },
        ],
        screenshotNote: "A page with the Telvio wordmark: 'Cancellation in progress. Keep your phone switched on and do not restart it for the next 2 hours. You will get a text when it is done.' No form.",
      },
      {
        url: DATA_LINK,
        redirects: [
          { url: DATA_LINK, status: 302 },
          { url: DATA_PAGE, status: 200 },
        ],
        finalUrl: DATA_PAGE,
        finalTitle: "Your data use | Telvio Business",
        httpRequests: [
          { method: "GET", url: DATA_LINK, status: 302, note: "Location on www.telvio.eu" },
          { method: "GET", url: DATA_PAGE, status: 200, note: "text/html, 60 KB" },
        ],
        screenshotNote: "Telvio Business page 'Your data use' with a button 'Open in the Telvio app' and a link to the plan's data add-ons. Password fields 0, card fields 0.",
      },
    ],
    domains: [
      {
        domain: "telvio-esim.com",
        registered: "2026-12-07",
        registrar: "Dominet (HK) Limited",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.alidns.com", "ns2.alidns.com"],
        a: ["203.0.113.34"],
        asn: "AS64790 (Tormaline Cloud Inc., US)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Telecommunications"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=telvio-esim.com",
          san: ["telvio-esim.com", "www.telvio-esim.com"],
          notBefore: "2026-12-07T06:41:19Z",
          notAfter: "2027-03-07T06:41:18Z",
          ctFirstSeen: "2026-12-07",
        },
      },
      {
        domain: "telvio.eu",
        registered: "2006-04-07",
        registrar: "Realtime Register B.V.",
        registrant: "Telvio Nederland B.V.",
        nameServers: ["ns1.telvio.eu", "ns2.telvio.eu", "ns3.telvio.eu"],
        mx: ["10 mx1.telvio.eu", "20 mx2.telvio.eu"],
        spf: "v=spf1 ip4:198.51.100.40/30 include:_spf.sendrift.net -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@telvio.eu",
        a: ["198.51.100.41"],
        asn: "AS64525 (Telvio Nederland B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Telecommunications", "Shopping"],
        cert: {
          issuer: "Sectigo RSA Organization Validation Secure Server CA",
          subject: "CN=telvio.eu, O=Telvio Nederland B.V.",
          san: ["telvio.eu", "www.telvio.eu"],
          notBefore: "2026-07-27",
          notAfter: "2027-02-11",
          ctFirstSeen: "2026-07-27",
        },
      },
    ],
    ips: [
      {
        ip: "203.0.113.34",
        asn: "AS64790 (Tormaline Cloud Inc.)",
        country: "United States",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated", note: "Cloud hosting address; 37 domains resolved to it in the last 14 days, 31 of them registered in December 2026" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-02 10:21:07", user: AF, host: AF_PHONE, clientIp: "10.26.9.147", method: "GET", url: DATA_LINK, status: 302, bytes: 315, location: DATA_PAGE, action: "allowed", userAgent: ANDROID_UA, category: "Telecommunications" },
      { spot: "e2", time: "2026-12-02 10:21:08", user: AF, host: AF_PHONE, clientIp: "10.26.9.147", method: "GET", url: DATA_PAGE, status: 200, bytes: 61833, action: "allowed", userAgent: ANDROID_UA, category: "Telecommunications" },
      { spot: "e3", time: "2026-12-08 07:58:14", user: AF, host: AF_PHONE, clientIp: "10.26.9.147", method: "GET", url: LINK, status: 200, bytes: 11874, action: "allowed", userAgent: ANDROID_UA, category: "Uncategorized" },
      { spot: "e4", time: "2026-12-08 07:58:15", user: AF, host: AF_PHONE, clientIp: "10.26.9.147", method: "GET", url: ASSET, status: 200, bytes: 47312, referer: LINK, action: "allowed", userAgent: ANDROID_UA, category: "Uncategorized" },
      { spot: "e5", time: "2026-12-08 07:59:02", user: AF, host: AF_PHONE, clientIp: "10.26.9.147", method: "POST", url: FORM, status: 200, bytes: 388, requestBytes: 164, referer: LINK, action: "allowed", userAgent: ANDROID_UA, category: "Uncategorized" },
      { spot: "e6", time: "2026-12-08 07:59:03", user: AF, host: AF_PHONE, clientIp: "10.26.9.147", method: "GET", url: DONE, status: 200, bytes: 4102, referer: LINK, action: "allowed", userAgent: ANDROID_UA, category: "Uncategorized" },
      { spot: "e7", time: "2026-12-08 08:11:40", user: YB, host: YB_PHONE, clientIp: "10.26.9.112", method: "GET", url: LINK_2, status: 200, bytes: 11869, action: "allowed", userAgent: ANDROID_UA, category: "Uncategorized" },
      { spot: "e8", time: "2026-12-08 08:11:41", user: YB, host: YB_PHONE, clientIp: "10.26.9.112", method: "GET", url: ASSET, status: 200, bytes: 47305, referer: LINK_2, action: "allowed", userAgent: ANDROID_UA, category: "Uncategorized" },
      { spot: "e9", time: "2026-12-08 08:12:26", user: YB, host: YB_PHONE, clientIp: "10.26.9.112", method: "GET", url: "https://intranet.kelsbour.lu/news", status: 200, bytes: 23518, action: "allowed", userAgent: ANDROID_UA, category: "Business" },
      { spot: "e10", time: "2026-12-08 08:35:12", user: LO, host: LO_LAPTOP, clientIp: "10.26.4.31", method: "GET", url: PORTAL, status: 200, bytes: 38211, action: "allowed", userAgent: EDGE_UA, category: "Telecommunications" },
      { spot: "e11", time: "2026-12-08 08:35:40", user: LO, host: LO_LAPTOP, clientIp: "10.26.4.31", method: "POST", url: "https://business.telvio.eu/login", status: 302, bytes: 512, requestBytes: 96, location: "/fleet", referer: PORTAL, action: "allowed", userAgent: EDGE_UA, category: "Telecommunications" },
      { spot: "e12", time: "2026-12-08 08:37:02", user: LO, host: LO_LAPTOP, clientIp: "10.26.4.31", method: "GET", url: "https://business.telvio.eu/fleet/lines/export?line=47&format=pdf", status: 200, bytes: 84120, referer: "https://business.telvio.eu/fleet/lines/47", action: "allowed", userAgent: EDGE_UA, category: "Telecommunications" },
    ],
    businessRecords: [
      {
        spot: "e13",
        system: "Telvio Business help (page saved 2026-12-08)",
        title: "Texts, number transfers and SIM changes",
        fields: [
          { k: "Texts from Telvio", v: "Sent from short code 4411; they start with 'Telvio:'" },
          { k: "Links in texts", v: "Links in our texts open pages on www.telvio.eu: offers, your account, and number or SIM changes." },
          { k: "Number transfer to another operator", v: "Requested by the new operator with your Telvio account number and the line's account PIN. We text the line from 4411 as soon as a request arrives." },
          { k: "SIM or eSIM replacement", v: "In the Telvio app, in a Telvio shop or on 1244, with the line's account PIN. On Business lines the fleet administrator can also order it in Telvio Business." },
          { k: "Port-out and SIM change lock", v: "The fleet administrator can turn it on for each line in Telvio Business. While it is on, no number transfer and no SIM or eSIM change goes through." },
          { k: "Customer service", v: "1244 from a Telvio phone" },
        ],
      },
      {
        spot: "e14",
        system: "Telvio Business (fleet portal, line details, exported by l.olinger 2026-12-08 08:37)",
        title: "Line ending 47",
        fields: [
          { k: "User", v: "a.feltgen (Treasury Officer)" },
          { k: "Device", v: "KFS-MOB-0147, company Android phone" },
          { k: "SIM", v: "Physical SIM, active since 2024-05-13" },
          { k: "Number transfer requests (last 90 days)", v: "None" },
          { k: "SIM and eSIM changes", v: "None since 2024-05-13" },
          { k: "Open orders on this line", v: "None" },
          { k: "Port-out and SIM change lock", v: "Off" },
          { k: "Account PIN", v: "Set 2024-05-13 by the fleet administrator and handed to the user" },
          { k: "Account PIN last changed", v: "2024-05-13" },
          { k: "IT note on the line", v: "Receives the bank's SMS codes for treasury payment approvals" },
        ],
      },
      {
        spot: "e15",
        system: "Telvio Business (fleet portal, texts sent by Telvio to line ending 47, last 30 days)",
        title: "Service texts to line ending 47",
        fields: [
          { k: "2026-11-19 07:41, from 4411", v: "'Telvio: Welcome to Belgium. Calls, texts and data as at home on your Telvio Business plan. Info: telvio.eu/roam'" },
          { k: "2026-12-02 10:15, from 4411", v: `'Telvio: You have used 80% of this month's data. Details: ${DATA_LINK}'` },
          { k: "Other texts from Telvio", v: "None" },
        ],
      },
    ],
  },
};
