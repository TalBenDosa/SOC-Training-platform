import type { PhishCase } from "../types";

const OLD_LINK = "https://vltr.post/t/6RM4QZ";
const TODAY_LINK = "https://vltr.post/t/9DW2KT";
const NEW_LINK = "https://vltr-post.com/si/9DW7RX";
const NEW_FEE = "https://vltr-post.com/si/4HX8PN/fee";
const NEW_DONE = "https://vltr-post.com/si/4HX8PN/done";
const HELP = "https://www.veltrapost.com/help/texts";
const IOS_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1";

export const case_: PhishCase = {
  id: "delivery-update-thread",
  title: "Courier text thread",
  channel: "sms",
  level: "expert",
  org: { name: "Sotlavia Lab Supply", sector: "Laboratory equipment distributor", country: "Slovenia", size: "about 45 staff", mailPlatform: "Google Workspace", domain: "sotlavia.si" },
  brief:
    "n.hribar (Customer Service Lead) mailed the SOC at 09:46 with a screenshot of the Veltra Post thread on her company iPhone (SLS-IPH-014). Her words: " +
    "'Two texts from Veltra Post this morning about the Kestner delivery. The second one asks me to confirm our address before 12:00. I opened the page but did not type anything. Is it real?' " +
    "Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "VeltraPost",
    senderSpot: "s1",
    device: "ios",
    messages: [
      {
        from: "them",
        time: "Thu 26 Nov, 15:42",
        inl: [
          { t: "spot", spot: "s2", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s3", text: "Your parcel VP 5520 7714 06 from Kestner Labware has been delivered to the reception desk." },
          " Proof of delivery: ",
          { t: "link", spot: "s4", text: OLD_LINK, href: OLD_LINK },
        ],
      },
      {
        from: "them",
        time: "Today 08:12",
        inl: [
          { t: "spot", spot: "s5", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s6", text: "Your parcel VP 6031 4482 19 from Kestner Labware" },
          " ",
          { t: "spot", spot: "s7", text: "is out for delivery today between 11:00 and 14:00." },
          " Track or change delivery: ",
          { t: "link", spot: "s8", text: TODAY_LINK, href: TODAY_LINK },
          " ",
          { t: "spot", spot: "s9", text: "Delivery texts can be switched off in the Veltra Post app." },
        ],
      },
      {
        from: "them",
        time: "Today 09:37",
        inl: [
          { t: "spot", spot: "s10", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s11", text: "Your parcel VP 7350 2186 04" },
          " ",
          { t: "spot", spot: "s12", text: "is on today's route but the delivery address could not be confirmed." },
          " ",
          { t: "spot", spot: "s13", text: "Confirm the address before 12:00 to keep today's slot:" },
          " ",
          { t: "link", spot: "s14", text: NEW_LINK, href: NEW_LINK },
        ],
      },
    ],
  },
  tools: {
    urls: [
      {
        url: OLD_LINK,
        redirects: [
          { url: OLD_LINK, status: 301 },
          { url: "https://www.veltrapost.com/track/VP5520771406?src=sms", status: 200 },
        ],
        finalUrl: "https://www.veltrapost.com/track/VP5520771406?src=sms",
        finalTitle: "Track parcel VP 5520 7714 06 | Veltra Post",
        httpRequests: [
          { method: "GET", url: OLD_LINK, status: 301, note: "Location: https://www.veltrapost.com/track/VP5520771406?src=sms" },
          { method: "GET", url: "https://www.veltrapost.com/track/VP5520771406?src=sms", status: 200, note: "text/html, 60 KB" },
        ],
        screenshotNote: "Tracking page: 'Delivered 26 Nov 15:40, signed by RECEPTION', sender Kestner Labware. No forms.",
      },
      {
        url: TODAY_LINK,
        redirects: [
          { url: TODAY_LINK, status: 301 },
          { url: "https://www.veltrapost.com/track/VP6031448219?src=sms", status: 200 },
        ],
        finalUrl: "https://www.veltrapost.com/track/VP6031448219?src=sms",
        finalTitle: "Track parcel VP 6031 4482 19 | Veltra Post",
        httpRequests: [
          { method: "GET", url: TODAY_LINK, status: 301, note: "Location: https://www.veltrapost.com/track/VP6031448219?src=sms" },
          { method: "GET", url: "https://www.veltrapost.com/track/VP6031448219?src=sms", status: 200, note: "text/html, 58 KB" },
          { method: "GET", url: "https://api.veltrapost.com/v2/shipments/VP6031448219/events", status: 200, note: "application/json, 2.1 KB, called by the page" },
        ],
        screenshotNote:
          "Veltra Post tracking page: 'Out for delivery, estimated 11:00 to 14:00', sender Kestner Labware, destination shown only as 'Ljubljana'. " +
          "Buttons to leave the parcel with a neighbour or move it to a pickup point. No sign-in, no payment, no address form.",
      },
      {
        url: NEW_LINK,
        finalUrl: NEW_LINK,
        finalTitle: "Veltra Post | Confirm delivery address",
        httpRequests: [
          { method: "GET", url: NEW_LINK, status: 200, note: "text/html, 7,342 bytes; Server: nginx; requested with an iPhone user agent" },
          { method: "GET", url: "https://vltr-post.com/si/assets/vp.css", status: 200, note: "text/css, 4.3 KB" },
        ],
        formAction: "https://vltr-post.com/si/9DW7RX/address",
        screenshotNote:
          "A page with a dark blue 'Veltra Post' block and a lime bar. Heading 'Confirm your delivery address', parcel 'VP 7350 2186 04', fields for full name, street, postcode, town and mobile number, button 'Confirm'.",
      },
      {
        url: NEW_FEE,
        finalUrl: NEW_FEE,
        finalTitle: "Veltra Post | Delivery fee",
        httpRequests: [
          { method: "GET", url: NEW_FEE, status: 200, note: "text/html, 9,120 bytes; opened directly from the proxy row of SLS-IPH-022" },
        ],
        formAction: NEW_FEE,
        screenshotNote:
          "Second step: 'Address updated. A delivery adjustment fee of EUR 0.89 applies.' Fields for card number, expiry, security code and cardholder name, button 'Pay EUR 0.89'.",
      },
      {
        url: NEW_DONE,
        finalUrl: NEW_DONE,
        finalTitle: "Veltra Post | Confirm payment",
        httpRequests: [
          { method: "GET", url: NEW_DONE, status: 200, note: "text/html, 2,210 bytes; opened directly from the proxy row of SLS-IPH-022" },
        ],
        formAction: NEW_DONE,
        screenshotNote:
          "Third step: 'Confirm payment. Your bank has sent you a one-time code by SMS to approve EUR 0.89 to VELTRA POST SI.' One field 'Code', button 'Confirm'.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "How we contact you | Veltra Post",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 44 KB; Last-Modified: Mon, 02 Nov 2026 09:00:00 GMT" }],
        screenshotNote:
          "Veltra Post help page 'How we contact you'. Text: 'Our delivery texts come from the sender name VeltraPost. Links in our texts always start with https://vltr.post/. " +
          "We never ask for card details, payments or address confirmation by text; delivery changes are made on the tracking page or in the Veltra Post app.'",
      },
    ],
    domains: [
      {
        domain: "vltr.post",
        registered: "2021-03-14",
        registrar: "CSC Corporate Domains, Inc.",
        registrant: "Veltra Post N.V.",
        nameServers: ["ns1.veltrapost.com", "ns2.veltrapost.com"],
        a: ["198.51.100.35"],
        asn: "AS64524 (Veltra Post N.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["URL shortener", "Shipping and logistics"],
        firstSeen: "2021-04-02",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=vltr.post, O=Veltra Post N.V.",
          san: ["vltr.post"],
          notBefore: "2026-08-11",
          notAfter: "2027-02-26",
          ctFirstSeen: "2026-08-11",
        },
      },
      {
        domain: "veltrapost.com",
        registered: "2008-05-20",
        registrar: "CSC Corporate Domains, Inc.",
        registrant: "Veltra Post N.V.",
        nameServers: ["ns1.veltrapost.com", "ns2.veltrapost.com"],
        mx: ["10 mx1.veltrapost.com", "20 mx2.veltrapost.com"],
        spf: "v=spf1 ip4:198.51.100.32/29 include:_spf.sendrift.net -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@veltrapost.com",
        a: ["198.51.100.36"],
        asn: "AS64524 (Veltra Post N.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Shipping and logistics"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=www.veltrapost.com, O=Veltra Post N.V.",
          san: ["veltrapost.com", "www.veltrapost.com"],
          notBefore: "2026-10-31",
          notAfter: "2027-05-18",
          ctFirstSeen: "2026-10-31",
        },
      },
      {
        domain: "vltr-post.com",
        registered: "2026-12-07",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        a: ["203.0.113.233"],
        asn: "AS64598 (Ilmora Hosting SRL, RO)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Newly registered" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=vltr-post.com",
          san: ["vltr-post.com"],
          notBefore: "2026-12-07T06:12:55Z",
          notAfter: "2027-03-07T06:12:54Z",
          ctFirstSeen: "2026-12-07",
        },
      },
    ],
    ips: [
      {
        ip: "203.0.113.233",
        asn: "AS64598 (Ilmora Hosting SRL)",
        country: "Romania",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-08 08:14:31", user: "n.hribar@sotlavia.si", host: "SLS-IPH-014", method: "GET", url: TODAY_LINK, status: 301, bytes: 0, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { time: "2026-12-08 08:14:32", user: "n.hribar@sotlavia.si", host: "SLS-IPH-014", method: "GET", url: "https://www.veltrapost.com/track/VP6031448219?src=sms", status: 200, bytes: 59812, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e2", time: "2026-12-08 09:38:55", user: "n.hribar@sotlavia.si", host: "SLS-IPH-014", method: "GET", url: NEW_LINK, status: 200, bytes: 7342, action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 09:38:56", user: "n.hribar@sotlavia.si", host: "SLS-IPH-014", method: "GET", url: "https://vltr-post.com/si/assets/vp.css", status: 200, bytes: 4410, action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { spot: "e3", time: "2026-12-08 09:51:17", user: "m.zajc@sotlavia.si", host: "SLS-IPH-022", method: "GET", url: "https://vltr-post.com/si/4HX8PN", status: 200, bytes: 7342, action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { spot: "e4", time: "2026-12-08 09:52:40", user: "m.zajc@sotlavia.si", host: "SLS-IPH-022", method: "POST", url: "https://vltr-post.com/si/4HX8PN/address", status: 302, bytes: 0, requestBytes: 247, location: "/si/4HX8PN/fee", action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 09:52:41", user: "m.zajc@sotlavia.si", host: "SLS-IPH-022", method: "GET", url: "https://vltr-post.com/si/4HX8PN/fee", status: 200, bytes: 9120, action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { spot: "e5", time: "2026-12-08 09:54:06", user: "m.zajc@sotlavia.si", host: "SLS-IPH-022", method: "POST", url: "https://vltr-post.com/si/4HX8PN/fee", status: 302, bytes: 0, requestBytes: 389, location: "/si/4HX8PN/done", action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 09:54:07", user: "m.zajc@sotlavia.si", host: "SLS-IPH-022", method: "GET", url: NEW_DONE, status: 200, bytes: 2210, action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { spot: "e8", time: "2026-12-08 10:03:12", user: "p.kos@sotlavia.si", host: "SLS-IPH-009", method: "GET", url: "https://vltr.post/t/2QF8MB", status: 301, bytes: 0, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { time: "2026-12-08 10:03:13", user: "p.kos@sotlavia.si", host: "SLS-IPH-009", method: "GET", url: "https://www.veltrapost.com/track/VP6031771904?src=sms", status: 200, bytes: 58210, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
    ],
    businessRecords: [
      {
        spot: "e6",
        system: "Purchasing (order log)",
        title: "PO-2026-0931",
        fields: [
          { k: "Supplier", v: "Kestner Labware" },
          { k: "Items", v: "40 x borosilicate media bottles 1 l, 6 x bottle-top dispensers" },
          { k: "Ordered by", v: "n.hribar, 2026-12-02" },
          { k: "Carrier", v: "Veltra Post" },
          { k: "Tracking", v: "VP 6031 4482 19" },
          { k: "Expected", v: "2026-12-08" },
          { k: "Delivery address", v: "Sotlavia Lab Supply, goods-in, Ljubljana (address on file with Veltra Post business account VP-SI-20418)" },
        ],
      },
      {
        spot: "e9",
        system: "Purchasing (carrier accounts)",
        title: "Veltra Post business account VP-SI-20418",
        fields: [
          { k: "Account since", v: "2019-06-03" },
          { k: "Notification texts", v: "Sender ID 'VeltraPost' to the ordering staff member's company mobile" },
          { k: "Links in texts", v: "vltr.post (tracking pages on www.veltrapost.com)" },
          { k: "Carrier's page on its texts", v: "https://www.veltrapost.com/help/texts" },
          { k: "Charges", v: "Invoiced monthly to the account; no card payments" },
        ],
      },
      {
        spot: "e7",
        system: "Expense and card platform (finance, card ending 2290)",
        title: "Authorisations today, card ending 2290 (holder m.zajc, warehouse; courier and freight charges)",
        fields: [
          { k: "2026-12-08 09:54:12", v: "EUR 0.89, merchant 'VLTR SERVICE', card not present, approved" },
          { k: "2026-12-08 10:06:48", v: "EUR 1,186.00, merchant 'KORVINA TECH STORE', card not present, declined (3-D Secure not completed)" },
          { k: "2026-12-08 10:07:31", v: "EUR 1,186.00, merchant 'KORVINA TECH STORE', card not present, declined (3-D Secure not completed)" },
        ],
      },
    ],
  },
};
