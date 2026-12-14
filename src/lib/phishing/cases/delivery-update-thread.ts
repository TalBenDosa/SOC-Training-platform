import type { PhishCase } from "../types";

const OLD_LINK = "https://vltr.post/r?u=aHR0cHM6Ly93d3cudmVsdHJhcG9zdC5jb20vdHJhY2svVlA1NTIwNzcxNDA2&src=sms";
const TODAY_LINK = "https://vltr.post/t/9DW2KT";
const KIT = "https://www.torvanel-ceramics.com/wp-content/plugins/tc-gallery/cache/si";
const LAND = `${KIT}/9DW7RX/`;
const NEW_LINK = "https://vltr.post/r?u=aHR0cHM6Ly93d3cudG9ydmFuZWwtY2VyYW1pY3MuY29tL3dwLWNvbnRlbnQvcGx1Z2lucy90Yy1nYWxsZXJ5L2NhY2hlL3NpLzlEVzdSWC8&src=sms";
const MZ_LINK = "https://vltr.post/r?u=aHR0cHM6Ly93d3cudG9ydmFuZWwtY2VyYW1pY3MuY29tL3dwLWNvbnRlbnQvcGx1Z2lucy90Yy1nYWxsZXJ5L2NhY2hlL3NpLzRIWDhQTi8&src=sms";
const MZ_LAND = `${KIT}/4HX8PN/`;
const MZ_ADDRESS = `${KIT}/4HX8PN/address`;
const NEW_FEE = `${KIT}/4HX8PN/fee`;
const NEW_DONE = `${KIT}/4HX8PN/done`;
const CSS = `${KIT}/assets/vp.css`;
const HELP = "https://www.veltrapost.com/help/texts";
const IOS_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Mobile/15E148 Safari/604.1";
const NH = "n.hribar@sotlavia.si";
const MZ = "m.zajc@sotlavia.si";

export const case_: PhishCase = {
  id: "delivery-update-thread",
  title: "Courier text thread",
  channel: "sms",
  level: "advanced",
  org: { name: "Sotlavia Lab Supply", sector: "Laboratory equipment distributor", country: "Slovenia", size: "about 45 staff", mailPlatform: "Google Workspace", domain: "sotlavia.si" },
  brief:
    "n.hribar (Customer Service Lead) mailed the SOC at 09:46 with a screenshot of the courier thread on her company iPhone (SLS-IPH-014). Her words: " +
    "'Two texts from VeltraPost this morning about the Kestner delivery. The second one asks me to confirm our address before 12:00. The link looks like their usual one. I opened it and closed it again without typing anything. Is it real?' " +
    "Decide, mark what supports your decision and choose the response.",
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
          { t: "spot", spot: "s11", text: "Your parcel" },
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
    phoneLogs: "Texts are not logged on the phones or by IT; the carrier keeps the sender, line, time and size of each text, not its content (Records). Web traffic from company phones goes through the proxy (Proxy logs).",
    people: [
      { user: "n.hribar", role: "Customer service lead (mailed the SOC)" },
      { user: "m.zajc", role: "Warehouse operative (holds the company card ending 2290 for courier and freight charges)" },
      { user: "p.kos", role: "Purchasing assistant" },
    ],
    urls: [
      {
        url: OLD_LINK,
        redirects: [
          { url: OLD_LINK, status: 302 },
          { url: "https://www.veltrapost.com/track/VP5520771406?src=sms", status: 200 },
        ],
        finalUrl: "https://www.veltrapost.com/track/VP5520771406?src=sms",
        finalTitle: "Track parcel VP 5520 7714 06 | Veltra Post",
        httpRequests: [
          { method: "GET", url: OLD_LINK, status: 302, note: "Location: https://www.veltrapost.com/track/VP5520771406?src=sms" },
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
        redirects: [
          { url: NEW_LINK, status: 302 },
          { url: LAND, status: 200 },
        ],
        finalUrl: LAND,
        finalTitle: "Veltra Post | Confirm delivery address",
        httpRequests: [
          { method: "GET", url: NEW_LINK, status: 302, note: `0 bytes; Location: ${LAND}` },
          { method: "GET", url: LAND, status: 200, note: "text/html, 7,342 bytes; Server: Apache; requested with an iPhone user agent" },
          { method: "GET", url: CSS, status: 200, note: "text/css, 4.3 KB" },
        ],
        formAction: `${KIT}/9DW7RX/address`,
        screenshotNote:
          "A page with a dark blue 'Veltra Post' block and a lime bar. Heading 'Confirm your delivery address', parcel 'VP 7350 2186 04', fields for full name, street, postcode, town and mobile number, button 'Confirm'.",
      },
      {
        url: MZ_LINK,
        redirects: [
          { url: MZ_LINK, status: 302 },
          { url: MZ_LAND, status: 200 },
        ],
        finalUrl: MZ_LAND,
        finalTitle: "Veltra Post | Confirm delivery address",
        httpRequests: [
          { method: "GET", url: MZ_LINK, status: 302, note: `0 bytes; Location: ${MZ_LAND}` },
          { method: "GET", url: MZ_LAND, status: 200, note: "text/html, 7,342 bytes; Server: Apache; requested with an iPhone user agent" },
        ],
        formAction: MZ_ADDRESS,
        screenshotNote: "The same address form, for parcel 'VP 2914 6083 57'.",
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
          "Veltra Post help page 'How we contact you'. Text: 'Our delivery texts come from the sender name VeltraPost. Our tracking links look like https://vltr.post/t/ followed by a short code and open your parcel on veltrapost.com. " +
          "To change a delivery, open the tracking page or the Veltra Post app. For a parcel from outside the EU you may also get a text about import charges: that link looks like https://vltr.post/i/ followed by a short code and opens the charges on veltrapost.com.'",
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
          { engine: "Kestrel", verdict: "suspicious", note: "Category: URL shortener" },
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
        domain: "torvanel-ceramics.com",
        registered: "2014-04-11",
        registrar: "Tucows Domains Inc.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.serrabel-dns.net", "ns2.serrabel-dns.net"],
        mx: ["10 mail.torvanel-ceramics.com"],
        a: ["203.0.113.219"],
        asn: "AS64675 (Serrabel Netservices Lda, PT)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "suspicious", note: "2 URLs under /wp-content/plugins/ reported since 2026-12-07" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Arts and crafts", "Shopping"],
        firstSeen: "2014-05-02",
        cert: {
          issuer: "Let's Encrypt YE1",
          subject: "CN=torvanel-ceramics.com",
          san: ["torvanel-ceramics.com", "www.torvanel-ceramics.com"],
          notBefore: "2026-10-21T02:09:33Z",
          notAfter: "2027-01-19T02:09:32Z",
          ctFirstSeen: "2026-10-21",
        },
      },
    ],
    ips: [
      {
        ip: "203.0.113.219",
        asn: "AS64675 (Serrabel Netservices Lda)",
        country: "Portugal",
        rdns: "sh-219.serrabel-dns.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated", note: "Shared web hosting; 340 domains resolve here" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-08 08:14:31", user: NH, host: "SLS-IPH-014", clientIp: "10.40.9.114", method: "GET", url: TODAY_LINK, status: 301, bytes: 363, location: "https://www.veltrapost.com/track/VP6031448219?src=sms", action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e2", time: "2026-12-08 08:14:32", user: NH, host: "SLS-IPH-014", clientIp: "10.40.9.114", method: "GET", url: "https://www.veltrapost.com/track/VP6031448219?src=sms", status: 200, bytes: 59812, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e3", time: "2026-12-08 09:38:55", user: NH, host: "SLS-IPH-014", clientIp: "10.40.9.114", method: "GET", url: NEW_LINK, status: 302, bytes: 357, location: LAND, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e4", time: "2026-12-08 09:38:55", user: NH, host: "SLS-IPH-014", clientIp: "10.40.9.114", method: "GET", url: LAND, status: 200, bytes: 7581, action: "allowed", userAgent: IOS_UA, category: "Shopping" },
      { spot: "e5", time: "2026-12-08 09:38:56", user: NH, host: "SLS-IPH-014", clientIp: "10.40.9.114", method: "GET", url: CSS, status: 200, bytes: 4410, action: "allowed", userAgent: IOS_UA, category: "Shopping" },
      { spot: "e6", time: "2026-12-08 09:51:16", user: MZ, host: "SLS-IPH-022", clientIp: "10.40.9.122", method: "GET", url: MZ_LINK, status: 302, bytes: 282, location: MZ_LAND, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e7", time: "2026-12-08 09:51:17", user: MZ, host: "SLS-IPH-022", clientIp: "10.40.9.122", method: "GET", url: MZ_LAND, status: 200, bytes: 7577, action: "allowed", userAgent: IOS_UA, category: "Shopping" },
      { spot: "e8", time: "2026-12-08 09:52:40", user: MZ, host: "SLS-IPH-022", clientIp: "10.40.9.122", method: "POST", url: MZ_ADDRESS, status: 302, bytes: 283, requestBytes: 247, location: NEW_FEE, action: "allowed", userAgent: IOS_UA, category: "Shopping" },
      { spot: "e9", time: "2026-12-08 09:52:41", user: MZ, host: "SLS-IPH-022", clientIp: "10.40.9.122", method: "GET", url: NEW_FEE, status: 200, bytes: 9361, action: "allowed", userAgent: IOS_UA, category: "Shopping" },
      { spot: "e10", time: "2026-12-08 09:54:06", user: MZ, host: "SLS-IPH-022", clientIp: "10.40.9.122", method: "POST", url: NEW_FEE, status: 302, bytes: 302, requestBytes: 389, location: NEW_DONE, action: "allowed", userAgent: IOS_UA, category: "Shopping" },
      { spot: "e11", time: "2026-12-08 09:54:07", user: MZ, host: "SLS-IPH-022", clientIp: "10.40.9.122", method: "GET", url: NEW_DONE, status: 200, bytes: 2447, action: "allowed", userAgent: IOS_UA, category: "Shopping" },
      { spot: "e12", time: "2026-12-08 10:03:12", user: "p.kos@sotlavia.si", host: "SLS-IPH-009", clientIp: "10.40.9.109", method: "GET", url: "https://vltr.post/t/2QF8MB", status: 301, bytes: 346, location: "https://www.veltrapost.com/track/VP6031771904?src=sms", action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e13", time: "2026-12-08 10:03:13", user: "p.kos@sotlavia.si", host: "SLS-IPH-009", clientIp: "10.40.9.109", method: "GET", url: "https://www.veltrapost.com/track/VP6031771904?src=sms", status: 200, bytes: 58210, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
    ],
    businessRecords: [
      {
        spot: "e14",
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
        spot: "e15",
        system: "Purchasing (carrier accounts)",
        title: "Veltra Post business account VP-SI-20418",
        fields: [
          { k: "Account since", v: "2019-06-03" },
          { k: "Notification texts", v: "Sender ID 'VeltraPost' to the ordering staff member's company mobile" },
          { k: "Links in texts", v: "vltr.post/t/<code> (tracking pages on www.veltrapost.com)" },
          { k: "Carrier's page on its texts", v: "https://www.veltrapost.com/help/texts" },
          { k: "Charges", v: "Invoiced monthly to the account; no card payments" },
        ],
      },
      {
        spot: "e16",
        system: "Expense and card platform (finance, card ending 2290)",
        title: "Authorisations today, card ending 2290 (holder m.zajc, warehouse; courier and freight charges)",
        fields: [
          { k: "2026-12-08 09:54:14", v: "Mobile wallet token request for card **** **** **** 2290 from a phone not registered to the holder (device name 'iPhone', wallet account created 2026-12-08); card added by manual entry (card number, expiry and security code typed, all three matched); one-time code sent by SMS to the holder's mobile on file; code not entered within 10 minutes, token not activated" },
          { k: "2026-12-08 10:06:48", v: "EUR 1,186.00, card **** **** **** 2290, merchant 'KORVINA TECH STORE', merchant order reference KT-558104, card not present, expiry and security code matched, declined (3-D Secure not completed)" },
          { k: "2026-12-08 10:07:31", v: "EUR 1,186.00, card **** **** **** 2290, merchant 'KORVINA TECH STORE', merchant order reference KT-558117, card not present, expiry and security code matched, declined (3-D Secure not completed)" },
          { k: "Card on file at the issuer", v: "**** **** **** 2290, expiry 09/28, holder M ZAJC; the card is a physical card kept by the holder; no wallet token was active before today" },
        ],
      },
      {
        spot: "e17",
        system: "Telvio Business portal (company mobile lines, SMS records)",
        title: "Texts received today with the sender ID 'VeltraPost' on company lines",
        fields: [
          { k: "2026-12-08 08:12:03", v: "to SLS-IPH-014 (n.hribar), sender ID VeltraPost, 1 segment, delivered" },
          { k: "2026-12-08 09:37:22", v: "to SLS-IPH-014 (n.hribar), sender ID VeltraPost, 1 segment, delivered" },
          { k: "2026-12-08 09:49:58", v: "to SLS-IPH-022 (m.zajc), sender ID VeltraPost, 1 segment, delivered" },
          { k: "2026-12-08 10:01:40", v: "to SLS-IPH-009 (p.kos), sender ID VeltraPost, 1 segment, delivered" },
          { k: "Content", v: "Not kept: the carrier records sender, line, time and size only. The company phones keep no log of texts either (the device management profile collects no message data); the only copy of a text is on the phone that received it." },
          { k: "Routing", v: "The portal shows the label the sender chose, not which SMS gateway submitted the text." },
        ],
      },
    ],
  },
};
