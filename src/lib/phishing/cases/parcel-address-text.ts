import type { PhishCase } from "../types";

// Wave P (Tal 2026-12-14): the text follows Veltra Post's own template word for word; only the tools tell it apart
// from its look twin missed-delivery-text.
const LINK = "https://vltr-post.com/r/8QX4ZT";
const DAY = "https://vltr-post.com/r/8QX4ZT/day";
const STEP = "https://vltr-post.com/r/api/step";
const FEE = "https://vltr-post.com/r/8QX4ZT/fee";

export const case_: PhishCase = {
  id: "parcel-address-text",
  title: "Parcel delivery text",
  channel: "sms",
  level: "beginner",
  org: { name: "Corrabeg Wines", sector: "Wine importer and distributor", country: "Ireland", size: "about 25 staff", mailPlatform: "Google Workspace", domain: "corrabegwines.ie" },
  brief:
    "s.dunphy (Office Coordinator) sent the SOC mailbox a screenshot of a text she received this morning on her company iPhone. Her words: " +
    "'Is this real? Can I use the link to rebook the delivery?' Decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "VeltraPost",
    senderSpot: "s1",
    device: "ios",
    messages: [
      {
        from: "them",
        time: "Today 08:14",
        inl: [
          { t: "spot", spot: "s2", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s3", text: "Your parcel VP 4471 0938 52 from Cartwell" },
          " ",
          { t: "spot", spot: "s4", text: "could not be delivered." },
          " ",
          { t: "spot", spot: "s5", text: "Choose a new day or a pickup point:" },
          " ",
          { t: "link", spot: "s6", text: LINK, href: LINK },
          " ",
          { t: "spot", spot: "s7", text: "Delivery texts can be switched off in the Veltra Post app." },
        ],
      },
    ],
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "s.dunphy", role: "Office coordinator (sent the screenshot)" },
    ],
    phoneLogs: "No phone logs. Texts and calls are not recorded anywhere the SOC can search, and no web proxy data covers this phone: the screenshot is the only copy of the text.",
    urls: [
      {
        url: LINK,
        redirects: [
          { url: LINK, status: 302 },
          { url: DAY, status: 200 },
        ],
        finalUrl: DAY,
        finalTitle: "Veltra Post | Choose a delivery day",
        httpRequests: [
          { method: "GET", url: LINK, status: 302, note: "Mobile user agent (iPhone, Safari); Location: /r/8QX4ZT/day" },
          { method: "GET", url: DAY, status: 200, note: "text/html, 11.2 KB, Server: nginx" },
          { method: "POST", url: STEP, status: 200, note: "Request body: step=address&name=Test&street=1+Test+Street&city=Dublin&phone=%2B353000000000 (sandbox test values); response {\"next\":\"fee\",\"amount\":\"1.99\",\"currency\":\"EUR\"}" },
          { method: "GET", url: FEE, status: 200, note: "text/html, 7.4 KB; heading 'Redelivery fee EUR 1.99'; fields card number, expiry date, CVV; form action /r/api/step" },
          { method: "GET", url: LINK, status: 200, note: "Repeated with a desktop user agent: text/html, 0 bytes, blank page" },
        ],
        formAction: STEP,
        screenshotNote:
          "Detonated with a mobile user agent (a desktop user agent gets an empty page). A page in Veltra Post colours, headed 'Choose a new delivery day', offers three dates and a pickup-point tab, " +
          "then asks for name, address and phone. The next step reads 'Redelivery fee EUR 1.99' with fields for card number, expiry date and CVV. No tracking history is shown for the parcel. Every request of the run goes to vltr-post.com.",
      },
    ],
    domains: [
      {
        domain: "vltr-post.com",
        registered: "2026-12-07",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        a: ["203.0.113.51"],
        asn: "AS64513 (Kolvex Networks Ltd., HK)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Shipping and logistics"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=vltr-post.com",
          san: ["vltr-post.com", "www.vltr-post.com"],
          notBefore: "2026-12-07T05:12:44Z",
          notAfter: "2027-03-07T05:12:43Z",
          ctFirstSeen: "2026-12-07",
        },
      },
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
    ],
    ips: [
      {
        ip: "203.0.113.51",
        asn: "AS64513 (Kolvex Networks Ltd.)",
        country: "Hong Kong",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated", note: "Hosts several domains registered in December 2026" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    businessRecords: [
      {
        spot: "e1",
        system: "Veltra Post help centre (page saved 2026-12-08)",
        title: "Texts and calls from Veltra Post",
        fields: [
          { k: "Text sender", v: "VeltraPost (sender name)" },
          { k: "Links in texts", v: "You may get texts with a short link on vltr.post to follow a parcel or to choose a new delivery day. The link opens the parcel's page on veltrapost.com." },
          { k: "Missed delivery", v: "We text a link to choose a new day or a pickup point. You can also rebook in the Veltra Post app or at veltrapost.com/redelivery." },
          { k: "Prices", v: "Redelivery to a new day or to a pickup point: no charge (price list, December 2026)" },
        ],
      },
      {
        spot: "e2",
        system: "Purchasing (Google Sheets order log)",
        title: "Inbound parcels and deliveries",
        fields: [
          { k: "Expected", v: "2 cartons of sample bottles from a supplier in Porto, carrier Veltra Post, tracking VP 8830 1726 04, due Wed 09 Dec" },
          { k: "Other open orders", v: "None (last Cartwell order: office supplies, delivered 14 Oct)" },
          { k: "Courier texts on closed orders (noted by Purchasing)", v: "Cartwell office supplies, VP 5502 8813 47: 'out for delivery' text on 14 Oct with the link vltr.post/t/7RN4KD; Porto samples, VP 8817 3305 12: 'could not be delivered' text on 22 Oct with the link vltr.post/r/4FD8WQ, rebooked for 23 Oct" },
          { k: "Delivery address on file", v: "Corrabeg Wines, Unit 4, Ballymount Trade Park, Dublin 12" },
        ],
      },
    ],
  },
};
