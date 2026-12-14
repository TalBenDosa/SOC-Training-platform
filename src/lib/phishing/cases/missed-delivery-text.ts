import type { PhishCase } from "../types";

// Wave P (Tal 2026-12-14): the look twin of parcel-address-text. The same Veltra Post template, the same question
// from the user; only the tools tell the two apart.
const LINK = "https://vltr.post/r/2MZ7QK";
const PAGE = "https://www.veltrapost.com/redelivery/VP6120558309?src=sms";

export const case_: PhishCase = {
  id: "missed-delivery-text",
  title: "Courier delivery text",
  channel: "sms",
  level: "beginner",
  org: { name: "Glenvarra Joinery", sector: "Joinery and shopfitting workshop", country: "Ireland", size: "about 40 staff", mailPlatform: "Google Workspace", domain: "glenvarra.ie" },
  brief:
    "c.moran (Office Manager) sent the SOC mailbox a screenshot of a text she received yesterday evening on her company iPhone. Her words: " +
    "'Is this real? Can I use the link to rebook the delivery?' Decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "VeltraPost",
    senderSpot: "s1",
    device: "ios",
    messages: [
      {
        from: "them",
        time: "Mon 7 Dec, 17:52",
        inl: [
          { t: "spot", spot: "s2", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s3", text: "Your parcel VP 6120 5583 09 from Cartwell" },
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
    people: [
      { user: "c.moran", role: "Office manager (sent the screenshot)" },
    ],
    phoneLogs: "No phone logs. Texts and calls are not recorded anywhere the SOC can search, and no web proxy data covers this phone: the screenshot is the only copy of the text.",
    urls: [
      {
        url: LINK,
        redirects: [
          { url: LINK, status: 301 },
          { url: PAGE, status: 200 },
        ],
        finalUrl: PAGE,
        finalTitle: "Choose a new delivery day | Veltra Post",
        httpRequests: [
          { method: "GET", url: LINK, status: 301, note: "Location: https://www.veltrapost.com/redelivery/VP6120558309?src=sms" },
          { method: "GET", url: PAGE, status: 200, note: "text/html, 63 KB" },
          { method: "GET", url: "https://api.veltrapost.com/v2/shipments/VP6120558309/events", status: 200, note: "application/json, 2.1 KB, called by the page" },
        ],
        screenshotNote:
          "Veltra Post redelivery page for VP 6120 5583 09, sender Cartwell, destination shown only as 'Galway'. Events: '4 Dec Collected', '7 Dec 06:55 Out for delivery', '7 Dec 17:40 Delivery attempted: premises closed'. " +
          "Buttons for a new day (Tue 8 to Fri 11 Dec) and a pickup-point tab. No sign-in, no payment and no card fields; the same result with a desktop user agent.",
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
        title: "Orders and deliveries",
        fields: [
          { k: "Cartwell order 204-7781563", v: "6 x sanding belts, 2 x dust extractor filters; ordered by c.moran on 2026-12-03" },
          { k: "Carrier and tracking", v: "Veltra Post, VP 6120 5583 09" },
          { k: "Delivery address", v: "Glenvarra Joinery, Unit 7, Kilbrack Enterprise Park, Galway" },
          { k: "Workshop opening hours", v: "Mon to Fri 07:30 to 17:00" },
          { k: "Courier texts on closed orders (noted by Purchasing)", v: "Cartwell saw blades, VP 5873 0412 66: 'out for delivery' text on 18 Sep with the link vltr.post/t/9KC3WP; timber sample boards, VP 6015 2297 81: 'could not be delivered' text on 6 Nov with the link vltr.post/r/3TB6MX, rebooked for 9 Nov" },
        ],
      },
    ],
  },
};
