import type { PhishCase } from "../types";

const SHORT = "https://sniplink.cc/vP7x2";

export const case_: PhishCase = {
  id: "parcel-address-text",
  title: "Parcel delivery text",
  channel: "sms",
  level: "beginner",
  org: { name: "Corrabeg Wines", sector: "Wine importer and distributor", country: "Ireland", size: "about 25 staff", mailPlatform: "Google Workspace", domain: "corrabegwines.ie" },
  brief:
    "s.dunphy (Office Coordinator) sent the SOC mailbox a screenshot of two texts she received this morning on her company iPhone, " +
    "and asks what she should do with them. Decide what they are, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "+44 7700 900318",
    senderSpot: "s1",
    device: "ios",
    messages: [
      {
        from: "them",
        time: "Today 08:14",
        inl: [
          { t: "spot", spot: "s2", text: "Veltra Post:" },
          " ",
          { t: "spot", spot: "s3", text: "Your parcel VP-4471" },
          " ",
          { t: "spot", spot: "s4", text: "could not be delivered due to an incomplete address" },
          ". ",
          { t: "spot", spot: "s5", text: "Update your details within 12 hours or it will be returned to sender" },
          ": ",
          { t: "link", spot: "s6", text: SHORT, href: SHORT },
          " ",
          { t: "spot", spot: "s14", text: "Thank you." },
        ],
      },
      {
        from: "them",
        time: "Today 09:31",
        inl: [
          { t: "spot", spot: "s7", text: "Veltra Post" },
          ": ",
          { t: "spot", spot: "s8", text: "Final notice" },
          ". ",
          { t: "spot", spot: "s12", text: "Your parcel VP-4471" },
          " ",
          { t: "spot", spot: "s15", text: "is held at our Dublin depot" },
          ". ",
          { t: "spot", spot: "s9", text: "A redelivery fee of EUR 1.99 is unpaid" },
          ". Pay now to keep your parcel: ",
          { t: "link", spot: "s10", text: SHORT, href: SHORT },
          " ",
          { t: "spot", spot: "s11", text: "(Reply Y, then close and reopen this message to activate the link)" },
          " ",
          { t: "spot", spot: "s13", text: "Veltra Post Customer Service" },
        ],
      },
    ],
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "s.dunphy", role: "Office coordinator (sent the screenshot)" },
    ],
    phoneLogs: "No phone logs. Texts and calls are not recorded anywhere the SOC can search, and no web proxy data covers this phone: the screenshot is the only copy of the thread.",
    urls: [
      {
        url: SHORT,
        redirects: [
          { url: SHORT, status: 301 },
          { url: "https://veltra-post-redelivery.com/track/?id=VP4471", status: 302 },
          { url: "https://veltra-post-redelivery.com/track/address.php?id=VP4471", status: 200 },
        ],
        finalUrl: "https://veltra-post-redelivery.com/track/address.php?id=VP4471",
        finalTitle: "Veltra Post | Redelivery",
        httpRequests: [
          { method: "GET", url: SHORT, status: 301, note: "Location: https://veltra-post-redelivery.com/track/?id=VP4471" },
          { method: "GET", url: "https://veltra-post-redelivery.com/track/?id=VP4471", status: 302, note: "Mobile user agent (iPhone, Safari); Location: address.php?id=VP4471" },
          { method: "GET", url: "https://veltra-post-redelivery.com/track/address.php?id=VP4471", status: 200, note: "text/html, 9.8 KB" },
          { method: "GET", url: "https://veltra-post-redelivery.com/track/?id=VP4471", status: 200, note: "Repeated with a desktop user agent: text/html, 0 bytes, blank page" },
        ],
        formAction: "https://veltra-post-redelivery.com/track/api/step.php",
        screenshotNote:
          "Detonated with a mobile user agent (a desktop user agent gets an empty page). A page in Veltra Post colours asks for name, address and phone, " +
          "then a second step asks for card number, expiry date and CVV to pay a EUR 1.99 redelivery fee. No tracking data is shown for VP-4471.",
      },
    ],
    domains: [
      {
        domain: "sniplink.cc",
        registered: "2019-06-21",
        registrar: "Dynadot Inc",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dynadot.com", "ns2.dynadot.com"],
        a: ["198.51.100.152"],
        asn: "AS64539 (Corvex Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "clean", note: "Public URL shortener; destinations vary" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["URL shortener"],
        firstSeen: "2019-07-02",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=sniplink.cc",
          san: ["sniplink.cc", "www.sniplink.cc"],
          notBefore: "2026-10-28T03:11:52Z",
          notAfter: "2027-01-26T03:11:51Z",
        },
      },
      {
        domain: "veltra-post-redelivery.com",
        registered: "2026-12-07",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        a: ["203.0.113.51"],
        asn: "AS64513 (Kolvex Networks Ltd., HK)",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "Listed 2026-12-08 after user reports of SMS links; pages ask for card number, expiry and CVV" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=veltra-post-redelivery.com",
          san: ["veltra-post-redelivery.com", "www.veltra-post-redelivery.com"],
          notBefore: "2026-12-07T05:12:44Z",
          notAfter: "2027-03-07T05:12:43Z",
          ctFirstSeen: "2026-12-07",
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
        categories: ["Logistics", "Parcel delivery"],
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
          { engine: "Arclight", verdict: "malicious", note: "Hosts several domains registered in December 2026" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious" },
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
          { k: "Text sender", v: "VeltraPost (sender name); no mobile numbers" },
          { k: "Links in texts", v: "vltr.post and veltrapost.com only" },
          { k: "Redelivery", v: "Free of charge; book it in the app or at veltrapost.com/redelivery" },
          { k: "Customs or duty", v: "'Import charges on a parcel from outside the EU are shown in your account at veltrapost.com before delivery, and we text a link to them (vltr.post/i/ and a short code); pay on veltrapost.com or in the Veltra Post app.'" },
        ],
      },
      {
        spot: "e2",
        system: "Purchasing (Google Sheets order log)",
        title: "Inbound parcels this week",
        fields: [
          { k: "Expected", v: "2 cartons of sample bottles from a supplier in Porto, carrier Veltra Post, tracking VP-88301726, due Wed 09 Dec" },
          { k: "Delivery address on file", v: "Corrabeg Wines, Unit 4, Ballymount Trade Park, Dublin 12" },
        ],
      },
    ],
  },
};
