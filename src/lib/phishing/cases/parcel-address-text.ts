import type { PhishCase } from "../types";

const SHORT = "https://sniplink.cc/vP7x2";

export const case_: PhishCase = {
  id: "parcel-address-text",
  title: "Parcel delivery text",
  channel: "sms",
  level: "beginner",
  company: "globallogis",
  brief:
    "k.bauer (Logistics Coordinator) sent the SOC mailbox a screenshot of two texts she received this morning on her company iPhone, " +
    "and asks what she should do with them. Decide what they are, flag what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "+44 7451 203988",
    senderSpot: "s1",
    device: "ios",
    messages: [
      {
        from: "them",
        time: "Tue 08:14",
        inl: [
          { t: "spot", spot: "s2", text: "Veltra Post:" },
          " ",
          { t: "spot", spot: "s3", text: "Your parcel GL-4471" },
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
        time: "Tue 09:31",
        inl: [
          { t: "spot", spot: "s7", text: "Veltra Post" },
          ": ",
          { t: "spot", spot: "s8", text: "Final notice" },
          ". ",
          { t: "spot", spot: "s12", text: "Your parcel GL-4471 is held at our Frankfurt depot" },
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
    urls: [
      {
        url: SHORT,
        redirects: [
          { url: SHORT, status: 301 },
          { url: "https://veltra-post-redelivery.com/track/?id=GL4471", status: 302 },
          { url: "https://veltra-post-redelivery.com/track/address.php?id=GL4471", status: 200 },
        ],
        finalUrl: "https://veltra-post-redelivery.com/track/address.php?id=GL4471",
        finalTitle: "Veltra Post | Redelivery",
        screenshotNote:
          "Detonated with a mobile user agent (a desktop user agent gets an empty page). A page in Veltra Post colours asks for name, address and phone, " +
          "then a second step asks for card number, expiry date and CVV to pay a EUR 1.99 redelivery fee. No tracking data is shown for GL-4471.",
      },
    ],
    domains: [
      {
        domain: "sniplink.cc",
        registered: "2019-06-21",
        registrar: "Dynadot Inc",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dynadot.com", "ns2.dynadot.com"],
        a: ["203.0.113.50"],
        asn: "AS64513 (Kolvex Networks Ltd., HK)",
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
          issuer: "Let's Encrypt R10",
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
          { engine: "Arclight", verdict: "malicious", note: "Parcel redelivery smishing kit, card collection" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; contains a courier brand name" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt R11",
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
      },
    ],
    ips: [
      {
        ip: "203.0.113.51",
        asn: "AS64513 (Kolvex Networks Ltd.)",
        country: "Hong Kong",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "Hosts several courier-themed card collection pages" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
  },
  skills: ["Smishing lures", "Expanding short links", "Sender numbers versus brand sender IDs", "Small-fee card harvesting"],
};
