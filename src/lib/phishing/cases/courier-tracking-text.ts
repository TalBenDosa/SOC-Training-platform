import type { PhishCase } from "../types";

const NEW_LINK = "https://vltr.post/t/8KQ2ZM";
const OLD_LINK = "https://vltr.post/t/3JW9DA";

export const case_: PhishCase = {
  id: "courier-tracking-text",
  title: "Courier tracking text",
  channel: "sms",
  level: "intermediate",
  org: { name: "Museum Hallebrook", sector: "Museum (applied arts and design)", country: "Netherlands", size: "about 180 staff", mailPlatform: "Google Workspace", domain: "museumhallebrook.nl" },
  brief:
    "l.vermeulen (Collections Technician) sent the SOC a screenshot of a text on her company iPhone at 08:40 and asks whether she can open the link. She says she ordered spare display lighting from Northbeam Electronics last week for the museum workshop. " +
    "Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "VeltraPost",
    senderSpot: "s1",
    device: "ios",
    messages: [
      {
        from: "them",
        time: "Fri 13 Nov, 16:22",
        inl: [
          { t: "spot", spot: "s2", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s3", text: "Your parcel VP 3917 5520 48 from Halvard Interiors has been delivered to the reception desk." },
          " Proof of delivery: ",
          { t: "link", spot: "s4", text: OLD_LINK, href: OLD_LINK },
        ],
      },
      {
        from: "them",
        time: "Today 08:31",
        inl: [
          { t: "spot", spot: "s5", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s6", text: "Your parcel VP 4108 3392 71 from Northbeam Electronics" },
          " ",
          { t: "spot", spot: "s7", text: "is out for delivery today between 10:00 and 13:00." },
          " ",
          { t: "spot", spot: "s8", text: "Track or change delivery:" },
          " ",
          { t: "link", spot: "s9", text: NEW_LINK, href: NEW_LINK },
          " ",
          { t: "spot", spot: "s10", text: "Delivery texts can be switched off in the Veltra Post app." },
        ],
      },
    ],
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "l.vermeulen", role: "Collections technician, museum workshop (sent the screenshot)" },
    ],
    phoneLogs: "No phone logs. Texts and calls are not recorded anywhere the SOC can search, and no web proxy data covers this phone: the screenshot is the only copy of the text.",
    urls: [
      {
        url: NEW_LINK,
        redirects: [
          { url: NEW_LINK, status: 301 },
          { url: "https://www.veltrapost.com/track/VP4108339271?src=sms", status: 200 },
        ],
        finalUrl: "https://www.veltrapost.com/track/VP4108339271?src=sms",
        finalTitle: "Track parcel VP 4108 3392 71 | Veltra Post",
        httpRequests: [
          { method: "GET", url: NEW_LINK, status: 301, note: "Location: https://www.veltrapost.com/track/VP4108339271?src=sms" },
          { method: "GET", url: "https://www.veltrapost.com/track/VP4108339271?src=sms", status: 200, note: "text/html, 58 KB" },
          { method: "GET", url: "https://api.veltrapost.com/v2/shipments/VP4108339271/events", status: 200, note: "application/json, 2.3 KB, called by the page" },
        ],
        screenshotNote:
          "Veltra Post tracking page: 'Out for delivery, estimated 10:00 to 13:00', sender Northbeam Electronics, destination shown only as 'Haarlem'. " +
          "Buttons to leave the parcel with a neighbour or move it to a pickup point. No sign-in, no payment, no form asking for card or personal data.",
      },
      {
        url: OLD_LINK,
        redirects: [
          { url: OLD_LINK, status: 301 },
          { url: "https://www.veltrapost.com/track/VP3917552048?src=sms", status: 200 },
        ],
        finalUrl: "https://www.veltrapost.com/track/VP3917552048?src=sms",
        finalTitle: "Track parcel VP 3917 5520 48 | Veltra Post",
        httpRequests: [
          { method: "GET", url: OLD_LINK, status: 301, note: "Location: https://www.veltrapost.com/track/VP3917552048?src=sms" },
          { method: "GET", url: "https://www.veltrapost.com/track/VP3917552048?src=sms", status: 200, note: "text/html, 61 KB" },
        ],
        screenshotNote: "Tracking page: 'Delivered 13 Nov 16:20, signed by RECEPTION', with a photo of the parcel at a reception desk. No forms.",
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
        system: "Purchasing (order log)",
        title: "PO-2026-1187",
        fields: [
          { k: "Supplier", v: "Northbeam Electronics" },
          { k: "Items", v: "12 x LED track spotlights, 2 x dimmer modules" },
          { k: "Ordered by", v: "l.vermeulen, 2026-12-01" },
          { k: "Carrier", v: "Veltra Post" },
          { k: "Tracking", v: "VP 4108 3392 71" },
          { k: "Delivery address", v: "Museum Hallebrook, workshop entrance, Haarlem" },
        ],
      },
      {
        spot: "e2",
        system: "Purchasing (order log)",
        title: "PO-2026-1052",
        fields: [
          { k: "Supplier", v: "Halvard Interiors" },
          { k: "Items", v: "Display plinths for the winter exhibition" },
          { k: "Carrier", v: "Veltra Post" },
          { k: "Tracking", v: "VP 3917 5520 48" },
          { k: "Status", v: "Received at reception 2026-11-13" },
        ],
      },
    ],
  },
};
