import type { PhishCase } from "../types";

const OLD_LINK = "https://telvio.eu/k/50gb?c=TV21";
const NEW_LINK = "https://telvio.eu/u5g?c=TX93";

export const case_: PhishCase = {
  id: "mobile-plan-text",
  title: "Mobile plan offer",
  channel: "sms",
  level: "beginner",
  org: { name: "Velmaren Tandzorg", sector: "Dental practice chain", country: "Netherlands", size: "about 650 staff", mailPlatform: "Exchange Online (EU region)", domain: "velmaren-tandzorg.nl" },
  brief:
    "m.verhoef (Dentist) reported two texts on her practice-issued Android phone at 12:52. She says she has never been a Telvio customer " +
    "and asks whether she should open the link to make them stop. Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "4411",
    senderSpot: "s1",
    device: "android",
    messages: [
      {
        from: "them",
        time: "Fri 20 Nov, 18:05",
        inl: [
          { t: "spot", spot: "s2", text: "Telvio:" },
          " ",
          { t: "spot", spot: "s3", text: "Switch to Telvio and get 50 GB for EUR 12.50/month." },
          " Order now: ",
          { t: "link", spot: "s4", text: OLD_LINK, href: OLD_LINK },
          " ",
          { t: "spot", spot: "s5", text: "Stop? SMS STOP to 4411" },
        ],
      },
      {
        from: "them",
        time: "Today 12:40",
        inl: [
          { t: "spot", spot: "s6", text: "Telvio:" },
          " ",
          { t: "spot", spot: "s7", text: "Exclusive for you!" },
          " ",
          { t: "spot", spot: "s8", text: "Unlimited 5G for EUR 9.99/month for the first 6 months." },
          " ",
          { t: "spot", spot: "s9", text: "Offer ends Sunday." },
          " Order now: ",
          { t: "link", spot: "s10", text: NEW_LINK, href: NEW_LINK },
          " ",
          { t: "spot", spot: "s11", text: "Stop? SMS STOP to 4411" },
        ],
      },
    ],
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "m.verhoef", role: "Dentist (reported the texts)" },
    ],
    phoneLogs: "No phone logs. Texts and calls are not recorded anywhere the SOC can search, and no web proxy data covers this phone; the asset register (Records) lists the phone, not what it received.",
    urls: [
      {
        url: OLD_LINK,
        redirects: [
          { url: OLD_LINK, status: 302 },
          { url: "https://www.telvio.eu/abonnementen/50gb?utm_source=sms&utm_medium=promo&utm_campaign=TV21", status: 200 },
        ],
        finalUrl: "https://www.telvio.eu/abonnementen/50gb?utm_source=sms&utm_medium=promo&utm_campaign=TV21",
        finalTitle: "50 GB SIM-only | Telvio",
        httpRequests: [
          { method: "GET", url: OLD_LINK, status: 302, note: "Location on www.telvio.eu" },
          { method: "GET", url: "https://www.telvio.eu/abonnementen/50gb?utm_source=sms&utm_medium=promo&utm_campaign=TV21", status: 200, note: "text/html, 74 KB" },
        ],
        screenshotNote: "Telvio product page for a 50 GB SIM-only plan. The order button leads to the normal checkout on www.telvio.eu. Nothing is asked on the landing page.",
      },
      {
        url: NEW_LINK,
        redirects: [
          { url: NEW_LINK, status: 302 },
          { url: "https://www.telvio.eu/abonnementen/unlimited-5g?utm_source=sms&utm_medium=promo&utm_campaign=TX93", status: 200 },
        ],
        finalUrl: "https://www.telvio.eu/abonnementen/unlimited-5g?utm_source=sms&utm_medium=promo&utm_campaign=TX93",
        finalTitle: "Unlimited 5G | Telvio",
        httpRequests: [
          { method: "GET", url: NEW_LINK, status: 302, note: "Location on www.telvio.eu" },
          { method: "GET", url: "https://www.telvio.eu/abonnementen/unlimited-5g?utm_source=sms&utm_medium=promo&utm_campaign=TX93", status: 200, note: "text/html, 77 KB" },
        ],
        screenshotNote:
          "Telvio product page: 'Unlimited 5G, EUR 9.99 per month for 6 months, then EUR 27.50'. Order button to the carrier's own checkout. " +
          "Landing page: password fields 0, card fields 0, files downloaded 0.",
      },
    ],
    domains: [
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
    businessRecords: [
      {
        spot: "e1",
        system: "Telvio website (page saved 2026-12-08)",
        title: "Texts from Telvio",
        fields: [
          { k: "Service and offer texts", v: "Sent from short code 4411" },
          { k: "Links in texts", v: "Links in our texts open pages on www.telvio.eu: offers, your account, and number or SIM changes." },
          { k: "Stop offer texts", v: "Send STOP to 4411 (free of charge)" },
        ],
      },
      {
        spot: "e2",
        system: "IT asset register (mobile fleet, exported 2026-12-08 13:05)",
        title: "Practice phone issued to m.verhoef",
        fields: [
          { k: "Device", v: "Android phone, practice-issued 2024-03-11" },
          { k: "Line", v: "Velmaren Tandzorg company fleet contract" },
          { k: "Telvio account or contract on this line", v: "None" },
          { k: "Number published", v: "Internal staff phone list only" },
        ],
      },
    ],
  },
};
