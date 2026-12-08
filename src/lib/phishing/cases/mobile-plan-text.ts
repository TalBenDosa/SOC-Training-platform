import type { PhishCase } from "../types";

const OLD_LINK = "https://telvanta.nl/k/50gb?c=TV21";
const NEW_LINK = "https://telvanta.nl/u5g?c=TX93";

export const case_: PhishCase = {
  id: "mobile-plan-text",
  title: "Mobile plan offer",
  channel: "sms",
  level: "intermediate",
  company: "medcore",
  brief:
    "p.hoekstra (Physician) reported two texts on her hospital-issued Android phone at 12:52. She says she has never been a TelVanta customer " +
    "and asks whether she should open the link to make them stop. Work the report: decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "4411",
    senderSpot: "s1",
    device: "android",
    messages: [
      {
        from: "them",
        time: "Fri 21 Nov, 18:05",
        inl: [
          { t: "spot", spot: "s2", text: "TelVanta:" },
          " ",
          { t: "spot", spot: "s3", text: "Switch to TelVanta and get 50 GB for EUR 12.50/month." },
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
          { t: "spot", spot: "s6", text: "TelVanta:" },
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
    urls: [
      {
        url: OLD_LINK,
        redirects: [
          { url: OLD_LINK, status: 302 },
          { url: "https://www.telvanta.nl/abonnementen/50gb?utm_source=sms&utm_medium=promo&utm_campaign=TV21", status: 200 },
        ],
        finalUrl: "https://www.telvanta.nl/abonnementen/50gb?utm_source=sms&utm_medium=promo&utm_campaign=TV21",
        finalTitle: "50 GB SIM-only | TelVanta",
        httpRequests: [
          { method: "GET", url: OLD_LINK, status: 302, note: "Location on www.telvanta.nl" },
          { method: "GET", url: "https://www.telvanta.nl/abonnementen/50gb?utm_source=sms&utm_medium=promo&utm_campaign=TV21", status: 200, note: "text/html, 74 KB" },
        ],
        screenshotNote: "TelVanta product page for a 50 GB SIM-only plan. The order button leads to the normal checkout on www.telvanta.nl. Nothing is asked on the landing page.",
      },
      {
        url: NEW_LINK,
        redirects: [
          { url: NEW_LINK, status: 302 },
          { url: "https://www.telvanta.nl/abonnementen/unlimited-5g?utm_source=sms&utm_medium=promo&utm_campaign=TX93", status: 200 },
        ],
        finalUrl: "https://www.telvanta.nl/abonnementen/unlimited-5g?utm_source=sms&utm_medium=promo&utm_campaign=TX93",
        finalTitle: "Unlimited 5G | TelVanta",
        httpRequests: [
          { method: "GET", url: NEW_LINK, status: 302, note: "Location on www.telvanta.nl" },
          { method: "GET", url: "https://www.telvanta.nl/abonnementen/unlimited-5g?utm_source=sms&utm_medium=promo&utm_campaign=TX93", status: 200, note: "text/html, 77 KB" },
        ],
        screenshotNote:
          "TelVanta product page: 'Unlimited 5G, EUR 9.99 per month for 6 months, then EUR 27.50'. Order button to the carrier's own checkout. " +
          "No sign-in, no card form and no download on the landing page.",
      },
    ],
    domains: [
      {
        domain: "telvanta.nl",
        registered: "1999-06-02",
        registrar: "Realtime Register B.V.",
        registrant: "TelVanta Nederland B.V.",
        nameServers: ["ns1.telvanta.nl", "ns2.telvanta.nl", "ns3.telvanta.net"],
        mx: ["10 mx1.telvanta.nl", "20 mx2.telvanta.nl"],
        spf: "v=spf1 ip4:198.51.100.40/30 include:_spf.sendrift.net -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@telvanta.nl",
        a: ["198.51.100.41"],
        asn: "AS64525 (TelVanta Nederland B.V., NL)",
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
          subject: "CN=telvanta.nl, O=TelVanta Nederland B.V.",
          san: ["telvanta.nl", "www.telvanta.nl"],
          notBefore: "2026-03-18",
          notAfter: "2027-04-17",
          ctFirstSeen: "2026-03-18",
        },
      },
    ],
  },
  skills: ["Spam versus phishing", "Short codes and opt-out", "Following a link chain to its owner", "When not to raise an incident"],
};
