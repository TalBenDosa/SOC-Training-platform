import type { PhishCase } from "../types";

const OLD_LINK = "https://vltr.post/t/5RB8JP";
const OLD_TRACK = "https://www.veltrapost.com/track/VP5108836227?src=sms";
const SHIP_LINK = "https://vltr.post/t/2MX6CW";
const SHIP_TRACK = "https://www.veltrapost.com/track/VP7741205863?src=sms";
const PAY_LINK = "https://vltr.post/i/7KD4QM";
const CHARGES = "https://www.veltrapost.com/import/VP7741205863?k=7KD4QM&src=sms";
const CHARGES_API = "https://api.veltrapost.com/v2/import/VP7741205863/charges";
const PAY_POST = "https://www.veltrapost.com/import/VP7741205863/pay";
const CHECKOUT = "https://checkout.paylio.money/s/plc_7Hq2Rk9WmT4xNb3Z";
const CHECKOUT_JS = "https://static.paylio.money/checkout/checkout.4f9a1c.js";
const CHECKOUT_CONFIRM = "https://checkout.paylio.money/api/s/plc_7Hq2Rk9WmT4xNb3Z/confirm";
const HELP_IMPORT = "https://www.veltrapost.com/help/import-charges";
const IOS_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Mobile/15E148 Safari/604.1";
const NA = "n.alberola@olvarenca.es";
const PHONE = "HVO-IPH-031";

export const case_: PhishCase = {
  id: "import-charges-text",
  title: "Courier charges text",
  channel: "sms",
  level: "advanced",
  org: { name: "Hospital Veterinario Olvarenca", sector: "Veterinary hospital (small animal surgery and emergency care)", country: "Spain", size: "about 140 staff", mailPlatform: "Google Workspace", domain: "olvarenca.es" },
  brief:
    "n.alberola (Purchasing and Stores Coordinator) sent the SOC a screenshot of the Veltra Post thread on her company iPhone (HVO-IPH-031) at 09:04. Her words: " +
    "'Veltra Post says we owe EUR 416.77 before they deliver the kennel parts order for the new isolation ward. I tapped the link and got as far as a card payment page, then stopped. Fee texts from couriers are a well-known trick, so I want to check first. Should I pay it, and if so, how?' " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "VeltraPost",
    senderSpot: "s1",
    device: "ios",
    messages: [
      {
        from: "them",
        time: "Thu 19 Nov 11:06",
        inl: [
          { t: "spot", spot: "s2", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s3", text: "Your parcel VP 5108 8362 27 from Sarvelha Vet Supplies has been delivered to the reception desk." },
          " Proof of delivery: ",
          { t: "link", spot: "s4", text: OLD_LINK, href: OLD_LINK },
        ],
      },
      {
        from: "them",
        time: "Fri 4 Dec 17:24",
        inl: [
          { t: "spot", spot: "s5", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s6", text: "Your parcel VP 7741 2058 63 from Pellmarsh Kennel Systems" },
          " ",
          { t: "spot", spot: "s7", text: "is on its way from the United Kingdom." },
          " Track: ",
          { t: "link", spot: "s8", text: SHIP_LINK, href: SHIP_LINK },
          " ",
          { t: "spot", spot: "s9", text: "Delivery texts can be switched off in the Veltra Post app." },
        ],
      },
      {
        from: "them",
        time: "Today 08:47",
        inl: [
          { t: "spot", spot: "s10", text: "VeltraPost:" },
          " ",
          { t: "spot", spot: "s11", text: "Your parcel VP 7741 2058 63 from Pellmarsh Kennel Systems" },
          " ",
          { t: "spot", spot: "s12", text: "has cleared customs in Spain." },
          " ",
          { t: "spot", spot: "s13", text: "Import charges of EUR 416.77 (import VAT and clearance fee)" },
          " ",
          { t: "spot", spot: "s14", text: "must be paid before we can deliver it." },
          " ",
          { t: "spot", spot: "s15", text: "View and pay:" },
          " ",
          { t: "link", spot: "s16", text: PAY_LINK, href: PAY_LINK },
          " ",
          { t: "spot", spot: "s17", text: "Unpaid parcels are returned to the sender after Tue 22 Dec." },
        ],
      },
    ],
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "n.alberola", role: "Purchasing and stores coordinator (sent the screenshot)" },
      { user: "r.soriano", role: "Hospital director" },
    ],
    phoneLogs: "Texts are not logged on the phone or by IT: the thread on her phone is the only copy. Web traffic from company phones goes through the proxy (Proxy logs).",
    urls: [
      {
        url: OLD_LINK,
        redirects: [
          { url: OLD_LINK, status: 301 },
          { url: OLD_TRACK, status: 200 },
        ],
        finalUrl: OLD_TRACK,
        finalTitle: "Track parcel VP 5108 8362 27 | Veltra Post",
        httpRequests: [
          { method: "GET", url: OLD_LINK, status: 301, note: `Location: ${OLD_TRACK}` },
          { method: "GET", url: OLD_TRACK, status: 200, note: "text/html, 59 KB" },
        ],
        screenshotNote: "Tracking page: 'Delivered 19 Nov 11:04, signed by RECEPTION', sender Sarvelha Vet Supplies, Portugal. No forms.",
      },
      {
        url: SHIP_LINK,
        redirects: [
          { url: SHIP_LINK, status: 301 },
          { url: SHIP_TRACK, status: 200 },
        ],
        finalUrl: SHIP_TRACK,
        finalTitle: "Track parcel VP 7741 2058 63 | Veltra Post",
        httpRequests: [
          { method: "GET", url: SHIP_LINK, status: 301, note: `Location: ${SHIP_TRACK}` },
          { method: "GET", url: SHIP_TRACK, status: 200, note: "text/html, 57 KB" },
          { method: "GET", url: "https://api.veltrapost.com/v2/shipments/VP7741205863/events", status: 200, note: "application/json, 3.0 KB, called by the page" },
        ],
        screenshotNote:
          "Veltra Post tracking page for VP 7741 2058 63, sender Pellmarsh Kennel Systems, United Kingdom, destination shown only as 'Valencia'. Events: '4 Dec 17:18 Collected', '7 Dec 06:40 Arrived at the Madrid import hub', '8 Dec 07:52 Cleared by customs', '8 Dec 08:46 Import charges due: EUR 416.77'. " +
          "A yellow box 'Import charges due' with a button 'View and pay'.",
      },
      {
        url: PAY_LINK,
        redirects: [
          { url: PAY_LINK, status: 301 },
          { url: CHARGES, status: 200 },
        ],
        finalUrl: CHARGES,
        finalTitle: "Import charges for parcel VP 7741 2058 63 | Veltra Post",
        httpRequests: [
          { method: "GET", url: PAY_LINK, status: 301, note: `Location: ${CHARGES}` },
          { method: "GET", url: CHARGES, status: 200, note: "text/html, 46 KB; Strict-Transport-Security: max-age=31536000" },
          { method: "GET", url: CHARGES_API, status: 200, note: "application/json, 1.9 KB, called by the page" },
        ],
        formAction: PAY_POST,
        screenshotNote:
          "Veltra Post page 'Import charges for parcel VP 7741 2058 63', sender Pellmarsh Kennel Systems, United Kingdom, destination shown only as 'Valencia', customs declaration MRN 26ES00461KX71938B3. " +
          "Table: 'Import VAT (IVA 21 percent of EUR 1,910.00) EUR 401.10', 'Import duty EUR 0.00 (preferential origin: United Kingdom)', 'Customs clearance fee EUR 12.95', 'VAT on the fee (21 percent) EUR 2.72', 'Total EUR 416.77'. " +
          "Buttons 'Pay EUR 416.77' and 'Pay in the Veltra Post app', a link 'How import charges work' and the line 'Card payments are handled by our payment provider Paylio'.",
      },
      {
        url: CHECKOUT,
        finalUrl: CHECKOUT,
        finalTitle: "Pay Veltra Post N.V. | Paylio Checkout",
        httpRequests: [
          { method: "GET", url: CHECKOUT, status: 200, note: "text/html, 62 KB; opened directly from the proxy row of HVO-IPH-031; session open until 2026-12-09 08:54 CET" },
          { method: "GET", url: CHECKOUT_JS, status: 200, note: "application/javascript, 206 KB" },
        ],
        formAction: CHECKOUT_CONFIRM,
        screenshotNote:
          "Paylio hosted checkout on the green-and-white Paylio layout. Header 'Veltra Post N.V.', line 'Payment to Veltra Post N.V., processed by Paylio'. Item 'Import charges, parcel VP 7741 2058 63' EUR 416.77. " +
          "Fields for card number, expiry, security code and cardholder name, green pill button 'Pay EUR 416.77'. Footer 'Paylio Payments Europe S.A., 7 rue Lumen, L-1350 Luxembourg'.",
      },
      {
        url: HELP_IMPORT,
        finalUrl: HELP_IMPORT,
        finalTitle: "Import charges on parcels from outside the EU | Veltra Post",
        httpRequests: [{ method: "GET", url: HELP_IMPORT, status: 200, note: "text/html, 41 KB; Last-Modified: Mon, 02 Nov 2026 09:00:00 GMT" }],
        screenshotNote:
          "Veltra Post help page 'Import charges on parcels from outside the EU'. Text: 'When a parcel comes from outside the EU, customs charge import VAT and, where it applies, import duty. We clear the parcel as your customs representative, pay these charges for you and collect them from you before delivery, together with our clearance fee: 2.5 percent of the VAT and duty, at least EUR 12.95, plus VAT on the fee. " +
          "In Spain import VAT (IVA) is 21 percent of the customs value plus the transport to the delivery address. Once the parcel has cleared customs we text and email the receiver a link of the form https://vltr.post/i/ followed by a short code. It opens the charges for your parcel on veltrapost.com, where you pay by card through our payment provider Paylio or in the Veltra Post app. " +
          "Our other texts about a parcel carry a vltr.post link to its tracking page or to a new delivery day. Business receivers with a Veltra Post account can have the charges invoiced monthly instead. Parcels with unpaid charges are returned to the sender 14 days after customs clearance.'",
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
        domain: "paylio.money",
        registered: "2015-03-02",
        registrar: "MarkMonitor Inc.",
        registrant: "Paylio Payments Europe S.A.",
        nameServers: ["ns1.paylio.money", "ns2.paylio.money", "ns3.paylio.money"],
        mx: ["10 mx1.paylio.money", "20 mx2.paylio.money"],
        spf: "v=spf1 include:em.paylio.money -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@paylio.money",
        dkim: [{ selector: "pl2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0nGrS5IA/BHyHDQLMjVrVlm2DhS7a3XVgelawqKO0qUYSIBmzAZAfqpI03fJxiSMDf3QliC3HSWtj57J/LKfQus1jkJdog0fMQkHsLKrP3dkb8vBvOAx/y+EQq3KGWTjMmHKDlkAQGHVlYoMB5e+DQ8UIAKprSzBjCjEnaOLQZEtkH9vx0qT9nNGYSaiJOoiqsbeISNtd6QwXP64GPLp5Q3aSiC8IeecSt6/Gq5KEVfPKNVN12Buu9MyPOF/MI2ILMbqXKkN8YdGPafMb6uOwbg2KDf+RftF9kHHaT2tTHzFwowCrccGQ+70GcHxDtsRNAWJYOU7HO9Oo3MReTNwrQIDAQAB" }],
        a: ["192.0.2.130"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Online payments"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.paylio.money, O=Paylio Payments Europe S.A., C=LU",
          san: ["*.paylio.money", "paylio.money"],
          notBefore: "2026-11-03",
          notAfter: "2027-05-21",
          ctFirstSeen: "2026-11-03",
        },
      },
      {
        domain: "checkout.paylio.money",
        nameServers: ["ns1.paylio.money", "ns2.paylio.money", "ns3.paylio.money"],
        a: ["192.0.2.130"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Online payments"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.paylio.money, O=Paylio Payments Europe S.A., C=LU",
          san: ["*.paylio.money", "paylio.money"],
          notBefore: "2026-11-03",
          notAfter: "2027-05-21",
          ctFirstSeen: "2026-11-03",
        },
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-11-19 11:09:40", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: OLD_LINK, status: 301, bytes: 334, location: OLD_TRACK, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e2", time: "2026-11-19 11:09:41", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: OLD_TRACK, status: 200, bytes: 60114, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e3", time: "2026-12-04 17:31:02", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: SHIP_LINK, status: 301, bytes: 325, location: SHIP_TRACK, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e4", time: "2026-12-04 17:31:03", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: SHIP_TRACK, status: 200, bytes: 57846, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e5", time: "2026-12-08 08:52:14", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: PAY_LINK, status: 301, bytes: 344, location: CHARGES, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e6", time: "2026-12-08 08:52:15", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: CHARGES, status: 200, bytes: 47306, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e7", time: "2026-12-08 08:52:16", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: CHARGES_API, status: 200, bytes: 1912, referer: "https://www.veltrapost.com/", action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e8", time: "2026-12-08 08:54:31", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "POST", url: PAY_POST, status: 303, bytes: 612, requestBytes: 58, location: CHECKOUT, referer: CHARGES, action: "allowed", userAgent: IOS_UA, category: "Shipping and Logistics" },
      { spot: "e9", time: "2026-12-08 08:54:32", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: CHECKOUT, status: 200, bytes: 63804, referer: "https://www.veltrapost.com/", action: "allowed", userAgent: IOS_UA, category: "Financial Services" },
      { spot: "e10", time: "2026-12-08 08:54:33", user: NA, host: PHONE, clientIp: "10.37.8.31", method: "GET", url: CHECKOUT_JS, status: 200, bytes: 211442, referer: "https://checkout.paylio.money/", action: "allowed", userAgent: IOS_UA, category: "Financial Services" },
    ],
    businessRecords: [
      {
        spot: "e11",
        system: "Purchasing (ERP, purchase order)",
        title: "PO-2026-0784",
        fields: [
          { k: "Supplier", v: "Pellmarsh Kennel Systems Ltd, United Kingdom (supplier 40117, account since 2023)" },
          { k: "Items", v: "6 x stainless steel kennel doors 900 mm, 6 x kennel partition panels, 2 x fixing kits (isolation ward fit-out)" },
          { k: "Ordered by", v: "n.alberola, 2026-11-30" },
          { k: "Approved", v: "2026-11-30 by r.soriano (Hospital Director)" },
          { k: "Terms", v: "DAP Valencia (Incoterms 2020): import VAT, duty and clearance charges payable by the buyer" },
          { k: "Supplier invoice", v: "26-3318: goods EUR 1,792.00, carriage to Valencia EUR 118.00, total EUR 1,910.00" },
          { k: "Carrier / tracking", v: "Veltra Post, VP 7741 2058 63" },
          { k: "Expected", v: "2026-12-09" },
        ],
      },
      {
        spot: "e12",
        system: "Purchasing (documents filed on PO-2026-0784)",
        title: "Dispatch notice from Pellmarsh Kennel Systems Ltd, received 2026-12-04 16:52",
        fields: [
          { k: "Dispatched", v: "2026-12-04, 2 cartons, 38.5 kg" },
          { k: "Carrier / tracking", v: "Veltra Post, VP 7741 2058 63" },
          { k: "Commercial invoice", v: "26-3318, EUR 1,910.00 (goods EUR 1,792.00, carriage EUR 118.00)" },
          { k: "Origin", v: "United Kingdom (statement on origin printed on the invoice)" },
          { k: "Commodity code", v: "7326 90 98" },
          { k: "Terms", v: "'DAP Valencia. Import VAT, any duty and the carrier clearance fee are payable by the receiver. Veltra Post contacts the receiver by text and email once the parcel has cleared customs.'" },
          { k: "Carrier information", v: HELP_IMPORT },
        ],
      },
      {
        spot: "e13",
        system: "Agencia Tributaria electronic office (import declarations filed in the name of Hospital Veterinario Olvarenca)",
        title: "Import declaration MRN 26ES00461KX71938B3",
        fields: [
          { k: "Accepted", v: "2026-12-08 07:38:12" },
          { k: "Declarant", v: "Veltra Post N.V., Sucursal en España (direct representative)" },
          { k: "Consignor", v: "Pellmarsh Kennel Systems Ltd, GB" },
          { k: "Transport document", v: "VP 7741 2058 63" },
          { k: "Commodity code / origin", v: "7326 90 98 / GB, tariff preference claimed (statement on origin)" },
          { k: "Customs value", v: "EUR 1,846.00" },
          { k: "Import duty", v: "EUR 0.00" },
          { k: "VAT base (customs value plus transport to Valencia)", v: "EUR 1,910.00" },
          { k: "Import VAT 21 percent", v: "EUR 401.10, paid by the declarant" },
          { k: "Released", v: "2026-12-08 07:52:40" },
        ],
      },
      {
        spot: "e14",
        system: "Finance (purchasing card statement lines)",
        title: "Purchasing card ending 4410 (holder n.alberola): Veltra Post charges in 2026",
        fields: [
          { k: "2026-03-11", v: "'PAYLIO *VELTRA POST NV' EUR 38.42; PO-2026-0177 (supplier in Norway); import charges, receipt filed" },
          { k: "2026-09-16", v: "'PAYLIO *VELTRA POST NV' EUR 96.84; PO-2026-0512 (supplier in Switzerland); import charges, receipt filed" },
          { k: "2026-12-08 (to 09:10)", v: "No authorisation" },
        ],
      },
      {
        spot: "e15",
        system: "Finance (accounts payable procedures)",
        title: "Import charges on purchase orders",
        fields: [
          { k: "Who pays", v: "The purchaser, with the purchasing card, on the carrier's charges page; the receipt is attached to the PO" },
          { k: "Import VAT", v: "Recovered in the quarterly VAT return (Modelo 303); deferred import VAT is not used" },
          { k: "Questions", v: "Accounts payable, ext. 214" },
        ],
      },
    ],
  },
};
