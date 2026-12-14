import type { PhishCase } from "../types";

const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
const UA_TRAVEL = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const UA_NOV = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
const NB = "KM-NB-0112";
const NB_TRAVEL = "KM-NB-0148";

export const case_: PhishCase = {
  id: "card-payment-check-text",
  title: "Card payment text thread",
  channel: "sms",
  level: "expert",
  org: { name: "Kornhaupt Messebau", sector: "Exhibition stand builder (trade fair stands, events abroad)", country: "Germany", size: "about 210 staff", mailPlatform: "Exchange Online (Germany region)", domain: "kornhaupt-messebau.de" },
  brief:
    "s.oberdiek (Travel and Card Coordinator) brought her company iPhone to the SOC desk at 10:08. The thread is with Orvane Bank, which issues the Kornhaupt Messebau corporate cards; she holds the company's central travel card and administers the employee cards in Orvane Business Online. " +
    "She did not make the payment in today's texts. At 09:55 a man called from +49 69 90009 770, read out the payment and asked whether she recognised it; she said she would check and call back, and hung up. Her question: 'Do I answer Y, N, or nothing at all?' " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "OrvaneBank",
    senderSpot: "s1",
    device: "ios",
    messages: [
      { from: "them", time: "Wed 25 Nov 11:40", inl: [
        { t: "spot", spot: "s2", text: "OrvaneBank: 306 418 is your code to sign in to Orvane Business Online." },
        " ",
        { t: "spot", spot: "s3", text: "Never share this code. Orvane Bank staff will never ask you for it." },
      ] },
      { from: "them", time: "Thu 3 Dec 19:22", inl: [
        "OrvaneBank: Card payment of ",
        { t: "spot", spot: "s4", text: "EUR 412.90 at RHEINRAIL ONLINE" },
        " with your ",
        { t: "spot", spot: "s5", text: "corporate card ending 2716" },
        ". Not you? Call ",
        { t: "spot", spot: "s6", text: "+49 69 90009 770" },
        " (also on the back of your card).",
      ] },
      { from: "them", time: "Today 09:51", inl: [
        "OrvaneBank: ",
        { t: "spot", spot: "s7", text: "We have held a card payment" },
        " of ",
        { t: "spot", spot: "s8", text: "EUR 3,486.40 at TILMARA BAY HOTEL DUBAI AE" },
        " with your ",
        { t: "spot", spot: "s9", text: "corporate card ending 2716" },
        ". ",
        { t: "spot", spot: "s10", text: "Was this you? Reply Y or N to 80770." },
        " ",
        { t: "spot", spot: "s11", text: "Our card security team may also call you from +49 69 90009 770." },
        " ",
        { t: "spot", spot: "s12", text: "We will never ask you for a code, your PIN or your password." },
      ] },
      { from: "them", time: "Today 10:04", inl: [
        "OrvaneBank: ",
        { t: "spot", spot: "s13", text: "Following our call:" },
        " the card payment of EUR 3,486.40 with your corporate card ending 2716 ",
        { t: "spot", spot: "s14", text: "stays on hold until you confirm it" },
        ". Reply Y or N to 80770 or call +49 69 90009 770. ",
        { t: "spot", spot: "s15", text: "Unconfirmed payments are declined at 18:00 today." },
      ] },
    ],
  },
  tools: {
    phoneLogs: "Texts and calls are not logged on the phone or by IT: the thread on her phone and the bank's Messages export (Records) are the only copies of the texts. Web traffic from company devices goes through the proxy (Proxy logs).",
    people: [
      { user: "s.oberdiek", role: "Travel and card coordinator, holds the central travel card (brought the phone to the SOC desk)" },
      { user: "l.kaya", role: "Site technician, stand builds abroad" },
      { user: "m.hollweg", role: "Head of Projects" },
      { user: "r.lindemeyer", role: "Finance, creates and approves bank payments; administers the bank portal users" },
      { user: "t.brauckmann", role: "Project manager, stand builds abroad" },
    ],
    urls: [],
    domains: [
      {
        domain: "orvanebank.de",
        registered: "2001-07-09",
        registrar: "DENIC eG (via Key-Systems GmbH)",
        registrant: "Orvane Bank AG",
        nameServers: ["ns1.orvanebank.de", "ns2.orvanebank.de"],
        mx: ["10 mx1.orvanebank.de", "20 mx2.orvanebank.de"],
        spf: "v=spf1 ip4:198.51.100.112/29 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@orvanebank.de",
        a: ["198.51.100.114"],
        asn: "AS64547 (Orvane Bank AG)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Banking"],
      },
    ],
    ips: [
      {
        ip: "192.0.2.86",
        asn: "AS64602 (Ammerwald Glasfaser GmbH)",
        country: "Germany",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-11-25 11:39:48", user: "s.oberdiek", host: NB, clientIp: "10.81.1.112", method: "GET", url: "https://business.orvanebank.de/login", status: 200, bytes: 41877, action: "allowed", userAgent: UA_NOV, category: "Financial Services" },
      { spot: "e2", time: "2026-11-25 11:40:02", user: "s.oberdiek", host: NB, clientIp: "10.81.1.112", method: "POST", url: "https://business.orvanebank.de/login", status: 302, bytes: 506, requestBytes: 88, location: "/login/otp", action: "allowed", userAgent: UA_NOV, category: "Financial Services" },
      { spot: "e3", time: "2026-11-25 11:40:29", user: "s.oberdiek", host: NB, clientIp: "10.81.1.112", method: "POST", url: "https://business.orvanebank.de/login/otp", status: 302, bytes: 512, requestBytes: 41, location: "/cards/overview", action: "allowed", userAgent: UA_NOV, category: "Financial Services" },
      { spot: "e4", time: "2026-11-25 11:43:15", user: "s.oberdiek", host: NB, clientIp: "10.81.1.112", method: "GET", url: "https://business.orvanebank.de/cards/2716/transactions/export?from=2026-11-01&to=2026-11-24&format=csv", status: 200, bytes: 18342, action: "allowed", userAgent: UA_NOV, category: "Financial Services" },
      { spot: "e5", time: "2026-11-25 11:47:02", user: "s.oberdiek", host: NB, clientIp: "10.81.1.112", method: "GET", url: "https://business.orvanebank.de/logout", status: 302, bytes: 388, location: "/login", action: "allowed", userAgent: UA_NOV, category: "Financial Services" },
      { spot: "e6", time: "2026-12-08 07:58:10", user: "s.oberdiek", host: NB, clientIp: "10.81.1.112", method: "GET", url: "https://intranet.kornhaupt-messebau.de/", status: 200, bytes: 27406, action: "allowed", userAgent: UA, category: "Business" },
      { spot: "e7", time: "2026-12-08 09:37:44", user: "s.oberdiek", host: NB, clientIp: "10.81.1.112", method: "GET", url: "https://erp.kornhaupt-messebau.de/travel/expenses?status=submitted", status: 200, bytes: 96218, action: "allowed", userAgent: UA, category: "Business" },
      { spot: "e8", time: "2026-12-08 09:46:55", user: "t.brauckmann", host: NB_TRAVEL, clientIp: "10.81.1.148", method: "GET", url: "https://travel.kornhaupt-messebau.de/hotels/search?city=DXB&in=2027-01-12&out=2027-01-19&rooms=2&trip=TR-2026-0412", status: 200, bytes: 211740, action: "allowed", userAgent: UA_TRAVEL, category: "Business" },
      { spot: "e9", time: "2026-12-08 09:50:21", user: "t.brauckmann", host: NB_TRAVEL, clientIp: "10.81.1.148", method: "POST", url: "https://travel.kornhaupt-messebau.de/bookings/BK-26-08817/checkout", status: 302, bytes: 471, requestBytes: 1264, location: "/bookings/BK-26-08817/status", action: "allowed", userAgent: UA_TRAVEL, category: "Business" },
      { spot: "e10", time: "2026-12-08 09:50:42", user: "t.brauckmann", host: NB_TRAVEL, clientIp: "10.81.1.148", method: "GET", url: "https://travel.kornhaupt-messebau.de/bookings/BK-26-08817/status", status: 200, bytes: 38115, action: "allowed", userAgent: UA_TRAVEL, category: "Business" },
      { spot: "e11", time: "2026-12-08 09:58:26", user: "s.oberdiek", host: NB, clientIp: "10.81.1.112", method: "GET", url: "https://www.orvanebank.de/business/card-security", status: 200, bytes: 52690, action: "allowed", userAgent: UA, category: "Financial Services" },
    ],
    endpointEvents: {
      source: "Microsoft Defender for Endpoint (device timeline; repeat connections of one process to one address are folded into their first row)",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e12", time: "2026-12-07 07:54:12", host: NB, user: "s.oberdiek", kind: "process", action: "ProcessCreated", process: "chrome.exe", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\"" },
        { spot: "e13", time: "2026-12-07 07:55:03", host: NB, user: "s.oberdiek", kind: "process", action: "ProcessCreated", process: "ms-teams.exe", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\WindowsApps\\MSTeams_26290.1907.4177.2418_x64__8wekyb3d8bbwe\\ms-teams.exe\"" },
        { spot: "e14", time: "2026-12-08 07:56:31", host: NB, user: "s.oberdiek", kind: "process", action: "ProcessCreated", process: "chrome.exe", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\"" },
        { spot: "e15", time: "2026-12-08 09:38:05", host: NB, user: "s.oberdiek", kind: "process", action: "ProcessCreated", process: "EXCEL.EXE", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\" \"C:\\Users\\s.oberdiek\\OneDrive - Kornhaupt Messebau\\Reisekosten\\Kartenabrechnung-2026-11.xlsx\"" },
      ],
    },
    businessRecords: [
      {
        spot: "e16",
        system: "Orvane commercial card portal (card administration, CET)",
        title: "Central travel card ending 2716 (s.oberdiek): authorisations since 2026-12-01",
        fields: [
          { k: "2026-12-01 08:12:40", v: "Authorisation RHEINRAIL ONLINE, EUR 89.90, approved; posted 2026-12-02; customer reference BK-26-08655" },
          { k: "2026-12-03 19:21:52", v: "Authorisation RHEINRAIL ONLINE, EUR 412.90, approved; posted 2026-12-04; customer reference BK-26-08702" },
          { k: "2026-12-08 09:50:38", v: "Authorisation TILMARA BAY HOTEL DUBAI AE, AED 14,700.00 (EUR 3,486.40); card not present, e-commerce; MCC 7011; acquirer country AE; customer reference BK-26-08817; status held, card security check 26-118274 open; rule hits R12 (first merchant country AE on this card), R31 (amount above the 90-day maximum of EUR 1,240.00)" },
          { k: "2026-12-08 09:50:39 to 10:20", v: "No further authorisation requests" },
          { k: "Card status", v: "Active; the hold applies to the authorisation of 2026-12-08 09:50:38" },
        ],
      },
      {
        spot: "e17",
        system: "Travel booking tool (Kornhaupt Messebau, booking record)",
        title: "BK-26-08817 Hotel, Dubai, 12 to 19 January 2027",
        fields: [
          { k: "Trip request", v: "TR-2026-0412: stand build for a client at a trade fair in Dubai, 12 to 19 January 2027; travellers t.brauckmann, l.kaya; approved 2026-12-02 15:12 by m.hollweg (Head of Projects)" },
          { k: "Booked by", v: "t.brauckmann, 2026-12-08 09:50:21, from KM-NB-0148" },
          { k: "Hotel", v: "TILMARA BAY HOTEL, Dubai, AE; 2 rooms, 7 nights; prepaid rate AED 14,700.00" },
          { k: "Payment", v: "Central travel card ending 2716 (lodged in the booking tool); authorisation requested 2026-12-08 09:50:38; status pending at the card issuer" },
          { k: "Rate held until", v: "2026-12-08 18:00 CET" },
          { k: "Policy check", v: "Within the hotel limit for Dubai (AED 1,100 per room night)" },
        ],
      },
      {
        spot: "e18",
        system: "Orvane Business Online (Messages: texts and app requests the bank sent to s.oberdiek, CET)",
        title: "Messages since 2026-11-16",
        fields: [
          { k: "2026-11-25 11:40:05", v: "SMS, sender OrvaneBank, to mobile ending 8812: sign-in code for Orvane Business Online; delivered 11:40:07" },
          { k: "2026-12-03 19:22:14", v: "SMS, sender OrvaneBank, to mobile ending 8812: card payment alert, card ending 2716, EUR 412.90, RHEINRAIL ONLINE; delivered 19:22:16" },
          { k: "2026-12-08 09:51:02", v: "SMS, sender OrvaneBank, to mobile ending 8812: card security check 26-118274, card ending 2716, EUR 3,486.40, TILMARA BAY HOTEL DUBAI AE; reply channel short code 80770; delivered 09:51:04" },
          { k: "2026-12-08 10:04:12", v: "SMS, sender OrvaneBank, to mobile ending 8812: card security check 26-118274, follow-up ('Following our call: ... stays on hold until you confirm it'); delivered 10:04:14" },
          { k: "Replies received on 80770", v: "0 (as of 2026-12-08 10:20)" },
        ],
      },
      {
        spot: "e19",
        system: "Orvane Business Online (bank portal, audit log export, user S. OBERDIEK, CET)",
        title: "Sign-ins and changes since 2026-11-16",
        fields: [
          { k: "2026-11-25 11:40:30", v: "Sign-in; password + SMS code; 192.0.2.86; Chrome 158 on Windows" },
          { k: "2026-11-25 11:43:15", v: "Card transactions exported (CSV): central travel card ending 2716, 2026-11-01 to 2026-11-24" },
          { k: "2026-11-25 11:47:02", v: "Sign-out" },
        ],
      },
      {
        spot: "e20",
        system: "Orvane Business Online (bank portal, user administration)",
        title: "Users of the Kornhaupt Messebau account",
        fields: [
          { k: "s.oberdiek", v: "Cards: administer employee cards and limits; cardholder of central travel card ending 2716; payments: view only; sign-in code by SMS to mobile ending 8812; trusted browsers: 0" },
          { k: "r.lindemeyer", v: "Payments: create and approve; approval in the Orvane Business app on a registered iPhone; trusted browsers: 1" },
          { k: "Payees", v: "38; last change 2026-10-14 by r.lindemeyer" },
          { k: "Users and rights", v: "Last change 2026-06-30 by r.lindemeyer" },
        ],
      },
      {
        spot: "e21",
        system: "Finance (banking contacts, from the Orvane Bank card agreement)",
        title: "Orvane Bank AG, corporate cards",
        fields: [
          { k: "Card security (24/7)", v: "+49 69 90009 770, also printed on the back of every card" },
          { k: "Card security checks", v: "SMS from sender ID OrvaneBank; answer Y or N to short code 80770 or in the Orvane Business app; follow-up call from +49 69 90009 770" },
          { k: "Card payment alerts", v: "SMS to the cardholder's mobile for card payments above EUR 250" },
          { k: "Central travel card", v: "Card ending 2716, cardholder s.oberdiek, lodged in the travel booking tool since 2024-03-01" },
        ],
      },
      {
        spot: "e22",
        system: "Microsoft Intune (device record)",
        title: "KM-IPH-0057",
        fields: [
          { k: "Primary user", v: "s.oberdiek@kornhaupt-messebau.de" },
          { k: "Model / OS", v: "iPhone 15 / iOS 27.1" },
          { k: "Enrolled", v: "2025-02-11 (automated device enrolment)" },
          { k: "Managed apps", v: "Orvane Business 7.4, Outlook, Teams, Authenticator" },
          { k: "Configuration profiles", v: "3, last change 2026-09-22 (Wi-Fi KM-Office)" },
          { k: "Compliance", v: "Compliant" },
          { k: "Last check-in", v: "2026-12-08 10:01:37 from 192.0.2.86 (Wi-Fi KM-Office)" },
        ],
      },
      {
        spot: "e23",
        system: "Network inventory (IT)",
        title: "Internet egress, Kornhaupt Messebau head office and workshop",
        fields: [
          { k: "Egress address (NAT for office clients and Wi-Fi KM-Office)", v: "192.0.2.86" },
          { k: "Provider", v: "Ammerwald Glasfaser GmbH" },
          { k: "Remote access", v: "VPN, full tunnel; remote users leave through 192.0.2.86" },
        ],
      },
    ],
  },
};
