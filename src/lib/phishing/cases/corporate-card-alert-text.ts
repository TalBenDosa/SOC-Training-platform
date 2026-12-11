import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "corporate-card-alert-text",
  title: "Corporate card text thread",
  channel: "sms",
  level: "expert",
  company: "globallogis",
  org: { name: "Isarkant Bau", sector: "Construction firm", country: "Germany", size: "about 380 staff", mailPlatform: "Exchange Online (Germany region)", domain: "isarkant-bau.de" },
  brief:
    "c.lehner (Accounts Payable) brought her company iPhone to the SOC desk at 10:11. The thread is with Orvane Bank, which issues the Isarkant Bau corporate cards and runs the Business Online account she uses for supplier payments. " +
    "At 10:07 a man called from +49 69 90009 770, said he was calling from the bank about a held payment and asked for 'the code'; she hung up and has not called anyone back. " +
    "Asked about the 3 December texts, she says the card payment was her train ticket and the sign-in code was her own sign-in from her office laptop. Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "OrvaneBank",
    senderSpot: "s1",
    device: "ios",
    messages: [
      { from: "them", time: "Thu 3 Dec 14:12", inl: [
        "OrvaneBank: Card payment of ",
        { t: "spot", spot: "s2", text: "EUR 318.40 at RHEINRAIL FRANKFURT" },
        " with your corporate card ending 4417. Not you? Call ",
        { t: "spot", spot: "s3", text: "+49 69 90009 770" },
        " (also on the back of your card).",
      ] },
      { from: "them", time: "Thu 3 Dec 14:15", inl: [
        { t: "spot", spot: "s4", text: "OrvaneBank: 482 915 is your code to sign in to Orvane Business Online." },
        " Never share this code. Orvane Bank staff will never ask you for it.",
      ] },
      { from: "them", time: "Today 10:02", inl: [
        "OrvaneBank: A payment of EUR 2,480.00 to TRADEWAVE LTD from your ",
        { t: "spot", spot: "s5", text: "corporate card ending 4417" },
        " ",
        { t: "spot", spot: "s6", text: "has been put on hold for review" },
        ". ",
        { t: "spot", spot: "s7", text: "If you did not request this payment, our fraud team will call you within 5 minutes to cancel it." },
      ] },
      { from: "them", time: "Today 10:05", inl: [
        "OrvaneBank: 731 604 is your code to ",
        { t: "spot", spot: "s8", text: "approve the new payee TRADEWAVE LTD in Orvane Business Online" },
        ". ",
        { t: "spot", spot: "s9", text: "Never share this code. Orvane Bank staff will never ask you for it." },
      ] },
      { from: "them", time: "Today 10:06", inl: [
        "OrvaneBank Fraud Team: Our fraud officer is calling you now from ",
        { t: "spot", spot: "s10", text: "+49 69 90009 770" },
        ". ",
        { t: "spot", spot: "s11", text: "Read him the 6-digit cancellation code you just received to stop the payment." },
      ] },
    ],
  },
  tools: {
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
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-03 14:14:52", user: "c.lehner", host: "IB-NB-0217", method: "GET", url: "https://business.orvanebank.de/login", status: 200, bytes: 41877, userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36", category: "Financial Services" },
      { spot: "e2", time: "2026-12-03 14:15:31", user: "c.lehner", host: "IB-NB-0217", method: "POST", url: "https://business.orvanebank.de/login/otp", status: 302, bytes: 512, userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36", category: "Financial Services" },
      { spot: "e3", time: "2026-12-04 09:41:07", user: "c.lehner", host: "IB-NB-0217", method: "GET", url: "https://business.orvanebank.de/payments/payees", status: 200, bytes: 63210, userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36", category: "Financial Services" },
      { time: "2026-12-07 16:20:44", user: "m.straub", host: "IB-NB-0233", method: "GET", url: "https://business.orvanebank.de/login", status: 200, bytes: 41877, userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36", category: "Financial Services" },
    ],
    businessRecords: [
      {
        spot: "e4",
        system: "Orvane Business Online (bank portal, user administration)",
        title: "Users of the Isarkant Bau account",
        fields: [
          { k: "c.lehner", v: "Payments: create, approve with SMS code to +49 iPhone; last sign-in 2026-12-08 09:58 from 203.0.113.140" },
          { k: "m.straub", v: "View only; last sign-in 2026-12-07 16:21 from 192.0.2.96" },
          { k: "Company egress address", v: "192.0.2.96" },
          { k: "Pending payees", v: "TRADEWAVE LTD, added 2026-12-08 10:04, awaiting SMS approval" },
        ],
      },
    ],
  },
};
