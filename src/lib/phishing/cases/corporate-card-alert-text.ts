import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "corporate-card-alert-text",
  title: "Corporate card text thread",
  channel: "sms",
  level: "expert",
  company: "globallogis",
  brief:
    "t.braun (Finance) brought her company iPhone to the SOC desk at 10:11. The thread is with Orvane Bank, which issues the GlobalLogis corporate cards and runs the Business Online account she uses for supplier payments. " +
    "She has not called anyone back. Decide, flag what supports your decision and choose the response.",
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
        { t: "spot", spot: "s3", text: "+49 69 2400 7700" },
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
        { t: "spot", spot: "s10", text: "+49 69 2400 7700" },
        ". ",
        { t: "spot", spot: "s11", text: "Read him the 6-digit cancellation code you just received to stop the payment." },
      ] },
      { from: "me", time: "Today 10:09", inl: [
        { t: "spot", spot: "s12", text: "Who is this? I will call the number on my card myself." },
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
  },
  skills: ["Sender ID and caller ID spoofing", "Reading what a one-time code is really for", "Using the genuine thread as evidence", "Out-of-band verification with a bank"],
};
