import type { PhishCase } from "../types";

const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];

export const case_: PhishCase = {
  id: "bank-device-text",
  title: "Business banking text thread",
  channel: "sms",
  level: "intermediate",
  org: { name: "Hollerbusch Backstuben", sector: "Bakery chain (central bakery and 34 shops)", country: "Germany", size: "about 450 staff", mailPlatform: "Exchange Online (Germany region)", domain: "hollerbusch-backstuben.de" },
  brief:
    "f.weidinger (Head of Finance) called the service desk at 08:55; the call is ticket INC-2026-4417 with a screenshot of the Orvane Bank thread from her company iPhone. Her words: " +
    "'I got a text from Orvane Bank that a new device was registered for our business banking and my old phone can no longer approve payments. I did not register anything at the bank. Has someone got into our bank account?' " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "OrvaneBank",
    senderSpot: "s1",
    device: "ios",
    messages: [
      { from: "them", time: "Mon 30 Nov, 11:20", inl: [
        { t: "spot", spot: "s2", text: "OrvaneBank: 271 904 is your code to sign in to Orvane Business Online. Never share this code. Orvane Bank staff will never ask you for it." },
      ] },
      { from: "them", time: "Thu 3 Dec, 16:05", inl: [
        "OrvaneBank: ",
        { t: "spot", spot: "s3", text: "Card payment of EUR 1,184.20 at MUEHLENWERK SCHWABEN with your corporate card ending 6032." },
        " Not you? Call ",
        { t: "spot", spot: "s4", text: "+49 69 90009 770" },
        " (also on the back of your card).",
      ] },
      { from: "them", time: "Today 08:41", inl: [
        "OrvaneBank: ",
        { t: "spot", spot: "s5", text: "508 336 is your code to register a new device for the Orvane Business app." },
        " ",
        { t: "spot", spot: "s6", text: "Never share this code. Orvane Bank staff will never ask you for it." },
      ] },
      { from: "them", time: "Today 08:42", inl: [
        "OrvaneBank: ",
        { t: "spot", spot: "s7", text: "A new device (iPhone) was registered for Orvane Business Online, user F. WEIDINGER, on 08.12.2026 at 08:42." },
        " ",
        { t: "spot", spot: "s8", text: "Your previous device can no longer approve payments." },
        " ",
        { t: "spot", spot: "s9", text: "If this was not you, call us immediately on" },
        " ",
        { t: "spot", spot: "s10", text: "+49 69 90009 770" },
        ".",
      ] },
    ],
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "f.weidinger", role: "Head of finance (called the service desk)" },
      { user: "j.brandl", role: "IT desk, central bakery" },
      { user: "r.oberle", role: "Finance, second approver for bank payments" },
    ],
    phoneLogs: "No phone logs. The Intune record (Records) holds the phone's inventory, not its texts, calls or browsing; the bank's own audit export is in Records.",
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
        ip: "192.0.2.63",
        asn: "AS64602 (Ammerwald Glasfaser GmbH)",
        country: "Germany",
        reputation: CLEAN,
      },
    ],
    businessRecords: [
      {
        spot: "e1",
        system: "IT service management (request item)",
        title: "RITM0027713 Replacement iPhone for f.weidinger",
        fields: [
          { k: "Requested", v: "2026-12-03 09:12 by f.weidinger ('display cracked on HB-IPH-0047')" },
          { k: "Fulfilled", v: "2026-12-08 08:20 at the IT desk, central bakery, by j.brandl" },
          { k: "Set-up", v: "Quick Start transfer from HB-IPH-0047 to HB-IPH-0091 (apps and data, messages included); physical SIM moved to the new phone" },
          { k: "Work notes", v: "08:31 Intune installed Orvane Business (a banking app's device registration does not move with a Quick Start transfer, so the app asks to be set up again). 08:40 user opened the app at the desk and set it up herself with her bank user ID and PIN (IT does not hold them); j.brandl present. 08:45 user left with the phone." },
          { k: "Old device", v: "HB-IPH-0047 kept by IT; retire and wipe scheduled 2026-12-10" },
        ],
      },
      {
        spot: "e2",
        system: "Microsoft Intune (device record)",
        title: "HB-IPH-0091",
        fields: [
          { k: "Primary user", v: "f.weidinger@hollerbusch-backstuben.de" },
          { k: "Model / OS", v: "iPhone 16e / iOS 27.1" },
          { k: "Enrolled", v: "2026-12-08 08:26:14 (automated device enrolment)" },
          { k: "Managed apps", v: "Orvane Business 7.4 (installed 08:31:02), Outlook, Teams, Authenticator" },
          { k: "Compliance", v: "Compliant" },
          { k: "Last check-in", v: "2026-12-08 08:44:51 from 192.0.2.63 (Wi-Fi HB-Office)" },
        ],
      },
      {
        spot: "e3",
        system: "Orvane Business Online (bank portal, audit log export, user F. WEIDINGER, CET)",
        title: "Sign-ins and changes since 2026-11-30",
        fields: [
          { k: "2026-11-30 11:20:31", v: "Sign-in Business Online; password + SMS code; 192.0.2.63; Chrome 158 on Windows" },
          { k: "2026-12-08 08:41:06", v: "Orvane Business app on a new device: activation by user F. WEIDINGER with user ID and PIN; iPhone, iOS 27.1, app 7.4; 192.0.2.63; registration code sent by SMS" },
          { k: "2026-12-08 08:42:01", v: "Device registered for approvals: iPhone, iOS 27.1; previous device (iPhone, iOS 27.1, registered 2024-03-11) removed from approvals; 192.0.2.63" },
          { k: "2026-12-08 08:44:12", v: "App sign-in with PIN; 192.0.2.63; account overview viewed" },
          { k: "Payees, payments, users", v: "No changes since 2026-11-30" },
        ],
      },
      {
        spot: "e4",
        system: "Network inventory (IT)",
        title: "Internet egress, central bakery and office",
        fields: [
          { k: "Egress address (NAT for office clients and Wi-Fi HB-Office)", v: "192.0.2.63" },
          { k: "Provider", v: "Ammerwald Glasfaser GmbH" },
        ],
      },
      {
        spot: "e5",
        system: "Finance (banking contacts, from the Orvane Bank contract)",
        title: "Orvane Bank AG, business account",
        fields: [
          { k: "Business hotline", v: "+49 69 90009 770 (also printed on the corporate cards)" },
          { k: "Payment approvals", v: "f.weidinger by app on her registered phone; second approver r.oberle" },
        ],
      },
    ],
  },
};
