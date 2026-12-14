import type { PhishCase } from "../types";

const VOTE = "https://kidsart-vote.com/v/48213";
const VERIFY = "https://kidsart-vote.com/v/48213/verify";

export const case_: PhishCase = {
  id: "contest-vote-text",
  title: "Text from a colleague",
  channel: "sms",
  level: "beginner",
  org: { name: "Hollinbrook Learning Trust", sector: "School trust (six schools)", country: "United Kingdom", size: "about 900 staff", mailPlatform: "Google Workspace", domain: "hollinbrook-trust.org.uk" },
  brief:
    "d.okeke (IT Technician) sent the SOC a screenshot of a text thread on his trust-issued phone and asks if it is fine to go ahead. " +
    "Decide what this is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "sms",
    sender: "+44 7700 900128",
    senderSpot: "s1",
    device: "android",
    messages: [
      {
        from: "them",
        time: "Today 13:02",
        inl: [
          { t: "spot", spot: "s15", text: "Hi David," }, " ",
          { t: "spot", spot: "s2", text: "it's Hannah Pryce from central office." }, " ",
          { t: "spot", spot: "s3", text: "Sorry for the text out of the blue!" }, " ",
          { t: "spot", spot: "s4", text: "My friend's daughter is in the final of the Young Artists Cup" },
          " and voting closes tonight. ",
          { t: "spot", spot: "s5", text: "Could you give her a vote? It only takes a minute" },
          ": ", { t: "link", spot: "s6", text: VOTE, href: VOTE },
        ],
      },
      { from: "me", time: "Today 13:04", inl: [{ t: "spot", spot: "s13", text: "Sure, which one is she?" }] },
      {
        from: "them",
        time: "Today 13:05",
        inl: [
          { t: "spot", spot: "s7", text: "Number 14" }, ", ",
          { t: "spot", spot: "s16", text: "the blue whale" },
          ". ", { t: "spot", spot: "s8", text: "It asks you to log in with Chirpa first" },
          ", ", { t: "spot", spot: "s9", text: "so it's one vote per person" },
          ". ", { t: "spot", spot: "s10", text: "Thank you so much!!" },
        ],
      },
      {
        from: "them",
        time: "Today 13:09",
        inl: [
          { t: "spot", spot: "s11", text: "I've voted already, did yours go through?" },
          " ", { t: "spot", spot: "s12", text: "Voting closes at 6" },
        ],
      },
    ],
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "d.okeke", role: "IT technician (sent the screenshot)" },
      { user: "h.pryce", role: "Business manager, Trust central office" },
    ],
    phoneLogs: "No phone logs. The device management record (Records) lists the phone; it keeps no texts, calls or browsing. The screenshot is the only copy of the thread.",
    urls: [
      {
        url: VOTE,
        finalUrl: VOTE,
        finalTitle: "Vote | Young Artists Cup 2026",
        httpRequests: [
          { method: "GET", url: VOTE, status: 200, note: "text/html, 22 KB, Server: nginx" },
          { method: "GET", url: "https://kidsart-vote.com/static/js/vote.js", status: 200, note: "application/javascript, 9 KB" },
          { method: "GET", url: "https://kidsart-vote.com/static/gallery/14.jpg", status: 200, note: "image/jpeg, 61 KB" },
          { method: "POST", url: "https://kidsart-vote.com/api/vote", status: 200, note: "Request body: entry=14&phone=%2B447700900000 (sandbox test number); response {\"status\":\"sent\",\"app\":\"chirpa\",\"method\":\"sms\",\"length\":6,\"next\":\"verify\"}" },
          { method: "GET", url: VERIFY, status: 200, note: "text/html, 6 KB; heading 'Log in with Chirpa to vote'; one input 'Enter the 6-digit code Chirpa sent you'" },
          { method: "POST", url: "https://kidsart-vote.com/api/confirm", status: 200, note: "Request body: phone=%2B447700900000&code=000000 (sandbox test values); response {\"status\":\"pending\"}" },
        ],
        formAction: "https://kidsart-vote.com/api/confirm",
        screenshotNote:
          "A gallery of 16 children's drawings, each with a 'Vote' button. Pressing 'Vote' on number 14 opens a box with a round yellow 'c' mark: 'Log in with Chirpa to vote' and a phone number field. " +
          "The next screen reads 'Enter the 6-digit code Chirpa sent you' with one input. Every request of the run goes to kidsart-vote.com.",
      },
    ],
    domains: [
      {
        domain: "kidsart-vote.com",
        registered: "2026-12-07",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        a: ["203.0.113.122"],
        asn: "AS64513 (Kolvex Networks Ltd., HK)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious", note: "First seen 2026-12-07" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Arts and entertainment"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YE1",
          subject: "CN=kidsart-vote.com",
          san: ["kidsart-vote.com", "www.kidsart-vote.com"],
          notBefore: "2026-12-07T09:51:30Z",
          notAfter: "2027-03-07T09:51:29Z",
          ctFirstSeen: "2026-12-07",
        },
      },
      {
        domain: "chirpa.net",
        registered: "2014-10-21",
        registrar: "MarkMonitor Inc.",
        registrant: "Chirpa Ltd.",
        nameServers: ["ns1.chirpa.net", "ns2.chirpa.net"],
        a: ["192.0.2.152"],
        asn: "AS64628 (Chirpa Ltd., IE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Messaging"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.122",
        asn: "AS64513 (Kolvex Networks Ltd.)",
        country: "Hong Kong",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Hosts 9 'vote' and 'contest' domains registered in December 2026" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    businessRecords: [
      {
        spot: "e1",
        system: "Staff directory (Google Workspace)",
        title: "Search: Hannah",
        fields: [
          { k: "Result", v: "1 person" },
          { k: "Name", v: "h.pryce, Hannah Pryce" },
          { k: "Role", v: "Business Manager, Trust central office" },
          { k: "Mobile (trust phone)", v: "+44 7700 900128" },
          { k: "Location", v: "Central office" },
          { k: "Google Chat", v: "Active now" },
        ],
      },
      {
        spot: "e2",
        system: "Mobile device management",
        title: "d.okeke, trust-issued Android phone",
        fields: [
          { k: "Apps", v: "Chirpa (personal account, allowed under the acceptable use policy)" },
          { k: "Screen lock", v: "PIN" },
          { k: "Managed app configuration for Chirpa", v: "None (personal app)" },
        ],
      },
      {
        spot: "e4",
        system: "Chirpa help centre (page saved 2026-12-08)",
        title: "Log in with Chirpa on other sites",
        fields: [
          { k: "How it works", v: "'The site sends you to login.chirpa.net, where you approve the sign-in in the Chirpa app. The site never sees your phone number or a code.'" },
          { k: "Registration codes", v: "'We text a 6-digit registration code only when someone registers Chirpa with your number on a phone. Enter it only in the Chirpa app.'" },
          { k: "Two-step PIN", v: "'Set a PIN in Settings, Account, Two-step PIN so a registration code alone cannot move your account to another phone.'" },
        ],
      },
      {
        spot: "e3",
        system: "Staff directory (Google Workspace)",
        title: "Search: d.okeke",
        fields: [
          { k: "Name", v: "d.okeke, David Okeke" },
          { k: "Role", v: "IT Technician, Hollinbrook Park School" },
          { k: "Mobile (trust phone)", v: "+44 7700 900374" },
          { k: "Manager", v: "IT Services Lead, Trust central office" },
        ],
      },
      {
        spot: "e5",
        system: "IT service desk ticket (raised by phone)",
        title: "INC-7714: h.pryce, Chirpa logged out",
        fields: [
          { k: "Opened", v: "Today 13:31, call from Hannah Pryce, central office" },
          { k: "Caller says", v: "She texted a vote link from her trust phone to a few colleagues at lunchtime, after a friend sent it to her on Chirpa. She voted on it and typed the code Chirpa texted her. At 13:20 Chirpa logged her out and said her number was now registered on another phone" },
          { k: "Trust phone", v: "+44 7700 900128, in her hand during the call" },
          { k: "Chirpa two-step PIN (asked by the desk)", v: "She says she did not turn it on" },
          { k: "Status", v: "Open, assigned to IT Services" },
        ],
      },
    ],
  },
};
