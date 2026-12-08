import type { RoomExperience } from "./types";

// "Operation Long Distance" for the "vpn-monitoring" room.
// Script: docs/campaign/45-vpn-monitoring.md.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// Northsea Wind (fictional); the graded tasks use its domain northseawind.example with their own users and IPs. Signature
// mechanic: a line-up of VPN attack patterns, each round a piece of gateway
// evidence. The labs follow the real PAN-OS GLOBALPROTECT log
// (docs/log-schemas/vpn-globalprotect.md): no byte counts, no MFA, no
// full/split field. Northsea Wind's VPN signs users in with SAML against
// Entra ID, so failed passwords and MFA prompts are read in the Entra ID
// sign-in log, not in GlobalProtect.
// Lab data differs from the graded tasks: the anatomy never says
// where a split-tunnel download would show up (q3, r1 checkpoint); the
// line-up never uses one password across 47 names (q2) or São Paulo and
// Tokyo (q1); the trail follows a different user, address and pool than the
// graded log (la1, flag1); and nothing judges a Bangkok login (ac1).
export const VPN_MONITORING: RoomExperience = {
  roomId: "vpn-monitoring",
  codename: "Operation Long Distance",
  theme: "vpn",
  handler: { name: "Eilidh MacLeod", role: "Remote Access Security Lead, Northsea Wind" },
  briefing: [
    "Northsea Wind. Four offshore wind farms, 120 turbines, and engineers who work from boats, hotels and home, all through one VPN.",
    "The VPN is the front door to the turbine control network. If someone else walks through it with an engineer's password, they can stop the blades.",
    "Eilidh MacLeod runs remote access security. She reads the gateway logs every morning the way a harbourmaster reads the arrivals board.",
    "Learn what VPN logs record, the attack patterns that show up in them, how to baseline and respond, then work a suspicious login sequence and a travel verdict.",
  ],
  mission: "Read a GlobalProtect log field by field, pick the attack pattern behind each burst of gateway events, follow a suspicious session from the gateway into the network, then work the graded login sequence and a verdict.",
  estimate: "~40 min",
  look: { primary: "#22d3ee", secondary: "#a3e635", warn: "#fb7185" },
  scene: "facilitytunnel",
  layout: "facility",
  story: {
    intro: { title: "The Front Door", src: "https://wrxhxtdllbctsawvewue.supabase.co/storage/v1/object/public/lesson-videos/operation/vpn-monitoring/longdistance-intro-21015d31.mp4", poster: "https://wrxhxtdllbctsawvewue.supabase.co/storage/v1/object/public/lesson-videos/operation/vpn-monitoring/longdistance-intro-1409938f.jpg" },
    afterStation: {
      tunnel: { title: "Five in the Line-Up", src: "https://wrxhxtdllbctsawvewue.supabase.co/storage/v1/object/public/lesson-videos/operation/vpn-monitoring/longdistance-ch2-6cc2fa86.mp4", poster: "https://wrxhxtdllbctsawvewue.supabase.co/storage/v1/object/public/lesson-videos/operation/vpn-monitoring/longdistance-ch2-0a425305.jpg" },
      knocking: { title: "Nine Pushes", src: "https://wrxhxtdllbctsawvewue.supabase.co/storage/v1/object/public/lesson-videos/operation/vpn-monitoring/longdistance-ch3-523f347c.mp4", poster: "https://wrxhxtdllbctsawvewue.supabase.co/storage/v1/object/public/lesson-videos/operation/vpn-monitoring/longdistance-ch3-d405512e.jpg" },
      verdict: { title: "Traveler or Thief", src: "https://wrxhxtdllbctsawvewue.supabase.co/storage/v1/object/public/lesson-videos/operation/vpn-monitoring/longdistance-finale-eec53d09.mp4", poster: "https://wrxhxtdllbctsawvewue.supabase.co/storage/v1/object/public/lesson-videos/operation/vpn-monitoring/longdistance-finale-daad9556.jpg" },
    },
  },
  stations: [
    {
      id: "tunnel",
      label: "The Tunnel",
      topic: "What a VPN log records · full and split tunnels · normal behavior",
      tagline: "Read the gateway's arrivals board",
      building: "control",
      taskIds: ["vpn-r1", "vpn-q3"],
    },
    {
      id: "knocking",
      label: "Who's Knocking?",
      topic: "Impossible travel, brute force, spraying, stuffing, odd sessions",
      tagline: "Name the pattern",
      building: "lab",
      taskIds: ["vpn-r2", "vpn-q2"],
    },
    {
      id: "baseline",
      label: "Baseline and Response",
      topic: "Per-user baselines · detection rules · responding to a compromise",
      tagline: "Follow one session inside",
      building: "office",
      taskIds: ["vpn-r3", "vpn-q1"],
    },
    {
      id: "logins",
      label: "Two Logins",
      topic: "A suspicious login sequence, field by field",
      tagline: "Work the graded sequence",
      building: "vault",
      taskIds: ["vpn-la1", "vpn-flag1"],
    },
    {
      id: "verdict",
      label: "Traveler or Thief",
      topic: "Business travel or account takeover",
      tagline: "Make the call",
      building: "ticket",
      taskIds: ["vpn-ac1"],
      boss: true,
    },
  ],
  personas: {
    "vpn-q3": { name: "Eilidh MacLeod", role: "Remote Access Security Lead", line: "Split tunnel, malicious download. Where do you look?" },
    "vpn-q2": { name: "Eilidh MacLeod", role: "Remote Access Security Lead", line: "47 usernames, one password, three minutes. Name it." },
    "vpn-q1": { name: "Eilidh MacLeod", role: "Remote Access Security Lead", line: "São Paulo, then Tokyo, 33 minutes apart. Possible?" },
    "vpn-la1": { name: "Eilidh MacLeod", role: "Remote Access Security Lead", line: "Two sessions, one account, two continents. Read them." },
    "vpn-ac1": { name: "Eilidh MacLeod", role: "Remote Access Security Lead", line: "An engineer in Bangkok with no travel request. Your verdict." },
  },
  briefings: {
    // ── Reading 1: the log itself ──
    "vpn-r1": [
      {
        kind: "anatomy",
        title: "Anatomy of a GlobalProtect Log",
        prompt: "One morning connection from a turbine engineer, as the PAN-OS GLOBALPROTECT log records it when the tunnel comes up. Northsea Wind's VPN users sign in with SAML against Entra ID. Decode the line field by field, and notice what it does not hold.",
        source: "PA-3220-ABZ · GLOBALPROTECT · gateway gp-aberdeen-01",
        fields: [
          { key: "eventid", value: "gateway-connected", label: "What", note: "The tunnel is up. Earlier lines of the same session (portal-auth, gateway-auth, gateway-hip-check) lead here, and gateway-logout closes it." },
          { key: "srcuser", value: "f.ross@northseawind.example", label: "Who", note: "The user name from the SAML assertion Entra ID returned: the account that signed in, which is not always the person." },
          { key: "public_ip", value: "198.51.100.140", label: "From where", note: "The internet address of the device: the base for geolocation." },
          { key: "srcregion", value: "GB", label: "Location", note: "A country code the firewall derives from public_ip. No city." },
          { key: "private_ip", value: "10.88.12.47", label: "Inside address", note: "The address the gateway hands out. Every internal log after this point shows this, not the public one." },
          { key: "machinename", value: "NSW-LT-0412", label: "Device", note: "With hostid and serialnumber, this is the device fingerprint: a different machine on the same account is worth a question." },
          { key: "client_ver", value: "6.2.4-28", label: "Client", note: "The GlobalProtect app build. The operating system is a separate field, client_os (Microsoft Windows)." },
          { key: "tunnel_type", value: "IPSec", label: "Tunnel", note: "IPSec or SSLVPN: the transport the tunnel uses. Whether the tunnel is full or split is a gateway setting and is not written in this log." },
          { key: "auth_method", value: "(empty)", label: "How they proved it", note: "Empty on this event: the method (SAML) is written on the portal-auth and gateway-auth lines. MFA never appears in this log. With SAML the password check and the MFA prompt happen at Entra ID, so they are in the Entra ID sign-in log." },
          { key: "login_duration", value: "0", label: "Session length", note: "Always 0 when the tunnel comes up; the gateway-logout line carries the length in seconds. There are no byte counts anywhere in this log: how much moved is in the PAN-OS TRAFFIC log, matched on private_ip." },
        ],
        summary: "Who, from where, the inside address they were given, and from which device. How they proved it lives in the Entra ID sign-in log, and how much they moved lives in the TRAFFIC log. Keep the inside address: you'll need it to follow anyone past the gateway.",
      },
    ],
    // ── Reading 2: signature mechanic, the line-up ──
    "vpn-r2": [
      {
        kind: "lineup",
        title: "Who's Knocking?",
        prompt: "Five attack patterns are in the line-up. Each round is a burst of events from the gateway and from the Entra ID sign-in log behind it (the VPN signs users in with SAML, so failed passwords land in Entra ID, not in GlobalProtect). Pick the pattern that fits the evidence.",
        suspects: [
          { id: "travel", name: "The Traveler", motive: "Uses stolen working credentials", skill: "Logs in from places the user can't reach in time", target: "One account, two locations" },
          { id: "brute", name: "The Hammer", motive: "Wants one specific account", skill: "Hundreds of passwords against a single username", target: "One account, many passwords" },
          { id: "spray", name: "The Sprayer", motive: "Wants any account", skill: "A few common passwords across many usernames, slowly", target: "Many accounts, few passwords" },
          { id: "stuff", name: "The Stuffer", motive: "Reuses leaked username-password pairs", skill: "Each username tried with its own leaked password", target: "Many accounts, one try each" },
          { id: "odd", name: "The Squatter", motive: "Already in, settling down", skill: "A normal login followed by unusual use", target: "One session, wrong behavior" },
        ],
        rounds: [
          { id: "r1", evidence: ["Entra ID sign-ins for ops.admin@northseawind.example", "1,240 failures (50126, invalid password) in 20 minutes", "one source address", "then 50053: Smart Lockout locked the account"], suspect: "brute", why: "Everything aimed at one account: the classic brute force. The log never shows the passwords tried; the shape (one name, a flood of failures, a lockout) is what gives it away." },
          { id: "r2", evidence: ["Successful login for m.dunn from Aberdeen at 08:02", "successful login for m.dunn from Lagos at 08:41", "both with valid MFA"], suspect: "travel", why: "Nobody gets from Aberdeen to Lagos in 39 minutes. One of those sessions isn't m.dunn." },
          { id: "r3", evidence: ["312 usernames, each tried exactly once", "29 of them not in the directory (50034)", "11 succeed", "addresses rotate every few tries"], suspect: "stuff", why: "One attempt per account, names that were never ours, and a success rate no spray reaches: pairs from someone else's leak, replayed. The passwords are not in the log; the success rate is the tell." },
          { id: "r4", evidence: ["k.byrne logs in normally from home at 21:00", "session lasts 9 hours", "4.8 GB out to the internet", "touches 60 internal hosts"], suspect: "odd", why: "The login was fine. What the session did after wasn't." },
        ],
      },
      {
        kind: "tune",
        title: "Set the Travel Alert",
        prompt: "Eilidh wants an impossible-travel rule on the gateway. Each row is two logins for one engineer, scored by the speed needed between them. Set the speed and the minimum distance, deploy, and see which real thieves it catches and which flights and phone hotspots it trips on.",
        eventColumn: "Pair of logins for one account",
        dials: [
          { id: "speed", label: "Speed needed between the two logins", short: "speed", unit: "km/h", min: 100, max: 3000, step: 50, start: 500 },
          { id: "dist", label: "At least this far apart", short: "distance", unit: "km", min: 0, max: 2000, step: 50, start: 0 },
        ],
        events: [
          { id: "t1", label: "m.dunn · Aberdeen 08:02, then Lagos 08:41", bad: true, values: { speed: 7846, dist: 5100 } },
          { id: "t2", label: "s.irving · Stavanger 06:00, then Singapore 09:00", bad: true, values: { speed: 3467, dist: 10400 } },
          { id: "t3", label: "g.ferrier · Aberdeen 14:00, then Frankfurt-hosted address 15:10", bad: true, values: { speed: 857, dist: 1000 } },
          { id: "t4", label: "d.baird · Aberdeen 10:00, then Warsaw 11:35", bad: true, values: { speed: 1011, dist: 1600 } },
          { id: "t5", label: "f.ross · home Wi-Fi, then phone hotspot, Aberdeen to Dundee", bad: false, values: { speed: 2200, dist: 110 } },
          { id: "t6", label: "a.laing · mobile carrier address, then another from the same carrier placed in Inverness", bad: false, values: { speed: 2550, dist: 170 } },
          { id: "t7", label: "e.craig · Aberdeen 06:40, then Houston 17:40, same laptop", bad: false, values: { speed: 718, dist: 7900 } },
          { id: "t8", label: "j.moir · Edinburgh 07:00, then Oslo 10:00, same laptop", bad: false, values: { speed: 367, dist: 1100 } },
          { id: "t9", label: "n.hay · hotel Wi-Fi, then the office, same city", bad: false, values: { speed: 144, dist: 12 } },
          { id: "t10", label: "c.dow · Dundee office address, then the same office range placed in Inverness by the geo feed", bad: false, values: { speed: 9600, dist: 160 } },
        ],
        goal: { catch: 4, maxFalse: 0 },
        deploys: 3,
        lesson: "Impossible travel needs two limits. Speed alone trips on mobile hotspots and bad geo data that jump a few hundred kilometers in minutes, and a speed set at a plane's cruise misses a theft that still leaves no time to fly. Add a minimum distance, and put the speed just above what a real door-to-door journey can average.",
      },
    ],
    // ── Reading 3: following a session inside ──
    "vpn-r3": [
      {
        kind: "trace",
        title: "Follow the Session Inside",
        prompt: "An alert on r.okoye's account: a first-ever login from a new country. Follow the session from the gateway to whatever it touched.",
        lead: "Alert: first login from NL for r.okoye at 02:14, MFA approved.",
        steps: [
          {
            id: "gw", source: "PA-3220-ABZ · GLOBALPROTECT · eventid gateway-connected · srcuser r.okoye@northseawind.example",
            ask: "Which inside address did the gateway hand to the 02:14 session?",
            columns: ["receive_time", "public_ip", "srcregion", "private_ip", "tunnel_type", "machinename"],
            rows: [["2026/11/09 08:31:07", "198.51.100.140", "GB", "10.88.12.91", "IPSec", "NSW-LT-0377"], ["2026/11/11 02:14:19", "203.0.113.58", "NL", "10.88.14.203", "IPSec", "NSW-LT-0377"]],
            answer: 1,
            why: "The 02:14 session got 10.88.14.203. From here on, that's the address to follow. Same laptop both times, so if this is theft it is of the account, not the device.",
            learned: "02:14 session = inside address 10.88.14.203",
          },
          {
            id: "fw", source: "PA-3220-ABZ · TRAFFIC · src 10.88.14.203 · 2026/11/11 02:14-03:00",
            ask: "What did that address reach for?",
            columns: ["receive_time", "src", "dst", "dport", "app", "action"],
            rows: [["2026/11/11 02:16:40", "10.88.14.203", "10.20.0.15", "443", "ssl", "allow"], ["2026/11/11 02:21:13", "10.88.14.203", "10.60.1.10", "1433", "mssql-db", "allow"]],
            answer: 1,
            why: "10.60.1.10 is the turbine SCADA historian's database (mssql-db on 1433), at 2 a.m., from a first-time country. 10.20.0.15 is the intranet. r.okoye is in HR: no reason to touch the historian.",
            learned: "02:21 SCADA historian over SQL",
          },
          {
            id: "push", source: "Entra ID sign-in log · r.okoye@northseawind.example · app Palo Alto Networks - GlobalProtect",
            ask: "The gateway does not record MFA. How did this sign-in get past it? Tap the line that tells the story.",
            columns: ["createdDateTime", "ipAddress", "status.errorCode", "authenticationStepResultDetail"],
            rows: [
              ["2026-11-11T02:11:02Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:11:21Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:11:39Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:11:58Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:12:17Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:12:36Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:12:55Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:13:14Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:13:33Z", "203.0.113.58", "500121", "MFA denied; user declined the authentication"],
              ["2026-11-11T02:13:52Z", "203.0.113.58", "0", "MFA successfully completed"],
            ],
            answer: 9,
            why: "Nine pushes declined in under three minutes from the same address, then a success: fatigue. The password was right every time (the failure is at the MFA step, 500121), so the password was stolen, and the user finally tapped yes to make it stop. Seconds later the gateway brought the tunnel up.",
            learned: "MFA fatigue: 9 declined pushes, then approved",
          },
        ],
      },
      {
        kind: "defuse",
        title: "The Live Session",
        prompt: "It is 02:30 at Northsea Wind and Eilidh is on the phone. A VPN session is open into the turbine network, and each module is a decision about it. Cut the one wire that fits before the clock runs out.",
        device: "Session response · gp-aberdeen-01",
        seconds: 90,
        rounds: [
          {
            id: "d1", state: "r.okoye's session is live and MFA was approved after 9 pushes. It has reached the SCADA historian. The password is probably stolen.",
            wires: [
              { id: "reset", label: "Reset the password" },
              { id: "kill", label: "Disconnect the session and disable the account" },
              { id: "mail", label: "Email her to ask if it was her" },
            ],
            cut: "kill", hint: "A live tunnel does not care what happens to the password afterwards.",
            why: "A password reset does not close a tunnel that is already up, and an email waits for a reply while the attacker works. End the session first, then repair the credential.",
          },
          {
            id: "d2", state: "The session is gone. You know the public IP 203.0.113.58 and the inside address 10.88.14.203. You must list what it touched on the network.",
            wires: [
              { id: "pub", label: "Search internal firewall logs for 203.0.113.58" },
              { id: "priv", label: "Search internal logs for 10.88.14.203 during the session" },
              { id: "gw", label: "Pull the gateway log for r.okoye again" },
            ],
            cut: "priv", hint: "Which address do internal devices see?",
            why: "The gateway hands out the inside address, and every internal log shows that one, never the public IP. The gateway log only tells you the session happened.",
          },
          {
            id: "d3", state: "f.ross logs in at 02:58 from a harbor address he has not used before. 25 MB moved. The on-call roster lists him for night work this week.",
            wires: [
              { id: "disable", label: "Disable his account" },
              { id: "close", label: "Match it to the roster, note the new address, close" },
              { id: "block", label: "Block the new address at the gateway" },
            ],
            cut: "close", hint: "A new address and a night hour only matter when nothing explains them.",
            why: "The roster explains the hour and a boat in harbor explains the address, with a small transfer. Disabling would leave a night engineer locked out; check the reason before reacting to the oddness.",
          },
          {
            id: "d4", state: "The Entra ID sign-in log shows forty usernames failing with 50126 two or three times each, spread across six hours from rotating addresses. Three sign-ins succeeded, and two of them went on to gateway-connected.",
            wires: [
              { id: "ip", label: "Block the last source address" },
              { id: "all", label: "Lock all forty accounts" },
              { id: "three", label: "Reset the three that succeeded and review their sessions" },
            ],
            cut: "three", hint: "Which accounts did the attacker actually get into?",
            why: "Rotating addresses make one block useless, whatever the attack is called. Locking forty accounts cuts off engineers on boats for the sake of three. The accounts that succeeded are the compromised ones.",
          },
        ],
        lesson: "Response has an order: end the live session, find what it touched through the inside address, check whether the oddness has an explanation before acting on it, and act on the accounts that actually succeeded.",
      },
    ],
  },
};
