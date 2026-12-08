/**
 * Room "edge-firewall-drill": a Field Drill. One environment (the night's forward-
 * traffic log of GlobalLogis's edge FortiGate, image "edge-firewall-drill",
 * src/lib/missions/machines/edgeFirewallDrill.ts), ten consecutive one-fact steps,
 * no teaching readings. The skill was taught in "firewall-network-security"; this is
 * speed with accuracy on it, with grep, awk, sed, sort and uniq.
 *
 *   m1  the gate: deny count, the most denied source
 *   m2  the sweep: how many ports, which one answered
 *   m3  SMB going out: which PC, how many addresses
 *   m4  the steady caller: which address, which PC
 *   m5  the big send: where to, how much
 *
 * Every answer was read off the image with the workstation's own tools;
 * edgeFirewallDrill.case.test.ts runs those commands and checks they still agree.
 */
import type { MissionTask } from "../types";

const MENTOR = "Lena Hofmann, SOC Shift Lead, GlobalLogis";
const MACHINE = "edge-firewall-drill";
const LOG = "fgt-gl-edge01/forward-traffic.log";

export const EDGE_FIREWALL_DRILL_M1: MissionTask = {
  type: "mission",
  id: "edge-firewall-drill-m1",
  heading: "The Gate",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Lena: \"Start with the denials. How many, and who knocked hardest.\"",
  objective: "Count the night's denied sessions and name the source denied most often.",
  steps: [
    {
      kind: "fields", id: "deny-count", xp: 20,
      prompt: "How many sessions did the firewall **deny** during the night (the whole log)?",
      fields: [{
        id: "n", label: "Denied sessions", format: "int", accept: ["240"], tolerance: 0,
        coach: "Count the lines whose action is deny. The value is quoted in the log: action=\"deny\".",
        traps: [
          { value: "206", say: "206 is only the inbound denials (srcintfrole=\"wan\"). The question is every denied session in the log, outbound ones included." },
          { value: "34", say: "34 is only the outbound SMB denials. Count every deny in the log." },
        ],
      }],
      hint: "Each session is one line, and the verdict sits in the action field. grep -c counts matching lines.",
      where: "`grep -c 'action=\"deny\"' fgt-gl-edge01/forward-traffic.log`. Single quotes outside, double quotes inside, exactly as the log writes it.",
      try: ["cat README.txt", "head -1 fgt-gl-edge01/forward-traffic.log", "wc -l fgt-gl-edge01/forward-traffic.log"],
      worked: "```\n$ grep -c 'action=\"deny\"' fgt-gl-edge01/forward-traffic.log\n240\n```\n**240** denied sessions. 206 of them came in from the internet (policy 99) and 34 were a PC trying to go out on SMB (policy 7).",
      debrief: "In a FortiGate traffic log the verdict lives in `action`, not in the logid: accepted, closed and denied sessions all carry logid 0000000013. Counting on the exact key=value pair (with its quotes) avoids matching the word in a policy name.",
    },
    {
      kind: "fields", id: "top-denied", xp: 20,
      prompt: "Which **source address** was denied the most times?",
      fields: [{
        id: "ip", label: "Source address", format: "ip", accept: ["198.51.100.73"],
        coach: "Keep the denied lines, cut out the srcip pair, then count each value and sort by the count.",
        traps: [
          { value: "10.50.2.37", say: "10.50.2.37 is second (34): an inside PC blocked going out on SMB. One address was denied more often than that." },
          { value: "192.0.2.201", say: "192.0.2.201 is third (22): it knocks on RDP all evening, slowly. One address was denied twice as often." },
        ],
      }],
      hint: "grep -o prints only the matching part of a line, so `grep -o 'srcip=[^ ]*'` turns each line into one srcip=value.",
      where: "`grep 'action=\"deny\"' fgt-gl-edge01/forward-traffic.log | grep -o 'srcip=[^ ]*' | sort | uniq -c | sort -nr | head -5`",
      try: ["grep 'action=\"deny\"' fgt-gl-edge01/forward-traffic.log | head -2", "grep -o 'srcip=[^ ]*' fgt-gl-edge01/forward-traffic.log | head -3"],
      worked: "```\n$ grep 'action=\"deny\"' fgt-gl-edge01/forward-traffic.log | grep -o 'srcip=[^ ]*' | sort | uniq -c | sort -nr | head -3\n     46 srcip=198.51.100.73\n     34 srcip=10.50.2.37\n     22 srcip=192.0.2.201\n```\n**198.51.100.73**, 46 denials, all against the portal's address 203.0.113.21 between 23:36 and 23:39.",
      debrief: "`grep -o 'key=[^ ]*'` is the key=value version of awk's field cut: it works wherever the key sits on the line, and FortiGate lines move their keys around (srcname is there for inside hosts only).",
    },
  ],
};

export const EDGE_FIREWALL_DRILL_M2: MissionTask = {
  type: "mission",
  id: "edge-firewall-drill-m2",
  heading: "The Sweep",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Lena: \"Forty-odd denials in a few minutes is a sweep. How wide, and did anything answer?\"",
  objective: "Measure the sweep and name the port that let it in.",
  steps: [
    {
      kind: "fields", id: "sweep-ports", xp: 20,
      prompt: "How many **different destination ports** did that address try (allowed or denied)?",
      fields: [{
        id: "n", label: "Distinct destination ports", format: "int", accept: ["40"], tolerance: 0,
        coach: "Keep every line from that source (not only the denials), cut out dstport, and count unique values.",
        traps: [
          { value: "46", say: "46 is its number of denied sessions. Some ports were tried twice; count each port once." },
          { value: "48", say: "48 is every session from that address. Some ports appear more than once; count each port once." },
          { value: "39", say: "39 counts only the denied ports. One port in the sweep was not denied, and it counts too." },
        ],
      }],
      hint: "End the address with a space in the grep so the address you count does not also match longer addresses that start with the same digits. `sort -u` keeps one of each.",
      where: "`grep 'srcip=<that address> ' fgt-gl-edge01/forward-traffic.log | grep -o 'dstport=[0-9]*' | sort -u | wc -l`",
      try: ["grep 'srcip=<that address> ' fgt-gl-edge01/forward-traffic.log | wc -l", "grep 'srcip=<that address> ' fgt-gl-edge01/forward-traffic.log | grep -o 'dstport=[0-9]*' | head"],
      worked: "```\n$ grep 'srcip=198.51.100.73 ' fgt-gl-edge01/forward-traffic.log | grep -o 'dstport=[0-9]*' | sort -u | wc -l\n40\n```\n**40** ports in 48 sessions: seven of the silent ports were tried a second time a few minutes later.",
      debrief: "Count distinct values, not lines: a scanner retries ports that did not answer, so its line count overstates the breadth of the sweep. Many ports on one address is a vertical scan; one port on many addresses would be a horizontal one.",
    },
    {
      kind: "fields", id: "open-port", xp: 20,
      prompt: "One of the ports it tried was **not denied**. Which destination port?",
      fields: [{
        id: "port", label: "Destination port", format: "int", accept: ["443"], tolerance: 0,
        coach: "Take that address's lines and drop the denied ones (grep -v). Read the dstport and action of what is left.",
        traps: [
          { value: "8443", say: "8443 was denied for this address. Remove the denied lines and read what remains." },
          { value: "25", say: "SMTP is open on the mail relay (203.0.113.22), but this sweep was against the portal's address, where 25 was denied." },
        ],
      }],
      hint: "grep -v keeps the lines that do NOT match: `grep -v 'action=\"deny\"'` drops the denied sessions.",
      where: "`grep 'srcip=<that address> ' fgt-gl-edge01/forward-traffic.log | grep -v 'action=\"deny\"'` and read dstport, action and duration.",
      try: ["grep 'srcip=<that address> ' fgt-gl-edge01/forward-traffic.log | grep -v 'action=\"deny\"' | awk '{print $2}'"],
      worked: "```\n$ grep 'srcip=198.51.100.73 ' fgt-gl-edge01/forward-traffic.log | grep -v 'action=\"deny\"' | grep -o 'dstport=[0-9]*\\|action=\"[a-z-]*\"'\ndstport=443\naction=\"client-rst\"\ndstport=443\naction=\"close\"\n```\nPort **443**, the portal's published HTTPS (policy 21). At 23:36:48, during the sweep, the scanner reset the connection itself (`client-rst`, 0 s, two packets out, one back); at 23:58:29 it came back for a real HTTPS request (`close`, 3 s).",
      debrief: "A denied port says nothing about the server; an allowed one says the policy is open. `client-rst` with no duration during a sweep is the scanner's own reset after the SYN-ACK: the port answered. The follow-up request is what to pivot on next, in the portal's web server log.",
    },
  ],
};

export const EDGE_FIREWALL_DRILL_M3: MissionTask = {
  type: "mission",
  id: "edge-firewall-drill-m3",
  heading: "SMB Going Out",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Lena: \"Policy 7 fired. Nobody should be talking SMB to the internet. Who, and how far did it reach?\"",
  objective: "Name the inside host blocked on SMB outbound and count the internet addresses it tried.",
  steps: [
    {
      kind: "fields", id: "smb-host", xp: 20,
      prompt: "Which **inside host** was denied going out to the internet on **tcp/445**? Its address or its name.",
      fields: [{
        id: "host", label: "Inside host", format: "host", accept: ["10.50.2.37", "gl-ws-0137"],
        coach: "Keep the lines with dstport=445 that came in on the LAN interface (srcintfrole=\"lan\"), then cut out srcip or srcname.",
        traps: [{ value: "198.51.100.73", say: "That address came from the internet and tried 445 on the portal. The question is an inside PC going OUT on 445." }],
      }],
      hint: "Inside hosts arrive on the LAN interface: srcintfrole=\"lan\". End dstport=445 with a space so it does not match 4450.",
      where: "`grep 'dstport=445 ' fgt-gl-edge01/forward-traffic.log | grep 'srcintfrole=\"lan\"' | grep -o 'srcip=[^ ]*\\|srcname=\"[^\"]*\"' | sort | uniq -c`",
      try: ["grep -c 'policyid=7 ' fgt-gl-edge01/forward-traffic.log", "grep -A2 'edit 7' fgt-gl-edge01/firewall-policy.conf"],
      worked: "```\n$ grep 'dstport=445 ' fgt-gl-edge01/forward-traffic.log | grep 'srcintfrole=\"lan\"' | grep -o 'srcip=[^ ]*' | sort | uniq -c\n     34 srcip=10.50.2.37\n```\n**10.50.2.37**, srcname **GL-WS-0137**, a warehouse floor PC. Every one of its tries hit policy 7 (Block-SMB-Outbound), between 01:06 and 01:14.",
      debrief: "SMB to the internet is never business traffic: it is a worm or a tool looking for open shares, or a link to an outside file share that would leak the user's NTLM hash. The block worked, but the PC still needs looking at: the firewall shows the symptom, the endpoint holds the cause.",
    },
    {
      kind: "fields", id: "smb-targets", xp: 20,
      prompt: "How many **different internet addresses** did that host try on tcp/445?",
      fields: [{
        id: "n", label: "Distinct destination addresses", format: "int", accept: ["27"], tolerance: 0,
        coach: "From that host's 445 lines, cut out dstip and count unique values.",
        traps: [{ value: "34", say: "34 is its number of attempts. Some addresses were tried twice; count each address once." }],
      }],
      hint: "Same shape as the sweep, turned around: one source, many destinations, one port.",
      where: "`grep 'srcip=<that host> ' fgt-gl-edge01/forward-traffic.log | grep 'dstport=445 ' | grep -o 'dstip=[^ ]*' | sort -u | wc -l`",
      try: ["grep 'srcip=<that host> ' fgt-gl-edge01/forward-traffic.log | grep -o 'dstip=[^ ]*' | head"],
      worked: "```\n$ grep 'srcip=10.50.2.37 ' fgt-gl-edge01/forward-traffic.log | grep 'dstport=445 ' | grep -o 'dstip=[^ ]*' | sort -u | wc -l\n27\n```\n**27** addresses in 34 tries, walking through one range a few addresses apart.",
      debrief: "One inside source, one port, many outside destinations is a horizontal sweep from your network outward. Hand the host name, the time window and the policy hits to whoever images the PC; the destination list goes into the ticket as indicators of what it was looking for.",
    },
  ],
};

export const EDGE_FIREWALL_DRILL_M4: MissionTask = {
  type: "mission",
  id: "edge-firewall-drill-m4",
  heading: "The Steady Caller",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Lena: \"Something on the inside talks out on tcp/8443 all night, like a clock. Find it.\"",
  objective: "Name the internet address called every few minutes on tcp/8443 and the PC that called it.",
  steps: [
    {
      kind: "fields", id: "called", xp: 20,
      prompt: "Which **internet address** does an inside PC call on **tcp/8443** all night?",
      fields: [{
        id: "ip", label: "Destination address", format: "ip", accept: ["198.51.100.214"],
        coach: "Keep outbound lines (srcintfrole=\"lan\") to dstport=8443, cut out dstip and count. Then look at the times of the busiest one.",
        traps: [{ value: "192.0.2.60", say: "192.0.2.60 is the vendor support portal the IT admin used three times between 20:30 and 20:52. The steady caller runs from 21:14 until morning." }],
      }],
      hint: "Count destinations, then check the rhythm of the winner: the second field of every line is its time, so `awk '{print $2}'` lists them.",
      where: "`grep 'dstport=8443 ' fgt-gl-edge01/forward-traffic.log | grep 'srcintfrole=\"lan\"' | grep -o 'dstip=[^ ]*' | sort | uniq -c`",
      try: ["grep -c 'dstport=8443 ' fgt-gl-edge01/forward-traffic.log"],
      worked: "```\n$ grep 'dstport=8443 ' fgt-gl-edge01/forward-traffic.log | grep 'srcintfrole=\"lan\"' | grep -o 'dstip=[^ ]*' | sort | uniq -c\n      3 dstip=192.0.2.60\n     55 dstip=198.51.100.214\n```\n**198.51.100.214**: 55 sessions, one about every ten minutes from 21:14 to 06:25, each one to three seconds long with 1,188 to 1,418 bytes out and about 4 KB back.",
      debrief: "A beacon is regular in time and in size. Fifty-five sessions with near-identical byte counts at a ten-minute cadence through the night is a machine, not a person. Next: the address's reputation, and the same address in DNS and proxy logs.",
    },
    {
      kind: "fields", id: "caller", xp: 20,
      prompt: "Which **inside PC** makes those calls? Its name (srcname) or its address.",
      fields: [{
        id: "host", label: "Inside PC", format: "host", accept: ["gl-ws-0217", "10.50.3.17"],
        coach: "Keep the lines to that address and cut out srcname (or srcip).",
        traps: [{ value: "gl-it-0012", say: "GL-IT-0012 is the IT admin's PC on the vendor portal. The steady caller is another machine." }],
      }],
      hint: "srcname is quoted in the log: `grep -o 'srcname=\"[^\"]*\"'`.",
      where: "`grep 'dstip=<that address> ' fgt-gl-edge01/forward-traffic.log | grep -o 'srcname=\"[^\"]*\"' | sort | uniq -c`",
      try: ["grep 'dstip=<that address> ' fgt-gl-edge01/forward-traffic.log | head -2"],
      worked: "```\n$ grep 'dstip=198.51.100.214 ' fgt-gl-edge01/forward-traffic.log | grep -o 'srcname=\"[^\"]*\"' | sort | uniq -c\n     55 srcname=\"GL-WS-0217\"\n```\n**GL-WS-0217** (10.50.3.17), a dispatch office PC. Every call goes out through policy 12 with source NAT to 203.0.113.17.",
      debrief: "srcname comes from FortiGate device detection and is only on lines from inside hosts. Keep both the name and the inside address in the ticket: outside parties only ever see the NAT address 203.0.113.17, which is shared by the whole LAN.",
    },
  ],
};

export const EDGE_FIREWALL_DRILL_M5: MissionTask = {
  type: "mission",
  id: "edge-firewall-drill-m5",
  heading: "The Big Send",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Lena: \"The backup always sends gigabytes at one. Anything else that big is my problem. Biggest single session out, not counting the backup.\"",
  objective: "Find the largest outbound session apart from the scheduled backup: where it went and how much it sent.",
  steps: [
    {
      kind: "fields", id: "big-dest", xp: 20,
      prompt: "Leaving out GL-BKP-01's scheduled backup, which **internet address** received the largest single session from inside (by **sentbyte**)?",
      fields: [{
        id: "ip", label: "Destination address", format: "ip", accept: ["203.0.113.188"],
        coach: "Keep inside sources (srcintfrole=\"lan\"), drop 10.50.5.20, and sort the sessions by sentbyte, largest first.",
        traps: [
          { value: "192.0.2.80", say: "192.0.2.80 is the offsite backup target (README): four large streams from GL-BKP-01 at 01:00, every night. Leave them out." },
          { value: "192.0.2.60", say: "192.0.2.60 is the vendor portal, about 130 KB at most. There is a far larger session." },
        ],
      }],
      hint: "sed -E can pull two values out of a line and print them in the order you want: `sed -E 's/.* key1=([^ ]+) .* key2=([0-9]+) .*/\\2 \\1/'` prints the second capture, a space, then the first, ready for `sort -nr`.",
      where: "`grep 'srcintfrole=\"lan\"' fgt-gl-edge01/forward-traffic.log | grep -v 'srcip=10.50.5.20 ' | sed -E 's/.* dstip=([^ ]+) .* sentbyte=([0-9]+) .*/\\2 \\1/' | sort -nr | head -3`",
      try: ["grep 'srcip=10.50.5.20 ' fgt-gl-edge01/forward-traffic.log | grep -o 'sentbyte=[0-9]*'"],
      worked: "```\n$ grep 'srcintfrole=\"lan\"' fgt-gl-edge01/forward-traffic.log | grep -v 'srcip=10.50.5.20 ' \\\n    | sed -E 's/.* dstip=([^ ]+) .* sentbyte=([0-9]+) .*/\\2 \\1/' | sort -nr | head -3\n1486231904 203.0.113.188\n131121 192.0.2.60\n79714 192.0.2.60\n```\n**203.0.113.188**. Its line is written at 03:43:32, when the session ended; with duration=1874 it started at 03:12:18. The source is GL-WS-0217, the same PC as the steady caller.",
      debrief: "Upload size is `sentbyte` (from the originator), not `rcvdbyte`. Take out what you know is scheduled first, then sort: the backup's gigabytes would otherwise hide a 1.5 GB send from a dispatch PC at three in the morning.",
    },
    {
      kind: "fields", id: "big-bytes", xp: 20,
      prompt: "How much data did that session **send** out? Bytes, or with a unit (for example 1.2 GB).",
      fields: [{
        id: "bytes", label: "Data sent", format: "number", placeholder: "e.g. 1234567890 or 1.2 GB", accept: ["1486231904"], tolerance: 40_000_000,
        coach: "Read sentbyte on that session's line (rcvdbyte is what came back).",
        traps: [{ value: "2318455", say: "That is rcvdbyte, what came back to the PC. The question is what it sent: sentbyte." }],
      }],
      hint: "One line holds it: grep for the destination and the long duration.",
      where: "`grep 'dstip=<the address from the last step> ' fgt-gl-edge01/forward-traffic.log | grep -o 'duration=[0-9]* sentbyte=[0-9]* rcvdbyte=[0-9]*'`",
      try: ["head -2 fgt-gl-edge01/forward-traffic.log | grep -o 'duration=[0-9]* sentbyte=[0-9]* rcvdbyte=[0-9]*'"],
      worked: "```\n$ grep 'dstip=203.0.113.188 ' fgt-gl-edge01/forward-traffic.log | grep -o 'duration=[0-9]* sentbyte=[0-9]* rcvdbyte=[0-9]*'\nduration=1 sentbyte=1725 rcvdbyte=5996\nduration=1 sentbyte=1740 rcvdbyte=6609\nduration=1874 sentbyte=1486231904 rcvdbyte=2318455\n```\n**1,486,231,904 bytes**, about 1.49 GB, sent in 31 minutes, with only 2.3 MB coming back.",
      debrief: "A send that is hundreds of times larger than what comes back, from a workstation, at night, to an address no other host talks to, after a night of beaconing from the same PC: that is the exfiltration pattern. This one goes to the incident queue with the host, both addresses, the times and the byte count.",
    },
  ],
};

// ─── M6. The sort (variety audit: this drill's own mechanic) ─────────────────
// One verdict per entity across the whole night, the way a firewall review ends:
// every address goes into one pile, and each pile has its own next step.

const PILES = [
  "Internet noise, denied: no action",
  "Scan that reached an open service: check that service's logs",
  "Inside PC trying SMB out: endpoint check",
  "Beacon: escalate",
  "Data sent out: escalate with the beacon",
  "Expected traffic: the README or the policy names it",
];

export const EDGE_FIREWALL_DRILL_M6: MissionTask = {
  type: "mission",
  id: "edge-firewall-drill-m6",
  heading: "Sort the Night",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Lena: \"Ten answers are not a handover. The morning shift wants one sheet: every address that mattered tonight, the pile it goes in, and so the next step for each. Use the log, the README and the policy file, not your memory.\"",
  objective: "Put each of the night's seven addresses into the pile that decides its next step.",
  steps: [
    {
      kind: "fields", id: "sort", xp: 40,
      prompt: "**Sort each address.** For each one: 1. grep it in the log and read the action, the direction (srcintfrole) and the policy; 2. check the README for scheduled traffic; 3. choose the pile.",
      fields: [
        { id: "a1", label: "192.0.2.201", format: "choice", options: PILES, accept: [PILES[0]], coach: "What did it try, and did any of it get through?" },
        { id: "a2", label: "198.51.100.73", format: "choice", options: PILES, accept: [PILES[1]], coach: "It swept many ports. Did any answer, and did it come back for a real request?", traps: [{ value: PILES[0], say: "Most of its probes were denied, but one port answered and it came back with a real HTTPS request to the portal. That service's own logs are the next place to look." }] },
        { id: "a3", label: "10.50.2.37", format: "choice", options: PILES, accept: [PILES[2]], coach: "An inside address: what port was it trying, and towards where?" },
        { id: "a4", label: "198.51.100.214", format: "choice", options: PILES, accept: [PILES[3]], coach: "Look at the times of its sessions: how regular are they?" },
        { id: "a5", label: "203.0.113.188", format: "choice", options: PILES, accept: [PILES[4]], coach: "How many bytes went to it, and from which PC?" },
        { id: "a6", label: "192.0.2.80", format: "choice", options: PILES, accept: [PILES[5]], coach: "Read the README's Scheduled and expected section.", traps: [{ value: PILES[4], say: "Gigabytes leave for 192.0.2.80, but from GL-BKP-01 at 01:00 under policy 30: the README names it as the nightly offsite backup." }] },
        { id: "a7", label: "192.0.2.60", format: "choice", options: PILES, accept: [PILES[5]], coach: "Who talks to it, when, and through which policy?", traps: [{ value: PILES[4], say: "192.0.2.60 receives about 130 KB from the IT admin's PC at 20:3x through the normal web policy: a vendor portal visit, not a send." }] },
      ],
      hint: "One grep per address: `grep '=<address> ' fgt-gl-edge01/forward-traffic.log | head -3`, then count and read.",
      where: "For each destination or source, decide what the rows show: only denied knocks, a sweep then a real request, an internal host denied going out, a steady interval, a large transfer, or a name the README explains.",
      try: ["grep -c '=192.0.2.201 ' fgt-gl-edge01/forward-traffic.log", "grep 'dstip=192.0.2.60 ' fgt-gl-edge01/forward-traffic.log | head -2"],
      worked: "**Noise:** 192.0.2.201. **Scan that reached an open service:** 198.51.100.73 (check the portal's web logs). **SMB out, endpoint check:** 10.50.2.37. **Beacon, escalate:** 198.51.100.214. **Data out, escalate with it:** 203.0.113.188 (same PC, GL-WS-0217). **Expected:** 192.0.2.80 (README backup) and 192.0.2.60 (vendor portal).",
      debrief: "A firewall review ends in piles, because each pile has a different owner: the web team for the scanned portal, the endpoint team for the SMB PC, the incident queue for the beacon and the send (one case, one PC), and nobody for the noise and the backup. Writing the expected ones down is part of the job too: the next shift will not have to re-prove them.",
    },
  ],
};
