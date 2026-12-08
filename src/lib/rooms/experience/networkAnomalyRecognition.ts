import type { BriefingLab, RoomExperience } from "./types";

// "Operation Static" for the "network-anomaly-recognition" room.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// Saltmarsh University (fictional, 10.60.x), not the graded tasks' Larkfield Medical Group
// (10.44.x). Signature mechanic: one packet capture per anomaly family (ARP, TTL and spoofing,
// fragments and resets, ICMP and UDP, TLS renegotiation, 802.11), each read beside the log
// that records the same thing (arpwatch, Zeek conn.log and notice.log, an access log).
// Game mix: hunt + intercept + deduce.
// Lab data differs from the graded tasks: no 10.44.x hosts, no 198.51.100.73, no gobuster,
// no XFF 127.0.0.1 (the lab's forged XFF is 10.60.0.10), no NTP reflection (the lab uses SSDP),
// no LMG-Clinical BSSIDs; the scan trace's open port is 5432, not 1433; the hijack and reset
// labs use different TTLs and IDs from q4; the matching cheat sheet (m1) is not laid out here,
// the sort lab names scans from mixed evidence instead.

type Packet = Extract<BriefingLab, { kind: "pcap" }>["packets"][number];
const pkt = (no: number, time: string, src: string, dst: string, proto: string, len: number, info: string, tree: string[], data?: string): Packet =>
  ({ no, time, src, dst, proto, len, info, tree, ...(data ? { data } : {}) });

const GW_MAC = "00:1a:1e:00:20:01";
const SCAN_MAC = "00:0c:29:5e:aa:01";
const SPOOF_MAC = "3c:22:fb:9a:0e:51";
const BCAST = "ff:ff:ff:ff:ff:ff";
const arpReq = (no: number, time: string, srcMac: string, ask: string, tell: string): Packet =>
  pkt(no, time, srcMac, BCAST, "ARP", 60, `Who has ${ask}? Tell ${tell}`, [`Ethernet II, Src: ${srcMac}, Dst: ${BCAST}`, "Address Resolution Protocol (request)", "Opcode: request (1)", `Sender IP address: ${tell}`, `Target IP address: ${ask}`]);
const arpRep = (no: number, time: string, srcMac: string, dstMac: string, ip: string, extra: string[] = [], info?: string): Packet =>
  pkt(no, time, srcMac, dstMac, "ARP", 60, info ?? `${ip} is at ${srcMac}`, [`Ethernet II, Src: ${srcMac}, Dst: ${dstMac}`, "Address Resolution Protocol (reply)", "Opcode: reply (2)", `Sender MAC address: ${srcMac}`, `Sender IP address: ${ip}`, ...extra]);

const REAL_AP = "f0:9f:c2:3a:10:01";
const REAL_AP2 = "f0:9f:c2:3a:10:11";
const TWIN = "0a:11:5c:83:e2:7f";
const CLIENT = "9c:b6:d0:44:12:aa";
const beacon = (no: number, time: string, bssid: string, ch: number, dbm: number, rsn: boolean): Packet =>
  pkt(no, time, bssid, BCAST, "802.11", rsn ? 311 : 262, "Beacon frame, SN=" + (no * 7 % 4096) + ", FN=0, Flags=........, BI=100, SSID=\"Saltmarsh-Staff\"", [
    `802.11 radio information: Channel: ${ch}, Signal strength (dBm): ${dbm} dBm`,
    "IEEE 802.11 Beacon frame, Flags: ........",
    "Type/Subtype: Beacon frame (0x0008)",
    `BSS Id: ${bssid}`,
    "Tag: SSID parameter set: \"Saltmarsh-Staff\"",
    `Tag: DS Parameter set: Current Channel: ${ch}`,
    ...(rsn ? ["Tag: RSN Information: Auth Key Management (AKM) Suite: WPA (802.1X)"] : []),
  ]);
const deauth = (no: number, time: string, sn: number): Packet =>
  pkt(no, time, REAL_AP, BCAST, "802.11", 38, `Deauthentication, SN=${sn}, FN=0, Flags=........`, [
    "802.11 radio information: Channel: 44, Signal strength (dBm): -41 dBm",
    "Type/Subtype: Deauthentication (0x000c)",
    `Transmitter address: ${REAL_AP}`,
    `BSS Id: ${REAL_AP}`,
    "Fixed parameters: Reason code: Class 3 frame received from nonassociated STA (0x0007)",
  ]);

export const NETWORK_ANOMALY_RECOGNITION: RoomExperience = {
  roomId: "network-anomaly-recognition",
  codename: "Operation Static",
  theme: "signalnoise",
  handler: { name: "Tomas Reyes", role: "Network Security Analyst, Saltmarsh University" },
  briefing: [
    "Saltmarsh University. Eleven thousand students, forty buildings, residence halls on flat VLANs, and a research network that nobody fully owns.",
    "Every night the sensors fill with things that are not quite normal: scans, odd resets, packets that arrive from where they could not have come, and a Wi-Fi name broadcast by one radio too many.",
    "Tomas Reyes runs network security. He wants analysts who can look at a capture and a log line side by side and name the anomaly, not just notice it.",
    "Read layer 2, name every scan, catch the forged packets, read the noisy protocols, and find the access point that should not be there.",
  ],
  mission: "Read ARP captures and arpwatch, walk a scan through conn.log, sort scans by their evidence and hunt the scanner in SPL, read TTLs, fragments and forged resets, judge ICMP and UDP at the edge, catch a renegotiation flood and an enumeration, then find the evil twin in a monitor-mode capture.",
  estimate: "~120 min",
  look: { primary: "#f472b6", secondary: "#22d3ee", warn: "#facc15" },
  scene: "facilitynetworkanomalyrecognition",
  layout: "facility",
  stations: [
    {
      id: "layer2",
      label: "Layer Two",
      topic: "ARP scanning · gratuitous ARP · ARP spoofing and duplicate MACs",
      tagline: "Who really owns the gateway?",
      building: "control",
      taskIds: ["nar-r1", "nar-q1"],
    },
    {
      id: "scan",
      label: "The Scan",
      topic: "SYN, connect, FIN, NULL, Xmas and ACK scans · conn_state and history",
      tagline: "The pattern is the evidence",
      building: "lab",
      taskIds: ["nar-r2", "nar-la1", "nar-m1"],
    },
    {
      id: "family",
      label: "The Rest of the Family",
      topic: "Host discovery · UDP scans · version and OS detection · timing templates",
      tagline: "Slow scans hide from fast rules",
      building: "office",
      taskIds: ["nar-r3", "nar-qf1", "nar-q2"],
    },
    {
      id: "forged",
      label: "Forged Packets",
      topic: "Spoofing and TTL · traceroute and evasion · fragments · reset injection and hijacking",
      tagline: "A hop counter is hard to fake",
      building: "vault",
      taskIds: ["nar-r4", "nar-q3", "nar-r5", "nar-o1", "nar-q4"],
    },
    {
      id: "noisy",
      label: "Noisy Protocols",
      topic: "ICMP, DNS and UDP oddities · old services · TLS renegotiation · HTTP enumeration and XFF",
      tagline: "Read past the noise to the result",
      building: "factory",
      taskIds: ["nar-r6", "nar-q6", "nar-r7", "nar-la2", "nar-f1", "nar-ac1"],
    },
    {
      id: "air",
      label: "The Airwaves",
      topic: "802.11 management frames · deauthentication floods · evil twins",
      tagline: "Same name, different radio",
      building: "ticket",
      taskIds: ["nar-r8", "nar-q5", "nar-wr1"],
      boss: true,
    },
  ],
  personas: {
    "nar-q1": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Two MACs, one gateway. Which story fits?" },
    "nar-la1": { name: "Tomas Reyes", role: "Network Security Analyst", line: "One row out of a thousand. Read it properly." },
    "nar-m1": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Build me the cheat sheet." },
    "nar-qf1": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Two blanks, and the search finds every scanner." },
    "nar-q2": { name: "Tomas Reyes", role: "Network Security Analyst", line: "UDP never says hello. Read what came back." },
    "nar-q3": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Answers to questions nobody asked. Why?" },
    "nar-o1": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Put the hijack in order." },
    "nar-q4": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Three resets in two milliseconds. Who sent them?" },
    "nar-q6": { name: "Tomas Reyes", role: "Network Security Analyst", line: "The link is full and we sent nothing. Name it." },
    "nar-la2": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Four thousand requests. Find the ones that matter." },
    "nar-f1": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Where did it claim to be?" },
    "nar-ac1": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Same tool, inside the network. Who and when?" },
    "nar-q5": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Three radios, one name. Which one is lying?" },
    "nar-wr1": { name: "Tomas Reyes", role: "Network Security Analyst", line: "Write it so Tier 2 can act in the first minute." },
  },
  briefings: {
    // ── Reading 1: ARP ──
    "nar-r1": [
      {
        kind: "pcap",
        title: "Who Owns the Gateway?",
        teaches: "Reading ARP traffic in a capture to find which MAC claims the gateway's IP and whether a second host is lying about it. It practices the Layer 2 anomalies reading. On the job this is how you prove ARP spoofing on a VLAN when users report certificate warnings or slow traffic.",
        hints: [
          "Filter on arp and read the replies that claim the gateway's IP, with the sender MAC in each.",
          "Compare the MACs: one belongs to the real gateway, the other also claims other addresses. Read the sender IP and MAC fields of each reply.",
        ],
        prompt: "A capture from residence hall VLAN 120 on a Tuesday evening. Something on the segment is asking about everyone, and something else is answering for someone it is not. Read the ARP and name both.",
        capture: "sm-resnet-v120.pcapng",
        packets: [
          arpReq(1, "0.000000", SCAN_MAC, "10.60.20.1", "10.60.20.77"),
          arpRep(2, "0.000412", GW_MAC, SCAN_MAC, "10.60.20.1"),
          arpReq(3, "0.004118", SCAN_MAC, "10.60.20.2", "10.60.20.77"),
          arpReq(4, "0.011902", SCAN_MAC, "10.60.20.3", "10.60.20.77"),
          arpReq(5, "0.019870", SCAN_MAC, "10.60.20.4", "10.60.20.77"),
          arpRep(6, "0.020311", "dc:a6:32:11:40:7e", SCAN_MAC, "10.60.20.4"),
          arpReq(7, "0.027655", SCAN_MAC, "10.60.20.5", "10.60.20.77"),
          arpReq(8, "0.035204", SCAN_MAC, "10.60.20.6", "10.60.20.77"),
          pkt(9, "14.882004", "00:80:77:41:9c:02", BCAST, "ARP", 60, "Gratuitous ARP for 10.60.20.31 (Request)", ["Ethernet II, Src: 00:80:77:41:9c:02, Dst: ff:ff:ff:ff:ff:ff", "Address Resolution Protocol (request/gratuitous ARP)", "Opcode: request (1)", "[Is gratuitous: True]", "Sender IP address: 10.60.20.31", "Target IP address: 10.60.20.31"]),
          arpReq(10, "40.118520", "a8:5e:45:02:77:13", "10.60.20.45", "10.60.20.52"),
          arpRep(11, "40.119004", SPOOF_MAC, "a8:5e:45:02:77:13", "10.60.20.45"),
          arpRep(12, "61.002417", SPOOF_MAC, BCAST, "10.60.20.1", ["Target IP address: 10.60.20.1", "[Duplicate IP address detected for 10.60.20.1 (3c:22:fb:9a:0e:51) - also in use by 00:1a:1e:00:20:01 (frame 2)]"], "10.60.20.1 is at 3c:22:fb:9a:0e:51 (duplicate use of 10.60.20.1 detected!)"),
          arpRep(13, "63.002519", SPOOF_MAC, BCAST, "10.60.20.1", ["Target IP address: 10.60.20.1", "[Duplicate IP address detected for 10.60.20.1 (3c:22:fb:9a:0e:51) - also in use by 00:1a:1e:00:20:01 (frame 2)]"], "10.60.20.1 is at 3c:22:fb:9a:0e:51 (duplicate use of 10.60.20.1 detected!)"),
          arpRep(14, "65.002388", SPOOF_MAC, BCAST, "10.60.20.1", ["Target IP address: 10.60.20.1", "[Duplicate IP address detected for 10.60.20.1 (3c:22:fb:9a:0e:51) - also in use by 00:1a:1e:00:20:01 (frame 2)]"], "10.60.20.1 is at 3c:22:fb:9a:0e:51 (duplicate use of 10.60.20.1 detected!)"),
        ],
        objectives: [
          { id: "scanner", task: "Which IP address is running the ARP scan?", hint: "Who has", answer: ["10.60.20.77"], why: "One sender asking for .1, .2, .3, .4, .5, .6 in order, milliseconds apart: Tell 10.60.20.77 on every request." },
          { id: "spoofer", task: "Which MAC address is claiming the gateway 10.60.20.1 without being asked?", hint: "duplicate", answer: ["3c:22:fb:9a:0e:51"], why: "Replies to broadcast that nobody requested, every two seconds, for the gateway's IP: and Wireshark flags the duplicate against frame 2." },
          { id: "owner", task: "Which IP address does that MAC really belong to?", hint: "10.60.20.45", answer: ["10.60.20.45"], why: "Frame 11: asked for 10.60.20.45, the same MAC answered honestly. One MAC, two IPs, one of them the gateway." },
          { id: "benign", task: "Which host sent a gratuitous ARP that is an ordinary self-announcement?", hint: "Gratuitous", answer: ["10.60.20.31"], why: "Sender and target IP are both its own address: a device announcing itself, not claiming anyone else." },
        ],
        primer: {
          title: "Three kinds of ARP traffic",
          points: [
            "A scan: requests from one sender about every address, in order.",
            "A gratuitous ARP: a host announcing its own address unasked. Normal at boot and failover.",
            "Spoofing: replies nobody asked for, about someone else's address, again and again.",
          ],
        },
      },
      {
        kind: "reader",
        title: "What the Monitors Wrote Down",
        teaches: "Reading arpwatch, switch and DHCP snooping records to confirm an ARP attack and locate the device. It practices the Layer 2 reading's monitoring section. On the job these logs tell you where the spoofing device is plugged in.",
        hints: [
          "Read the arpwatch line for the address whose MAC changed, then find that MAC in the switch output.",
          "The switch's MAC table row for the new MAC gives the interface where the device is plugged in.",
        ],
        primer: {
          title: "Three monitors, one device",
          points: [
            "arpwatch logs flip flop when an IP's MAC changes.",
            "Dynamic ARP Inspection drops and logs ARP replies that do not match the DHCP snooping table.",
            "The switch MAC table turns the attacker's MAC into a port.",
          ],
        },
        prompt: "The same evening from the logs: arpwatch on the monitoring host, the access switch with Dynamic ARP Inspection, and the residence-hall firewall pair. Answer from the lines.",
        source: "syslog: sm-netmon01 (arpwatch), sm-sw-res3, sm-fw-res-b · 18 Mar",
        lines: [
          "Mar 18 21:02:11 sm-netmon01 arpwatch: new station 10.60.20.77 0:c:29:5e:aa:1 eth1.120",
          "Mar 18 21:04:40 sm-netmon01 arpwatch: new station 10.60.20.31 0:80:77:41:9c:2 eth1.120",
          "Mar 18 21:09:02 sm-netmon01 arpwatch: changed ethernet address 10.60.20.1 3c:22:fb:9a:e:51 (0:1a:1e:0:20:1) eth1.120",
          "Mar 18 21:09:04 sm-netmon01 arpwatch: flip flop 10.60.20.1 0:1a:1e:0:20:1 (3c:22:fb:9a:e:51) eth1.120",
          "Mar 18 21:09:06 sm-netmon01 arpwatch: flip flop 10.60.20.1 3c:22:fb:9a:e:51 (0:1a:1e:0:20:1) eth1.120",
          "Mar 18 21:09:07 sm-sw-res3 %SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Res) on Gi1/0/17, vlan 120.([3c22.fb9a.0e51/10.60.20.1/ffff.ffff.ffff/10.60.20.1/21:09:07 UTC Wed Mar 18 2026])",
          "Mar 18 21:15:30 sm-fw-res-b keepalived[1182]: (VI_120) Entering MASTER STATE",
          "Mar 18 21:15:30 sm-netmon01 arpwatch: changed ethernet address 10.60.20.250 0:1a:1e:0:20:fb (0:1a:1e:0:20:fa) eth1.120",
        ],
        notes: {
          0: "A device arpwatch had not seen before. New laptops do this every day.",
          1: "Another new station: on its own, just inventory.",
          3: "The real gateway answering again and taking its address back. Flip flops follow a change like this.",
          6: "The firewall pair's backup took over the virtual address: a logged failover.",
        },
        objectives: [
          { id: "first", type: "line", task: "Tap the first line that shows the gateway's address changing hands.", hint: "arpwatch says changed ethernet address.", why: "10.60.20.1 moved from the gateway's MAC (in brackets, the old one) to 3c:22:fb:9a:e:51.", answer: [2] },
          { id: "dai", type: "line", task: "Tap the line where the switch itself refused a forged reply.", hint: "Dynamic ARP Inspection logs as SW_DAI.", why: "The switch's DHCP snooping table says 10.60.20.1 is not 3c22.fb9a.0e51, so the reply was dropped.", answer: [5] },
          { id: "port", type: "value", task: "On which switch port is the device sending the forged replies?", hint: "The DAI line names the interface.", why: "Gi1/0/17: the port to shut or to trace to a room.", answer: ["Gi1/0/17"] },
          { id: "legit", type: "line", task: "Tap the address change that a legitimate event explains.", hint: "Look for a change with a matching log line from the firewall pair.", why: "The virtual IP .250 moved between two MACs of the same firewall vendor at the moment keepalived logged the failover.", answer: [7] },
          { id: "flips", type: "count", task: "How many flip flop lines did arpwatch write?", hint: "Count the lines that say flip flop.", why: "Two: the real gateway and the spoofer overwriting each other in turn.", answer: 2, match: "flip flop" },
        ],
        lesson: "Changed ethernet address on its own can be a failover; with flip flops, a DAI denial and no HA log, it is someone claiming an address that is not theirs. The switch port turns a MAC into a place.",
      },
    ],
    // ── Reading 2: TCP scans in conn.log ──
    "nar-r2": [
      {
        kind: "trace",
        title: "Walk the Scan in conn.log",
        teaches: "Reading a port scan in Zeek conn.log: conn_state and history per probe, and what the scanner learned. It practices the Nmap TCP scan types reading. On the job this is the record behind most port-scan alerts.",
        hints: [
          "Read conn_state and history for each probe, and count the destination ports.",
          "Probes answered with a reset are closed; SYN-ACK followed by a reset from the scanner marks an open port.",
        ],
        primer: {
          title: "What each probe left",
          points: [
            "S0: a SYN with no reply (filtered or down). REJ: answered with a reset (closed).",
            "A SYN-ACK then a reset from the scanner (history Sh then R) means the port was open.",
            "Count distinct destination ports per source to see the scan's breadth.",
          ],
        },
        prompt: "The SIEM's port-scan rule fired on the library network overnight. Tomas wants to know who scanned what, what they found, whether they came back for it, and what Zeek itself concluded.",
        lead: "SIEM: port-scan rule, library server VLAN, last hour",
        steps: [
          {
            id: "who",
            ask: "Which source looks like a port scan of one host?",
            source: "SIEM summary of Zeek conn.log, last hour, by source and target",
            columns: ["id.orig_h", "id.resp_h", "rows", "distinct id.resp_p", "REJ", "S0", "RSTO"],
            rows: [
              ["10.60.14.2", "10.60.5.12", "3", "1", "3", "0", "0"],
              ["10.60.31.9", "10.60.5.12", "1000", "1000", "992", "5", "3"],
              ["10.60.5.30", "10.60.5.12", "212", "2", "0", "0", "0"],
              ["10.60.22.41", "10.60.5.99", "18", "1", "0", "18", "0"],
            ],
            answer: 1,
            why: "1,000 rows to 1,000 different ports of one host, almost all REJ: a port scan. Three REJ to one port is a client retrying a closed service, 212 rows on two ports is normal traffic, and 18 S0 to one port is a dead service.",
            learned: "Scanner: 10.60.31.9 against 10.60.5.12, 1,000 ports",
          },
          {
            id: "open",
            ask: "Which row is an open port the scanner found?",
            source: "Zeek conn.log, id.orig_h == 10.60.31.9 (sample)",
            columns: ["ts", "id.orig_p", "id.resp_p", "proto", "duration", "orig_bytes", "resp_bytes", "conn_state", "history"],
            rows: [
              ["1773872402.118410", "41022", "8080", "tcp", "0.000301", "0", "0", "REJ", "Sr"],
              ["1773872402.119002", "41022", "135", "tcp", "0.000288", "0", "0", "REJ", "Sr"],
              ["1773872402.120711", "41022", "5432", "tcp", "0.000514", "0", "0", "RSTO", "ShR"],
              ["1773872402.121954", "41022", "23", "tcp", "2.004115", "0", "0", "S0", "S"],
              ["1773872402.122630", "41022", "993", "tcp", "0.000296", "0", "0", "REJ", "Sr"],
            ],
            answer: 2,
            why: "ShR: SYN, SYN-ACK, then the scanner's reset. PostgreSQL on 5432 answered. REJ/Sr rows are closed, and S0/S on 23 is filtered.",
            learned: "Open port found: 5432 (RSTO, ShR); the same source port on every probe and no A in the history: a SYN scan",
          },
          {
            id: "back",
            ask: "Did the scanner come back to use what it found? Pick the row.",
            source: "Zeek conn.log, id.orig_h == 10.60.31.9 and id.resp_p == 5432",
            columns: ["ts", "id.orig_p", "id.resp_p", "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "history"],
            rows: [
              ["1773872402.120711", "41022", "5432", "-", "0.000514", "0", "0", "RSTO", "ShR"],
              ["1773872961.440118", "52210", "5432", "postgresql", "3.881402", "412", "1288", "SF", "ShADadFf"],
            ],
            answer: 1,
            why: "A full connection to the port the scan found: handshake, data both ways, clean close, and Zeek recognized PostgreSQL. Scan, then use.",
            learned: "Follow-up: a real PostgreSQL session from 10.60.31.9 to 10.60.5.12:5432 after the scan",
          },
          {
            id: "notice",
            ask: "Which notice did Zeek's scan detection raise for this?",
            source: "Zeek notice.log (scan-detection package loaded)",
            columns: ["ts", "note", "msg", "src"],
            rows: [
              ["1773871990.004112", "SSL::Invalid_Server_Cert", "SSL certificate validation failed with (unable to get local issuer certificate)", "10.60.8.14"],
              ["1773872402.404913", "Scan::Port_Scan", "10.60.31.9 scanned at least 15 unique ports of host 10.60.5.12 in 0m0s", "10.60.31.9"],
              ["1773872455.910220", "Scan::Address_Scan", "10.60.3.50 scanned at least 25 unique hosts on port 443/tcp in 0m4s", "10.60.3.50"],
            ],
            answer: 1,
            why: "Port_Scan is many ports on one host: this source and this target. The Address_Scan row is a different source sweeping one port across hosts.",
            learned: "Zeek notice Scan::Port_Scan for 10.60.31.9",
          },
        ],
      },
    ],
    // ── Reading 3: the rest of the family ──
    "nar-r3": [
      {
        kind: "sort",
        title: "Name the Scan",
        teaches: "Naming the scan type behind each sensor observation: host discovery, UDP, version detection, OS detection or timing. It practices the reading on the rest of the scan family. On the job naming the scan tells you what the attacker now knows about the target.",
        hints: [
          "For each card, ask what the probe sent and at which stage: before ports, to UDP ports, or after a port was found open.",
          "Version and OS detection only happen after an open port is found; host discovery happens first.",
        ],
        primer: {
          title: "What each scan sends",
          points: [
            "Host discovery: ARP, ICMP echo, or TCP SYN and ACK to common ports.",
            "UDP scans: probes answered by ICMP port unreachable when closed.",
            "Version and OS detection: extra probes after the port is open, with unusual options.",
          ],
        },
        prompt: "Tomas's evidence board has one card per thing a sensor saw. Put each card under the scan that produced it. A wrong drop tells you what that evidence really means.",
        buckets: [
          { id: "syn", label: "SYN scan (-sS)" },
          { id: "connect", label: "Connect scan (-sT)" },
          { id: "stealth", label: "FIN, NULL or Xmas (-sF, -sN, -sX)" },
          { id: "ack", label: "ACK scan (-sA)" },
          { id: "udp", label: "UDP scan (-sU)" },
          { id: "probe", label: "Version or OS detection (-sV, -O)" },
        ],
        items: [
          { id: "a", text: "Open ports show history ShR, closed ones Sr", bucket: "syn", why: "Half-open: the scanner resets after the SYN-ACK instead of sending ACK." },
          { id: "b", text: "Open ports show history ShAR, and the SSH server's log records a connection that sent nothing", bucket: "connect", why: "connect() completes the handshake, so the service sees, and may log, a real connection." },
          { id: "c", text: "tcpdump prints Flags [FPU] toward 1,000 ports", bucket: "stealth", why: "FIN, PSH and URG together: the Xmas probe." },
          { id: "d", text: "Rows with history r and conn_state RSTRH, and no letter at all from the originator", bucket: "stealth", why: "A NULL probe has no flags, so it adds no history letter; the closed port's reset is the only one." },
          { id: "e", text: "Every port answers RST, open or closed; only some ports are silent", bucket: "ack", why: "An ACK belongs to no session, so any host resets it. Silence means a firewall dropped it: the scan maps filtering." },
          { id: "f", text: "Bursts of ICMP type 3 code 3 back to one source, crawling along at about one a second", bucket: "udp", why: "Port unreachable marks closed UDP ports, and targets rate-limit those messages." },
          { id: "g", text: "A UDP datagram of 300 bytes, every one the letter C, to a closed port", bucket: "probe", why: "Nmap's OS-detection probe U1." },
          { id: "h", text: "A TCP packet with SYN and FIN set together (Zeek history Q)", bucket: "probe", why: "OS-detection probe T3: no real stack sends it." },
          { id: "i", text: "Full connections with data both ways and HTTP requests such as GET / HTTP/1.0 with no Host header", bucket: "probe", why: "Version detection completes connections and sends service probes." },
          { id: "j", text: "Six SYNs to one open port, 100 ms apart, with window sizes 1, 63, 4, 4, 16 and 512", bucket: "probe", why: "The SEQ probes of OS detection." },
          { id: "k", text: "UDP rows to 53 and 161 carrying a real DNS query and an SNMP get, most other ports empty", bucket: "udp", why: "UDP scans send protocol payloads to well-known ports and empty datagrams elsewhere." },
        ],
      },
      {
        kind: "hunt",
        title: "Find the Scanner in SPL",
        teaches: "Building a Splunk search over Zeek conn logs, one line at a time, that finds the scanning source. It practices the scan readings' conn.log fields. On the job this search turns a scan alert into the source and the breadth of the scan.",
        primer: {
          title: "Search the Zeek conn data, the way a scanner looks",
          points: [
            "Probes that never complete show conn_state S0 or REJ.",
            "A scanner touches many distinct destination ports or hosts from one source.",
            "In SPL, filter first, then add context, then count per source and sort.",
          ],
        },
        hints: [
          "Start from the Zeek conn index and keep only probes that got no reply at all.",
          "Then count per source and target and sort, so the busiest source rises to the top.",
        ],
        prompt: "Saltmarsh indexes Zeek in Splunk. Build the search one line at a time: probes the firewall dropped, who sent them, minus the university's own vulnerability scanner. Every result is what that line really returns.",
        language: "SPL",
        console: "Search",
        start: 'index=zeek sourcetype="bro:conn:json" id.resp_h="10.60.5.12"',
        goal: "one row per source whose probes to 10.60.5.12 got no reply, without the approved scanner",
        tables: [
          {
            name: 'index=zeek sourcetype="bro:conn:json" id.resp_h="10.60.5.12"',
            note: "Zeek conn.log rows to the library server (a sample of the hour). Its host firewall drops probes to unused ports without replying.",
            columns: ["id.orig_h", "id.resp_h", "id.resp_p", "proto", "conn_state", "history"],
            rows: [
              ["10.60.31.9", "10.60.5.12", "8080", "tcp", "S0", "S"],
              ["10.60.31.9", "10.60.5.12", "135", "tcp", "S0", "S"],
              ["10.60.31.9", "10.60.5.12", "5432", "tcp", "RSTO", "ShR"],
              ["10.60.31.9", "10.60.5.12", "993", "tcp", "S0", "S"],
              ["10.60.31.9", "10.60.5.12", "21", "tcp", "S0", "S"],
              ["10.60.3.50", "10.60.5.12", "8443", "tcp", "S0", "S"],
              ["10.60.3.50", "10.60.5.12", "3389", "tcp", "S0", "S"],
              ["10.60.14.2", "10.60.5.12", "8081", "tcp", "S0", "S"],
              ["10.60.5.30", "10.60.5.12", "443", "tcp", "SF", "ShADadFf"],
              ["10.60.5.30", "10.60.5.12", "443", "tcp", "SF", "ShADadFf"],
              ["10.60.14.2", "10.60.5.12", "443", "tcp", "SF", "ShADadFf"],
            ],
          },
          {
            name: "sm_assets.csv",
            note: "Asset lookup: role of each internal address.",
            columns: ["ip", "role"],
            rows: [
              ["10.60.31.9", "student lab workstation"],
              ["10.60.3.50", "vulnerability scanner"],
              ["10.60.14.2", "library staff laptop"],
              ["10.60.5.30", "catalog front end"],
            ],
          },
        ],
        rungs: [
          {
            id: "rej",
            ask: "Line 2: keep only probes that got no reply at all.",
            choices: [
              { id: "a", text: '| where conn_state="S0"', right: true, why: "Seven rows: every SYN that the firewall dropped, with no reply.", apply: { op: "where", col: "conn_state", test: "eq", value: "S0" } },
              { id: "b", text: '| where conn_state="RSTO"', why: "One row: the open port the scan found. Useful later, but not the no-reply pattern.", apply: { op: "where", col: "conn_state", test: "eq", value: "RSTO" } },
              { id: "c", text: '| where history="ShADadFf"', why: "Normal complete sessions: the opposite of unanswered probes.", apply: { op: "where", col: "history", test: "eq", value: "ShADadFf" } },
            ],
          },
          {
            id: "who",
            ask: "Line 3: add each source's role from the asset list.",
            choices: [
              { id: "a", text: "| lookup sm_assets.csv ip AS id.orig_h OUTPUT role", right: true, why: "Each unanswered probe now carries its source's role.", apply: { op: "join", table: "sm_assets.csv", left: "id.orig_h", right: "ip", hideKey: true } },
              { id: "b", text: "| lookup sm_assets.csv ip AS id.resp_h OUTPUT role", why: "That looks up the target, 10.60.5.12, which is not in the list: nothing is left.", apply: { op: "join", table: "sm_assets.csv", left: "id.resp_h", right: "ip", hideKey: true } },
              { id: "c", text: "| lookup sm_assets.csv ip AS id.resp_p OUTPUT role", why: "A port number is not an IP address. No row matches.", apply: { op: "join", table: "sm_assets.csv", left: "id.resp_p", right: "ip", hideKey: true } },
            ],
          },
          {
            id: "approved",
            ask: "Line 4: leave out the university's own vulnerability scanner.",
            choices: [
              { id: "a", text: '| where role!="vulnerability scanner"', right: true, why: "The approved scanner's rows are gone; the student workstation and the laptop remain.", apply: { op: "where", col: "role", test: "notin", value: ["vulnerability scanner"] } },
              { id: "b", text: '| where role="vulnerability scanner"', why: "That keeps only the approved scanner, the one source you meant to drop.", apply: { op: "where", col: "role", test: "eq", value: "vulnerability scanner" } },
              { id: "c", text: '| where id.orig_h!="10.60.31.9"', why: "That drops the scanner you are hunting and keeps the approved one.", apply: { op: "where", col: "id.orig_h", test: "notin", value: ["10.60.31.9"] } },
            ],
          },
          {
            id: "count",
            ask: "Line 5: one row per source and target, with a count.",
            choices: [
              { id: "a", text: "| stats count BY id.orig_h, id.resp_h, role", right: true, why: "Two sources: the student workstation with 4 unanswered probes in this sample (1,000 in the hour) and a laptop with 1. The count makes the scanner obvious.", apply: { op: "summarize", by: ["id.orig_h", "id.resp_h", "role"], as: "count" } },
              { id: "b", text: "| stats count BY id.resp_p", why: "Counts per port: it tells you which ports were probed, not who probed them.", apply: { op: "summarize", by: ["id.resp_p"], as: "count" } },
              { id: "c", text: "| stats count BY proto", why: "One row, tcp: true and useless.", apply: { op: "summarize", by: ["proto"], as: "count" } },
            ],
          },
        ],
        expect: 2,
        lesson: "Start from what a scan leaves (here S0, probes a firewall dropped), add who sent it, take out what you already know is approved, then count per source. The same shape works for closed ports and their own conn_state; in production you also set a threshold.",
      },
    ],
    // ── Reading 4: TTL and spoofing ──
    "nar-r4": [
      {
        kind: "pcap",
        title: "Hop Counts Do Not Lie",
        teaches: "Using TTL values to catch spoofed and injected packets and a host mapping the network with traceroute. It practices the IP spoofing and TTL reading. On the job a TTL that does not fit the claimed source is one of the hardest things for an attacker to fake.",
        hints: [
          "Round each TTL up to the nearest start value and compute the hop count per source.",
          "Look for one source whose hop count changes, and for a sequence of rising TTLs that only traceroute produces.",
        ],
        primer: {
          title: "TTL as a hop counter",
          points: [
            "Round the observed TTL up to 64, 128 or 255 to estimate the start value and the hops.",
            "Packets from one source should arrive with a steady hop count.",
            "Traceroute sends rising TTLs and collects ICMP time exceeded replies.",
          ],
        },
        prompt: "An edge capture with three oddities in it: a server mapping its way out, a reset that does not fit its session, and answers to questions nobody on campus asked. Read the TTLs.",
        capture: "sm-edge-inside-0318.pcapng",
        packets: [
          pkt(1, "0.000000", "10.60.8.30", "203.0.113.200", "UDP", 74, "41218 → 33434 Len=32", ["Internet Protocol Version 4, Src: 10.60.8.30, Dst: 203.0.113.200", "Time to Live: 1", "User Datagram Protocol, Src Port: 41218, Dst Port: 33434"]),
          pkt(2, "0.000611", "10.60.0.1", "10.60.8.30", "ICMP", 102, "Time-to-live exceeded (Time to live exceeded in transit)", ["Internet Protocol Version 4, Src: 10.60.0.1, Dst: 10.60.8.30", "Internet Control Message Protocol", "Type: 11 (Time-to-live exceeded)", "Code: 0 (Time to live exceeded in transit)"]),
          pkt(3, "0.001204", "10.60.8.30", "203.0.113.200", "UDP", 74, "41218 → 33435 Len=32", ["Internet Protocol Version 4, Src: 10.60.8.30, Dst: 203.0.113.200", "Time to Live: 2", "User Datagram Protocol, Src Port: 41218, Dst Port: 33435"]),
          pkt(4, "0.004417", "198.51.100.1", "10.60.8.30", "ICMP", 102, "Time-to-live exceeded (Time to live exceeded in transit)", ["Internet Protocol Version 4, Src: 198.51.100.1, Dst: 10.60.8.30", "Type: 11 (Time-to-live exceeded)", "Code: 0 (Time to live exceeded in transit)"]),
          pkt(5, "0.005020", "10.60.8.30", "203.0.113.200", "UDP", 74, "41218 → 33436 Len=32", ["Internet Protocol Version 4, Src: 10.60.8.30, Dst: 203.0.113.200", "Time to Live: 3", "User Datagram Protocol, Src Port: 41218, Dst Port: 33436"]),
          pkt(6, "41.220118", "198.51.100.20", "10.60.2.10", "TCP", 66, "50918 → 443 [SYN] Seq=0 Win=64240 Len=0", ["Internet Protocol Version 4, Src: 198.51.100.20, Dst: 10.60.2.10", "Identification: 0x2f40 (12096)", "Time to Live: 50", "Transmission Control Protocol, Src Port: 50918, Dst Port: 443"]),
          pkt(7, "41.262950", "198.51.100.20", "10.60.2.10", "TLSv1.3", 583, "Client Hello (SNI=apply.saltmarsh.example)", ["Internet Protocol Version 4, Src: 198.51.100.20, Dst: 10.60.2.10", "Identification: 0x2f42 (12098)", "Time to Live: 50"]),
          pkt(8, "41.401177", "198.51.100.20", "10.60.2.10", "TCP", 54, "50918 → 443 [RST, ACK] Seq=518 Ack=4321 Win=0 Len=0", ["Internet Protocol Version 4, Src: 198.51.100.20, Dst: 10.60.2.10", "Identification: 0x0000 (0)", "Time to Live: 245", "Transmission Control Protocol, Src Port: 50918, Dst Port: 443", "Flags: 0x014 (RST, ACK)"]),
          pkt(9, "41.402884", "198.51.100.20", "10.60.2.10", "TLSv1.3", 1514, "Application Data", ["Internet Protocol Version 4, Src: 198.51.100.20, Dst: 10.60.2.10", "Identification: 0x2f44 (12100)", "Time to Live: 50"]),
          pkt(10, "77.004410", "203.0.113.140", "10.60.2.77", "TCP", 58, "80 → 31337 [SYN, ACK] Seq=0 Ack=1 Win=29200 Len=0", ["Internet Protocol Version 4, Src: 203.0.113.140, Dst: 10.60.2.77", "Time to Live: 51", "Transmission Control Protocol, Src Port: 80, Dst Port: 31337", "Flags: 0x012 (SYN, ACK)"]),
          pkt(11, "77.004988", "10.60.2.77", "203.0.113.140", "TCP", 54, "31337 → 80 [RST] Seq=1 Win=0 Len=0", ["Internet Protocol Version 4, Src: 10.60.2.77, Dst: 203.0.113.140", "Transmission Control Protocol, Src Port: 31337, Dst Port: 80", "Flags: 0x004 (RST)"]),
          pkt(12, "77.010532", "203.0.113.141", "10.60.2.77", "TCP", 58, "80 → 4410 [SYN, ACK] Seq=0 Ack=1 Win=29200 Len=0", ["Internet Protocol Version 4, Src: 203.0.113.141, Dst: 10.60.2.77", "Time to Live: 52", "Flags: 0x012 (SYN, ACK)"]),
        ],
        objectives: [
          { id: "trace", task: "Which internal host is running a traceroute?", hint: "Time-to-live exceeded", answer: ["10.60.8.30"], why: "UDP to 33434, 33435, 33436 with TTL 1, 2, 3, and time-exceeded replies from each hop: Linux traceroute from a server that should not need it." },
          { id: "ttl", task: "What TTL does the reset claiming to be from 198.51.100.20 carry?", hint: "RST", answer: ["245"], why: "Every genuine packet from 198.51.100.20 arrives with TTL 50 and a climbing IP ID; the reset has TTL 245 and ID 0, and the client keeps sending after it. Forged." },
          { id: "hops", task: "How many hops away is 198.51.100.20, judged from its genuine packets?", hint: "ip.addr==198.51.100.20", answer: ["14"], why: "TTL 50 rounds up to a start of 64: 64 - 50 = 14 hops." },
          { id: "back", task: "Which campus address is receiving SYN-ACKs it never asked for?", hint: "SYN, ACK", answer: ["10.60.2.77"], why: "No SYN from 10.60.2.77 before frames 10 and 12, and it resets them: backscatter from a flood that forged its address." },
        ],
      },
    ],
    // ── Reading 5: fragments and resets ──
    "nar-r5": [
      {
        kind: "pcap",
        title: "Pieces That Disagree",
        teaches: "Reading overlapping fragments and duplicated segments in a capture, where two pieces of the same data disagree. It practices the overlapping fragments reading. On the job this exposes evasion aimed at making the sensor and the target see different data.",
        hints: [
          "Group the fragments by IP ID, then line them up by offset.",
          "Find the offsets covered twice and compare the bytes in each copy.",
        ],
        primer: {
          title: "Same offset, different bytes",
          points: [
            "Fragments of one packet share an IP ID; the offset says where each belongs.",
            "Overlap where the bytes differ is crafted: routers never do it.",
            "Different operating systems keep the first or the last copy, so the target and the IDS may disagree.",
          ],
        },
        prompt: "Two oddities from the research network: a request that arrived in overlapping fragments, and a download that keeps being reset. Read the IP layer of each.",
        capture: "sm-research-0319.pcapng",
        packets: [
          pkt(1, "0.000000", "203.0.113.57", "10.60.9.15", "IPv4", 58, "Fragmented IP protocol (proto=TCP 6, off=0, ID=6c11) [Reassembled in #3]", ["Internet Protocol Version 4, Src: 203.0.113.57, Dst: 10.60.9.15", "Identification: 0x6c11 (27665)", "Flags: 0x1, More fragments", "Fragment Offset: 0", "Time to Live: 49"], "GET /in"),
          pkt(2, "0.000214", "203.0.113.57", "10.60.9.15", "IPv4", 50, "Fragmented IP protocol (proto=TCP 6, off=8, ID=6c11) [Reassembled in #3]", ["Internet Protocol Version 4, Src: 203.0.113.57, Dst: 10.60.9.15", "Identification: 0x6c11 (27665)", "Flags: 0x1, More fragments", "Fragment Offset: 8", "Time to Live: 49"], "XXXXXXXXXXXXXXXX"),
          pkt(3, "0.000420", "203.0.113.57", "10.60.9.15", "HTTP", 60, "GET /index.php HTTP/1.1", ["Internet Protocol Version 4, Src: 203.0.113.57, Dst: 10.60.9.15", "Identification: 0x6c11 (27665)", "Fragment Offset: 24", "[3 IPv4 Fragments (30 bytes): #1(24), #2(16), #3(6)]", "[Fragment overlap: True]", "[Conflicting data in fragment overlap: True]", "[Reassembled IPv4 length: 30]"]),
          pkt(4, "20.104118", "10.60.9.40", "198.51.100.66", "TCP", 1514, "443 → 50114 [ACK] Seq=12001 Ack=518 Win=501 Len=1460", ["Internet Protocol Version 4, Src: 10.60.9.40, Dst: 198.51.100.66", "Identification: 0x3f1a (16154)", "Time to Live: 64"]),
          pkt(5, "20.144602", "198.51.100.66", "10.60.9.40", "TCP", 54, "50114 → 443 [ACK] Seq=518 Ack=13461 Win=2048 Len=0", ["Internet Protocol Version 4, Src: 198.51.100.66, Dst: 10.60.9.40", "Identification: 0x91c2 (37314)", "Time to Live: 54"]),
          pkt(6, "20.144990", "198.51.100.66", "10.60.9.40", "TCP", 54, "50114 → 443 [RST, ACK] Seq=518 Ack=13461 Win=0 Len=0", ["Internet Protocol Version 4, Src: 198.51.100.66, Dst: 10.60.9.40", "Identification: 0x0000 (0)", "Time to Live: 60", "Flags: 0x014 (RST, ACK)"]),
          pkt(7, "20.145012", "198.51.100.66", "10.60.9.40", "TCP", 54, "50114 → 443 [RST, ACK] Seq=2566 Ack=13461 Win=0 Len=0", ["Internet Protocol Version 4, Src: 198.51.100.66, Dst: 10.60.9.40", "Identification: 0x0000 (0)", "Time to Live: 60", "Flags: 0x014 (RST, ACK)"]),
          pkt(8, "20.145031", "198.51.100.66", "10.60.9.40", "TCP", 54, "50114 → 443 [RST, ACK] Seq=4614 Ack=13461 Win=0 Len=0", ["Internet Protocol Version 4, Src: 198.51.100.66, Dst: 10.60.9.40", "Identification: 0x0000 (0)", "Time to Live: 60", "Flags: 0x014 (RST, ACK)"]),
          pkt(9, "20.188420", "198.51.100.66", "10.60.9.40", "TCP", 54, "50114 → 443 [ACK] Seq=518 Ack=14921 Win=2048 Len=0", ["Internet Protocol Version 4, Src: 198.51.100.66, Dst: 10.60.9.40", "Identification: 0x91c3 (37315)", "Time to Live: 54"]),
        ],
        objectives: [
          { id: "id", task: "Which IP Identification value do the overlapping fragments share?", hint: "Fragmented", answer: ["0x6c11", "27665"], why: "All three pieces carry ID 0x6c11: they are one original packet." },
          { id: "conflict", task: "Did the overlapping bytes carry the same data? Answer yes or no.", hint: "overlap", answer: ["no"], why: "Conflicting data in fragment overlap: True. Fragment 2 rewrites bytes that fragment 1 already carried, so what you reassemble depends on the policy." },
          { id: "real", task: "What TTL do the client's genuine packets carry?", hint: "ip.src==198.51.100.66", answer: ["54"], why: "Frames 5 and 9: TTL 54 with IDs 0x91c2 and 0x91c3, one after the other." },
          { id: "fake", task: "What TTL do the resets carry?", hint: "RST", answer: ["60"], why: "TTL 60 and ID 0 on three resets about 20 microseconds apart at stepped sequence numbers, and the client ACKs more data afterwards: injected from a box six hops nearer." },
        ],
      },
      {
        kind: "simulate",
        title: "Would the Stack Accept It?",
        teaches: "Deciding which forged resets a TCP stack would accept for a live connection, from their sequence numbers. It practices the forged resets reading. On the job it explains why blind reset injection is hard, and what a successful injected reset needs.",
        hints: [
          "Check the addresses and ports of each reset first: they must match the connection.",
          "Then compare each reset's sequence number with what the receiver expects next.",
        ],
        primer: {
          title: "A reset must land in the window",
          points: [
            "A reset is accepted only if its sequence number fits the receiver's expected window.",
            "Modern stacks accept an exact match; a near match gets a challenge ACK instead.",
            "Wrong addresses or ports mean it does not belong to the connection at all.",
          ],
        },
        prompt: "Five resets arrive at a Saltmarsh server for one live connection. Run each through what a modern TCP stack checks, and then through what an analyst checks. Accepted and genuine are two different questions.",
        checks: [
          { name: "Four-tuple", question: "Do the addresses and ports match the live connection?" },
          { name: "Exact sequence", question: "Is the sequence number exactly the next one expected (RCV.NXT)?" },
          { name: "Sender's fingerprint", question: "Do the TTL and IP ID fit the peer's other packets?" },
        ],
        scenarios: [
          { id: "real", label: "The peer closes after its last data packet", detail: "TTL 54, ID one above the last packet, seq = RCV.NXT, nothing follows.", results: ["pass", "pass", "pass"], why: ["Same connection.", "Exactly the next byte.", "Same hop count, next ID."], verdict: "Accepted and genuine: an ordinary reset." },
          { id: "onpath", label: "An on-path box resets the session", detail: "TTL 60, ID 0, seq = RCV.NXT because it can see the traffic.", results: ["pass", "pass", "fail"], why: ["It copied the four-tuple from the traffic.", "It saw the numbers, so it hit the exact value.", "Six hops nearer, and a zero ID."], verdict: "Accepted by the stack: the connection dies. Only the analyst's check exposes it, which is why TTL and ID matter in a capture." },
          { id: "blind", label: "A blind injector guesses inside the window", detail: "TTL 60, ID 0, seq inside the window but not exact.", results: ["pass", "fail", "fail"], why: ["It knew the four-tuple.", "In the window, not exact.", "Wrong hop count."], verdict: "Rejected: an RFC 5961 stack answers with a challenge ACK. A burst of these means someone is spraying guesses." },
          { id: "port", label: "A reset for the wrong client port", detail: "Right addresses, port 50115 instead of 50114.", results: ["fail", "fail", "fail"], why: ["No such connection.", "Not applicable.", "Not applicable."], verdict: "Ignored: it belongs to no connection. A stream of these across ports is a blind attacker guessing the port too." },
          { id: "late", label: "A reset after the connection already closed with FIN", detail: "Genuine peer, a moment after both FINs.", results: ["pass", "fail", "pass"], why: ["Same addresses.", "The connection is closing; the number is past what is expected.", "Genuine sender."], verdict: "Harmless: genuine but late, common with some clients. Not an injection." },
        ],
      },
    ],
    // ── Reading 6: ICMP, UDP, old services ──
    "nar-r6": [
      {
        kind: "pcap",
        title: "ICMP and UDP That Say Too Much",
        teaches: "Finding ICMP and UDP oddities in a capture: data in pings, redirects, reflection-prone services and clear-text services that should be gone. It practices the ICMP, DNS and UDP oddities reading. On the job these are the quiet findings that reveal tunnels, amplifiers and forgotten services.",
        hints: [
          "Filter for icmp, then for udp, and compare request sizes with reply sizes.",
          "Read echo payloads for readable text, and look for clear-text logins on old services.",
        ],
        primer: {
          title: "What to look for",
          points: [
            "Echo payloads with readable data or unusual size.",
            "UDP services that answer with far more bytes than they receive (SSDP 1900, NTP, memcached).",
            "Clear-text logins on services that should be retired, such as Telnet.",
          ],
        },
        prompt: "A capture from the engineering building's uplink and the campus edge. Some of it is perfectly ordinary; some of it is data where data should not be. Find the four odd ones.",
        capture: "sm-eng-edge-0320.pcapng",
        packets: [
          pkt(1, "0.000000", "10.60.40.12", "10.60.0.1", "ICMP", 74, "Echo (ping) request id=0x0001, seq=41/10496, ttl=128 (reply in 2)", ["Internet Protocol Version 4, Src: 10.60.40.12, Dst: 10.60.0.1", "Internet Control Message Protocol", "Type: 8 (Echo (ping) request)", "Data (32 bytes)"], "abcdefghijklmnopqrstuvwabcdefghi"),
          pkt(2, "0.000402", "10.60.0.1", "10.60.40.12", "ICMP", 74, "Echo (ping) reply id=0x0001, seq=41/10496, ttl=255 (request in 1)", ["Internet Control Message Protocol", "Type: 0 (Echo (ping) reply)", "Data (32 bytes)"], "abcdefghijklmnopqrstuvwabcdefghi"),
          pkt(3, "3.104552", "10.60.40.21", "203.0.113.31", "ICMP", 1042, "Echo (ping) request id=0x5c1a, seq=1/256, ttl=64 (no response found!)", ["Internet Protocol Version 4, Src: 10.60.40.21, Dst: 203.0.113.31", "Internet Control Message Protocol", "Type: 8 (Echo (ping) request)", "Data (1000 bytes)"], "Uk9XU0VUIDE0IHNhbXBsZS1kYXRhLWNzdg1zZXEsdmFs..."),
          pkt(4, "13.106018", "10.60.40.21", "203.0.113.31", "ICMP", 1042, "Echo (ping) request id=0x5c1a, seq=2/512, ttl=64 (no response found!)", ["Internet Protocol Version 4, Src: 10.60.40.21, Dst: 203.0.113.31", "Type: 8 (Echo (ping) request)", "Data (1000 bytes)"], "MjAyNi0wMy0yMCxzZW5zb3ItMTIsNDEuNzcsMC4wMDQs..."),
          pkt(5, "21.330410", "10.60.40.66", "10.60.40.30", "ICMP", 70, "Redirect (Redirect for host)", ["Internet Protocol Version 4, Src: 10.60.40.66, Dst: 10.60.40.30", "Type: 5 (Redirect)", "Code: 1 (Redirect for host)", "Gateway address: 10.60.40.66"]),
          pkt(6, "30.004412", "198.51.100.150", "10.60.2.10", "SSDP", 342, "HTTP/1.1 200 OK", ["Internet Protocol Version 4, Src: 198.51.100.150, Dst: 10.60.2.10", "User Datagram Protocol, Src Port: 1900, Dst Port: 80", "Simple Service Discovery Protocol"], "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: upnp:rootdevice\r\nUSN: uuid:..."),
          pkt(7, "30.004490", "203.0.113.177", "10.60.2.10", "SSDP", 342, "HTTP/1.1 200 OK", ["Internet Protocol Version 4, Src: 203.0.113.177, Dst: 10.60.2.10", "User Datagram Protocol, Src Port: 1900, Dst Port: 80", "Simple Service Discovery Protocol"]),
          pkt(8, "30.004533", "198.51.100.212", "10.60.2.10", "SSDP", 342, "HTTP/1.1 200 OK", ["Internet Protocol Version 4, Src: 198.51.100.212, Dst: 10.60.2.10", "User Datagram Protocol, Src Port: 1900, Dst Port: 80", "Simple Service Discovery Protocol"]),
          pkt(9, "52.880117", "10.60.41.8", "10.60.41.200", "TELNET", 74, "Telnet Data ...", ["Internet Protocol Version 4, Src: 10.60.41.8, Dst: 10.60.41.200", "Transmission Control Protocol, Src Port: 49302, Dst Port: 23", "Telnet"], "login: lab-admin"),
          pkt(10, "53.990420", "10.60.41.8", "10.60.41.200", "TELNET", 69, "Telnet Data ...", ["Internet Protocol Version 4, Src: 10.60.41.8, Dst: 10.60.41.200", "Transmission Control Protocol, Src Port: 49302, Dst Port: 23", "Telnet"], "Password: Tide$2019"),
        ],
        objectives: [
          { id: "tunnel", task: "Which internal host is sending ICMP echo requests with large, changing payloads?", hint: "Echo", answer: ["10.60.40.21"], why: "1,000-byte payloads that change every packet and never get an answer, against the 32-byte Windows pattern in frame 1: data riding inside ICMP." },
          { id: "redirect", task: "Which host sent an ICMP redirect telling a neighbor to route through it?", hint: "Redirect", answer: ["10.60.40.66"], why: "A redirect naming itself as the better gateway, from a host that is not the router: a quiet adversary-in-the-middle attempt." },
          { id: "reflect", task: "From which UDP source port do the unsolicited replies hitting 10.60.2.10 come?", hint: "SSDP", answer: ["1900"], why: "SSDP answers from many internet addresses on 1900 to a web server that never asked: reflection, with the web server as the victim." },
          { id: "telnet", task: "Which user name crossed the wire in clear text?", hint: "TELNET", answer: ["lab-admin"], why: "Telnet sends the login and the password as typed. That password is now known to anyone on the path." },
        ],
      },
      {
        kind: "intercept",
        title: "Hold the Edge",
        teaches: "Deciding which inbound and outbound flows the campus edge policy should block, from last month's anomalies. It practices the ICMP and UDP reflection reading. On the job you turn findings into edge rules that stop reflection and tunnels without breaking needed services.",
        hints: [
          "For each flow, ask whether anything outside needs to reach that service, or whether inside needs it to go out.",
          "Reflection-prone UDP from the internet and data-carrying ICMP get blocked; resolver DNS and time-server NTP stay.",
        ],
        primer: {
          title: "Block what has no business crossing",
          points: [
            "Reflection-prone UDP services should not be reachable from the internet.",
            "ICMP redirects and large echo payloads from outside have no place at the edge.",
            "Needed services (DNS to the resolvers, NTP from the time servers) stay allowed.",
          ],
        },
        prompt: "Tomas is writing the campus edge policy from last month's traffic. For each flow, decide: block the ones that should never be there, and let through the ones the university needs: blocking those breaks the campus.",
        protect: "the campus edge",
        blockLabel: "Block",
        passLabel: "Allow",
        seconds: 0,
        items: [
          { id: "ssdp", text: "Inbound UDP from 1,900 internet hosts, source port 1900, to one campus web server", sub: "replies, no requests", bad: true, why: "SSDP reflection aimed at the campus. Nothing on campus asked." },
          { id: "ntp", text: "Outbound UDP 123 from the two campus NTP servers to the national time pool", sub: "small, steady", bad: false, why: "The campus clocks. Block it and they drift until Kerberos, which tolerates five minutes of skew, starts failing logins." },
          { id: "telnet", text: "Inbound TCP 23 from the internet to a lab instrument controller", sub: "login attempts", bad: true, why: "Clear-text logins exposed to every botnet that brute-forces default passwords." },
          { id: "pmtud", text: "Inbound ICMP type 3 code 4 (fragmentation needed) to the web servers", sub: "path MTU discovery", bad: false, why: "Path MTU discovery depends on it. Block it and large responses silently hang." },
          { id: "icmpdata", text: "Outbound ICMP echo with 1,000 changing bytes from one lab PC to one internet host, all night", sub: "no replies", bad: true, why: "Data riding in ICMP. Normal pings are small and fixed." },
          { id: "redir", text: "Inbound ICMP redirects from the internet", sub: "type 5", bad: true, why: "No outside party has any business changing campus routes." },
          { id: "dns", text: "Outbound DNS from the campus resolvers to root and TLD servers", sub: "recursion", bad: false, why: "That is how the resolvers answer every name the campus asks." },
          { id: "martian", text: "Inbound packets on the internet interface with source addresses in 10.60.0.0/16", sub: "campus's own range", bad: true, why: "The campus's own addresses cannot arrive from outside: spoofed. Ingress filtering drops them." },
          { id: "snmp", text: "Inbound UDP 161 from the internet with community string public", sub: "walking the core", bad: true, why: "SNMP enumeration with the default password, from outside." },
          { id: "noc", text: "Outbound ICMP echo from the NOC monitoring host to the ISP gateway, every minute", sub: "32-byte payload", bad: false, why: "Uptime monitoring: small, regular, from the host whose job it is." },
        ],
        lesson: "Most of the odd traffic is defined by who sends what, to whom: replies with no request, campus addresses arriving from outside, data where only a ping belongs. Block those, and keep the ICMP and UDP the network itself runs on.",
      },
    ],
    // ── Reading 7: TLS renegotiation and enumeration ──
    "nar-r7": [
      {
        kind: "pcap",
        title: "The Handshake That Never Ends",
        teaches: "Spotting TLS renegotiation abuse in a capture: one client repeating the expensive handshake inside one connection. It practices the TLS renegotiation reading. On the job it explains a server pinned at 100% CPU with little traffic.",
        hints: [
          "Filter on tls and count handshake messages per TCP connection.",
          "One connection with handshake after handshake is the abuse; read its source and version.",
        ],
        primer: {
          title: "Many handshakes, one connection",
          points: [
            "Normal sessions handshake once per connection.",
            "Renegotiation abuse repeats handshake messages over the same TCP connection.",
            "Look for the source, the TLS version and the count of renegotiations.",
          ],
        },
        prompt: "The library portal's TLS process sat at 100% CPU on Friday night with almost no traffic. One connection from the capture, beside a normal one for comparison.",
        capture: "sm-libportal-0321.pcapng",
        packets: [
          pkt(1, "0.000000", "203.0.113.99", "10.60.5.25", "TLSv1.2", 571, "Client Hello (SNI=library.saltmarsh.example)", ["Transport Layer Security", "TLSv1.2 Record Layer: Handshake Protocol: Client Hello", "Content Type: Handshake (22)"]),
          pkt(2, "0.021004", "10.60.5.25", "203.0.113.99", "TLSv1.2", 1514, "Server Hello, Certificate, Server Key Exchange, Server Hello Done", ["Transport Layer Security", "Content Type: Handshake (22)", "Version: TLS 1.2 (0x0303)", "Cipher Suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)"]),
          pkt(3, "0.043118", "203.0.113.99", "10.60.5.25", "TLSv1.2", 180, "Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message", ["Transport Layer Security", "Content Type: Handshake (22)"]),
          pkt(4, "0.044207", "10.60.5.25", "203.0.113.99", "TLSv1.2", 105, "Change Cipher Spec, Encrypted Handshake Message", ["Transport Layer Security", "Content Type: Change Cipher Spec (20)"]),
          pkt(5, "0.051020", "203.0.113.99", "10.60.5.25", "TLSv1.2", 380, "Encrypted Handshake Message", ["Transport Layer Security", "TLSv1.2 Record Layer: Handshake Protocol: Encrypted Handshake Message", "Content Type: Handshake (22)", "Length: 321"]),
          pkt(6, "0.072115", "10.60.5.25", "203.0.113.99", "TLSv1.2", 1514, "Encrypted Handshake Message", ["Transport Layer Security", "Content Type: Handshake (22)", "Length: 1455"]),
          pkt(7, "0.078402", "203.0.113.99", "10.60.5.25", "TLSv1.2", 380, "Encrypted Handshake Message", ["Transport Layer Security", "Content Type: Handshake (22)", "Length: 321"]),
          pkt(8, "0.099530", "10.60.5.25", "203.0.113.99", "TLSv1.2", 1514, "Encrypted Handshake Message", ["Transport Layer Security", "Content Type: Handshake (22)", "Length: 1455"]),
          pkt(9, "0.105114", "203.0.113.99", "10.60.5.25", "TLSv1.2", 380, "Encrypted Handshake Message", ["Transport Layer Security", "Content Type: Handshake (22)", "Length: 321"]),
          pkt(10, "0.126880", "10.60.5.25", "203.0.113.99", "TLSv1.2", 1514, "Encrypted Handshake Message", ["Transport Layer Security", "Content Type: Handshake (22)", "Length: 1455"]),
          pkt(11, "5.400211", "10.60.12.18", "10.60.5.25", "TLSv1.2", 571, "Client Hello (SNI=library.saltmarsh.example)", ["Transport Layer Security", "Content Type: Handshake (22)"]),
          pkt(12, "5.465018", "10.60.12.18", "10.60.5.25", "TLSv1.2", 612, "Application Data", ["Transport Layer Security", "TLSv1.2 Record Layer: Application Data Protocol: Hypertext Transfer Protocol", "Content Type: Application Data (23)"]),
          pkt(13, "5.488902", "10.60.5.25", "10.60.12.18", "TLSv1.2", 1514, "Application Data", ["Transport Layer Security", "Content Type: Application Data (23)"]),
        ],
        objectives: [
          { id: "who", task: "Which client address keeps renegotiating?", hint: "Encrypted Handshake Message", answer: ["203.0.113.99"], why: "After its first handshake it never sends Application Data, only new handshakes, and the server answers each with a 1,455-byte flight of its own." },
          { id: "type", task: "Which TLS record content type number do the repeated records carry?", hint: "Handshake", answer: ["22"], why: "Content type 22 is handshake. A normal session shows 22 only at the start, then 23 (application data), as in frames 12 and 13." },
          { id: "ver", task: "Which TLS version did this session negotiate?", hint: "Server Hello", answer: ["TLS 1.2", "TLSv1.2", "1.2"], why: "TLS 1.2: renegotiation still exists. Under TLS 1.3 this attack cannot happen at all." },
        ],
      },
      {
        kind: "reader",
        title: "Read Past the 404s",
        teaches: "Reading a web server log for HTTP enumeration: the tool, the source and the few requests that did not return 404. It practices the HTTP enumeration reading. On the job the hits among thousands of misses are what you investigate next.",
        hints: [
          "Group the log by status code and read the user agent of the busiest source.",
          "Filter out the 404 lines: what remains are the paths the tool found.",
        ],
        primer: {
          title: "The misses hide the hits",
          points: [
            "Thousands of 404s from one source in minutes is a path-guessing tool.",
            "The user agent often names the tool.",
            "Filter for status codes other than 404: those paths exist and are what the tool found.",
          ],
        },
        prompt: "The admissions web server's nginx log for one source, trimmed. The server is reached directly, with no proxy in front. Find what the tool found, and whether it came back for it.",
        source: "/var/log/nginx/access.log · sm-web-adm01",
        header: ["log_format: $remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" \"$http_x_forwarded_for\""],
        lines: [
          "203.0.113.88 - - [21/Mar/2026:22:41:03 +0000] \"GET /.env HTTP/1.1\" 404 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:03 +0000] \"GET /.git/HEAD HTTP/1.1\" 404 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:03 +0000] \"GET /admin HTTP/1.1\" 404 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:04 +0000] \"GET /api HTTP/1.1\" 404 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:04 +0000] \"GET /backup HTTP/1.1\" 301 169 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:04 +0000] \"GET /cgi-bin/ HTTP/1.1\" 404 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:05 +0000] \"GET /config.php.bak HTTP/1.1\" 404 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:05 +0000] \"GET /server-status HTTP/1.1\" 403 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:05 +0000] \"GET /uploads HTTP/1.1\" 404 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:41:06 +0000] \"GET /wp-login.php HTTP/1.1\" 404 153 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:44:51 +0000] \"GET /backup/ HTTP/1.1\" 200 612 \"-\" \"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\" \"10.60.0.10\"",
          "203.0.113.88 - - [21/Mar/2026:22:45:09 +0000] \"GET /backup/applicants-2025.sql.gz HTTP/1.1\" 200 48211904 \"http://admissions.saltmarsh.example/backup/\" \"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\" \"10.60.0.10\"",
        ],
        notes: {
          0: "A miss: the wordlist guessed /.env and the server had none.",
          7: "403: the path exists but is protected. A result, worth noting, not a success.",
          10: "Same source, a browser this time, a few minutes later: the directory listing it found.",
        },
        objectives: [
          { id: "found", type: "line", task: "Tap the request where the tool found something that exists and is not forbidden.", hint: "A 301 is a directory without its trailing slash.", why: "/backup answered 301: the directory exists. That is what the scan learned.", answer: [4] },
          { id: "tool", type: "value", task: "Which tool does the user agent of the scan name?", hint: "Copy the user agent of a 404 line.", why: "Fuzz Faster U Fool is ffuf's default user agent.", answer: ["Fuzz Faster U Fool v2.1.0-dev", "Fuzz Faster U Fool"] },
          { id: "xff", type: "value", task: "Which address does the client claim in X-Forwarded-For?", hint: "The last quoted field.", why: "10.60.0.10, an internal address, from a client whose real address is 203.0.113.88. With no proxy in front, that header is forged.", answer: ["10.60.0.10"] },
          { id: "came", type: "line", task: "Tap the request that shows the attacker coming back and taking data.", hint: "Look for a 200 with a large size.", why: "48 MB of applicant data from the directory the scan found, now with a browser user agent: scan, then theft.", answer: [11] },
          { id: "miss", type: "count", task: "How many requests in this extract returned 404?", hint: "Count the lines with status 404.", why: "Eight misses. In the full log there were thousands; the non-404 lines are what matters.", answer: 8, match: "\" 404 " },
        ],
        lesson: "In an enumeration the 404s are the noise. Read the 200, 301 and 403 lines, then follow the same source forward in time: the user agent may change, the address and the found paths do not.",
      },
    ],
    // ── Reading 8: Wi-Fi ──
    "nar-r8": [
      {
        kind: "pcap",
        title: "Monitor Mode in the Marine Science Building",
        teaches: "Reading a monitor-mode Wi-Fi capture for a deauthentication flood: who sent it, to whom, and with which reason code. It practices the 802.11 attacks reading. On the job this proves a Wi-Fi outage was an attack and names the radio behind it.",
        hints: [
          "Filter on deauthentication frames and read the source, destination and reason code fields.",
          "A flood sent to the broadcast address from one BSSID, at a high rate, is the attack; note which radio sent it.",
        ],
        prompt: "Staff in the marine science building lost Wi-Fi for a minute and came back to a login page they had never seen. The wireless sensor's monitor-mode capture from that minute is below.",
        capture: "sm-wids-marine-0322.pcapng  (monitor mode, radiotap)",
        packets: [
          beacon(1, "0.000000", REAL_AP, 44, -58, true),
          beacon(2, "0.012440", REAL_AP2, 1, -63, true),
          deauth(3, "4.000118", 0),
          deauth(4, "4.000921", 1),
          deauth(5, "4.001730", 2),
          deauth(6, "4.002544", 3),
          beacon(7, "4.410009", TWIN, 11, -34, false),
          pkt(8, "4.802331", CLIENT, TWIN, "802.11", 120, "Probe Request, SN=812, FN=0, Flags=........, SSID=\"Saltmarsh-Staff\"", ["802.11 radio information: Channel: 11", "Type/Subtype: Probe Request (0x0004)", `Transmitter address: ${CLIENT}`, "Tag: SSID parameter set: \"Saltmarsh-Staff\""]),
          pkt(9, "4.803002", TWIN, CLIENT, "802.11", 241, "Probe Response, SN=19, FN=0, Flags=........, BI=100, SSID=\"Saltmarsh-Staff\"", ["802.11 radio information: Channel: 11, Signal strength (dBm): -34 dBm", "Type/Subtype: Probe Response (0x0005)", `BSS Id: ${TWIN}`]),
          pkt(10, "4.811408", CLIENT, TWIN, "802.11", 132, "Association Request, SN=814, FN=0, Flags=........, SSID=\"Saltmarsh-Staff\"", ["802.11 radio information: Channel: 11", "Type/Subtype: Association Request (0x0000)", `Transmitter address: ${CLIENT}`, `BSS Id: ${TWIN}`]),
          beacon(11, "5.112881", REAL_AP, 44, -58, true),
        ],
        objectives: [
          { id: "twin", task: "Which BSSID is the evil twin?", hint: "Beacon", answer: ["0a:11:5c:83:e2:7f"], why: "Same SSID, but no RSN element (open), channel 11 outside the building's plan, a locally administered address (second hex digit a), and the loudest signal in the capture." },
          { id: "reason", task: "What reason code number do the deauthentication frames carry?", hint: "Deauthentication", answer: ["7", "0x0007"], why: "Reason 7, broadcast, four frames in under 3 ms claiming the real AP: a forged burst, not an AP's own housekeeping." },
          { id: "victim", task: "Which client MAC associated with the twin?", hint: "Association Request", answer: ["9c:b6:d0:44:12:aa"], why: "Frame 10: knocked off the real AP, it probed, got the twin's louder answer, and joined it." },
          { id: "ch", task: "On which channel does the twin beacon?", hint: "0a:11:5c:83:e2:7f", answer: ["11"], why: "The real network uses 44 and 1 here; a channel outside the plan is one more mismatch." },
        ],
        primer: {
          title: "Reading a monitor-mode capture",
          points: [
            "Each frame starts with radiotap: channel and signal strength.",
            "Type/Subtype names the frame: Beacon 0x0008, Probe Request 0x0004, Association Request 0x0000, Deauthentication 0x000c.",
            "Compare every BSSID that beacons the same SSID: security (RSN), channel, signal, vendor.",
          ],
        },
      },
      {
        kind: "deduce",
        title: "Which Access Point Is the Twin?",
        teaches: "Identifying an evil twin from access-point records: inventory, security type, signal and when it first appeared. It practices the 802.11 evil twin reading. On the job the twin is the radio whose own record does not fit the legitimate network.",
        primer: {
          title: "What makes a radio the twin",
          points: [
            "It broadcasts the real SSID but is not in the controller inventory.",
            "It copies the real security type so clients try their logins on it.",
            "It usually appears right after a deauthentication burst, with a strong signal.",
          ],
        },
        hints: [
          "Read each BSSID's inventory, security and first-seen columns against Tomas's facts.",
          "The twin copies the network's security and appeared at the time of the deauthentication burst; read the first-seen column closely.",
        ],
        prompt: "A second report, from the guest-house wing: five BSSIDs beaconing \"Saltmarsh-Staff\" at once. Read each BSSID's record (inventory, security, first seen) against the facts Tomas adds, and name the twin from what its own record shows.",
        nameColumn: "BSSID",
        columns: ["Channel", "Security", "Signal", "In controller inventory", "First seen"],
        suspects: [
          { id: "a", name: "f0:9f:c2:3a:20:01", cells: ["36", "WPA2-Enterprise", "-61 dBm", "yes", "2025-09-02"] },
          { id: "b", name: "f0:9f:c2:3a:20:11", cells: ["6", "WPA2-Enterprise", "-66 dBm", "yes", "2025-09-02"] },
          { id: "c", name: "f0:9f:c2:3a:31:01", cells: ["44", "WPA2-Enterprise", "-79 dBm", "yes", "2025-11-14"] },
          { id: "d", name: "2e:5a:91:0c:7d:40", cells: ["6", "WPA2-Enterprise", "-38 dBm", "no", "today 21:40:31"] },
          { id: "e", name: "b4:fb:e4:12:9a:07", cells: ["36", "Open", "-52 dBm", "no", "yesterday 09:02"] },
        ],
        clues: [
          "Every BSSID in the wireless controller's inventory is a real campus access point.",
          "The twin copies the security too: it advertises WPA2-Enterprise, so staff laptops try their 802.1X login against it.",
          "The twin appeared within a minute of the deauthentication burst at 21:40:00.",
        ],
        culprit: "d",
        cleared: {
          a: "f0:9f:c2:3a:20:01 is in the controller inventory, so it is a real campus access point, first seen in September.",
          b: "f0:9f:c2:3a:20:11 shares the twin's channel but is in the inventory and has been on air since September: a real access point.",
          c: "f0:9f:c2:3a:31:01 is in the inventory; its November first-seen date is a planned install, not tonight's burst.",
          e: "b4:fb:e4:12:9a:07 is unknown, but it advertises an open network, not WPA2-Enterprise, and it appeared yesterday, long before the deauthentication burst. Probably a guest's hotspot: worth noting, not the twin.",
        },
        why: "Three BSSIDs are in the controller inventory, so they are real. Of the two unknown radios, only 2e:5a:91:0c:7d:40 advertises WPA2-Enterprise, and it appeared seconds after the deauthentication burst, as the loudest signal, with a locally administered address. That is the twin, set up to collect staff 802.1X logins. b4:fb:e4:12:9a:07 is still a rogue access point (open, unknown, there since yesterday) and deserves its own ticket, but it is not tonight's twin.",
      },
    ],
  },
};
