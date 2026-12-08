/**
 * tcpip-deep-dive: the room's signature mission.
 *
 *  - tcpip-mx1 (SIGNATURE) "Follow the Stream": tshark field output from one server capture. The
 *    learner reads it packet by packet: the scanner, the scan type, the open ports, and the reset
 *    that ended a customer's session but did not come from the server. Then a note for the
 *    network team.
 */
import type { MissionTask } from "../types";

const MENTOR = "Anneke Visser";

export const TCPIP_MX1: MissionTask = {
  type: "mission",
  id: "tcpip-mx1",
  heading: "Follow the Stream",
  mentor: MENTOR,
  story: "12 February, 14:20 UTC. A customer reports that downloads from SRV-WEB03 (10.40.5.23, Linux) drop a second after they start. At the same minute the NIDS raised a low alert for probing of the same server. Anneke pulled a capture from the server's switch port and ran it through tshark. \"Two stories in one capture. Read them packet by packet, not by alert.\"",
  objective: "From the capture, name the scanner, the scan type and the open ports, then find the reset that did not come from the server.",
  artifacts: [
    {
      id: "pcap",
      title: "tshark -r web03_1420.pcap -T fields -e frame.number -e ip.src -e ip.dst -e ip.ttl -e tcp.srcport -e tcp.dstport -e tcp.flags.str -e tcp.seq -e tcp.ack -e tcp.len (relative sequence numbers)",
      format: "mono",
      body: [
        "1   10.40.6.200  10.40.5.23   127  40211  21     ··········S·  0     0     0",
        "2   10.40.5.23   10.40.6.200  64   21     40211  ·······A·R··  1     1     0",
        "3   10.40.6.200  10.40.5.23   127  40211  22     ··········S·  0     0     0",
        "4   10.40.5.23   10.40.6.200  64   22     40211  ·······A··S·  0     1     0",
        "5   10.40.6.200  10.40.5.23   127  40211  22     ·········R··  1     0     0",
        "6   10.40.6.200  10.40.5.23   127  40211  80     ··········S·  0     0     0",
        "7   10.40.5.23   10.40.6.200  64   80     40211  ·······A··S·  0     1     0",
        "8   10.40.6.200  10.40.5.23   127  40211  80     ·········R··  1     0     0",
        "9   10.40.6.200  10.40.5.23   127  40211  3306   ··········S·  0     0     0",
        "10  10.40.6.200  10.40.5.23   127  40211  443    ··········S·  0     0     0",
        "11  10.40.5.23   10.40.6.200  64   443    40211  ·······A··S·  0     1     0",
        "12  10.40.6.200  10.40.5.23   127  40211  443    ·········R··  1     0     0",
        "13  10.40.6.200  10.40.5.23   127  40211  8443   ··········S·  0     0     0",
        "14  10.40.5.23   10.40.6.200  64   8443   40211  ·······A·R··  1     1     0",
        "15  10.40.7.50   10.40.5.23   127  52114  443    ··········S·  0     0     0",
        "16  10.40.5.23   10.40.7.50   64   443    52114  ·······A··S·  0     1     0",
        "17  10.40.7.50   10.40.5.23   127  52114  443    ·······A····  1     1     0",
        "18  10.40.7.50   10.40.5.23   127  52114  443    ·······AP···  1     1     517",
        "19  10.40.5.23   10.40.7.50   64   443    52114  ·······A····  1     518   1448",
        "20  10.40.5.23   10.40.7.50   64   443    52114  ·······A····  1449  518   1448",
        "21  10.40.7.50   10.40.5.23   127  52114  443    ·······A····  518   2897  0",
        "22  10.40.5.23   10.40.7.50   51   443    52114  ·········R··  2897  0     0",
        "23  10.40.5.23   10.40.7.50   64   443    52114  ·······A····  2897  518   1448",
        "24  10.40.7.50   10.40.5.23   127  52114  443    ·········R··  518   0     0",
        "",
        "No reply to frame 9 was captured in the following 3 seconds.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "read", xp: 40,
      prompt: "1. Follow the first source through frames 1 to 14: what does it send, what does it get back, and what does it do after a SYN-ACK?\n2. List the ports that answered with SYN-ACK.\n3. Follow the customer's session from frame 15, and find the reset whose TTL does not match the side it claims to come from.",
      artifactIds: ["pcap"],
      fields: [
        { id: "scanner", label: "Scanning source", format: "ip", accept: ["10.40.6.200"], coach: "One source sends SYNs to many ports from one source port." },
        {
          id: "type", label: "Scan type", format: "choice",
          options: ["Full-connect scan", "SYN (half-open) scan", "NULL scan", "ACK scan"],
          accept: ["SYN (half-open) scan"],
          coach: "What does the scanner send after it gets a SYN-ACK?",
          traps: [{ value: "Full-connect scan", say: "A full connect would answer the SYN-ACK with an ACK. Here the scanner answers with RST, never finishing the handshake." }],
        },
        {
          id: "open", label: "Open ports (SYN-ACK received)", format: "set", item: "int",
          accept: ["22", "80", "443"],
          coach: "Closed ports answer RST,ACK; a filtered port answers nothing.",
          traps: [
            { value: "3306", item: true, say: "3306 got no reply at all: filtered, not open." },
            { value: "8443", item: true, say: "8443 answered RST,ACK: closed." },
            { value: "21", item: true, say: "21 answered RST,ACK: closed." },
          ],
        },
        {
          id: "frame", label: "Frame number of the reset that did not come from the server", format: "int",
          accept: ["22"],
          coach: "SRV-WEB03 is Linux and sits on this switch port. What TTL do its packets carry in this capture?",
          traps: [{ value: "24", say: "Frame 24 is the client resetting after its stack already dropped the connection, when the server's next segment arrives. Look one reset earlier." }],
        },
      ],
      hint: "Separate the two conversations by source first. For the reset, compare each packet's TTL with the TTL that side uses everywhere else in the capture.",
      where: "ip.src, tcp.dstport and tcp.flags.str for the scan; ip.ttl and tcp.seq for the session.",
      worked: "10.40.6.200 sends SYNs from one port to 21, 22, 80, 3306, 443 and 8443, and answers each SYN-ACK with RST: a SYN scan. 22, 80 and 443 answered SYN-ACK; 21 and 8443 answered RST,ACK (closed); 3306 never answered (filtered). In the customer's session, frame 22 claims to be the server but has TTL 51, while every real server packet has 64. Frame 23, the server's genuine next segment with the same sequence number, proves the server never closed the session; the client's RST in frame 24 is its stack rejecting data for a connection it already tore down.",
      debrief: "The alert said probing and the customer said drops, and they looked like one story. The packets say two: a SYN scan that found three open ports, and a forged reset with an in-window sequence number from something 13 hops away, while the real server kept sending.",
    },
    {
      kind: "report", id: "note", xp: 30,
      prompt: "Write the note for the network team about the dropped download: what the capture shows and what you need them to check.",
      slots: [
        {
          id: "note", label: "Note", maxWords: 80, placeholder: "The download from 10.40.7.50 was ended by frame ... TTL ... while ...",
          checks: [
            { label: "The forged reset frame", anyOf: ["frame 22", "22"] },
            { label: "TTL evidence", anyOf: ["TTL 51", "51"] },
            { label: "The server kept sending", anyOf: ["frame 23", "kept sending", "continued"] },
            { label: "Asks them to find the device injecting resets", anyOf: ["inject", "path", "middlebox", "IPS", "proxy", "device"] },
          ],
          forbidden: [{ pattern: "re:\\bserver (sent|closed|reset)\\b", say: "The capture shows the server did not send that reset." }],
        },
      ],
      solution: {
        slots: {
          note: "The download from 10.40.7.50 to SRV-WEB03:443 was ended by frame 22, a RST that claims to come from the server but carries TTL 51; every real server packet has TTL 64, and the server kept sending in frame 23. Something on the path is injecting resets. Please check the inline IPS and proxy rules between the client VLAN and the web farm.",
        },
      },
      hint: "Which frame, why it is not the server, the proof the server kept going, and what you need from them.",
      where: "Your answers about the session.",
      worked: "Frame 22 reset the download: TTL 51 where the server always shows 64, and frame 23 shows the server still sending. Something on the path injects resets; check the inline IPS and proxy between the client VLAN and the web farm.",
      debrief: "Without the capture, the network team would have started with the server. The TTL and the server's next segment point them at the path instead.",
    },
  ],
};
