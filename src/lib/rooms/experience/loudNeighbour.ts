import type { BriefingLab, RoomExperience } from "./types";

// "Operation Loud Neighbour" for the "loud-neighbour" room: a network case on the analysis
// workstation (src/lib/machine). GlobalLogis Distribution (fictional), the Frankfurt warehouse office.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (case letter) | r2 (mechanics), q1 | r3 (tools), q2 | m1 (who answered) |
// m2 (the device and who it fooled) | m3 (the relay and the 4624) | m4 (the hardening change and the finding: boss).
// The missions ARE the practice: every step is worked on the workstation over the case image
// ("loud-neighbour", src/lib/missions/machines/loudNeighbour.ts). The two readings that teach
// carry field labs on a DIFFERENT network (the lab subnet 192.168.88.0/24, the name fileshare-old,
// users p.example and r.sample), so no lab hands over a graded answer. No films.
// Scene: the island campus, with this case's own buildings (FacilityLoudNeighbour).

type Packet = Extract<BriefingLab, { kind: "pcap" }>["packets"][number];

const PC = "192.168.88.10", DNS = "192.168.88.2", IMP = "192.168.88.99", PRN = "192.168.88.40";
const eth = (s: string, d: string) => `Ethernet II, Src: ${s}, Dst: ${d}`;
const ip = (s: string, d: string, ttl: number) => `Internet Protocol Version 4, Src: ${s}, Dst: ${d}, TTL: ${ttl}`;
const udp = (s: number, d: number) => `User Datagram Protocol, Src Port: ${s}, Dst Port: ${d}`;
const tcp = (s: number, d: number, extra: string) => `Transmission Control Protocol, Src Port: ${s}, Dst Port: ${d}, ${extra}`;
const MAC_PC = "aa:bb:cc:00:00:10", MAC_IMP = "02:de:ad:00:00:99", MAC_GW = "aa:bb:cc:00:00:01", MAC_PRN = "aa:bb:cc:00:00:40";

const PACKETS: Packet[] = [
  { no: 1, time: "0.000000", src: PC, dst: DNS, proto: "DNS", len: 85, info: "Standard query 0x5e11 A fileshare-old.lab.local", tree: [eth(MAC_PC, MAC_GW), ip(PC, DNS, 128), udp(51533, 53), "Domain Name System (query)", "Transaction ID: 0x5e11", "Queries: fileshare-old.lab.local: type A, class IN"] },
  { no: 2, time: "0.000731", src: DNS, dst: PC, proto: "DNS", len: 160, info: "Standard query response 0x5e11 No such name A fileshare-old.lab.local SOA dc01.lab.local", tree: [eth(MAC_GW, MAC_PC), ip(DNS, PC, 128), udp(53, 51533), "Domain Name System (response)", "Transaction ID: 0x5e11", "Flags: 0x8583 Standard query response, No such name", "Reply code: No such name (3)", "Answer RRs: 0"] },
  { no: 3, time: "0.004120", src: PC, dst: "224.0.0.252", proto: "LLMNR", len: 74, info: "Standard query 0x1a2b A fileshare-old", tree: [eth(MAC_PC, "01:00:5e:00:00:fc"), ip(PC, "224.0.0.252", 1), udp(50111, 5355), "Link-local Multicast Name Resolution (query)", "Transaction ID: 0x1a2b", "Queries: fileshare-old: type A, class IN"] },
  { no: 4, time: "0.004701", src: PC, dst: "224.0.0.251", proto: "MDNS", len: 81, info: "Standard query 0x0000 A fileshare-old.local, \"QM\" question", tree: [eth(MAC_PC, "01:00:5e:00:00:fb"), ip(PC, "224.0.0.251", 255), udp(5353, 5353), "Multicast Domain Name System (query)", "Queries: fileshare-old.local: type A, class IN, \"QM\" question"] },
  { no: 5, time: "0.005266", src: PC, dst: "192.168.88.255", proto: "NBNS", len: 92, info: "Name query NB FILESHARE-OLD<00>", tree: [eth(MAC_PC, "ff:ff:ff:ff:ff:ff"), ip(PC, "192.168.88.255", 128), udp(137, 137), "NetBIOS Name Service", "Flags: 0x0110, Opcode: Name query, Recursion desired, Broadcast", "Queries: FILESHARE-OLD<00>: type NB, class IN"] },
  { no: 6, time: "0.006902", src: IMP, dst: PC, proto: "LLMNR", len: 90, info: "Standard query response 0x1a2b A fileshare-old A 192.168.88.99", tree: [eth(MAC_IMP, MAC_PC), ip(IMP, PC, 64), udp(5355, 50111), "Link-local Multicast Name Resolution (response)", "Transaction ID: 0x1a2b", "Answers: fileshare-old: type A, class IN, addr 192.168.88.99"] },
  { no: 7, time: "0.007230", src: IMP, dst: PC, proto: "MDNS", len: 87, info: "Standard query response 0x0000 A 192.168.88.99", tree: [eth(MAC_IMP, MAC_PC), ip(IMP, PC, 64), udp(5353, 5353), "Multicast Domain Name System (response)", "Flags: 0x8400 Standard query response, No error, Authoritative", "Questions: 0", "Answers: fileshare-old.local: type A, class IN, addr 192.168.88.99", "[Sent straight back to PC-10, not to the group]"] },
  { no: 8, time: "0.007611", src: IMP, dst: PC, proto: "NBNS", len: 104, info: "Name query response NB 192.168.88.99", tree: [eth(MAC_IMP, MAC_PC), ip(IMP, PC, 64), udp(137, 137), "NetBIOS Name Service", "Flags: 0x8500, Response, Opcode: Name query, Authoritative, Recursion desired", "Answers: FILESHARE-OLD<00>: type NB, class IN, addr 192.168.88.99"] },
  { no: 9, time: "0.412038", src: PRN, dst: "224.0.0.251", proto: "MDNS", len: 110, info: "Standard query response 0x0000 PTR PRN-01._ipp._tcp.local", tree: [eth(MAC_PRN, "01:00:5e:00:00:fb"), ip(PRN, "224.0.0.251", 255), udp(5353, 5353), "Multicast Domain Name System (response)", "Questions: 0", "Answers: _ipp._tcp.local: type PTR, class IN, PRN-01._ipp._tcp.local", "[The printer advertising its own print service]"] },
  { no: 10, time: "0.640115", src: PC, dst: IMP, proto: "TCP", len: 66, info: "50200 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 WS=256 SACK_PERM", tree: [eth(MAC_PC, MAC_IMP), ip(PC, IMP, 128), tcp(50200, 445, "Seq: 0, Len: 0"), "Flags: 0x002 (SYN)"] },
  { no: 11, time: "0.641309", src: IMP, dst: PC, proto: "TCP", len: 66, info: "445 → 50200 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460 SACK_PERM WS=128", tree: [eth(MAC_IMP, MAC_PC), ip(IMP, PC, 64), tcp(445, 50200, "Seq: 0, Ack: 1, Len: 0"), "Flags: 0x012 (SYN, ACK)"] },
  { no: 12, time: "0.645880", src: PC, dst: IMP, proto: "SMB2", len: 216, info: "Session Setup Request, NTLMSSP_NEGOTIATE", tree: [eth(MAC_PC, MAC_IMP), ip(PC, IMP, 128), tcp(50200, 445, "Len: 162"), "SMB2 (Server Message Block Protocol version 2)", "Session Setup Request (0x01)", "NTLM Secure Service Provider", "NTLM Message Type: NTLMSSP_NEGOTIATE (0x00000001)"] },
  { no: 13, time: "0.647004", src: IMP, dst: PC, proto: "SMB2", len: 372, info: "Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE", tree: [eth(MAC_IMP, MAC_PC), ip(IMP, PC, 64), tcp(445, 50200, "Len: 318"), "SMB2 (Server Message Block Protocol version 2)", "NT Status: STATUS_MORE_PROCESSING_REQUIRED (0xc0000016)", "NTLM Secure Service Provider", "NTLM Message Type: NTLMSSP_CHALLENGE (0x00000002)", "NTLM Server Challenge: 1122334455667788"] },
  { no: 14, time: "0.649870", src: PC, dst: IMP, proto: "SMB2", len: 700, info: "Session Setup Request, NTLMSSP_AUTH, User: LAB\\p.example", tree: [eth(MAC_PC, MAC_IMP), ip(PC, IMP, 128), tcp(50200, 445, "Len: 646"), "SMB2 (Server Message Block Protocol version 2)", "Session Setup Request (0x01)", "NTLM Secure Service Provider", "NTLM Message Type: NTLMSSP_AUTH (0x00000003)", "Domain name: LAB", "User name: p.example", "Host name: PC-10", "NTLMv2 Response: (the keyed hash over the challenge, 290 bytes)"] },
  { no: 15, time: "0.651002", src: IMP, dst: PC, proto: "SMB2", len: 127, info: "Session Setup Response, Error: STATUS_ACCESS_DENIED", tree: [eth(MAC_IMP, MAC_PC), ip(IMP, PC, 64), tcp(445, 50200, "Len: 73"), "SMB2 (Server Message Block Protocol version 2)", "NT Status: STATUS_ACCESS_DENIED (0xc0000022)"] },
];

const TAB = "\t";
const row = (...c: string[]) => c.join(TAB);

export const LOUD_NEIGHBOUR: RoomExperience = {
  roomId: "loud-neighbour",
  codename: "Operation Loud Neighbor",
  theme: "wire",
  handler: { name: "Katarzyna Wojcik", role: "SOC Lead, GlobalLogis Distribution" },
  briefing: [
    "GlobalLogis Distribution, Frankfurt. A warehouse office on one VLAN, a dozen desks, and a shift sheet laminated on Monday.",
    "This morning the shift-plan share started asking people for their passwords, and then refusing them.",
    "A SIEM rule flagged a logon on the warehouse management server that it could not tie to any workstation.",
    "Katarzyna Wojcik has the Zeek logs, an hour of packets and the switch output on your workstation. Find whoever is answering, and close the door it opened.",
  ],
  mission: "On your analysis workstation: find the host answering LLMNR, NBT-NS and mDNS for names it does not own, identify it from DHCP and the switch, list whose NTLM it collected, prove the logon it relayed into the WMS server, then map it and write the containment.",
  estimate: "~90 min",
  look: { primary: "#7dd3fc", secondary: "#fbbf24", warn: "#fca5a5" },
  scene: "facilityloudneighbour",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "The Case Letter",
      topic: "The warehouse office · the helpdesk calls · the evidence the network team pulled",
      tagline: "Read the letter",
      building: "reception",
      taskIds: ["loud-neighbour-r1"],
    },
    {
      id: "mechanics",
      label: "Zeek, tshark and the Fallback",
      topic: "DNS to LLMNR, NBT-NS and mDNS · wpad · NTLM, capture and relay · SMB signing · Zeek TSV, zeek-cut, tshark filters, capinfos",
      tagline: "Learn the protocols and the tools",
      building: "lab",
      taskIds: ["loud-neighbour-r2", "loud-neighbour-q1", "loud-neighbour-r3", "loud-neighbour-q2"],
    },
    {
      id: "answered",
      label: "Who Answered",
      topic: "Responses from a client · names it claimed · the first poisoned answer",
      tagline: "Who claims names it does not own?",
      building: "control",
      taskIds: ["loud-neighbour-m1"],
    },
    {
      id: "bait",
      label: "Who Took the Bait",
      topic: "DHCP host name and vendor class · the switch port · NTLM AUTHENTICATE messages",
      tagline: "What is it, and whose credentials reached it?",
      building: "office",
      taskIds: ["loud-neighbour-m2"],
    },
    {
      id: "relay",
      label: "The Relay",
      topic: "ntlm.log from the device · smb_mapping and smb_files · a 4624 whose name and address disagree",
      tagline: "Where did a credential go?",
      building: "vault",
      taskIds: ["loud-neighbour-m3"],
    },
    {
      id: "shut",
      label: "Port Shut",
      topic: "The hardening change · the finding · containment",
      tagline: "Close the port, close the gap",
      building: "ticket",
      taskIds: ["loud-neighbour-m4"],
      boss: true,
    },
  ],
  briefings: {
    "loud-neighbour-r2": [
      {
        kind: "pcap",
        title: "One Lookup, Three Shouts, One Liar",
        teaches: "Following one failed DNS lookup as Windows falls back to LLMNR, NBT-NS and mDNS, and finding the host that answers for a name it does not own. It practices the name-resolution poisoning reading. On the job this capture pattern is how you prove poisoning and identify the poisoner before its NTLM capture is used.",
        hints: [
          "Filter for the failed DNS query, then for llmnr, nbns and mdns, and read the queries that follow it.",
          "The broadcasts ask the whole subnet; find the single reply and compare the answering address with the host that should own the name.",
        ],
        prompt: "A lab subnet, one mistyped share name. PC-10 asks DNS, then the whole subnet. Filter the capture, open the packets, and find who claims the name, which answer is honest, and what the liar collected.",
        capture: "lab-subnet_fileshare-old.pcapng",
        packets: PACKETS,
        objectives: [
          { id: "liar", task: "Which IP address answered for fileshare-old, a name DNS had just called non-existent?", hint: "llmnr || nbns", answer: ["192.168.88.99"], why: "Packets 6, 7 and 8 come from 192.168.88.99 and each names 192.168.88.99 as the answer, over LLMNR, mDNS and NBT-NS, about six milliseconds after DNS said NXDOMAIN in packet 2. An ordinary host claiming a name nobody owns is the poisoner." },
          { id: "ttl", task: "What IP TTL does the answering host use (the PC uses 128)?", hint: "ip.src == 192.168.88.99", answer: ["64"], why: "Its packets leave with TTL 64, the Linux default, where every Windows PC on the subnet sends 128. Not proof on its own, but a strong hint that this is not one of the office PCs." },
          { id: "honest", task: "One mDNS answer in the capture is legitimate. Which IP address sent it?", hint: "mdns && dns.flags.response == 1", answer: ["192.168.88.40"], why: "Packet 9 is the printer advertising its own print service (PRN-01._ipp._tcp.local). That is what mDNS is for: a device answering for a name it owns." },
          { id: "user", task: "Which account's NTLM authentication reached the liar?", hint: "ntlmssp", answer: ["p.example", "lab\\p.example"], why: "Packet 14 is the NTLMSSP_AUTH message: user p.example from host PC-10 in domain LAB, with an NTLMv2 response computed over the liar's challenge from packet 13. Packet 15's ACCESS_DENIED is the liar ending the exchange once it has what it wanted." },
        ],
        primer: {
          title: "Reading a name lookup in packets",
          points: [
            "LLMNR goes to 224.0.0.252 on UDP 5355, mDNS to 224.0.0.251 on UDP 5353, NBT-NS to the subnet broadcast on UDP 137.",
            "A query has the response flag 0; a response has it 1 and carries the answer address.",
            "Ask of every response: is the sender the owner of the name it is answering for?",
          ],
          example: { label: "An honest answer for comparison", lines: ["192.168.88.40 → 224.0.0.251  MDNS  Standard query response 0x0000 PTR PRN-01._ipp._tcp.local", "(the printer answers for its own service)"] },
        },
        fieldNote: "In a real case this is tshark or Wireshark over a SPAN capture: `tshark -r FILE -Y 'llmnr || nbns || mdns'`, then `-T fields -e ip.src -e eth.src` on the responses. The same answers sit in Zeek's dns.log with the responder's own address in the answers column.",
      },
    ],
    "loud-neighbour-r3": [
      {
        kind: "reader",
        title: "ntlm.log, Read by Name",
        teaches: "Reading Zeek ntlm.log to see which accounts and hosts sent NTLM authentication to the poisoner. It practices the tools reading's zeek-cut work and the poisoning reading's NTLM step. On the job this list is your scope: every account here may have had its NTLM response captured.",
        hints: [
          "Use zeek-cut to print only the columns you need: time, client address, user name, host name and server.",
          "Keep the rows whose server is the poisoning host, then read which client host names appear.",
        ],
        prompt: "The lab subnet's ntlm.log for the morning, cut with zeek-cut so each row is one NTLM exchange. Find the relay, read what it claimed, and count what was collected and refused.",
        source: "zeek-cut ts id.orig_h id.resp_h id.resp_p username hostname server_nb_computer_name success < ntlm.log",
        header: [row("#ts", "id.orig_h", "id.resp_h", "id.resp_p", "username", "hostname", "server_nb_computer_name", "success")],
        lines: [
          row("1772416805.112003", "192.168.88.21", "192.168.88.5", "445", "svc-scan", "SCAN-GW", "FILE-07", "T"),
          row("1772417401.640115", "192.168.88.10", "192.168.88.99", "445", "p.example", "PC-10", "WIN-8DHQ2M1XK0A", "-"),
          row("1772417702.903317", "192.168.88.21", "192.168.88.5", "445", "svc-scan", "SCAN-GW", "FILE-07", "T"),
          row("1772418215.551902", "192.168.88.12", "192.168.88.99", "445", "r.sample", "PC-12", "WIN-8DHQ2M1XK0A", "-"),
          row("1772418630.207744", "192.168.88.99", "192.168.88.5", "445", "r.sample", "PC-12", "FILE-07", "T"),
          row("1772419205.118920", "192.168.88.21", "192.168.88.5", "445", "svc-scan", "SCAN-GW", "FILE-07", "T"),
        ],
        notes: {
          0: "A scanner gateway at 192.168.88.21 logging on to the file server FILE-07 as svc-scan, as SCAN-GW. Its name and address belong together: a normal NTLM logon.",
          1: "PC-10 sent p.example's NTLM to the impostor (192.168.88.99), which refused it after taking the response. Its refusal carried no security token, so Zeek saw no verdict and left success unset (-). Collected, not used.",
          2: "The scanner gateway again, on its schedule.",
          3: "PC-12 sent r.sample's NTLM to the impostor: collected and refused.",
          5: "The scanner gateway again: name, address and server all as expected.",
        },
        objectives: [
          { id: "relay", type: "line", task: "Tap the row in which the impostor logs on to a real server.", hint: "Look for the impostor as the ORIGINATOR (id.orig_h) with success T.", answer: [4], why: "Here 192.168.88.99 is id.orig_h, the target is FILE-07, and the logon succeeded: it passed someone's live authentication on to a real server." },
          { id: "claimed", type: "value", task: "Which workstation name does that relayed logon claim?", hint: "The hostname column on the relay row.", answer: ["PC-12"], why: "The hostname comes from the AUTHENTICATE message, which the impostor forwarded unchanged: FILE-07 will log PC-12 as the workstation and 192.168.88.99 as the address. That mismatch is what you look for in the server's 4624." },
          { id: "refused", type: "count", task: "How many authentications did the impostor collect and refuse?", hint: "Rows sent TO the impostor; their success column is - (no verdict).", answer: 2, match: "\\t-$", why: "Two rows end in -, both to 192.168.88.99: p.example from PC-10 and r.sample from PC-12. Both responses are now in the impostor's hands for offline cracking, and r.sample's was also relayed." },
        ],
        lesson: "zeek-cut turns a wide log into the few columns a question needs. In ntlm.log the direction is the story: rows TO an unknown host are credentials collected, a row FROM it with success T is a credential used.",
        primer: {
          title: "Reading ntlm.log",
          points: [
            "id.orig_h is who sent the NTLM, id.resp_h who received it.",
            "hostname is the workstation name the client wrote into its AUTHENTICATE message, not a lookup of the address.",
            "success T means the server accepted the logon, F that it rejected it; - means Zeek saw no verdict, as when an impostor refuses with a bare error after taking the response.",
          ],
          example: { label: "A normal row", lines: [row("…", "192.168.88.21", "192.168.88.5", "445", "svc-scan", "SCAN-GW", "FILE-07", "T")] },
        },
        fieldNote: "On the job: `zeek-cut -u ts id.orig_h id.resp_h username hostname success < ntlm.log`, sorted by host. Rows to a host that is not a server are collection; a row from that host with success T is the relay to chase in the target's Security log (4624, NTLM, Workstation Name versus Source Network Address).",
      },
    ],
  },
};
