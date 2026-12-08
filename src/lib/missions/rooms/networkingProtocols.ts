/**
 * networking-protocols signature (variety audit P1): Name Every Conversation on the Wire.
 * A Zeek conn.log excerpt whose service column is empty; the learner names five flagged
 * conversations by port, transport and direction, rules each expected or not, and finds
 * the host that asks an outside resolver. Replaces net-prot-q2, net-prot-q3 and net-prot-f1.
 */
import type { MissionTask } from "../types";

const PROTOS = ["DNS", "HTTP", "HTTPS", "SMB", "RDP", "SSH", "LDAP", "NTP", "FTP", "SMTP"];
const CALL = ["Expected", "Investigate"];

const CONN = [
  "$ zeek-cut -d ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state < conn.log",
  "2025-11-15T09:00:02Z  CKq1v83Hb2nUeXa4Rj  10.2.8.40    53122  10.0.0.53       53    udp  -  0.004    38      54       SF",
  "2025-11-15T09:00:02Z  Cz7RfWm0LpY3dQ1tKe  10.2.8.40    50114  10.0.0.80       8080  tcp  -  12.80    1822    48211    SF",
  "2025-11-15T09:00:05Z  CbT2nQx9JvA6rLm0Ws  10.2.8.40    123    10.0.0.10       123   udp  -  0.012    48      48       SF",
  "2025-11-15T09:00:09Z  CdM8kYv3Rt1Pq7XzLa  10.2.8.66    53810  10.0.0.53       53    udp  -  0.003    41      57       SF",
  "2025-11-15T09:00:11Z  Cw4Hj2Lp9Vb0nKs7Qd  10.2.8.40    50110  10.0.0.10       389   tcp  -  0.410    912     2604     SF",
  "2025-11-15T09:00:14Z  CqP5sT8vB1xWm3Yr6N  10.2.8.77    61022  198.51.100.53   53    udp  -  0.021    44      60       SF",
  "2025-11-15T09:00:16Z  CjR3yN7kD0fGv8Ht2M  10.2.8.66    50211  198.51.100.120  8080  tcp  -  31.02    7410    1188     SF",
  "2025-11-15T09:00:20Z  CnB9wE4qS2zKx6Vp1T  10.2.8.77    61023  198.51.100.53   53    udp  -  0.019    46      62       SF",
  "2025-11-15T09:00:31Z  CgL6tU1mH8aZr5Qe3J  10.2.8.40    49822  10.2.8.51       445   tcp  -  94.50    5832    41837210 SF",
  "2025-11-15T09:00:44Z  CxV2pR7nJ4cMb9Tw0F  203.0.113.90 51544  10.0.0.31       3389  tcp  -  1802.7   980114  6128833  SF",
  "2025-11-15T09:00:47Z  CeA8qK3vN6dLz1Yh5R  10.2.8.51    50410  10.0.0.20       445   tcp  -  2.31     4110    90312    SF",
  "2025-11-15T09:00:52Z  CmY1bF9xT4gPs7Kw2D  10.2.8.66    53811  10.0.0.53       53    udp  -  0.003    40      56       SF",
].join("\n");

const NOTE = "Network notes (from the IT wiki): internal DNS resolver 10.0.0.53; domain controller and time source 10.0.0.10; web proxy 10.0.0.80:8080; file server 10.0.0.20; terminal server 10.0.0.31 is reached through the VPN only. Workstations are 10.2.8.0/24. The sensor's protocol detection was off on this tap, so the service column is empty.";

export const NET_PROT_WIRE: MissionTask = {
  type: "mission",
  id: "net-prot-m1",
  heading: "Name Every Conversation on the Wire",
  mentor: "Priya, Network Security",
  story: "A sensor on the office uplink logged a minute of traffic, but its protocol detection was switched off, so every row says `-` where the service should be. Priya wants the five rows she flagged named and judged before the morning stand-up, and one more question answered: which workstation is asking somebody else's DNS server?",
  objective: "Name the protocol of five conversations from port, transport and direction, call each expected or investigate, and find the host that bypasses the company resolver.",
  artifacts: [
    { id: "conn", title: "Zeek conn.log, office uplink, one minute (zeek-cut output)", format: "mono", body: CONN },
    { id: "wiki", title: "IT wiki: network notes", format: "text", body: NOTE },
  ],
  steps: [
    {
      kind: "fields", id: "name", xp: 25,
      prompt: "**Name each flagged conversation.**\n1. Find the row by its uid.\n2. Read id.resp_p (the server's port) and proto (tcp or udp).\n3. Name the protocol.",
      artifactIds: ["conn", "wiki"],
      fields: [
        { id: "u1", label: "CbT2nQx9JvA6rLm0Ws", format: "choice", options: PROTOS, accept: ["NTP"], coach: "udp on port 123, both ends." },
        { id: "u2", label: "Cw4Hj2Lp9Vb0nKs7Qd", format: "choice", options: PROTOS, accept: ["LDAP"], coach: "tcp to port 389 on the domain controller." },
        { id: "u3", label: "CjR3yN7kD0fGv8Ht2M", format: "choice", options: PROTOS, accept: ["HTTP"], coach: "tcp to 8080, the alternative web port. Is it TLS on 443, or plain web on an alternative port?", traps: [{ value: "HTTPS", say: "8080 is the usual alternative port for plain HTTP (the proxy here uses it too). HTTPS normally sits on 443, or 8443 as its alternative." }] },
        { id: "u4", label: "CgL6tU1mH8aZr5Qe3J", format: "choice", options: PROTOS, accept: ["SMB"], coach: "tcp to port 445." },
        { id: "u5", label: "CxV2pR7nJ4cMb9Tw0F", format: "choice", options: PROTOS, accept: ["RDP"], coach: "tcp to port 3389." },
      ],
      hint: "The client's port (id.orig_p) is usually a random high number. The server's port (id.resp_p) tells you the service.",
      where: "123/udp NTP, 389/tcp LDAP, 8080/tcp HTTP, 445/tcp SMB, 3389/tcp RDP.",
      worked: "NTP (123/udp), LDAP (389/tcp), HTTP (8080/tcp), SMB (445/tcp), RDP (3389/tcp).",
      debrief: "A port is a convention, not proof: anything can listen on 8080. But on a quiet network the convention holds most of the time, and it is the first thing you read when a sensor cannot decode the payload. The direction matters as much as the port: who started the conversation is in id.orig_h.",
    },
    {
      kind: "fields", id: "judge", xp: 35,
      prompt: "**Now judge them against the network notes.**\n1. For each row, ask: does this client normally talk to this server on this protocol?\n2. Then scan every port 53 row: which workstation asks a resolver that is not 10.0.0.53?",
      artifactIds: ["conn", "wiki"],
      fields: [
        { id: "j1", label: "CbT2nQx9JvA6rLm0Ws (NTP)", format: "choice", options: CALL, accept: ["Expected"], coach: "The wiki names 10.0.0.10 as the time source." },
        { id: "j2", label: "Cw4Hj2Lp9Vb0nKs7Qd (LDAP)", format: "choice", options: CALL, accept: ["Expected"], coach: "Workstations query the domain controller over LDAP all day." },
        { id: "j3", label: "CjR3yN7kD0fGv8Ht2M (HTTP)", format: "choice", options: CALL, accept: ["Investigate"], coach: "Web traffic is meant to go through the proxy at 10.0.0.80. Where does this one go, and who sends more than it gets?" },
        { id: "j4", label: "CgL6tU1mH8aZr5Qe3J (SMB)", format: "choice", options: CALL, accept: ["Investigate"], coach: "Who is the server here? The wiki lists one file server, and it is not a workstation." },
        { id: "j5", label: "CxV2pR7nJ4cMb9Tw0F (RDP)", format: "choice", options: CALL, accept: ["Investigate"], coach: "Read id.orig_h: is the client inside, or on the internet? The terminal server is meant to be reached through the VPN only." },
        {
          id: "bypass", label: "Workstation that asks an outside DNS resolver", format: "ip", accept: ["10.2.8.77"],
          coach: "Read every row with id.resp_p 53. Which client sends them to an address other than 10.0.0.53?",
          traps: [{ value: "198.51.100.53", say: "198.51.100.53 is the outside resolver being asked. The question is which workstation is asking it." }],
        },
      ],
      hint: "Expected means the right client, the right server and the right protocol, as the wiki describes the network.",
      where: "Hold each row against the wiki: does the client belong to the group that should talk, is the server the one the wiki names (proxy, resolver, file server), and does the direction make sense? The one host that skips the resolver shows up in the DNS rows.",
      worked: "NTP and LDAP to the domain controller are **expected**. **Investigate** the HTTP (a workstation going straight out on 8080 around the proxy, and sending more than it receives), the SMB (workstation to workstation, 41 MB copied) and the RDP (from the internet straight to a server that should be VPN only). **10.2.8.77** sends its DNS to 198.51.100.53.",
      debrief: "This is the beginner's version of every network review: name the conversation, then ask if it belongs. SMB between workstations is how files and tools spread sideways; RDP from the internet is the most common ransomware door; web traffic that skips the proxy skips its logging. A workstation that asks an outside resolver skips the company's DNS filtering and logging, which is why policy blocks port 53 to anything except the internal resolvers.",
    },
  ],
};
