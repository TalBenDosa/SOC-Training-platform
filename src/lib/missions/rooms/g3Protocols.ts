/**
 * protocols-masterclass (room review wave 2), signature: normal vs abused, service by service.
 * The learner reads tshark field output for one workstation's capture across SMB2, NTLMSSP,
 * LDAP, HTTP and ICMP, separates the normal sessions from the abused ones, and names the one
 * that carries data out. The capture is shown as tshark output (artifact), not run live.
 */
import type { MissionTask } from "../types";

const TSHARK = [
  "$ tshark -r ws-acc-114_2026-10-14.pcapng -Y \"smb2.cmd==3 || ldap.protocolOp==0 || http.request || icmp.type==8\" \\",
  "    -T fields -E header=y -E separator=\"|\" -e frame.time_utc -e ip.src -e ip.dst -e tcp.dstport -e _ws.col.Protocol \\",
  "    -e smb2.tree -e ntlmssp.auth.domain -e ntlmssp.auth.username -e ldap.name -e http.request.method -e http.host -e http.request.uri \\",
  "    -e http.user_agent -e http.content_length -e data.len",
  "frame.time_utc|ip.src|ip.dst|tcp.dstport|_ws.col.Protocol|smb2.tree|ntlmssp.auth.domain|ntlmssp.auth.username|ldap.name|http.request.method|http.host|http.request.uri|http.user_agent|http.content_length|data.len",
  "2026-10-14 09:02:11.408|10.8.4.114|10.8.1.10|389|LDAP||||WS-ACC-114$@CORVANE.EXAMPLE|||||||",
  "2026-10-14 09:02:40.077|10.8.4.114|10.8.1.20|445|SMB2|\\\\FS-01\\Finance|CORVANE|l.brandt||||||||",
  "2026-10-14 09:05:00.003|10.8.4.114|10.8.1.1||ICMP||||||||||32",
  "2026-10-14 09:41:17.552|10.8.4.114|10.8.4.131|445|SMB2|\\\\WS-ACC-131\\ADMIN$|CORVANE|l.brandt||||||||",
  "2026-10-14 09:41:18.090|10.8.4.114|10.8.4.131|445|SMB2|\\\\WS-ACC-131\\IPC$|CORVANE|l.brandt||||||||",
  "2026-10-14 09:44:02.316|10.8.4.114|203.0.113.66|8080|HTTP|||||POST|203.0.113.66:8080|/submit.php?id=a114|Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)|48213|",
  "2026-10-14 09:45:02.401|10.8.4.114|203.0.113.66|8080|HTTP|||||POST|203.0.113.66:8080|/submit.php?id=a114|Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)|51877|",
  "2026-10-14 09:46:02.377|10.8.4.114|203.0.113.66|8080|HTTP|||||POST|203.0.113.66:8080|/submit.php?id=a114|Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)|49340|",
  "2026-10-14 09:47:02.412|10.8.4.114|203.0.113.66|8080|HTTP|||||POST|203.0.113.66:8080|/submit.php?id=a114|Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)|50102|",
].join("\n");

const CONV = [
  "$ tshark -r ws-acc-114_2026-10-14.pcapng -q -z conv,tcp",
  "================================================================================",
  "TCP Conversations",
  "                                               |       <-      | |       ->      | |     Total     |",
  "                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |",
  "10.8.4.114:52114     <-> 203.0.113.66:8080          41 3,118      212 205,377      253 208,495",
  "10.8.4.114:51877     <-> 10.8.1.20:445             904 8,211,450  310 41,226       1214 8,252,676",
  "10.8.4.114:52007     <-> 10.8.4.131:445             38 9,402        61 1,184,922     99 1,194,324",
  "10.8.4.114:50311     <-> 10.8.1.10:389              12 4,980        10 2,114         22 7,094",
  "================================================================================",
  "(\"->\" is traffic sent by 10.8.4.114; \"<-\" is traffic it received)",
].join("\n");

const HOSTS = [
  "Corvane Freight asset list (extract)",
  "10.8.1.1     CORE-GW01   core gateway",
  "10.8.1.10    DC-01       domain controller, LDAP and Kerberos",
  "10.8.1.20    FS-01       finance file server",
  "10.8.4.114   WS-ACC-114  accounts workstation, user l.brandt (accounts payable clerk, not an administrator)",
  "10.8.4.131   WS-ACC-131  accounts workstation, user m.oyelaran",
  "Web policy: all user web traffic goes through the proxy at 10.8.1.30:3128. Workstations have no direct internet route except this temporary firewall exception: 10.8.4.0/24 to any on TCP 8080 (ticket NET-2291, vendor portal test, expired 30 September).",
].join("\n");

const CHOICE = ["Normal", "Abused"];

export const PROTO_MX1: MissionTask = {
  type: "mission",
  id: "proto-mx1",
  heading: "Normal vs Abused, Service by Service",
  story: "Corvane Freight's network team captured WS-ACC-114's traffic for an hour after an NDR alert on the accounts VLAN. Before anyone reimages anything, the shift lead wants each protocol in the capture called normal or abused, with the session that carries data out named.",
  objective: "Call each session normal or abused from the packets, then name the outbound one to block.",
  artifacts: [
    { id: "tshark", title: "tshark field output, WS-ACC-114 capture", format: "mono", body: TSHARK },
    { id: "conv", title: "tshark TCP conversation statistics", format: "mono", body: CONV },
    { id: "hosts", title: "Asset list and web policy", format: "mono", body: HOSTS },
  ],
  steps: [
    {
      kind: "fields",
      id: "sessions",
      prompt: [
        "1. For each row of the tshark output, find the destination in the asset list.",
        "2. Ask what that protocol normally does between these two kinds of machine (workstation to domain controller, workstation to file server, workstation to workstation, workstation to the internet).",
        "3. Call each session Normal or Abused.",
      ].join("\n"),
      artifactIds: ["tshark", "hosts"],
      fields: [
        { id: "ldap", label: "LDAP to 10.8.1.10 at 09:02:11", format: "choice", options: CHOICE, accept: ["Normal"], coach: "A domain-joined workstation binds to its domain controller with its machine account all day long." },
        { id: "smbfs", label: "SMB2 tree connect to \\\\FS-01\\Finance at 09:02:40", format: "choice", options: CHOICE, accept: ["Normal"], coach: "An accounts clerk opening the finance share on the finance file server is the share's purpose." },
        { id: "icmp", label: "ICMP echo to 10.8.1.1 at 09:05:00", format: "choice", options: CHOICE, accept: ["Normal"], coach: "Look at the payload size and the target: a 32-byte ping to the gateway is the default Windows ping." },
        { id: "smbws", label: "SMB2 tree connect to \\\\WS-ACC-131\\ADMIN$ at 09:41:17", format: "choice", options: CHOICE, accept: ["Abused"], coach: "Which share is it, between which two kinds of machine, and is l.brandt an administrator?" },
        { id: "http", label: "HTTP POST to 203.0.113.66:8080 from 09:44:02", format: "choice", options: CHOICE, accept: ["Abused"], coach: "Compare the route, the timing between the POSTs, the user agent and the size of each request with the web policy." },
      ],
      xp: 40,
      hint: "The protocol is rarely the problem. The pair of machines, the share or path, and the pattern are.",
      where: "The asset list for each destination; smb2.tree for the share name; the HTTP rows' times, user agent and content length.",
      worked: "Normal: the LDAP bind by WS-ACC-114$ to DC-01, the Finance share on FS-01, the 32-byte ping to the gateway. Abused: ADMIN$ and IPC$ on another workstation (WS-ACC-131) as a clerk who is not an administrator, the PsExec-style lateral movement pattern (T1021.002); and the HTTP POSTs to a bare internet address on 8080, outside the proxy, every 60 seconds with an old MSIE 7 user agent and about 50 KB each.",
      debrief: "Every one of these sessions used an allowed port. What separated normal from abused was the pair of machines (workstation to workstation over SMB), the object (ADMIN$), and the pattern (fixed 60 second POSTs that bypass the proxy). That is how protocol abuse looks on the wire.",
    },
    {
      kind: "fields",
      id: "egress",
      prompt: [
        "1. In the conversation statistics, find the conversation where WS-ACC-114 sent far more than it received to an outside address.",
        "2. Type that destination address and port: they go into the block request.",
        "3. Say how that traffic left: which policy line let it out.",
      ].join("\n"),
      artifactIds: ["conv", "hosts"],
      fields: [
        { id: "ip", label: "Destination address to block", format: "ip", accept: ["203.0.113.66"], coach: "Only one conversation goes to an address outside 10.8.0.0/16.",
          traps: [{ value: "10.8.4.131", say: "WS-ACC-131 received about 1.2 MB over SMB: that is the lateral movement, inside the network. The data that left the company went to the outside address." }] },
        { id: "port", label: "Destination port", format: "int", accept: ["8080"], coach: "Read the port after the colon in the conversation line." },
        { id: "route", label: "What let the traffic out", format: "choice",
          options: ["The proxy at 10.8.1.30:3128", "The expired firewall exception NET-2291 for TCP 8080", "DNS to the domain controller", "The SMB share on FS-01"],
          accept: ["The expired firewall exception NET-2291 for TCP 8080"],
          coach: "The POSTs went straight to an internet address, not to the proxy. Which line of the web policy allows that?",
          traps: [{ value: "The proxy at 10.8.1.30:3128", say: "The rows go to 203.0.113.66 directly, never to 10.8.1.30. The proxy never saw them." }] },
      ],
      xp: 25,
      hint: "Exfiltration shows as a lopsided conversation: much more sent than received.",
      where: "The \"->\" bytes column for each conversation, and the exception line under the web policy.",
      worked: "203.0.113.66 on TCP 8080: WS-ACC-114 sent 205,377 bytes and received 3,118. It left through firewall exception NET-2291, which should have been removed on 30 September; remove the exception as well as blocking the address.",
      debrief: "Data out is a direction question: the conversation table shows it at a glance. The finding also hands the network team a rule-hygiene fix: an exception that outlived its ticket became the exit.",
    },
  ],
};
