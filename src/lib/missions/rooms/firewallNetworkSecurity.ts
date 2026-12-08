/**
 * firewall-network-security signature (variety audit, collision resolution with
 * firewall-masterclass): Write the Rule the Change Ticket Asks For. The learner reads
 * why a test connection was denied (first match), then writes the least-privilege
 * allow rule a change request asks for, and places it where it will match.
 * Replaces fw-q1, fw-q2 and fw-f1. firewall-masterclass keeps the rule base review.
 */
import type { MissionTask } from "../types";

const TICKET = [
  "RITM0041187  Firewall change request  (state: Awaiting Network Security)",
  "Requested by: Dana Shapiro, Finance Systems",
  "",
  "Our new reporting server SRV-RPT02 (10.20.0.45, server VLAN) goes live Monday.",
  "The finance team's PCs (VLAN 30, 10.30.0.0/24) open its web portal over HTTPS.",
  "Yesterday's test from FIN-PC-014 failed. Please open it up. To save time, just",
  "allow VLAN 30 to the whole server VLAN on any port, we can tighten it later.",
].join("\n");

const POLICY = [
  "FGT-HQ-CORE01 # show firewall policy   (summary, in evaluation order)",
  "",
  "seq  id  name                      srcintf  dstintf  srcaddr        dstaddr        service  action",
  "1    3   WS-to-SERVERS-HTTPS       vlan10   vlan20   WS-VLAN10      SERVERS-VLAN20 HTTPS    accept",
  "2    7   GUEST-to-INTERNET         vlan40   wan1     GUEST-VLAN40   all            HTTP,HTTPS accept",
  "3    9   BLOCK-FIN-to-SERVERS      vlan30   vlan20   FIN-VLAN30     SERVERS-VLAN20 ALL      deny",
  "4    12  FIN-to-INTERNET           vlan30   wan1     FIN-VLAN30     all            HTTPS    accept",
  "-    0   (implicit deny)           any      any      all            all            ALL      deny",
  "",
  "Address objects: WS-VLAN10 = 10.10.0.0/24, SERVERS-VLAN20 = 10.20.0.0/24,",
  "FIN-VLAN30 = 10.30.0.0/24, GUEST-VLAN40 = 10.40.0.0/24, SRV-RPT02 = 10.20.0.45/32",
].join("\n");

const DENY = 'date=2025-11-17 time=10:41:07 devname="FGT-HQ-CORE01" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.30.0.114 srcname="FIN-PC-014" srcport=53411 srcintf="vlan30" dstip=10.20.0.45 dstport=443 dstintf="vlan20" proto=6 action="deny" policyid=9 policyname="BLOCK-FIN-to-SERVERS" service="HTTPS" sentbyte=0 rcvdbyte=0';

export const FW_CHANGE_RULE: MissionTask = {
  type: "mission",
  id: "fw-m1",
  heading: "Write the Rule the Change Ticket Asks For",
  mentor: "Mateo Vidal, Network Security Engineer",
  story: "A change request lands in the Network Security queue. Finance needs its new reporting server reachable by Monday, and the requester suggests opening everything \"to save time\". Mateo hands it to you: \"Find out why the test failed, then write the rule we should really add. Only what the business needs, and in the right place.\"",
  objective: "Name the rule that blocked the test, then write the least-privilege allow rule and say where it goes.",
  artifacts: [
    { id: "ticket", title: "Change request RITM0041187", format: "text", body: TICKET },
    { id: "policy", title: "Firewall policy, FGT-HQ-CORE01", format: "mono", body: POLICY },
    { id: "deny", title: "FortiGate traffic log of yesterday's test", format: "mono", body: DENY },
  ],
  steps: [
    {
      kind: "fields", id: "why", xp: 15,
      prompt: "**Why did the test fail?**\n1. Read `action` and `policyid` in the test's traffic log.\n2. Find that policy in the list and see why it matched first.",
      artifactIds: ["deny", "policy"],
      fields: [
        {
          id: "pid", label: "Policy id that denied the test", format: "int", accept: ["9"],
          coach: "The log names the policy that decided the session in policyid.",
          traps: [{ value: "0", say: "Policy 0 is the implicit deny at the bottom. This session never got that far: read policyid in the log." }],
        },
        {
          id: "first", label: "Why did that policy decide it?", format: "choice",
          options: ["It is the first policy whose interfaces, addresses and service all match", "Deny rules are always checked before accept rules", "It is the most specific policy for the source", "The implicit deny sent it there"],
          accept: ["It is the first policy whose interfaces, addresses and service all match"],
          coach: "Rules are read top to bottom. Which is the first one that matches vlan30 to vlan20 on HTTPS?",
        },
      ],
      hint: "First match wins: read the list from seq 1 down and stop at the first rule that fits the session.",
      where: "Walk the list from seq 1: for each policy check the source and destination interfaces, then the address objects, then the service. The first one where all of them fit is the match.",
      worked: "**Policy 9** denied it. It is the **first policy that matches** the session on every column (vlan30 to vlan20, FIN-VLAN30 to SERVERS-VLAN20, ALL services), so the firewall stopped there.",
      debrief: "A firewall evaluates its policy list top to bottom and acts on the first match. The policy id in the traffic log tells you which one decided, so you never have to guess. Here a broad block between the finance VLAN and the servers is doing its job, which means any exception must sit above it.",
    },
    {
      kind: "fields", id: "rule", xp: 40,
      prompt: "**Write the rule.** Allow only what the business needs.\n1. Source: the finance PCs.\n2. Destination: the one server, not its whole VLAN.\n3. Service: only the protocol the ticket names.\n4. Action, then where it goes in the list so it matches before the block.",
      artifactIds: ["ticket", "policy"],
      fields: [
        {
          id: "src", label: "Source address (object name or subnet)", format: "text", accept: ["FIN-VLAN30", "10.30.0.0/24"],
          coach: "The ticket says the finance team's PCs, VLAN 30.",
          traps: [{ value: "all", say: "\"all\" lets every network in, the guest Wi-Fi included. The ticket only needs the finance PCs." }, { value: "any", say: "\"any\" lets every network in. The ticket only needs the finance PCs." }],
        },
        {
          id: "dst", label: "Destination address (object name or address)", format: "text", accept: ["SRV-RPT02", "10.20.0.45", "10.20.0.45/32"],
          coach: "One server needs to be reached. Which address object holds only that server?",
          traps: [{ value: "SERVERS-VLAN20", say: "That is the whole server VLAN, which is what the requester asked for and what least privilege refuses. Only SRV-RPT02 needs to be reached." }, { value: "10.20.0.0/24", say: "That is the whole server VLAN. Only SRV-RPT02 (10.20.0.45) needs to be reached." }],
        },
        {
          id: "svc", label: "Service", format: "choice", options: ["ALL", "HTTPS", "HTTP", "SMB", "RDP"], accept: ["HTTPS"],
          coach: "The ticket says the team opens the web portal over HTTPS.",
          traps: [{ value: "ALL", say: "\"Any port, tighten it later\" is how wide rules stay forever. The portal needs HTTPS only; every other port is attack surface toward a server." }],
        },
        { id: "act", label: "Action", format: "choice", options: ["Accept", "Deny"], accept: ["Accept"], coach: "This rule lets the traffic in." },
        {
          id: "pos", label: "Where does it go?", format: "choice",
          options: ["At the top of the list", "Directly above policy 9", "Directly below policy 9", "At the bottom, just above the implicit deny"],
          accept: ["Directly above policy 9", "At the top of the list"],
          coach: "Below policy 9 the session would still match the block first.",
          traps: [
            { value: "Directly below policy 9", say: "Policy 9 matches this session on every column, so the firewall would stop there and never read your rule." },
            { value: "At the bottom, just above the implicit deny", say: "Policy 9 still matches first, so your rule would never be read." },
          ],
        },
      ],
      hint: "Least privilege: the narrowest source, the one destination, the one service that does the job.",
      where: "Use the narrowest address objects in the table: the subnet the users sit in, the one server they need, the one service the app uses. Then place it where the first-match walk reaches it before the deny.",
      worked: "Source **FIN-VLAN30** (10.30.0.0/24), destination **SRV-RPT02** (10.20.0.45/32), service **HTTPS**, action **accept**, placed **directly above policy 9**. The top of the list also works here, because policies 3 and 7 never match vlan30.",
      debrief: "NIST SP 800-41 asks for rules that allow only the traffic the organization needs, and the change ticket is where that discipline is won or lost: \"open everything, tighten later\" rarely gets tightened. A narrow rule also keeps policy 9 meaningful: a compromised finance PC still cannot reach any other server or any other port. Write the ticket reply with the rule and the reason you did not grant \"any port\".",
    },
  ],
};
