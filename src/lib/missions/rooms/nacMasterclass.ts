/**
 * nac-masterclass, signature exercise (room review wave 2): "The Printer That Became a Laptop".
 * The learner triages a Cisco ISE RADIUS live-log export for one morning: finds the MAC that
 * MAB admitted on a new port, the moment the profiler saw it change, the response that actually
 * removes the impostor, and which quarantined endpoint is only a posture (hygiene) ticket.
 * Replaces nac-q1 (DHCP during 802.1X, recall) and nac-q2 (MAB spoofing told in prose).
 *
 * Sources: Cisco ISE Administrator Guide (RADIUS Live Logs columns, Profiler and Profiler CoA,
 * Adaptive Network Control / CoA types Reauth, Port Bounce, Port Shutdown; posture status);
 * RFC 5176 (Dynamic Authorization Extensions to RADIUS); MITRE ATT&CK T1200 (Hardware Additions)
 * and NIST SP 800-207 (continuous device posture).
 */
import type { MissionTask } from "../types";

const MAC = "3C:2A:F4:8E:61:07";

export const NAC_MAB_SPOOF: MissionTask = {
  type: "mission",
  id: "nac-m1",
  heading: "The Printer That Became a Laptop",
  mentor: "Lwazi Petrov",
  story: "At 10:43 the SIEM raised \"MAB endpoint profile changed\" for one of the trust's printers. Lwazi exports the ISE RADIUS live log for the morning and drops it in the case. \"Our printers authenticate by MAC because they cannot do 802.1X. If a laptop borrowed one of those MACs, it is on the printer VLAN right now. Find it, tell me where it is plugged in, and tell me what we do that actually gets it off.\"",
  objective: "Find the spoofed MAB endpoint, its switch port and the time it was caught, choose the response that removes it, and separate it from the posture failures in the same log.",
  artifacts: [
    {
      id: "nac-m1-live", title: "ISE Operations > RADIUS > Live Logs export, Ravensford Academy Trust, 2025-10-07 (times UTC)", format: "mono",
      body: [
        "Time,Status,Details,Identity,Endpoint ID,Endpoint Profile,Authentication Method,Authorization Profiles,Network Device,Device Port,Identity Group,Posture Status",
        `07:58:14,Pass,5200 Authentication succeeded,${MAC},${MAC},Brother-Device,mab,PRINTERS_VLAN40,SW-B1-ACC01,GigabitEthernet1/0/22,Printers,NotApplicable`,
        "08:05:41,Pass,5200 Authentication succeeded,host/RAT-LT-0412.ravensford.example,58:6C:25:9E:04:B1,Microsoft-Workstation,dot1x,STAFF_VLAN10,SW-B2-ACC03,GigabitEthernet1/0/7,Staff-Laptops,Compliant",
        "08:11:09,Pass,5200 Authentication succeeded,host/RAT-LT-0388.ravensford.example,58:6C:25:9E:1A:3C,Microsoft-Workstation,dot1x,POSTURE_REMEDIATION,SW-B2-ACC03,GigabitEthernet1/0/15,Staff-Laptops,NonCompliant",
        "08:11:10,Pass,Posture report: AntiVirusDefinitionsOutOfDate; MissingCriticalUpdates,host/RAT-LT-0388.ravensford.example,58:6C:25:9E:1A:3C,Microsoft-Workstation,dot1x,POSTURE_REMEDIATION,SW-B2-ACC03,GigabitEthernet1/0/15,Staff-Laptops,NonCompliant",
        `10:29:52,Info,Accounting stop: port down,${MAC},${MAC},Brother-Device,mab,,SW-B1-ACC01,GigabitEthernet1/0/22,Printers,NotApplicable`,
        `10:41:57,Pass,5200 Authentication succeeded,${MAC},${MAC},Brother-Device,mab,PRINTERS_VLAN40,SW-C2-ACC01,GigabitEthernet1/0/31,Printers,NotApplicable`,
        `10:42:37,Info,Profiler: endpoint profile changed Brother-Device -> Microsoft-Workstation (DHCP class-id MSFT 5.0; HTTP User-Agent Edge/129),${MAC},${MAC},Microsoft-Workstation,mab,,SW-C2-ACC01,GigabitEthernet1/0/31,Printers,NotApplicable`,
        `10:42:38,Pass,5205 Dynamic Authorization succeeded (CoA Reauth),${MAC},${MAC},Microsoft-Workstation,mab,,SW-C2-ACC01,GigabitEthernet1/0/31,Printers,NotApplicable`,
        `10:42:39,Pass,5200 Authentication succeeded,${MAC},${MAC},Microsoft-Workstation,mab,PRINTERS_VLAN40,SW-C2-ACC01,GigabitEthernet1/0/31,Printers,NotApplicable`,
        "10:55:02,Fail,12321 PEAP failed SSL/TLS handshake because the client rejected the ISE local-certificate,anonymous,9A:11:3F:72:C0:5E,Apple-Device,dot1x,,SW-B2-ACC03,GigabitEthernet1/0/2,,Pending",
      ].join("\n"),
    },
    {
      id: "nac-m1-auth", title: "ISE Policy > Authorization rules for wired MAB (in order)", format: "mono",
      body: [
        "1  Printers_MAB      IF Network Access:AuthenticationMethod EQUALS mab AND IdentityGroup:Name EQUALS Endpoint Identity Groups:Printers   THEN PRINTERS_VLAN40",
        "2  Unknown_MAB       IF Network Access:AuthenticationMethod EQUALS mab                                                                  THEN GUEST_REDIRECT",
        "Note: the Printers group is a static list of MAC addresses. Profile is not a condition in rule 1.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "find", xp: 30,
      prompt: "1. Find the MAB endpoint whose profile changed, and read the Details column for when the profiler noticed.\n2. Compare where that MAC authenticated in the morning with where it authenticated after the real device's port went down.\n3. Write down the switch and port of the new location.",
      artifactIds: ["nac-m1-live"],
      fields: [
        { id: "mac", label: "The spoofed MAC address", format: "text", placeholder: "AA:BB:CC:DD:EE:FF", accept: [MAC, "re:^3c[:.-]?2a[:.-]?f4[:.-]?8e[:.-]?61[:.-]?07$", "re:^3c2a\\.f48e\\.6107$"], coach: "Look for a mab endpoint whose Endpoint Profile changes during the morning." },
        { id: "switch", label: "Switch where the impostor is plugged in", format: "host", placeholder: "switch name", accept: ["SW-C2-ACC01"], coach: "Network Device on the rows after the real printer's port went down.", traps: [{ value: "SW-B1-ACC01", say: "That is where the real printer lives; its port went down at 10:29. The MAC reappeared on another switch." }] },
        { id: "port", label: "Switch port", format: "text", placeholder: "GigabitEthernet1/0/..", accept: ["GigabitEthernet1/0/31", "Gi1/0/31", "Gig1/0/31", "re:^gi(gabitethernet)?\\s?1/0/31$"], coach: "Device Port on the same rows.", traps: [{ value: "GigabitEthernet1/0/22", say: "Port 22 on SW-B1-ACC01 is the real printer's port, down since 10:29." }] },
        { id: "when", label: "When the profiler saw the change (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["10:42:37"], tolerance: 1, coach: "The Profiler row in Details." },
      ],
      hint: "One MAC moves from a B-block switch to a C-block switch after its first port goes down.",
      where: "Rows for the mab endpoint: Network Device, Device Port, and the Profiler line in Details.",
      worked: `${MAC}, a Brother printer for months on SW-B1-ACC01 Gi1/0/22, went offline at 10:29:52, then authenticated by MAB on SW-C2-ACC01 GigabitEthernet1/0/31 at 10:41:57. The profiler saw Windows DHCP and an Edge User-Agent at 10:42:37.`,
      debrief: "MAB checks only that a MAC is on the list, so the impostor waited for the printer's port to go down and used its MAC somewhere else. The profiler is what catches it: a device that has been a printer for months does not start sending Windows DHCP options and a browser User-Agent.",
    },
    {
      kind: "fields", id: "respond", xp: 30,
      prompt: "1. Read what ISE did automatically after the profile change, and what access the endpoint got afterwards.\n2. Read the authorization rules to see why.\n3. Choose the response that actually removes the impostor.\n4. Find the endpoint in the log that ISE restricted for posture reasons, and decide if it is a security case.",
      artifactIds: ["nac-m1-live", "nac-m1-auth"],
      fields: [
        {
          id: "action", label: "Response", format: "choice",
          options: [
            "Port Shutdown on the impostor's port, and take the MAC out of the Printers group until the real printer is checked",
            "CoA Reauth on the endpoint, so the new profile takes effect",
            "Move the endpoint to POSTURE_REMEDIATION until it updates its antivirus",
            "Delete the endpoint from ISE so it has to authenticate again",
          ],
          accept: ["Port Shutdown on the impostor's port, and take the MAC out of the Printers group until the real printer is checked"],
          coach: "ISE already sent a Reauth at 10:42:38. Look at the authorization it got right after, and at what rule 1 checks.",
        },
        { id: "hygiene", label: "Endpoint restricted for posture that is a hygiene ticket, not a security case (host name)", format: "host", placeholder: "host name", accept: ["RAT-LT-0388"], coach: "Look for Posture Status NonCompliant on an endpoint that passed 802.1X as a known machine on its usual switch.", traps: [{ value: "RAT-LT-0412", say: "RAT-LT-0412 is Compliant and on the staff VLAN." }] },
      ],
      hint: "The Reauth worked as designed and changed nothing: rule 1 grants the printer VLAN by group membership, not by profile.",
      where: "The 10:42:38 and 10:42:39 rows, then rule 1 of the authorization policy; the Posture Status column.",
      worked: "The automatic CoA Reauth at 10:42:38 re-ran policy, and rule 1 matched again (mab and the MAC is in the static Printers group), so the impostor got PRINTERS_VLAN40 back at 10:42:39. Shut down SW-C2-ACC01 Gi1/0/31 with a Port Shutdown CoA and remove the MAC from the Printers group until the real printer is verified. RAT-LT-0388 passed 802.1X as a known machine and failed posture for old AV definitions and missing updates: a remediation ticket.",
      debrief: "A response only works if the policy it re-runs gives a different answer. Here authorization keyed on a static MAC list, so re-authenticating the impostor let it straight back in. Shut the port, fix the list, and consider adding the profile as a condition for printer access. Posture failures on known, 802.1X-authenticated machines are hygiene: the remediation VLAN is doing its job.",
    },
  ],
};
