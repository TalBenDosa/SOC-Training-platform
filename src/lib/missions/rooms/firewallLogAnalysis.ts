/**
 * firewall-log-analysis, rule-1 production task (room review wave 2): "Who Else Called the C2?".
 * The learner runs the "who else contacted this destination" pivot on raw FortiGate traffic and
 * DNS logs, maps each source to a machine through the DHCP audit log by MAC and time (the address
 * changed hands overnight), separates hosts that completed a session from hosts that were only
 * denied, finds the fallback C2 one host moved to after the block, and logs the attacker
 * indicators to the case notebook. Replaces fw-q3 (zero bytes in prose), fw-q2 (beacon in prose)
 * and fw-flag1 (hostname copied from a lease record).
 *
 * Sources: Fortinet FortiOS Log Message Reference (traffic forward logid 0000000013 fields:
 * srcip, srcmac, dstip, policyid, action, sentbyte, rcvdbyte, duration; DNS log logid 1501054802
 * qname, ipaddr); Microsoft Learn, DHCP server audit logging (DhcpSrvLog CSV: ID 10 new lease,
 * 11 renew, 12 release, MAC address); NIST SP 800-61r3 (scoping and indicator sharing).
 */
import type { MissionTask } from "../types";

const DEV = `devname="fortigate-core-01" devid="FG1K5D3I16800123" vd="root"`;

export const FW_WHO_ELSE: MissionTask = {
  type: "mission",
  id: "fw-m1",
  heading: "Who Else Called the C2?",
  mentor: "Viktor Halloran",
  story: "The 14:33 deny from 10.10.22.87 to 198.51.100.208 is the alert, but Viktor does not trust one log line. \"That address went on the threat-intel block policy at 09:00 today when the feed updated. Before that, policy 12 let all web traffic out. Pull every session to it for two days, tell me which machines talked to it, which of them actually got a conversation going, and where anyone went once the door shut. Use the MAC, not the IP: that VLAN's leases are eight hours.\"",
  objective: "Scope the machines that contacted the C2 by MAC and time, find the fallback channel, and log the attacker's indicators.",
  artifacts: [
    {
      id: "fwm1-traffic", title: "FortiGate: execute log filter field dstip 198.51.100.208 (traffic, 2026-06-23 to 2026-06-24, local time UTC)", format: "mono",
      body: [
        `date=2026-06-23 time=10:14:52 ${DEV} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.10.22.87 srcport=50112 srcintf="internal-vlan22" srcmac="00:1a:2b:3c:11:52" dstip=198.51.100.208 dstport=443 dstintf="wan1" policyid=12 policyname="LAN_to_Internet_Web" action="accept" proto=6 service="HTTPS" duration=61 sentbyte=4120 rcvdbyte=18800`,
        `date=2026-06-23 time=15:40:03 ${DEV} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.10.24.19 srcport=61877 srcintf="internal-vlan24" srcmac="00:1a:2b:3c:7a:19" dstip=198.51.100.208 dstport=443 dstintf="wan1" policyid=12 policyname="LAN_to_Internet_Web" action="accept" proto=6 service="HTTPS" duration=60 sentbyte=3980 rcvdbyte=18650`,
        `date=2026-06-24 time=09:12:44 ${DEV} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.10.24.19 srcport=62301 srcintf="internal-vlan24" srcmac="00:1a:2b:3c:7a:19" dstip=198.51.100.208 dstport=443 dstintf="wan1" policyid=41 policyname="Block_Outbound_ThreatIntel_C2" action="deny" proto=6 service="HTTPS" duration=0 sentbyte=0 rcvdbyte=0`,
        `date=2026-06-24 time=14:33:08 ${DEV} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.10.22.87 srcport=54291 srcintf="internal-vlan22" srcmac="00:1a:2b:3c:4d:5e" dstip=198.51.100.208 dstport=443 dstintf="wan1" policyid=41 policyname="Block_Outbound_ThreatIntel_C2" action="deny" proto=6 service="HTTPS" duration=0 sentbyte=0 rcvdbyte=0`,
      ].join("\n"),
    },
    {
      id: "fwm1-after", title: "FortiGate: execute log filter field srcmac 00:1a:2b:3c:7a:19, 2026-06-24 09:12-09:20 (traffic and DNS)", format: "mono",
      body: [
        `date=2026-06-24 time=09:12:44 ${DEV} logid="0000000013" type="traffic" subtype="forward" srcip=10.10.24.19 dstip=198.51.100.208 dstport=443 policyid=41 action="deny" sentbyte=0 rcvdbyte=0`,
        `date=2026-06-24 time=09:13:20 ${DEV} logid="1501054802" type="utm" subtype="dns" eventtype="dns-response" level="notice" srcip=10.10.24.19 dstip=10.10.0.53 qname="status-check.northgrid-cdn.example" qtype="A" ipaddr="198.51.100.214" msg="Domain is monitored" action="pass" cat=0 catdesc="Unrated"`,
        `date=2026-06-24 time=09:13:21 ${DEV} logid="0000000013" type="traffic" subtype="forward" srcip=10.10.24.19 srcport=62344 srcmac="00:1a:2b:3c:7a:19" dstip=198.51.100.214 dstport=443 policyid=12 policyname="LAN_to_Internet_Web" action="accept" proto=6 service="HTTPS" duration=60 sentbyte=4011 rcvdbyte=18712`,
        `date=2026-06-24 time=09:15:02 ${DEV} logid="0000000013" type="traffic" subtype="forward" srcip=10.10.24.19 srcport=62390 srcmac="00:1a:2b:3c:7a:19" dstip=192.0.2.60 dstport=443 policyid=12 policyname="LAN_to_Internet_Web" action="accept" proto=6 service="HTTPS" app="Microsoft.Office.365" duration=12 sentbyte=2210 rcvdbyte=50331`,
        `date=2026-06-24 time=09:18:21 ${DEV} logid="0000000013" type="traffic" subtype="forward" srcip=10.10.24.19 srcport=62451 srcmac="00:1a:2b:3c:7a:19" dstip=198.51.100.214 dstport=443 policyid=12 policyname="LAN_to_Internet_Web" action="accept" proto=6 service="HTTPS" duration=60 sentbyte=3990 rcvdbyte=18690`,
      ].join("\n"),
    },
    {
      id: "fwm1-dhcp", title: "DHCP01: DhcpSrvLog-Tue.log and DhcpSrvLog-Wed.log (selected)", format: "mono",
      body: [
        "ID,Date,Time,Description,IP Address,Host Name,MAC Address",
        "10,06/23/26,08:01:14,Assign,10.10.22.87,WKSTN-ACCT-052.caldersteel.example,001A2B3C1152",
        "10,06/23/26,08:20:37,Assign,10.10.24.19,WKSTN-HR-019.caldersteel.example,001A2B3C7A19",
        "12,06/23/26,17:58:02,Release,10.10.22.87,WKSTN-ACCT-052.caldersteel.example,001A2B3C1152",
        "11,06/24/26,07:55:40,Renew,10.10.24.19,WKSTN-HR-019.caldersteel.example,001A2B3C7A19",
        "10,06/24/26,08:02:09,Assign,10.10.22.87,WKSTN-ACCT-087.caldersteel.example,001A2B3C4D5E",
        "10,06/24/26,08:03:51,Assign,10.10.22.112,WKSTN-ACCT-052.caldersteel.example,001A2B3C1152",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "scope", xp: 30,
      prompt: "1. For each session to 198.51.100.208, note the time, srcmac, action and bytes.\n2. Map each srcmac to a machine name in the DHCP log (the DHCP log writes the MAC without colons). Do not map by IP: 10.10.22.87 belonged to two machines.\n3. Separate machines that completed a session (accept, bytes both ways) from machines that were only denied.\n4. Note when the first session happened.",
      artifactIds: ["fwm1-traffic", "fwm1-dhcp"],
      fields: [
        {
          id: "all", label: "Machines that tried to reach 198.51.100.208", format: "set", item: "host", placeholder: "comma separated host names",
          accept: ["WKSTN-ACCT-052", "WKSTN-HR-019", "WKSTN-ACCT-087"],
          coach: "Four sessions, three different MAC addresses.",
          traps: [{ value: "WKSTN-ACCT-112", say: "10.10.22.112 is WKSTN-ACCT-052's new address on Wednesday. Name machines, not addresses.", item: true }],
        },
        {
          id: "talked", label: "Machines that completed a session with it (accept with bytes)", format: "set", item: "host", placeholder: "comma separated host names",
          accept: ["WKSTN-ACCT-052", "WKSTN-HR-019"],
          coach: "Only policy 12 accepts carry bytes. Match their srcmac in the DHCP log.",
          traps: [{ value: "WKSTN-ACCT-087", say: "WKSTN-ACCT-087 had 10.10.22.87 only from Wednesday 08:02, and its one attempt was denied with zero bytes. The Tuesday session from that IP came from MAC 001A2B3C1152, WKSTN-ACCT-052.", item: true }],
        },
        { id: "first", label: "First session to the C2 (UTC)", format: "utc", placeholder: "YYYY-MM-DD hh:mm", accept: ["2026-06-23 10:14"], coach: "The earliest accept, a day before the alert." },
      ],
      hint: "srcmac on the FortiGate line, MAC Address in the DHCP log. The IP is only a label that changes hands.",
      where: "srcmac, action and sentbyte/rcvdbyte on each traffic line, then the matching MAC in DhcpSrvLog.",
      worked: "Four sessions from three machines. Tuesday 10:14:52, 10.10.22.87 with MAC 00:1a:2b:3c:11:52 was WKSTN-ACCT-052 (lease released at 17:58), accepted by policy 12, 4,120 bytes out and 18,800 back over 61 seconds. Tuesday 15:40:03, WKSTN-HR-019, the same shape. Wednesday 09:12:44, WKSTN-HR-019 again, now denied by policy 41. Wednesday 14:33:08, 10.10.22.87 was WKSTN-ACCT-087, denied. So three machines tried and two held real sessions, starting 2026-06-23 10:14.",
      debrief: "The alert pointed at one IP; the pivot on the destination found three machines and a day of earlier contact. DHCP turns IPs into machines only at a given time, so map by MAC and timestamp. A deny with zero bytes is an attempt; an accept with bytes both ways is a conversation, and that machine is the one most likely to have taken instructions.",
    },
    {
      kind: "iocs", id: "intel", xp: 30,
      prompt: "WKSTN-HR-019 was denied at 09:12 Wednesday. Read what it did next. Then log the **attacker's** indicators to the case notebook: every address and name the malware used, for the block list and a fleet-wide hunt. Select text in the evidence and add it, or type it with its type. Do not log your own infrastructure or ordinary cloud services.",
      artifactIds: ["fwm1-after", "fwm1-traffic"],
      expect: [
        { type: "ip", value: "198.51.100.208", label: "the C2 address in the alert" },
        { type: "ip", value: "198.51.100.214", label: "the fallback address the host moved to after the deny" },
        { type: "domain", value: "status-check.northgrid-cdn.example", label: "the name the host resolved for the fallback" },
      ],
      forbidden: [
        { value: "10.10.0.53", say: "That is Calder Steelworks' own DNS resolver. Every lookup passes through it." },
        { value: "192.0.2.60", say: "FortiGate identified that session as Microsoft.Office.365, with a normal short exchange. It is the user's ordinary mail and documents, not the malware." },
        { value: "10.10.24.19", say: "That is WKSTN-HR-019, the victim. It goes in the case as an affected host, not as an attacker indicator." },
        { value: "10.10.22.87", say: "That is an internal address that two of your own machines used. It is a victim address, not an attacker indicator." },
      ],
      hint: "Malware that loses its C2 often looks up a backup name within seconds. Look for a DNS answer and a new accepted session with the same one-minute, 4 KB out and 18 KB back shape.",
      where: "The DNS line right after the deny (qname and ipaddr), and the accepted sessions after it whose bytes and duration match the Tuesday sessions.",
      worked: "Attacker side:\n- 198.51.100.208, the C2 in the alert\n- status-check.northgrid-cdn.example, resolved 36 seconds after the deny\n- 198.51.100.214, its address, reached at 09:13:21 and again at 09:18:21 with the same 60-second, 4 KB / 18 KB shape\nNot attacker: 10.10.0.53 (your resolver), 192.0.2.60 (Office 365), and your own workstation addresses.",
      debrief: "Blocking one IP rarely ends a C2 channel: the implant had a fallback name, found it 36 seconds after the deny, and was talking again within a minute, every five minutes since. The session shape (duration and byte counts) is what ties the new address to the old one. Indicators for the block list are the attacker's addresses and names, never your own hosts or the cloud services users rely on.",
    },
  ],
};
