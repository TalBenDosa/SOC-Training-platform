/**
 * network-evidence-attribution (IR track): the room's practical missions.
 *
 *  - irnet-mx1 (SIGNATURE) "Tuesday's Beacon, Address to Person": the learner walks raw FortiGate,
 *    DHCP audit, DNS analytic and Zscaler records end to end and writes the attribution record
 *    Esme puts in the case file (host, MAC, UTC start, user, containment target).
 *  - irnet-mx2 "Find the Change That Covers It": before the verdict on the head office poller the
 *    learner checks the change calendar (one near miss) and names the covering record.
 *
 * Fields and report steps over artifacts only: no dataset or workstation image needed.
 */
import type { MissionTask } from "../types";

const MENTOR = "Esme Haldane";

export const IRNET_MX1: MissionTask = {
  type: "mission",
  id: "irnet-mx1",
  heading: "Tuesday's Beacon, Address to Person",
  mentor: MENTOR,
  story: "Tuesday 10:40 UTC. The beacon to 203.0.113.58 is back, now from 10.14.20.52 in store 14. Esme hands you the raw exports and steps back: \"Same chain as last night, your hands this time. Firewall first, then the right clock, then the lease, then a second source for the person. I want the attribution record for the case file, every link with its record.\"",
  objective: "Tie the Tuesday beacon to a device, its MAC and a user from the raw records, then write the attribution record and the containment target.",
  artifacts: [
    {
      id: "fgt",
      title: "TRM-FGT-HQ01 forward traffic, Tuesday 24 November (firewall local time, tz +0100)",
      format: "mono",
      body: [
        "date=2026-11-24 time=10:01:44 eventtime=1795510904602000000 tz=\"+0100\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"root\" devname=\"TRM-FGT-HQ01\" srcip=10.14.20.52 srcport=50733 srcintf=\"port5\" srcintfrole=\"lan\" dstip=203.0.113.58 dstport=443 dstintf=\"wan1\" dstintfrole=\"wan\" sessionid=32791544 proto=6 action=\"close\" policyid=41 service=\"HTTPS\" trandisp=\"snat\" transip=198.51.100.24 transport=62018 duration=1 sentbyte=1871 rcvdbyte=4407 sentpkt=9 rcvdpkt=8",
        "date=2026-11-24 time=10:02:10 eventtime=1795510930118000000 tz=\"+0100\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"root\" devname=\"TRM-FGT-HQ01\" srcip=10.14.20.37 srcport=49822 srcintf=\"port5\" srcintfrole=\"lan\" dstip=198.51.100.30 dstport=443 dstintf=\"wan1\" dstintfrole=\"wan\" sessionid=32791602 proto=6 action=\"close\" policyid=38 service=\"HTTPS\" trandisp=\"snat\" transip=198.51.100.24 transport=62031 duration=2 sentbyte=2204 rcvdbyte=3318 sentpkt=11 rcvdpkt=9",
        "date=2026-11-24 time=10:06:45 eventtime=1795511205377000000 tz=\"+0100\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"root\" devname=\"TRM-FGT-HQ01\" srcip=10.14.20.52 srcport=50761 srcintf=\"port5\" srcintfrole=\"lan\" dstip=203.0.113.58 dstport=443 dstintf=\"wan1\" dstintfrole=\"wan\" sessionid=32792117 proto=6 action=\"close\" policyid=41 service=\"HTTPS\" trandisp=\"snat\" transip=198.51.100.24 transport=62240 duration=1 sentbyte=1869 rcvdbyte=4410 sentpkt=9 rcvdpkt=8",
      ].join("\n"),
    },
    {
      id: "dhcp",
      title: "TRM-DHCP01 DhcpSrvLog-Tue.log, lines for 10.14.20.37 and 10.14.20.52 (server local time, UTC+1)",
      format: "mono",
      body: [
        "ID,Date,Time,Description,IP Address,Host Name,MAC Address",
        "10,11/24/26,07:31:15,Assign,10.14.20.37,TRM-S14-POS02.trailmere.example,3C52826A90F4",
        "10,11/24/26,08:58:10,Assign,10.14.20.52,TRM-S14-HH07.trailmere.example,00904CA7311E",
        "12,11/24/26,09:40:02,Release,10.14.20.52,TRM-S14-HH07.trailmere.example,00904CA7311E",
        "10,11/24/26,09:59:57,Assign,10.14.20.52,TRM-S14-MGR01.trailmere.example,9C2DCD41B7E5",
        "11,11/24/26,11:59:58,Renew,10.14.20.52,TRM-S14-MGR01.trailmere.example,9C2DCD41B7E5",
      ].join("\n"),
    },
    {
      id: "dns",
      title: "TRM-DC01 Microsoft-Windows-DNSServer/Analytical, event 257 RESPONSE_SUCCESS (TimeCreated SystemTime is UTC)",
      format: "mono",
      body: [
        "TimeCreated SystemTime=\"2026-11-24T09:00:58.114Z\" EventID=257 InterfaceIP=10.10.1.10 Destination=10.14.20.37 QNAME=pay.tillnet-processing.example. QTYPE=1 RCODE=0",
        "TimeCreated SystemTime=\"2026-11-24T09:01:41.902Z\" EventID=257 InterfaceIP=10.10.1.10 Destination=10.14.20.52 QNAME=cdn-sync.wexmoor.example. QTYPE=1 RCODE=0",
        "TimeCreated SystemTime=\"2026-11-24T09:06:42.311Z\" EventID=257 InterfaceIP=10.10.1.10 Destination=10.14.20.52 QNAME=cdn-sync.wexmoor.example. QTYPE=1 RCODE=0",
      ].join("\n"),
    },
    {
      id: "zia",
      title: "Zscaler Internet Access NSS web record, Tuesday (datetime in UTC)",
      format: "mono",
      body: JSON.stringify({
        datetime: "2026-11-24 09:12:30", user: "r.lowick@trailmere.example", ClientIP: "10.14.20.52", clientpublicIP: "198.51.100.24",
        devicehostname: "TRM-S14-MGR01", deviceowner: "r.lowick", location: "Store 14", department: "Retail Operations",
        hostname: "portal.trailmere-hr.example", url: "portal.trailmere-hr.example/rota/week48", serverip: "198.51.100.91",
        requestmethod: "GET", status: "200", action: "Allowed", useragent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", product: "NSS", vendor: "Zscaler",
      }, null, 2),
    },
  ],
  steps: [
    {
      kind: "fields", id: "chain", xp: 30,
      prompt: "Walk the chain for the first Tuesday session to 203.0.113.58.\n1. In the firewall export, find that session and work out its start (time minus duration).\n2. Convert the start to the DHCP server's clock and find the lease that covers that second.\n3. Confirm the client with the DNS lookup just before the session.\n4. Read the proxy record for a second source on the person.",
      artifactIds: ["fgt", "dhcp", "dns", "zia"],
      fields: [
        {
          id: "startUtc", label: "Start of the first Tuesday session, in UTC", format: "utc", tolerance: 1,
          accept: ["2026-11-24 09:01", "09:01"],
          coach: "The FortiGate prints its own local time (tz +0100) and the end of a closed session. Take time minus duration, then subtract the hour.",
          traps: [
            { value: "10:01", say: "10:01 is firewall local time (tz +0100). Case notes run on UTC." },
            { value: "2026-11-24 10:01", say: "10:01 is firewall local time (tz +0100). Case notes run on UTC." },
          ],
        },
        {
          id: "host", label: "Device that held 10.14.20.52 when that session started", format: "host",
          accept: ["TRM-S14-MGR01", "TRM-S14-MGR01.trailmere.example"],
          coach: "The DHCP audit file writes server local time, the same UTC+1 as the firewall. Look up the local start, not the UTC one, and find the Assign or Renew line whose window covers it.",
          traps: [
            { value: "TRM-S14-HH07", say: "The handheld held 10.14.20.52 from 08:58:10 to 09:40:02 server time. That window matches the session only if you look up the UTC time in a local-time file." },
            { value: "TRM-S14-HH07.trailmere.example", say: "The handheld held 10.14.20.52 from 08:58:10 to 09:40:02 server time. That window matches the session only if you look up the UTC time in a local-time file." },
            { value: "TRM-S14-POS02", say: "The till holds 10.14.20.37, the address from Monday's alert. Tuesday's beacon comes from 10.14.20.52." },
          ],
        },
        {
          id: "mac", label: "That device's MAC address, as the audit log writes it", format: "text",
          accept: ["9C2DCD41B7E5", "re:^9c[-:]?2d[-:]?cd[-:]?41[-:]?b7[-:]?e5$"],
          coach: "The MAC is the last column of the lease line you chose. The firewall's srcmac would only be the WAN router.",
          traps: [{ value: "00904CA7311E", say: "That is the handheld TRM-S14-HH07, which had released the address before the session began." }],
        },
        {
          id: "user", label: "The user the proxy ties to that device (account name)", format: "account",
          accept: ["r.lowick", "r.lowick@trailmere.example"],
          coach: "DHCP names a device, never a person. The Zscaler record names the device in devicehostname and its owner in deviceowner and user.",
        },
      ],
      hint: "Fix the time first: the firewall prints the end of the session in its own zone. Every later lookup depends on that one conversion.",
      where: "Firewall export: time, tz and duration of the first 10.14.20.52 line. DHCP file: the Assign and Release lines for 10.14.20.52 around that local time. DNS: Destination and QNAME. Proxy: devicehostname and deviceowner.",
      worked: "The first session closed at 10:01:44 local after 1 second, so it started at 10:01:43 local, 09:01:43 UTC. In the local-time DHCP file 10.14.20.52 went to TRM-S14-MGR01 (9C2DCD41B7E5) at 09:59:57 and was renewed at 11:59:58, so the laptop held it. The handheld TRM-S14-HH07 had released it at 09:40:02. DNS event 257 shows Destination 10.14.20.52 asking for cdn-sync.wexmoor.example at 09:01:41 UTC, two seconds before. Zscaler places TRM-S14-MGR01 at 10.14.20.52 with deviceowner r.lowick.",
      debrief: "The same laptop that beaconed from 10.14.20.37 on Monday and through the VPN pool overnight now beacons from a third address. Each hop was proved by its own record on the right clock: the firewall for the session, the DHCP audit file for the device, DNS for the lookup and the proxy for the person.",
    },
    {
      kind: "report", id: "record", xp: 30,
      prompt: "Write the attribution record for the case file. One link per slot, each with the record that proves it and a UTC time.",
      slots: [
        {
          id: "chain", label: "Attribution chain", maxWords: 70, placeholder: "Session, address, device and MAC, user, with the record for each",
          checks: [
            { label: "Names the device", anyOf: ["TRM-S14-MGR01", "MGR01"] },
            { label: "Gives the MAC", anyOf: ["9C2DCD41B7E5", "re:9c[-:]?2d[-:]?cd[-:]?41[-:]?b7[-:]?e5"] },
            { label: "Gives the session start in UTC", anyOf: ["09:01"] },
            { label: "Names the user", anyOf: ["r.lowick", "Rhodri", "Lowick"] },
            { label: "Cites the DHCP audit log", anyOf: ["DHCP", "DhcpSrvLog", "audit"] },
          ],
          forbidden: [
            { pattern: "TRM-S14-HH07", say: "The handheld had released the address before the session; it is not the beaconing device." },
          ],
        },
        {
          id: "contain", label: "Containment target and why", maxWords: 50, placeholder: "What to isolate, and why not an address",
          checks: [
            { label: "Targets the device, not an address", anyOf: ["isolate TRM-S14-MGR01", "isolate the laptop", "isolate MGR01", "isolate the device", "device isolation", "re:isolat\\w* (the )?(laptop|device|TRM-S14-MGR01|MGR01)"] },
            { label: "Explains that the address keeps changing", anyOf: ["address", "lease", "moved", "three addresses", "changes"] },
          ],
          forbidden: [
            { pattern: "re:block(ing)? 10\\.14\\.20\\.(37|52)", say: "An address block follows the address, not the laptop: 10.14.20.37 now belongs to a till, and 10.14.20.52 will go to the next device." },
            { pattern: "re:isolat\\w* (the )?(till|TRM-S14-POS02|POS02)", say: "The till only received the old address after the laptop's lease ended." },
          ],
        },
      ],
      solution: {
        slots: {
          chain: "FortiGate session 32791544 started 09:01:43 UTC from 10.14.20.52. The DHCP audit log (DhcpSrvLog-Tue) shows TRM-S14-MGR01, MAC 9C2DCD41B7E5, holding 10.14.20.52 from 09:59:57 local. DNS event 257 shows the lookup of cdn-sync.wexmoor.example at 09:01:41 UTC. Zscaler names the owner r.lowick.",
          contain: "Isolate TRM-S14-MGR01 through the endpoint tool. The beacon has moved across three addresses with the laptop, so an address block would miss it and hit the next holder.",
        },
      },
      hint: "Facts only, each with its record. The checklist looks for the device, the MAC, the UTC time, the user and the source, not for length.",
      where: "Your answers in the previous step, and the record each came from.",
      worked: "Chain: session 32791544, 09:01:43 UTC, 10.14.20.52 (FortiGate); TRM-S14-MGR01, 9C2DCD41B7E5, lease from 09:59:57 local (DhcpSrvLog-Tue); lookup of cdn-sync.wexmoor.example at 09:01:41 UTC (DNS 257); owner r.lowick (Zscaler NSS).\nContainment: isolate TRM-S14-MGR01 by device in the endpoint tool; the address has changed three times, so no address block.",
      debrief: "An attribution record that names its record for each link survives review: anyone can re-run each hop. Containment follows the device, because addresses are reassigned within hours in a store network and in a VPN pool.",
    },
  ],
};

export const IRNET_MX2: MissionTask = {
  type: "mission",
  id: "irnet-mx2",
  heading: "Find the Change That Covers It",
  mentor: MENTOR,
  story: "Tuesday 10:25 UTC. The same periodic-connection rule fires on 10.10.40.112 at head office: a poll every 600 seconds since Monday. Marisol says, \"Merchandising had a rollout this week, so it's fine.\" Esme shakes her head: \"A rollout this week is not a record. Find the change that covers this host, this software and this window, or tell me there isn't one.\"",
  objective: "Check the change calendar and the vendor guide, name the change that covers the poller, and say what an exclusion should key on.",
  artifacts: [
    {
      id: "cal",
      title: "Change calendar export, Trailmere IT, 22 to 30 November (times UTC)",
      format: "mono",
      body: [
        "Number      | Short description                                          | Configuration items              | Planned start     | Planned end       | State",
        "CHG0091527  | Shelfwise agent 3.2 pilot on store 14 tills                 | TRM-S14-POS01, TRM-S14-POS02     | 2026-11-30 06:00  | 2026-11-30 08:00  | Scheduled",
        "CHG0091538  | Zscaler client connector 4.4 upgrade, head office laptops  | TRM-HQ-LT* (all)                 | 2026-11-22 18:00  | 2026-11-22 22:00  | Closed complete",
        "CHG0091544  | Shelfwise replenishment agent 3.2 rollout, Merchandising   | Merchandising laptops (TRM-HQ-LT1xx) | 2026-11-23 09:00  | 2026-11-23 17:00  | Implemented",
        "CHG0091551  | FortiGate firmware 7.4.5, TRM-FGT-HQ01                     | TRM-FGT-HQ01                     | 2026-11-26 22:00  | 2026-11-27 01:00  | Scheduled",
      ].join("\n"),
    },
    {
      id: "asset",
      title: "Asset record, TRM-HQ-LT112",
      format: "text",
      body: "Device: TRM-HQ-LT112. Assigned to: Ilsa Kestle (i.kestle). Department: Merchandising. Location: Trailmere HQ, floor 2. Address at the time of the alert: 10.10.40.112 (DHCP, head office scope).",
    },
    {
      id: "guide",
      title: "Shelfwise Replenishment Agent 3.2, deployment guide (excerpt)",
      format: "text",
      body: "Network requirements. The agent polls media.shelfwise-cdn.example over HTTPS every 600 seconds for replenishment feeds (path /feeds/replenish/v2/poll). The content host is served from a shared content delivery network; addresses change without notice, so allow the host name, not addresses. User agent: ShelfwiseAgent/3.2.",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Read the asset record: which department and device is this?\n2. Find the change whose configuration items, window and software cover this poller. Watch for a record that is close but not this.\n3. Read the vendor guide, then decide what a rule exclusion should key on.",
      artifactIds: ["cal", "asset", "guide"],
      fields: [
        {
          id: "chg", label: "The change that covers TRM-HQ-LT112's polling (number, or none)", format: "text",
          accept: ["CHG0091544"],
          coach: "Match three things: the configuration items include this laptop's department, the window started before the polling began on Monday at 11:02 UTC, and the software is the Shelfwise agent.",
          traps: [
            { value: "CHG0091527", say: "Same software, but its configuration items are two tills in store 14 and its window is next Sunday. It does not cover a head office laptop polling since Monday." },
            { value: "CHG0091538", say: "That change upgraded the Zscaler client, not the Shelfwise agent. It explains nothing about a poll to a Shelfwise host." },
            { value: "none", say: "One record does cover it: look for the Merchandising laptops and Monday's window." },
          ],
        },
        {
          id: "key", label: "What should an exclusion for this poller key on?", format: "choice",
          options: ["The host name media.shelfwise-cdn.example", "The address 198.51.100.77", "The 600-second interval", "The user i.kestle"],
          accept: ["The host name media.shelfwise-cdn.example"],
          coach: "Read the guide's last two sentences. What stays stable, and what does the vendor say changes without notice?",
          traps: [{ value: "The address 198.51.100.77", say: "It is a shared CDN address with thousands of names: an address exclusion would hide any beacon that lands on it, and the vendor says it changes." }],
        },
      ],
      hint: "A change covers an alert only when its scope, its window and its software all fit. Check all three before you name it.",
      where: "Change calendar: Configuration items, Planned start and Short description. Asset record: Department. Guide: the host name and what it says about addresses.",
      worked: "CHG0091544 covers it: Merchandising laptops, implemented 23 November 09:00 to 17:00 UTC, before the polling began at 11:02, and the software is the Shelfwise agent. CHG0091527 is the same software for two tills next Sunday, so it covers nothing here. The exclusion keys on the host name media.shelfwise-cdn.example; the CDN address is shared and changes.",
      debrief: "Naming the record is the check: scope, window and software must all fit this alert. A change that is close (same vendor, other devices, later window) is the usual near miss, and it covers nothing.",
    },
  ],
};
