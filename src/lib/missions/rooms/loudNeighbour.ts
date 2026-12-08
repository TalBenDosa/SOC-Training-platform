/**
 * Room "loud-neighbour": a network investigation on the analysis workstation
 * (src/lib/machine), over the evidence from GlobalLogis Distribution's Frankfurt
 * warehouse office subnet (image "loud-neighbour", src/lib/missions/machines/loudNeighbour.ts).
 *
 *   m1  the device that answers for names it does not own   (fields, fields)
 *   m2  what it is, where it is plugged in, who it fooled    (fields, fields)
 *   m3  the credential that travelled, and the proof         (fields, fields)
 *   m4  ATT&CK and the finding with containment              (fields, report)
 *
 * Every answer below was read off the image with the workstation's own tools
 * (zeek-cut, tshark, capinfos, grep); loudNeighbour.case.test.ts runs those commands
 * and checks they still agree.
 */
import type { MissionTask } from "../types";

const MENTOR = "Katarzyna Wojcik, SOC Lead, GlobalLogis Distribution";
const MACHINE = "loud-neighbour";
const CAP = "pcap/fra-wh-acc02_span_20261119T0700Z.pcap";

// ─── M1. The neighbour that answers ───────────────────────────────────────────

export const LOUD_NEIGHBOUR_M1: MissionTask = {
  type: "mission",
  id: "loud-neighbour-m1",
  heading: "Who Answers for Names It Does Not Own",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Katarzyna has the evidence on your workstation. \"Two people in the warehouse office say the shift-plan share keeps asking for their password and then refuses it. On a subnet with working DNS, a name that does not exist should just fail. If something on that VLAN is answering lookups it has no business answering, find it: the address, the hardware address, and how you know.\"",
  objective: "Find the host that answered other machines' name lookups, prove it from the evidence, and name what it answered for.",
  steps: [
    {
      kind: "fields", id: "rogue", xp: 35,
      prompt: "Which host answered **LLMNR, NBT-NS or mDNS** lookups for names it does not own? Give its **IP address** and **MAC address**, and pick the evidence that proves it.",
      fields: [
        {
          id: "ip", label: "IP address of the answering host", format: "ip", accept: ["10.50.20.77"],
          coach: "List the multicast and broadcast name-resolution packets and look at who sends the RESPONSES. A query comes from the machine that wants a name; a response comes from whoever claims it.",
          traps: [
            { value: "10.50.1.5", say: "10.50.1.5 is the DC. It answers DNS on port 53, which is its job, and for these names it answered NXDOMAIN (the name does not exist). It never answers LLMNR or NBT-NS." },
            { value: "10.50.20.60", say: "10.50.20.60 is the label printer. Its mDNS answers are for its own service (ZBR-WH-PRN03._ipp._tcp.local): a device advertising itself is what mDNS is for." },
            { value: "10.50.20.34", say: "10.50.20.34 is WS-GL-WH-014, a PC that ASKED (it sent the queries). Look at the source of the responses." },
            { value: "10.50.20.70", say: "10.50.20.70 is the RF handheld gateway: busy with NTLM to the WMS server every 15 minutes, but it never sends a name-resolution answer." },
          ],
        },
        {
          id: "mac", label: "MAC address of that host", format: "text", placeholder: "aa:bb:cc:dd:ee:ff",
          accept: ["3a:8c:51:2e:9d:04", "re:^3a[:-]?8c[:-]?51[:-]?2e[:-]?9d[:-]?04$", "re:^3a8c\\.512e\\.9d04$"],
          coach: "The Ethernet source address of the poisoned responses, or the DHCP client hardware address of the same host. The switch's MAC table writes it in dotted form.",
          traps: [
            { value: "00:2a:6a:5c:41:c0", say: "00:2a:6a:5c:41:c0 is the VLAN gateway: every frame from an off-subnet server (the DC, the WMS server) and every DHCP reply relayed to the subnet carries it. Read eth.src on a packet the host itself sent." },
            { value: "01:00:5e:00:00:fb", say: "That is the mDNS multicast group's MAC, a destination, not a host." },
            { value: "01:00:5e:00:00:fc", say: "That is the LLMNR multicast group's MAC, a destination, not a host." },
          ],
        },
        {
          id: "why", label: "What proves it", format: "choice",
          options: [
            "It sent LLMNR, NBT-NS and mDNS responses naming its own address for names that DNS had just answered with NXDOMAIN",
            "It sent more traffic than any other host on the subnet",
            "It opened SMB connections to the domain controller",
            "It is not in the DNS zone, so it has no PTR record",
          ],
          accept: ["It sent LLMNR, NBT-NS and mDNS responses naming its own address for names that DNS had just answered with NXDOMAIN"],
          coach: "Think about which observation is wrong ONLY for an impostor. Busy hosts, SMB to a DC and missing PTR records are all normal for plenty of devices.",
          traps: [
            { value: "It sent more traffic than any other host on the subnet", say: "It did not: the proxy and the WMS server lead the endpoint list, and nearly every PC sent more packets. Volume is not ownership." },
            { value: "It opened SMB connections to the domain controller", say: "Every Windows PC on the subnet talks SMB to the DC (SYSVOL, at boot). Those three short connections are suspicious in context, but they prove nothing about name resolution." },
            { value: "It is not in the DNS zone, so it has no PTR record", say: "Many legitimate devices have no PTR record. The proof is in what it said, not what DNS lacks." },
          ],
        },
      ],
      hint: "Start with the protocol filters: `llmnr`, `nbns` and `mdns` each match one protocol. A response has the response flag set (`dns.flags.response == 1` for LLMNR and mDNS, `nbns.flags.response == 1` for NBT-NS).",
      where: `\`tshark -r ${CAP} -Y 'llmnr || nbns || mdns'\` lists every lookup and every answer; keep only the responses and add \`-T fields -e ip.src -e eth.src\` to read the senders' addresses. In Zeek: \`zeek-cut id.orig_h id.resp_h id.resp_p query answers < zeek/dns.log | grep -v 10.50.1.5\` and read the \`answers\` column: the rows whose answer is the address of the host on the other side of the row are the claims.`,
      try: ["cat README.txt", `capinfos ${CAP}`, `tshark -r ${CAP} -Y 'llmnr || nbns || mdns' | head -20`, "zeek-cut query answers < zeek/dns.log | sort | uniq -c | sort -nr | head"],
      worked: `\`\`\`\n$ tshark -r ${CAP} -Y '(llmnr || nbns || mdns) && (dns.flags.response == 1 || nbns.flags.response == 1)' -T fields -e ip.src -e eth.src | sort | uniq -c\n      3 10.50.20.60\t00:07:4d:83:1a:9e\n     10 10.50.20.77\t3a:8c:51:2e:9d:04\n\`\`\`\n**10.50.20.77**, MAC **3a:8c:51:2e:9d:04**. Every answer it sends names itself, for names the DC had just called NXDOMAIN (\`wpad.ad.globallogis.local\`, \`srv-gl-sf01.ad.globallogis.local\`). The printer's answers are for its own service and are normal.`,
      debrief: "A name-resolution answer is a claim: \"that name is me\". DNS has an owner for every claim (the zone). LLMNR, NBT-NS and mDNS have none: the first host to answer wins. That is the whole weakness, and it is why the tell-tale is so clean on the wire: one ordinary client that keeps answering for names that belong to nobody, always with its own address.",
    },
    {
      kind: "fields", id: "names", xp: 30,
      prompt: "Which **names** did it answer for, how many **protocols** did it answer on, and when, in UTC, did it send its **first poisoned response**?",
      fields: [
        {
          id: "names", label: "Names it answered for (as the PCs asked, without .local)", format: "set", item: "text", placeholder: "one per line or comma separated",
          accept: ["wpad", "srv-gl-sf01"],
          coach: "Collect the names in the responses that came from that host, and write each name once. An LLMNR response repeats the question (dns.qry.name); NBT-NS and mDNS responses carry the name only in the answer record (nbns.name, upper case with a <00> suffix; dns.resp.name, with .local). The same name over the three protocols is one name.",
          traps: [
            { value: "srv-gl-sf01.local", say: "srv-gl-sf01.local is the same name asked over mDNS (which adds .local). List each name once.", item: true },
            { value: "wpad.local", say: "wpad.local is wpad asked over mDNS (which adds .local). List each name once.", item: true },
            { value: "srv-gl-fs01", say: "SRV-GL-FS01 is the real file server: DNS answers it, so no PC ever asked the subnet for it. The poisoned name is the typo on the shift sheet.", item: true },
            { value: "_ipp._tcp.local", say: "_ipp._tcp.local is the printer service the label printer advertises for itself. The device never touched it.", item: true },
          ],
        },
        {
          id: "protocols", label: "Number of name-resolution protocols it answered on", format: "int", accept: ["3"], tolerance: 0,
          coach: "Look at the Protocol column of its responses.",
          traps: [{ value: "2", say: "LLMNR and mDNS, yes, but count every protocol it answered on: for the share name srv-gl-sf01 it also answered NBT-NS (UDP 137)." }],
        },
        {
          id: "first", label: "First poisoned response (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-19 07:06:28", "07:06"], tolerance: 0,
          coach: "Absolute times make this easy: tshark's `-t ud` prints the date and UTC time on every line. Take the earliest response the host sent.",
          traps: [
            { value: "06:21:13", say: "06:21:13 is a.schulz's PC asking for wpad at boot. Nobody answered: the device was not on the network yet." },
            { value: "06:41:03", say: "06:41:03 is r.hartmann looking up the mistyped share name. Nobody answered him either: the device joined twenty minutes later." },
            { value: "07:02:41", say: "07:02:41 is the device's DHCP exchange: it joined the network then, but it had not answered anything yet." },
            { value: "07:03:52", say: "07:03:52 is the device checking SMB signing on three servers. Those are outbound SMB negotiations, not name-resolution answers." },
            { value: "07:18:40", say: "07:18:40 is its first answer for the typo name. It had already answered for wpad twelve minutes earlier." },
          ],
        },
      ],
      hint: "Filter on the source address of the device and the three protocols, and print absolute UTC times with `-t ud`.",
      where: `\`tshark -r ${CAP} -t ud -Y 'ip.src == 10.50.20.77 && (llmnr || nbns || mdns)'\`. The first line is the first answer. In Zeek: \`zeek-cut -u ts id.orig_h id.resp_h id.resp_p query answers < zeek/dns.log | grep 10.50.20.77\`. The LLMNR answers have the device as \`id.resp_h\` on port 5355; its NBT-NS and mDNS answers have it as \`id.orig_h\`, and an NBT-NS answer's \`query\` is still NetBIOS-encoded (Zeek decodes only questions).`,
      try: [`tshark -r ${CAP} -t ud -Y 'ip.src == 10.50.20.77 && (llmnr || nbns || mdns)'`, "zeek-cut -u ts id.orig_h id.resp_h id.resp_p query answers < zeek/dns.log | grep 10.50.20.77"],
      worked: `\`\`\`\n$ tshark -r ${CAP} -t ud -Y 'ip.src == 10.50.20.77 && (llmnr || nbns || mdns)'\n  352 2026-11-19 07:06:28.933460  10.50.20.77 → 10.50.20.34  LLMNR 86 Standard query response 0x49b6 A wpad A 10.50.20.77\n  353 2026-11-19 07:06:28.933958  10.50.20.77 → 10.50.20.34  MDNS 80 Standard query response 0x0000 A 10.50.20.77\n  916 2026-11-19 07:18:40.142742  10.50.20.77 → 10.50.20.34  LLMNR 100 Standard query response 0xa295 A srv-gl-sf01 A 10.50.20.77\n  917 2026-11-19 07:18:40.143056  10.50.20.77 → 10.50.20.34  MDNS 87 Standard query response 0x0000 A 10.50.20.77\n  918 2026-11-19 07:18:40.143376  10.50.20.77 → 10.50.20.34  NBNS 104 Name query response NB 10.50.20.77\n  ...\n\`\`\`\nTwo names, **wpad** and **srv-gl-sf01** (the typo of SRV-GL-FS01 on the printed shift sheet), on **3** protocols (LLMNR, NBT-NS, mDNS; the PCs ask for wpad over LLMNR and mDNS only, and for the share name over all three). First poisoned response: **07:06:28 UTC**, to WS-GL-WH-014.`,
      debrief: "Both names are classics. wpad is asked by every Windows PC whose browser or WinHTTP has \"Automatically detect settings\" on, and DNS servers block it on purpose, so it always falls through to LLMNR and mDNS (since 2016 Windows no longer asks NBT-NS for wpad). A mistyped share name does the same. Neither needs the attacker to do anything but wait and answer.",
    },
  ],
};

// ─── M2. What it is, and who it fooled ────────────────────────────────────────

export const LOUD_NEIGHBOUR_M2: MissionTask = {
  type: "mission",
  id: "loud-neighbour-m2",
  heading: "The Device and the People It Fooled",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Good,\" Katarzyna says. \"Before I call the network team I need two things. Where is that box physically, and what is it: our asset or a stranger? Then the part that hurts: an answer like that is bait, and the bait is authentication. Whose did it collect?\"",
  objective: "Identify the device from DHCP and the switch, then list every account whose NTLM authentication it received.",
  steps: [
    {
      kind: "fields", id: "device", xp: 30,
      prompt: "What did the device call itself in **DHCP**, what does its DHCP **vendor class** say it runs, and which **switch port** is it on?",
      fields: [
        {
          id: "host", label: "DHCP host name", format: "text", accept: ["SCN-LT-0412"],
          coach: "dhcp.log has a host_name column (DHCP option 12), and the capture has the same value in dhcp.option.hostname.",
          traps: [{ value: "WIN-Q7LM3PZK2RD", say: "WIN-Q7LM3PZK2RD is the server name the device put in its NTLM challenge (ntlm.log, server_nb_computer_name). A made-up name, and a different one from what it told DHCP." }],
        },
        {
          id: "os", label: "What the DHCP vendor class says", format: "choice",
          options: ["Linux, with the dhcpcd client", "Windows (MSFT 5.0)", "An embedded appliance (udhcp)", "Nothing: it sent no vendor class"],
          accept: ["Linux, with the dhcpcd client"],
          coach: "client_software in dhcp.log is option 60, the vendor class identifier, as the client sent it.",
          traps: [
            { value: "Windows (MSFT 5.0)", say: "MSFT 5.0 is what every GlobalLogis Windows PC sends. This client sent a dhcpcd version string with a Linux kernel release." },
            { value: "An embedded appliance (udhcp)", say: "udhcp 1.30.1 is the RF gateway (WH-RFGW-01), an asset in the inventory." },
          ],
        },
        {
          id: "port", label: "Switch port (FRA-WH-ACC02)", format: "text", placeholder: "Gi1/0/N",
          accept: ["Gi1/0/23", "re:^(gi|gigabitethernet) ?1/0/23$"],
          coach: "The switch's MAC table maps a hardware address to a port. It prints MACs in dotted form (xxxx.xxxx.xxxx).",
          traps: [
            { value: "Gi1/0/48", say: "Gi1/0/48 is the uplink where the gateway's MAC is learned. Find the device's own MAC in the table." },
            { value: "Gi1/0/24", say: "Gi1/0/24 is the other spare port in the same floor box, and it is not connected." },
            { value: "Gi1/0/44", say: "Gi1/0/44 is the RF gateway." },
          ],
        },
      ],
      hint: "zeek-cut reads dhcp.log's columns by name. For the port, change the MAC's notation to the switch's and search the MAC table for it.",
      where: "`zeek-cut -u ts mac host_name assigned_addr msg_types client_software < zeek/dhcp.log`. Then `grep 3a8c netops/FRA-WH-ACC02_mac-address-table.txt`, and compare with `inventory/wh-office-assets.csv`.",
      try: ["zeek-cut -u ts mac host_name assigned_addr client_software < zeek/dhcp.log", "cat netops/FRA-WH-ACC02_mac-address-table.txt", "cat inventory/wh-office-assets.csv"],
      worked: "```\n$ zeek-cut -u ts mac host_name assigned_addr msg_types client_software < zeek/dhcp.log | grep 10.50.20.77\n2026-11-19T07:02:41+0000  3a:8c:51:2e:9d:04  SCN-LT-0412  10.50.20.77  DISCOVER,OFFER,REQUEST,ACK  dhcpcd-9.4.1:Linux-6.6.9-amd64:x86_64:GenuineIntel\n$ grep 3a8c netops/FRA-WH-ACC02_mac-address-table.txt\n 220    3a8c.512e.9d04    DYNAMIC     Gi1/0/23\n```\n**SCN-LT-0412**, a **Linux** machine (dhcpcd), on **Gi1/0/23**: the spare floor port \"WH-OFF-2B spare\", which came up at 07:02:29 in the switch log. It is in no inventory row, and its MAC has the locally administered bit set (0x3a: second-lowest bit of the first byte), the mark of a randomized address with no vendor behind it.",
      debrief: "Three independent sources (Zeek's DHCP log, the switch's MAC table and link log, the asset list) agree on a device nobody owns, on a port nobody uses. That is ATT&CK's Hardware Additions, and it tells the network team exactly which port to shut.",
    },
    {
      kind: "fields", id: "victims", xp: 40,
      prompt: "Whose credentials did it receive? List every **account** that sent it NTLM authentication, and count the **NTLM AUTHENTICATE messages** sent to it.",
      fields: [
        {
          id: "users", label: "Accounts exposed", format: "set", item: "account", placeholder: "one per line",
          accept: ["m.kaiser", "t.vogel", "j.nowak"],
          coach: "ntlm.log only shows NTLM that Zeek saw inside SMB. After the WPAD fetch, the PC sent its next web request through the device as its proxy, and the proxy authentication (HTTP 407) is NTLM over HTTP: that is only in the packets. Filter the capture for NTLMSSP AUTHENTICATE messages (type 3) sent TO the device.",
          traps: [
            { value: "svc-rf-scan", say: "svc-rf-scan authenticates from the RF gateway to the real WMS server (10.50.5.10) every 15 minutes, all day. Its NTLM never went to the device.", item: true },
            { value: "svc-mfp-scan", say: "svc-mfp-scan is the multifunction printer saving scans to SRV-GL-FS01, the real file server.", item: true },
            { value: "r.hartmann", say: "r.hartmann typed the bad name at 06:41, before the device arrived. Nobody answered, so his PC never authenticated to anything.", item: true },
            { value: "a.schulz", say: "a.schulz's PC asked for wpad at 06:21 and got no answer: the device was not there yet.", item: true },
          ],
        },
        {
          id: "count", label: "NTLM AUTHENTICATE messages sent to the device", format: "int", accept: ["4"], tolerance: 0,
          coach: "Count type-3 messages with the device as the destination. One account can send more than one.",
          traps: [
            { value: "2", say: "2 is what ntlm.log shows. Zeek logs NTLM in SMB; the two proxy authentications over HTTP (the 407 after each WPAD fetch) carry NTLM too, and only the capture shows them." },
            { value: "3", say: "3 is the number of accounts. m.kaiser sent two: one when the device, now his proxy, asked for proxy authentication (407), one when he opened the mistyped share." },
            { value: "5", say: "5 includes the AUTHENTICATE the device itself sent to 10.50.5.10. That one came FROM it." },
            { value: "10", say: "10 is every NTLM AUTHENTICATE in the capture, including the RF gateway and the printer talking to real servers. Keep only those sent to the device." },
          ],
        },
      ],
      hint: "Wireshark calls the NTLM message type `ntlmssp.messagetype`; AUTHENTICATE is 0x00000003, and the user is `ntlmssp.auth.username`.",
      where: `\`tshark -r ${CAP} -Y 'ntlmssp.messagetype == 0x00000003 && ip.dst == 10.50.20.77' -T fields -e frame.time -e ip.src -e ntlmssp.auth.domain -e ntlmssp.auth.username -e ntlmssp.auth.hostname\`. Compare with \`zeek-cut username hostname id.resp_h success < zeek/ntlm.log\`.`,
      try: ["zeek-cut -u ts id.orig_h id.resp_h username hostname success < zeek/ntlm.log | grep -v svc-rf", `tshark -r ${CAP} -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ip.src -e ip.dst -e ntlmssp.auth.username`],
      worked: `\`\`\`\n$ tshark -r ${CAP} -Y 'ntlmssp.messagetype == 0x00000003 && ip.dst == 10.50.20.77' -T fields -e frame.time -e ip.src -e ntlmssp.auth.username -e _ws.col.Protocol\nNov 19, 2026 07:06:30.500477000 UTC  10.50.20.34  m.kaiser  HTTP\nNov 19, 2026 07:18:40.833831000 UTC  10.50.20.34  m.kaiser  SMB2\nNov 19, 2026 07:29:06.105713000 UTC  10.50.20.29  t.vogel   SMB2\nNov 19, 2026 07:41:25.818930000 UTC  10.50.20.42  j.nowak   HTTP\n\`\`\`\n**m.kaiser, t.vogel, j.nowak**; **4** AUTHENTICATE messages. The two over HTTP went to the device on port 3128 in a Proxy-Authorization header, after its PAC file had named it as the proxy. ntlm.log holds only the two SMB ones, and their \`success\` is \`-\`: the device answered each AUTHENTICATE with STATUS_ACCESS_DENIED and no security token, so Zeek never saw a verdict (it had already taken the response).`,
      debrief: "Each of those messages carries a NetNTLMv2 response: proof the user knows the password, computed over the device's challenge. It can be cracked offline, so a weak password falls in minutes. Or, if the device passes it on at once, it can be relayed. Treat every one of the three passwords as exposed.",
    },
  ],
};

// ─── M3. The credential that travelled ────────────────────────────────────────

export const LOUD_NEIGHBOUR_M3: MissionTask = {
  type: "mission",
  id: "loud-neighbour-m3",
  heading: "Where the Credential Went",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"A captured hash is a risk. A used one is an incident,\" Katarzyna says. \"That box did not only listen: it made connections of its own. Find out whether it logged on anywhere as one of those people, and prove it from both ends, the wire and the server's own Security log.\"",
  objective: "Find the logon the device made with a relayed credential, where, when and into which share, and prove the relay from the Windows logon event.",
  steps: [
    {
      kind: "fields", id: "relay", xp: 40,
      prompt: "Which account's authentication did the device **relay**, to which **server**, at what time (UTC), and which **share** did it then open?",
      fields: [
        {
          id: "account", label: "Account used", format: "account", accept: ["j.nowak"],
          coach: "Look at the NTLM the device SENT (it is the originator), and whether the server accepted it.",
          traps: [
            { value: "m.kaiser", say: "m.kaiser's two authentications were captured but never used: the device answered both with an error and made no connection on his behalf." },
            { value: "t.vogel", say: "t.vogel's authentication was captured, refused and not used anywhere." },
          ],
        },
        {
          id: "server", label: "Server it logged on to (name or IP)", format: "text",
          accept: ["SRV-GL-WMS01", "10.50.5.10", "re:^srv-gl-wms01(\\.ad\\.globallogis\\.local)?$"],
          coach: "ntlm.log rows where the device is id.orig_h, with success T.",
          traps: [
            { value: "10.50.1.5", say: "At 07:03 the device only negotiated SMB with the DC and hung up: the DC requires signing, which defeats a relay. It never authenticated there." },
            { value: "DC-GL-FRA01", say: "At 07:03 the device only negotiated SMB with the DC and hung up: the DC requires signing, which defeats a relay. It never authenticated there." },
            { value: "10.50.1.30", say: "SRV-GL-FS01 also requires signing; the device checked at 07:03 and did not come back." },
            { value: "SRV-GL-FS01", say: "SRV-GL-FS01 also requires signing; the device checked at 07:03 and did not come back." },
          ],
        },
        {
          id: "time", label: "Logon time (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-19 07:41:25", "07:41"], tolerance: 0,
          coach: "The ntlm.log row's ts (Zeek stamps it at the NTLM NEGOTIATE), the Session Setup in the capture, or the 4624 on the server: all three agree to the second.",
          traps: [
            { value: "07:03:52", say: "07:03:52 is the signing check: SMB negotiation only, no authentication." },
          ],
        },
        {
          id: "share", label: "Share it opened (besides IPC$)", format: "text",
          accept: ["WMS-EXPORT", "re:^\\\\\\\\srv-gl-wms01\\\\wms-export$"],
          coach: "smb_mapping.log has one row per tree connect.",
          traps: [{ value: "IPC$", say: "IPC$ is the inter-process share every SMB client connects to first (here for the srvsvc pipe, to list shares). The data share came next." }],
        },
      ],
      hint: "Reverse the usual question: rows in ntlm.log and smb_mapping.log where the device is the ORIGINATOR.",
      where: "`zeek-cut -u ts id.orig_h id.resp_h username hostname server_nb_computer_name success < zeek/ntlm.log | grep 10.50.20.77` (the row where the device is the second column is the one it originated), then `zeek-cut -u ts id.orig_h id.resp_h path < zeek/smb_mapping.log | grep 10.50.20.77`.",
      try: ["zeek-cut -u ts id.orig_h id.resp_h username hostname success < zeek/ntlm.log | grep 10.50.20.77", "zeek-cut -u ts id.orig_h id.resp_h id.resp_p service history < zeek/conn.log | grep 10.50.20.77"],
      worked: "```\n$ zeek-cut -u ts id.orig_h id.resp_h username hostname server_nb_computer_name success < zeek/ntlm.log | grep 10.50.20.77\n2026-11-19T07:18:40+0000  10.50.20.34  10.50.20.77  m.kaiser  WS-GL-WH-014  WIN-Q7LM3PZK2RD  -\n2026-11-19T07:29:06+0000  10.50.20.29  10.50.20.77  t.vogel   WS-GL-WH-009  WIN-Q7LM3PZK2RD  -\n2026-11-19T07:41:25+0000  10.50.20.77  10.50.5.10   j.nowak   WS-GL-WH-022  SRV-GL-WMS01     T\n$ zeek-cut -u ts id.orig_h path < zeek/smb_mapping.log | grep 10.50.20.77\n2026-11-19T07:41:25+0000  10.50.20.77  \\\\SRV-GL-WMS01\\IPC$\n2026-11-19T07:41:27+0000  10.50.20.77  \\\\SRV-GL-WMS01\\WMS-EXPORT\n```\n**j.nowak**, on **SRV-GL-WMS01** (10.50.5.10), at **07:41:25 UTC**, into **WMS-EXPORT**. The capture shows the relay inside one second: the WMS server's CHALLENGE (d4191694f5361c96, domain GLOBALLOGIS) reaches the device at 07:41:25.817131 and leaves for j.nowak's PC, unchanged, in the device's second 407 299 microseconds later; his PC's NTLMSSP_AUTH in Proxy-Authorization arrives at 07:41:25.818930, and 363 microseconds after that the device sends the same AUTHENTICATE over SMB to the WMS server.",
      debrief: "This is a relay, not a cracked password: the device never knew j.nowak's password. It sat in the middle of a live challenge and response, forwarding the server's challenge to his PC and his PC's answer to the server. It worked because SRV-GL-WMS01 does not require SMB signing (the device checked that at 07:03) while the DC and the file server do.",
    },
    {
      kind: "fields", id: "proof", xp: 35,
      prompt: "Prove it from **SRV-GL-WMS01's Security log**: the 4624's **Workstation Name** and **Source Network Address**, the address where that workstation **really** is, and how many **files** the session opened on the data share.",
      fields: [
        {
          id: "ws", label: "Workstation Name in the 4624", format: "text", accept: ["WS-GL-WH-022"],
          coach: "In an NTLM logon the workstation name is whatever the client wrote into its AUTHENTICATE message; the address is where the connection really came from.",
        },
        {
          id: "src", label: "Source Network Address in the 4624", format: "ip", accept: ["10.50.20.77"],
          traps: [{ value: "10.50.20.42", say: "10.50.20.42 is where WS-GL-WH-022 really is, but the 4624 records the address of the connection, and that came from the device." }],
        },
        {
          id: "real", label: "WS-GL-WH-022's real address", format: "ip", accept: ["10.50.20.42"],
          coach: "dhcp.log, the asset list, or the DC's 4768 for j.nowak's own logon all place that PC.",
          traps: [{ value: "10.50.20.77", say: "10.50.20.77 is the device. Find the address the PC itself got from DHCP." }],
        },
        {
          id: "files", label: "Files opened on WMS-EXPORT", format: "int", accept: ["3"], tolerance: 0,
          coach: "smb_files.log, the device's rows on the WMS-EXPORT path. A <share_root> row is the folder listing, not a file.",
          traps: [
            { value: "4", say: "4 counts <share_root>, the open of the share's top folder to list it. Count the files." },
            { value: "5", say: "5 counts the srvsvc pipe on IPC$ and the <share_root> listing. Count the files on WMS-EXPORT." },
          ],
        },
      ],
      hint: "The exported Security log is text: grep for the device's address and read the lines before it with `-B`. smb_files.log has a path and a name per open.",
      where: "`grep -B 42 'Source Network Address:.10.50.20.77' winevt/SRV-GL-WMS01_Security_0700-0800.txt` (the event's Date is 42 lines above the address), then `zeek-cut -u ts id.orig_h path name size < zeek/smb_files.log | grep 10.50.20.77`. For the PC's real address: `grep WS-GL-WH-022 zeek/dhcp.log inventory/wh-office-assets.csv`.",
      try: ["grep -c 'Event ID: 4624' winevt/SRV-GL-WMS01_Security_0700-0800.txt", "grep -E 'Workstation Name|Source Network Address' winevt/SRV-GL-WMS01_Security_0700-0800.txt | sort | uniq -c", "zeek-cut -u ts id.orig_h path name size < zeek/smb_files.log | grep 10.50.20.77"],
      worked: "```\n$ grep -E 'Workstation Name|Source Network Address' winevt/SRV-GL-WMS01_Security_0700-0800.txt | sort | uniq -c\n      2 \tSource Network Address:\t-\n      4 \tSource Network Address:\t10.50.20.70\n      1 \tSource Network Address:\t10.50.20.77\n      2 \tWorkstation Name:\t-\n      4 \tWorkstation Name:\tWH-RFGW-01\n      1 \tWorkstation Name:\tWS-GL-WH-022\n```\nThe 4624 (Logon Type 3, NTLM V2) says **WS-GL-WH-022** came from **10.50.20.77**, but WS-GL-WH-022 is **10.50.20.42** (DHCP at 07:40:22, and j.nowak's own TGT from that address at 07:41:02). The RF gateway's logons, by contrast, name WH-RFGW-01 from 10.50.20.70, which is where it is. smb_files shows **3** files opened: stock\\stock-export-2026-11-18.csv, carrier-rates-2026.xlsx and customers\\b2b-accounts.csv.",
      debrief: "Name and address that disagree in an NTLM 4624 are the classic server-side trace of a relay. The DC only sees a 4776 for j.nowak from WS-GL-WH-022, which looks normal: NTLM validation does not carry the connecting address. The member server's own 4624 is where the mismatch shows.",
    },
  ],
};

// ─── M4. The hardening change and the finding ───────────────────────────────────────────────

export const LOUD_NEIGHBOUR_M4: MissionTask = {
  type: "mission",
  id: "loud-neighbour-m4",
  heading: "Close the Port, Close the Gap: The Hardening Change and the Finding",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The network team is standing by at the switch,\" Katarzyna says. \"Write the change that closes the gap, then give me the finding: what happened, who is exposed, what you saw it read, the evidence, and exactly what we do in the next hour and the next week.\"",
  objective: "Specify the hardening change and its proof, then write the finding with containment.",
  steps: [
    {
      kind: "fields", id: "harden", xp: 25,
      prompt: "The change board meets tomorrow. Fill in the hardening change that stops this class of attack, not only this laptop.\n1. Pick the **Group Policy setting** that stops PCs from asking LLMNR.\n2. Pick the setting on **SRV-GL-WMS01** that makes a relayed logon fail.\n3. Pick the check that proves the change worked.",
      fields: [
        {
          id: "llmnr", label: "Group Policy setting for LLMNR", format: "choice",
          options: [
            "DNS Client > Turn off multicast name resolution: Enabled",
            "DNS Client > Turn off smart multi-homed name resolution: Enabled",
            "Windows Defender Firewall: block outbound UDP 53",
            "Network Connections > Prohibit use of Internet Connection Sharing: Enabled",
          ],
          accept: ["DNS Client > Turn off multicast name resolution: Enabled"],
          coach: "LLMNR is multicast name resolution. Blocking DNS itself would break every name lookup in the building.",
          traps: [
            { value: "Windows Defender Firewall: block outbound UDP 53", say: "UDP 53 is ordinary DNS. LLMNR uses UDP 5355; blocking 53 breaks name resolution for every PC and leaves LLMNR on." },
            { value: "DNS Client > Turn off smart multi-homed name resolution: Enabled", say: "That setting stops a PC from sending DNS out of every adapter at once. Useful, but LLMNR keeps answering." },
          ],
        },
        {
          id: "signing", label: "Setting on SRV-GL-WMS01 that breaks the relay", format: "choice",
          options: [
            "Microsoft network server: Digitally sign communications (always): Enabled",
            "Microsoft network server: Digitally sign communications (if client agrees): Enabled",
            "Network security: LAN Manager authentication level: Send NTLMv2 response only",
            "Microsoft network server: Amount of idle time required before suspending session: 5 minutes",
          ],
          accept: ["Microsoft network server: Digitally sign communications (always): Enabled"],
          coach: "A relay forwards a logon it cannot finish signing, because the session key never reaches the relay. The server has to demand signing.",
          traps: [
            { value: "Microsoft network server: Digitally sign communications (if client agrees): Enabled", say: "\"If client agrees\" lets the relay simply not agree. The capture already showed WMS01 offering signing without requiring it." },
            { value: "Network security: LAN Manager authentication level: Send NTLMv2 response only", say: "j.nowak's relayed logon was already NTLMv2. A relay forwards NTLMv2 just as well; only signing (or Kerberos only) stops it." },
          ],
        },
        {
          id: "verify", label: "Check that proves the change worked", format: "choice",
          options: [
            "No LLMNR (UDP 5355) or NBT-NS (UDP 137) queries from managed PCs in the next day's capture, and WMS01 negotiates with signing required",
            "No alert from the poisoning rule for a week",
            "The laptop is no longer on Gi1/0/23",
            "j.nowak can log on with the new password",
          ],
          accept: ["No LLMNR (UDP 5355) or NBT-NS (UDP 137) queries from managed PCs in the next day's capture, and WMS01 negotiates with signing required"],
          coach: "Prove the control, not the absence of the attacker.",
          traps: [
            { value: "No alert from the poisoning rule for a week", say: "Quiet only means no attacker came back. A PC still asking LLMNR is still exposed; look for the queries themselves." },
            { value: "The laptop is no longer on Gi1/0/23", say: "That is containment of this device. The change is about every PC that still asks LLMNR and every server that does not require signing." },
          ],
        },
      ],
      hint: "Each control answers one link: the question PCs should not ask, the server that should not accept an unsigned session, and a check that looks at the control itself.",
      where: "The capture showed which protocols the PCs used to ask and what WMS01 offered in its negotiate response.",
      worked: "LLMNR: **Turn off multicast name resolution: Enabled** (with NetBIOS over TCP/IP disabled through DHCP or the adapter, and mDNS off). WMS01: **Digitally sign communications (always)**. Proof: no UDP 5355 or 137 queries from managed PCs and WMS01 requiring signing.",
      debrief: "Each control removes one link of the chain: PCs that stop asking cannot be answered, and a server that requires signing turns any relayed logon into a failed session. The proof looks at the control, because a quiet week only says no attacker came back.",
    },
    {
      kind: "fields", id: "attack", xp: 10,
      prompt: "Add the **ATT&CK** line of the finding: one ID per behavior (poisoning, the device, the SMB access, reading the files).",
      fields: [
        {
          id: "mapping", label: "ATT&CK line of the finding (poisoning, device, SMB access, files read)", format: "set", item: "text",
          accept: ["T1557.001", "T1200", "T1021.002", "T1039"],
          coach: "Four behaviors, four IDs, the most specific one each time.",
          traps: [
            { value: "T1557", item: true, say: "T1557 is the parent (Adversary-in-the-Middle). Use the sub-technique for name-resolution poisoning and SMB relay." },
            { value: "T1040", item: true, say: "T1040 (Network Sniffing) is passive capture. This device answered, and the PCs came to it." },
            { value: "T1550.002", item: true, say: "Pass the Hash needs the hash itself. A relay forwards one live challenge and response, so the access is plain SMB remote services." },
            { value: "T1005", item: true, say: "T1005 is data from the local system. These files were read from a network share." },
          ],
        },
      ],
      hint: "The most specific ID for each of the four behaviors.",
      where: "The ATT&CK library: Adversary-in-the-Middle, Hardware Additions, Remote Services, and Collection.",
      worked: "**T1557.001**, **T1200**, **T1021.002**, **T1039**.",
      debrief: "One line in the finding, so the next analyst and the coverage review can find each behavior and its control: 802.1X for the device, the policy for the poisoning, signing for the relay, share auditing for the files.",
    },
    {
      kind: "report", id: "finding", xp: 40,
      prompt: "The finding, one slot at a time. Short sentences; every claim from the evidence you read.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 60, placeholder: "Verdict, the device, and what it did",
          checks: [
            { label: "States the verdict (true positive)", anyOf: ["true positive"] },
            { label: "Names the device (address or name)", anyOf: ["10.50.20.77", "SCN-LT-0412", "3a:8c:51:2e:9d:04"] },
            { label: "Says it poisoned name resolution", anyOf: ["poison", "llmnr", "nbt-ns", "nbns", "name resolution"] },
          ],
          forbidden: [
            { pattern: "re:(?<!not a )\\bfalse positive\\b", say: "A device nobody owns, answering for names it does not own, and a relayed logon into the WMS server: nothing supports a false positive." },
            { pattern: "re:\\b(rf gateway|wh-rfgw-01|10\\.50\\.20\\.70)\\b[^.]{0,40}\\b(compromised|attacker|malicious|rogue)\\b", say: "The RF gateway's NTLM logons to the WMS server are its normal 15-minute batches, and its name and address match. Do not put it in the finding as a suspect." },
          ],
        },
        {
          id: "how", label: "How it worked", maxWords: 60, placeholder: "The names, the bait, the relay",
          checks: [
            { label: "Names the poisoned names (wpad and the typo share)", anyOf: ["wpad"] },
            { label: "Names the typo name", anyOf: ["srv-gl-sf01"] },
            { label: "Says a credential was relayed", anyOf: ["relay"] },
          ],
        },
        {
          id: "who", label: "Who is exposed, and what was read", maxWords: 60, placeholder: "Accounts, server, share, files",
          checks: [
            { label: "Names m.kaiser", anyOf: ["m.kaiser"] },
            { label: "Names t.vogel", anyOf: ["t.vogel"] },
            { label: "Names j.nowak", anyOf: ["j.nowak"] },
            { label: "Names the server or share that was accessed", anyOf: ["SRV-GL-WMS01", "10.50.5.10", "WMS-EXPORT"] },
          ],
          forbidden: [
            { pattern: "re:\\bsvc-(rf|mfp)-scan\\b", say: "The service accounts' NTLM went to the real servers, never to the device: they are not exposed by this incident." },
          ],
        },
        {
          id: "evidence", label: "Evidence (cite the sources)", maxWords: 60, placeholder: "Which source proves which part",
          checks: [
            { label: "Cites the Zeek logs", anyOf: ["dns.log", "ntlm.log", "dhcp.log", "smb_files", "smb_mapping", "conn.log", "zeek"] },
            { label: "Cites the capture", anyOf: ["pcap", "capture", "tshark", "packet"] },
            { label: "Cites the Windows logon event", anyOf: ["4624", "security log"] },
          ],
        },
        {
          id: "actions", label: "Containment and fixes", maxWords: 70, placeholder: "The next hour, then the next week",
          checks: [
            { label: "Shuts the switch port", anyOf: ["re:\\b(shut|disable|down)\\b[^.]{0,40}\\bport\\b", "re:\\bport\\b[^.]{0,40}\\b(shut|disable|down)", "Gi1/0/23"] },
            { label: "Resets the exposed passwords", anyOf: ["reset", "change the password", "password change", "rotate"] },
            { label: "Turns off LLMNR and NBT-NS", anyOf: ["llmnr"] },
            { label: "Requires SMB signing", anyOf: ["signing"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "True positive: an unregistered Linux laptop, SCN-LT-0412 (10.50.20.77) on switch port Gi1/0/23, poisoned LLMNR, NBT-NS and mDNS on the warehouse office subnet.",
          how: "It answered wpad and the shift-sheet typo srv-gl-sf01 with its own address, collected NTLM from the PCs that came to it, and relayed one live authentication to an SMB server without signing.",
          who: "m.kaiser, t.vogel and j.nowak sent it NTLM responses. j.nowak's was relayed into SRV-GL-WMS01 at 07:41:25 UTC; it opened WMS-EXPORT and read three export files.",
          evidence: "Zeek dns.log, dhcp.log, ntlm.log, smb_mapping and smb_files; the capture read with tshark; the WMS01 4624 naming WS-GL-WH-022 from 10.50.20.77; the switch MAC table.",
          actions: "Shut port Gi1/0/23 and take the laptop; reset the three passwords and end j.nowak's sessions; disable LLMNR, NBT-NS and mDNS by GPO; require SMB signing on SRV-GL-WMS01; block wpad; add 802.1X.",
        },
      },
      hint: "One slot, one job. The checklist looks for the facts, not for length.",
      where: "Everything is already in your earlier answers: the device and its port, the two names, the three accounts, the relayed logon and the share, and the source that proves each one.",
      worked: "What: True positive: unregistered Linux laptop SCN-LT-0412 (10.50.20.77, Gi1/0/23) poisoned LLMNR, NBT-NS and mDNS.\nHow: It answered wpad and the typo srv-gl-sf01, collected NTLM, relayed j.nowak's to SMB without signing.\nWho: m.kaiser, t.vogel, j.nowak exposed; j.nowak relayed into SRV-GL-WMS01, WMS-EXPORT, three files read.\nEvidence: Zeek dns/dhcp/ntlm/smb logs, the pcap via tshark, the 4624 on WMS01, the switch MAC table.\nActions: Shut Gi1/0/23, reset three passwords, disable LLMNR/NBT-NS/mDNS by GPO, require SMB signing, block wpad, 802.1X.",
      debrief: "The root cause is two defaults nobody turned off: multicast name resolution on every PC, and SMB signing not required on one legacy server. A finding that names both, plus the open floor port, gives the change board three fixes that stop this class of attack, not just this laptop.",
    },
  ],
};

export const LOUD_NEIGHBOUR_MISSIONS = { m1: LOUD_NEIGHBOUR_M1, m2: LOUD_NEIGHBOUR_M2, m3: LOUD_NEIGHBOUR_M3, m4: LOUD_NEIGHBOUR_M4 };
