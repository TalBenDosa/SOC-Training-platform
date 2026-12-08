/**
 * Learning Rooms -- Batch 79
 *
 * Rooms in this batch:
 *  1. loud-neighbour -- Loud Neighbour: Name-Resolution Poisoning on a Warehouse Subnet
 *
 * A network case on the analysis workstation (src/lib/machine): Zeek logs in their
 * native TSV format, a one-hour packet capture, switch output and Windows Security
 * excerpts from GlobalLogis Distribution's Frankfurt warehouse office subnet (image
 * "loud-neighbour", src/lib/missions/machines/loudNeighbour.ts). The learner works it
 * with zeek-cut, tshark and capinfos and types what the evidence shows; the server
 * grades it (missions in src/lib/missions/rooms/loudNeighbour.ts).
 *
 * LOG RULES: every artefact in the image is in its source's native format; the readings
 * use another network (the lab subnet 192.168.88.0/24) for their examples, never the case's.
 */
import { LOUD_NEIGHBOUR_M1, LOUD_NEIGHBOUR_M2, LOUD_NEIGHBOUR_M3, LOUD_NEIGHBOUR_M4 } from "@/lib/missions/rooms/loudNeighbour";

export const roomsBatch79 = [
  {
    id: "loud-neighbour",
    title: "Loud Neighbor: Name-Resolution Poisoning on a Warehouse Subnet",
    description: "Work a real network case on your own analysis workstation: Zeek logs, a packet capture, switch output and Windows logon events from a warehouse office where someone plugged in a laptop that answers every name lookup it hears. Find it with tshark display filters and zeek-cut, name what it answered for, list whose NTLM authentication it collected, prove the one it relayed into a server, specify the hardening change and write the containment.",
    difficulty: "advanced" as const,
    category: "Network Security",
    estimatedMinutes: 90,
    xp: 345,
    icon: "📢",
    prerequisites: ["dns-investigation", "windows-event-logs"],
    tasks: [
      {
        type: "reading" as const,
        id: "loud-neighbour-r1",
        heading: "The Case Letter",
        content: `**What this room is.** A network investigation worked from the evidence a SOC really gets: Zeek logs, a packet capture, switch output and Windows logon events, read on an analysis workstation with zeek-cut and tshark. The goal is to come out able to find a device that poisons name resolution on a subnet, prove whose credentials it collected and where it used one, and hand the network team exact containment steps.

**From:** Katarzyna Wojcik, SOC Lead, GlobalLogis Distribution
**To:** you
**Case:** GL-IR-2026-0419, warehouse office subnet, Frankfurt (FRA-WH)

Good morning. This one came in through the helpdesk, which is never a good sign.

**The place.** The Frankfurt warehouse office: about a dozen desks for shift supervisors, dispatch and stock control, on VLAN 220 (10.50.20.0/24). It sits behind one access switch, FRA-WH-ACC02, with floor boxes on every pillar, and our Zeek sensor listens on a SPAN port of that switch. The office uses the file server SRV-GL-FS01 and the warehouse management system (WMS) server SRV-GL-WMS01. The WMS server holds the stock, carrier and customer exports.

**What we know (Thursday 19 November, all UTC).**
- 07:35: t.vogel (shift supervisor) opened a ticket: the shift-plan share "asks for my password and then says access denied". The share path is printed on the new laminated shift sheet that went up on Monday.
- 07:52: m.kaiser (stock control) rang the helpdesk about the same share.
- 08:05: a SIEM correlation rule raised a low-severity alert: an NTLM network logon on the WMS server from the warehouse office VLAN that it could not tie to a known workstation. It is still unassigned.
- 08:40: I asked the network team to collect. Lukas Brenner pulled the evidence at 09:14 and copied it to your workstation. Nothing on the subnet has been changed yet.

**What I need from you, in this order.**
1. Whether something on that VLAN answers name lookups it has no business answering: its IP and MAC address, and how you know.
2. Which names it answered for, and when it started.
3. What it is and exactly where it is plugged in, so the network team can pull it.
4. Whose credentials reached it.
5. Whether it used any of them, where, and what it touched.
6. The hardening change (Group Policy, SMB signing, and how to prove it worked) and a finding with containment the change board can approve at eleven.

**The evidence** is mounted read-only at /cases/loud-neighbour. Start with README.txt. In short:
- zeek/: conn, dns, dhcp, http, ntlm, smb_mapping, smb_files and known_hosts logs since midnight.
- pcap/: the sensor's full-packet ring buffer, 07:00 to 08:00.
- winevt/: Security log excerpts, 07:00 to 08:00, from the domain controller DC-GL-FRA01 and from SRV-GL-WMS01.
- netops/: the access switch's log and MAC address table.
- inventory/: the warehouse office asset list.

**Rules of the house.** Work on the copies. Write scratch files to /tmp. Do not touch the live network: whatever is answering on that VLAN is still there, and the network team will act on your word, not before it.

Thank you. Shout when you have the address.`,
      },
      {
        type: "reading" as const,
        id: "loud-neighbour-r2",
        heading: "Name-Resolution Poisoning: The Mechanics and the Traces",
        content: `**What this reading covers.** How Windows falls back from DNS to LLMNR, NBT-NS and mDNS, why a host on the same subnet can answer for any name, what happens to the NTLM authentication that follows, and the exact trace every step leaves on the wire, in Zeek and in the Windows Security log. You will be able to read a poisoned lookup in a capture and in dns.log, tell a capture from a relay, and say why SMB signing stops the relay. The examples use a lab subnet (192.168.88.0/24) and a mistyped name, fileshare-old.

### When DNS says no: the fallback chain

A Windows PC resolves a short name such as \`fileshare-old\` in this order:

1. its hosts file and its DNS client cache;
2. **DNS**, with each suffix in its search list (\`fileshare-old.lab.local\`), over UDP 53 to its configured server;
3. if DNS answers NXDOMAIN (the name does not exist) or does not answer, the **multicast and broadcast** protocols, sent to the whole subnet at once.

| Protocol | Transport and address | Name form | Defined in |
|---|---|---|---|
| **LLMNR** (Link-Local Multicast Name Resolution) | UDP 5355, multicast 224.0.0.252 (IPv6 FF02::1:3) | the name as typed: \`fileshare-old\` | RFC 4795 |
| **NBT-NS** (NetBIOS Name Service) | UDP 137, broadcast to the subnet (192.168.88.255) | 15 characters, upper case, plus a type byte: \`FILESHARE-OLD<00>\` | RFC 1001 and 1002 |
| **mDNS** (multicast DNS) | UDP 5353, multicast 224.0.0.251 (IPv6 FF02::FB) | the name with \`.local\`: \`fileshare-old.local\` | RFC 6762 |

The NetBIOS type byte says what is wanted: \`<00>\` a workstation or a plain name, \`<20>\` a file server service, \`<1C>\` the domain controllers of a domain. Windows 10 and 11 send LLMNR and NBT-NS for a failed short name and also an mDNS query for the name with \`.local\` added.

**The weakness in one sentence:** DNS has an owner for every answer (the zone on the server), but these three protocols have none. Anyone on the subnet may answer, and the first answer wins. Think of an open-plan office where someone calls out "Which of you is the shift planner?": the planner is out, and the person who calls back "me" gets handed the folder.

### Why some names always fall through

Two kinds of lookup reach the subnet every day on a normal network:

- **Mistyped and stale names**: a typo on a printed sheet, a decommissioned server in an old shortcut. DNS says NXDOMAIN, the PC asks the room.
- **wpad**: WPAD (Web Proxy Auto-Discovery) is how a browser or the WinHTTP Auto-Proxy service finds a proxy configuration when "Automatically detect settings" is on. It tries DHCP option 252, then DNS for \`wpad.<domain>\`. Windows DNS servers block \`wpad\` and \`isatap\` on purpose (the Global Query Block List), so DNS returns NXDOMAIN and the PC asks for \`wpad\` over LLMNR and mDNS (since the MS16-077 update of 2016, WPAD no longer asks NBT-NS). Its HTTP requests carry the user agent \`WinHttp-Autoproxy-Service/5.1\` and fetch \`/wpad.dat\`, a PAC (proxy auto-config) file that tells the PC which proxy to use.

### What a poisoned answer looks like

A real answer comes from the host that owns the name. A poisoned one comes from an ordinary client, names **its own address**, and comes for names that DNS has just called non-existent. In a capture:

\`\`\`
$ tshark -r lab.pcap -Y 'llmnr || nbns'
    1   0.000000   192.168.88.10 → 224.0.0.252     LLMNR 74 Standard query 0x1a2b A fileshare-old
    2   0.001010   192.168.88.10 → 192.168.88.255  NBNS 92 Name query NB FILESHARE-OLD<00>
    3   0.850124   192.168.88.99 → 192.168.88.10   LLMNR 90 Standard query response 0x1a2b A fileshare-old A 192.168.88.99
    4   0.851337   192.168.88.99 → 192.168.88.10   NBNS 104 Name query response NB 192.168.88.99
\`\`\`

Other tells: the answer arrives within a few milliseconds, every time, for every name; the responder's IP TTL is often 64 (a Linux stack) where the Windows PCs use 128; and the same MAC address appears behind all the answers.

**Not every multicast answer is bad.** A printer that answers mDNS service browsing for its own service (\`_ipp._tcp.local\`, answered with \`PRN-01._ipp._tcp.local\`) is doing what mDNS is for. The question is always: does the answer name the responder for a name it owns?

### The bait: NTLM authentication

The answer is only the lure. The PC now connects to the impostor for the thing it wanted: SMB on TCP 445 for a share, HTTP on TCP 80 for \`wpad.dat\`. Since 2016 Windows no longer sends credentials for the PAC file itself, so the impostor serves a PAC that names itself as the proxy (\`PROXY 192.168.88.99:3128\`). The PC's next web request goes to that "proxy", which answers \`407 Proxy Authentication Required\` with \`Proxy-Authenticate: NTLM\`, and Windows answers with NTLM in \`Proxy-Authorization\` on its own. For a name that is not in Active Directory, Kerberos cannot help (the DC has no service principal for it and returns \`KDC_ERR_S_PRINCIPAL_UNKNOWN\`, logged as event 4769 with failure code 0x7), so Windows falls back to **NTLM**, which has three messages:

| Message | Sent by | Carries |
|---|---|---|
| NEGOTIATE (type 1) | client | the options it supports |
| CHALLENGE (type 2) | server | 8 random bytes, the server's challenge |
| AUTHENTICATE (type 3) | client | user name, domain, **workstation name**, and the NTLMv2 response: a keyed hash over the challenge, computed from the user's password hash |

That NTLMv2 response (often written NetNTLMv2) is **not** the user's NT hash and cannot be passed as one. An attacker can do two things with it:

1. **Keep it and crack it offline**: guess passwords until one produces the same response for the same challenge. A weak password falls quickly; a long random one practically never.
2. **Relay it live**: while the victim is still waiting for the server's verdict, open a session to a real server, hand the server's challenge to the victim, and hand the victim's response back to the server. The server checks it with the DC and logs the attacker on as the victim. The attacker never learns the password.

### Why SMB signing stops a relay

With SMB signing, every message after logon is signed with a session key derived from the user's password hash. The relaying host never has that key, so a server that **requires** signing drops it right after logon. Domain controllers require SMB signing by default. Many member servers, above all older application servers, still only "enable" it (the client may sign, but does not have to), and those can be relayed into. A relay tool checks this first: it opens SMB to likely targets, reads the security mode in the Negotiate Protocol Response (\`smb2.sec_mode.sign_required\`) and hangs up. HTTP has no signing at all, which is why an NTLM exchange that starts over HTTP (the proxy authentication after a WPAD fetch) can be relayed into SMB on another server: a cross-protocol relay.

### The trace on the server: name and address disagree

The relayed logon arrives at the target server as a normal network logon. Its 4624 (logon type 3, authentication package NTLM, package name NTLM V2) records two things from different places:

- **Workstation Name**: copied from the AUTHENTICATE message, so it is the victim's PC (\`PC-10\`);
- **Source Network Address**: the TCP connection's real source, so it is the impostor (\`192.168.88.99\`).

When the name and the address disagree, look for a relay. The domain controller's view does not help: its event 4776 (credential validation) names the account and the source workstation, but it carries no address.

### Where each step shows up

| Step | Capture (tshark) | Zeek | Windows |
|---|---|---|---|
| DNS says no | \`dns.flags.rcode == 3\` | dns.log \`rcode_name\` NXDOMAIN | |
| The PC asks the room | \`llmnr\`, \`nbns\`, \`mdns\` queries | dns.log rows to 224.0.0.252:5355, the broadcast address:137, 224.0.0.251:5353 with \`answers\` "-" | |
| The false answer | responses from a client: \`dns.a\` or \`nbns.addr\` = the sender | dns.log rows whose \`answers\` is the responder's own address | |
| Kerberos fails | \`kerberos.msg_type == 30\` (KRB-ERROR) | conn.log to the DC on 88 | DC 4769, failure code 0x7 |
| The bait | \`ntlmssp.messagetype == 0x00000003\` | ntlm.log (SMB only), http.log \`407\` from the impostor | |
| A relay | the impostor sends an AUTHENTICATE of its own | ntlm.log with the impostor as \`id.orig_h\` and \`success\` T | target 4624 name and address disagree; DC 4776 |

Zeek parses LLMNR, mDNS and NBT-NS with its DNS analyzer (its DNS ports include 5355, 5353 and 137), so all three land in dns.log. An NBT-NS question is logged with its name decoded (\`FILESHARE-OLD\`) and \`qtype_name\` NIMLOC: NetBIOS reuses DNS type 32 for its NB records, and NIMLOC is the DNS name of type 32 in Zeek's table. Two direction quirks: an LLMNR answer comes back from a different address than the multicast query went to, so it is its own connection, and because 5355 is a known server port and the PC's port is not, Zeek turns it so the asking PC is \`id.orig_h\` and the responder is \`id.resp_h\` on port 5355 (\`history\` starts with \`^\`). An NBT-NS answer goes from port 137 to port 137, both server ports, so Zeek keeps the first packet's sender, the responder, as \`id.orig_h\`. Such an answer-only row has no question in its flow: \`qtype\` is \`-\`, and \`query\` is the name as the answer record spells it, lower case and, for NBT-NS, still NetBIOS-encoded (\`egejemef...caaa\` is FILESHARE-OLD). Read the \`answers\` column, not only the direction. Zeek's ntlm.log comes from NTLM inside SMB and DCE-RPC; NTLM in an HTTP Authorization or Proxy-Authorization header is in the capture and in http.log's 401 or 407 rows, but not in ntlm.log.`,
        image: {
          src: "/lesson-images/network/name-resolution-poisoning.svg",
          alt: "A sequence diagram on a lab subnet. PC-10 asks the DNS server for fileshare-old.lab.local and gets NXDOMAIN. It then asks the whole subnet over LLMNR to 224.0.0.252 port 5355, NBT-NS to the broadcast address on port 137 and mDNS to 224.0.0.251 port 5353. Only the impostor at 192.168.88.99 answers, naming itself. PC-10 connects to it and runs NTLM: NEGOTIATE, a CHALLENGE of 8 random bytes, and an AUTHENTICATE with the user, the workstation name and the NTLMv2 response. The impostor either keeps the response to crack offline or relays the exchange live to FILE-07, a server without SMB signing, which logs on PC-10 from the impostor's address. A right-hand column lists each step's trace: NXDOMAIN in dns.log, unanswered multicast queries, answers whose address is the responder's own, NTLMSSP type 3 messages, and a 4624 whose workstation name and source address disagree.",
          caption: "Each step of the attack leaves its own trace, and the last one is the strongest: the relayed logon's workstation name and source address disagree.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "In a capture of a lab subnet, 192.168.88.99 sends an LLMNR response for fileshare-old with the answer 192.168.88.99, a few milliseconds after the DNS server answered NXDOMAIN for fileshare-old.lab.local. What does that show?",
          options: [
            "A host is claiming a name that DNS says belongs to nobody: the mark of a name-resolution poisoner",
            "The DNS server failed and 192.168.88.99 took over as a backup resolver",
            "Normal LLMNR behavior: every host answers multicast lookups with its own address",
            "A printer advertising its service, as mDNS is meant to do",
          ],
          answer: 0,
          explanation: "LLMNR has no owner, so the only check is whether the answer makes sense: an ordinary host saying \"that name is me\" for a name DNS has just called non-existent is impersonation. A backup resolver would use DNS on port 53, not answer LLMNR with its own address. Hosts do not answer every lookup: only the one that holds the name should answer, and for a name nobody holds, silence is normal. A printer advertising its own service answers for its own service name over mDNS, not for someone else's short name over LLMNR.",
        },
      },
      {
        type: "question" as const,
        id: "loud-neighbour-q1",
        question: "On another network, an impostor relays the NTLM a PC sent over HTTP to answer its proxy authentication (407). The relay into the domain controller's SMB fails, but the relay into an old application server's SMB succeeds. What explains the difference?",
        options: [
          "The domain controller requires SMB signing, and the relaying host cannot sign because it never has the session key derived from the user's password",
          "Domain controllers only accept Kerberos, so they reject every NTLM logon",
          "HTTP authentication cannot be used for SMB at all, so the application server must have had the user's password cached",
          "The application server trusted the impostor's IP address because it is on the same VLAN",
        ],
        answer: 0,
        explanation: "SMB signing needs a session key that comes from the user's password hash: a relay passes the challenge and response along but never learns that key, so a server that requires signing drops the session, and DCs require signing by default. DCs do accept NTLM (they validate it for the whole domain, event 4776). A cross-protocol relay from HTTP to SMB works exactly because HTTP has no signing to bind the exchange to. NTLM authenticates the user, not the source address, which is why the server logged the victim's account from the impostor's address.",
        xp: 30,
      },
      {
        type: "reading" as const,
        id: "loud-neighbour-r3",
        heading: "Your Tools for This Evidence: Zeek Logs, zeek-cut, tshark and capinfos",
        content: `**What this reading covers.** How to read Zeek's TSV logs with zeek-cut, how to search a capture with tshark display filters and print exactly the fields you need, and how capinfos tells you what a capture holds before you open it. You will be able to pull any column from any Zeek log by name, convert its times, write display filters for LLMNR, NBT-NS, mDNS, DHCP, NTLM and SMB, and summarize who talked to whom. The examples use the lab subnet and another day.

### Zeek's TSV logs

Every Zeek log starts with a header block, then one row per record, columns separated by tabs:

\`\`\`
#separator \\x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	dns
#open	2026-03-02-00-00-00
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	trans_id	rtt	query	...
#types	time	string	addr	port	addr	port	enum	count	interval	string	...
1772409601.100000	Ca2Yq1...	192.168.88.10	50111	192.168.88.99	5355	udp	6699	-	fileshare-old	...
\`\`\`

- \`ts\` is seconds since 1970 (UTC) with microseconds. \`-\` means unset (no value), \`(empty)\` an empty set.
- \`uid\` names one connection, and the same uid appears in every log that describes that connection: a dns.log row, its conn.log row, an ntlm.log row and its smb_mapping rows join on it.
- \`id.orig_h\` and \`id.orig_p\` are the originator (who Zeek decided started it), \`id.resp_h\` and \`id.resp_p\` the responder.
- The logs here rotate daily, so each file has one header. Hourly rotated logs (\`conn.07:00:00-08:00:00.log.gz\`) each have their own; zeek-cut handles several blocks in one stream.

The logs this case uses:

| Log | One row per | Columns worth knowing |
|---|---|---|
| conn.log | connection | \`proto\`, \`service\`, \`duration\`, \`orig_bytes\`, \`resp_bytes\`, \`conn_state\`, \`history\`, \`orig_pkts\`, \`resp_pkts\` |
| dns.log | query and its answer | \`query\`, \`qtype_name\` (A, AAAA, PTR, SRV; NIMLOC for a NetBIOS question), \`rcode_name\`, \`AA\`, \`answers\`, \`TTLs\` |
| dhcp.log | DHCP exchange | \`mac\`, \`host_name\` (option 12), \`client_fqdn\`, \`assigned_addr\`, \`msg_types\`, \`client_software\` (option 60, the vendor class; Windows sends \`MSFT 5.0\`; added by the policy script protocols/dhcp/software, which this sensor loads) |
| http.log | HTTP request | \`trans_depth\`, \`method\`, \`host\`, \`uri\`, \`user_agent\`, \`status_code\` |
| ntlm.log | NTLM exchange in SMB or DCE-RPC, stamped at its NEGOTIATE | \`username\`, \`hostname\` (the client's workstation name), \`domainname\`, \`server_nb_computer_name\`, \`success\` (\`-\` when the server's last reply carried no verdict) |
| smb_mapping.log | SMB tree connect | \`path\` (\`\\\\SERVER\\SHARE\`), \`share_type\` (DISK, PIPE); \`service\` and \`native_file_system\` are filled for SMB1 only |
| smb_files.log | SMB file action | \`action\` (SMB::FILE_OPEN ...), \`path\`, \`name\` (\`<share_root>\` is the share's top folder), \`size\` |
| known_hosts.log | local address, once a day | \`host\`: the first time it completed a TCP handshake today |

\`conn_state\` in one table: \`S0\` only the originator was seen; \`SF\` normal set-up and close; \`SHR\` only the responder was seen (an answer whose question is not in this flow); \`RSTO\` the originator reset it; \`REJ\` the responder refused. \`history\` spells the packets: upper case from the originator, lower case from the responder: \`S\` SYN, \`h\` SYN-ACK, \`A\` pure ACK, \`D\`/\`d\` data, \`F\`/\`f\` FIN, \`R\`/\`r\` reset, and \`^\` means Zeek flipped the direction.

### zeek-cut: columns by name

zeek-cut reads a log on standard input and prints the columns you name, in the order you name them, without the header:

\`\`\`
$ zeek-cut ts id.orig_h query answers < dns.log | head -3
1772409600.250000	192.168.88.10	fileshare-old	-
1772409601.100000	192.168.88.10	fileshare-old	192.168.88.99
1772409700.000000	192.168.88.11	intranet.lab.local	192.168.88.5,192.168.88.6
\`\`\`

| Option | Does |
|---|---|
| \`-d\` | converts \`time\` columns to readable time, local time zone: \`2026-03-02T00:00:00+0000\` here (the workstation runs UTC) |
| \`-u\` | the same, always in UTC |
| \`-D FMT\`, \`-U FMT\` | your own strftime format, for example \`-U '%F %T'\` |
| \`-n\` | every column EXCEPT those named |
| \`-c\` | keeps the first header block, with only your columns in \`#fields\` |
| \`-F C\` | a different output separator, for example \`-F ,\` |

The idiom is the one you already know from text logs, with names instead of field numbers:

\`\`\`
$ zeek-cut id.resp_h id.resp_p < conn.log | sort | uniq -c | sort -nr | head
$ zeek-cut -u ts id.orig_h username hostname success < ntlm.log | awk -F'\\t' '$5 == "F"'
\`\`\`

Pitfalls. zeek-cut reads **stdin only**: \`zeek-cut ts conn.log\` treats \`conn.log\` as a column name and waits for input; write \`< conn.log\` or pipe into it. Column names are case-sensitive and include the dots (\`id.orig_h\`). Counting columns with \`awk -F'\\t' '{print $3}'\` works, but breaks as soon as a Zeek version or a loaded script adds a column; names do not.

### tshark: a capture from the command line

tshark is Wireshark without the window. \`-r FILE\` reads a capture; with nothing else it prints one summary line per packet: number, time since the first packet, source, destination, protocol, length, info.

**Display filters** (\`-Y\`) are Wireshark's filter language, applied to the decoded fields. Do not confuse them with capture filters (\`-f\`, BPF syntax like \`port 53\`), which only apply while capturing live.

| Write | Means |
|---|---|
| \`llmnr\`, \`nbns\`, \`mdns\`, \`dns\`, \`dhcp\`, \`http\`, \`smb2\`, \`ntlmssp\`, \`kerberos\`, \`arp\` | the packet contains that protocol |
| \`ip.addr == 192.168.88.0/24\` | either address in the range (\`ip.src\`, \`ip.dst\` for one side) |
| \`ip.src != 192.168.88.2\` | no source address equal to it |
| \`&&\` \`and\`, \`\\|\\|\` \`or\`, \`!\` \`not\`, \`( )\` | combine |
| \`dns.qry.name contains "share"\` | substring, case-sensitive |
| \`nbns.name matches "^fileshare"\` | regular expression, case-insensitive |
| \`ip.dst in {192.168.88.2 192.168.88.5}\` | any of a set |

Fields for this case. LLMNR and mDNS use the DNS field names, so \`dns.qry.name\` matches all three of DNS, LLMNR and mDNS, while the protocol names tell them apart:

| Field | Value |
|---|---|
| \`dns.flags.response\`, \`nbns.flags.response\` | 0 query, 1 response |
| \`dns.qry.name\`, \`nbns.name\` | the name asked (\`FILESHARE-OLD<00>\` in NBT-NS) |
| \`dns.a\`, \`nbns.addr\` | the address in the answer |
| \`dns.flags.rcode\` | 0 no error, 3 NXDOMAIN |
| \`eth.src\`, \`eth.dst\` | MAC addresses (write them with : or -) |
| \`dhcp.option.dhcp\` | 1 Discover, 2 Offer, 3 Request, 5 ACK |
| \`dhcp.option.hostname\`, \`dhcp.option.vendor_class_id\`, \`dhcp.hw.mac_addr\` | options 12 and 60, and the client hardware address |
| \`ntlmssp.messagetype\` | 0x00000001 NEGOTIATE, 0x00000002 CHALLENGE, 0x00000003 AUTHENTICATE |
| \`ntlmssp.auth.username\`, \`ntlmssp.auth.domain\`, \`ntlmssp.auth.hostname\` | who, from which domain, and the workstation name the client claims |
| \`smb2.cmd\` | 0 Negotiate, 1 Session Setup, 3 Tree Connect, 5 Create, 8 Read |
| \`smb2.tree\`, \`smb2.filename\`, \`smb2.sec_mode.sign_required\` | the share, the file, and whether the server demands signing |
| \`http.request.uri\`, \`http.host\`, \`http.response.code\` | the request and the answer |
| \`kerberos.msg_type\` | 10 AS-REQ, 12 TGS-REQ, 30 KRB-ERROR |

Printing only what you need:

\`\`\`
$ tshark -r lab.pcap -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e frame.time -e ip.src -e ip.dst -e ntlmssp.auth.username
Mar  2, 2026 00:00:01.500000000 UTC	192.168.88.10	192.168.88.99	p.example
\`\`\`

\`-T fields\` with one \`-e\` per field prints tab-separated columns (a field with several values joins them with commas); \`-E header=y\` adds a header line and \`-E separator=,\` makes it CSV. \`-t ud\` prints the date and UTC time on summary lines (\`-t ad\` local time, \`-t e\` epoch seconds, \`-t dd\` the gap since the previous shown packet). \`-c N\` stops after reading N packets, counted before the display filter, so with \`-Y\` take the first matches with \`| head -N\` instead. \`-V\` prints every layer of each packet. \`frame.time\` is the full timestamp as a field.

**Statistics.** \`-q\` silences the packet lines, \`-z\` adds a report:

\`\`\`
$ tshark -r lab.pcap -q -z conv,ip,ip.addr==192.168.88.99
================================================================================
IPv4 Conversations
Filter:ip.addr==192.168.88.99
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.168.88.99        <-> 192.168.88.10              2 766 bytes       2 156 bytes       4 922 bytes     0.850000000         0.4000
================================================================================
\`\`\`

\`conv,ip\` lists address pairs with frames and bytes each way (\`->\` is from the left address, the one that sent the pair's first packet; \`<-\` is toward it), when they started (seconds from the capture's first packet) and for how long; \`endpoints,ip\` lists each address with what it sent and received; \`io,phs\` is the protocol hierarchy, a quick inventory of what the capture holds.

### capinfos: what is in the file

Before you filter anything, ask the file what it covers:

\`\`\`
$ capinfos lab.pcap
File name:           lab.pcap
File type:           Wireshark/tcpdump/... - pcap
Number of packets:   6
Capture duration:    1.250000 seconds
First packet time:   2026-03-02 00:00:00.250000
Last packet time:    2026-03-02 00:00:01.500000
SHA256:              ...
RIPEMD160:           ...
SHA1:                ...
\`\`\`

The time span tells you which questions the capture can answer at all (anything outside it is a question for the Zeek logs), and the hashes go into your notes for the chain of custody. \`-c\`, \`-u\`, \`-a\` and \`-e\` print only the count, the duration, the first and the last time.

### Windows events as text

The Security log excerpts in this case were exported with \`wevtutil qe Security /f:text\`: each event is an \`Event[n]:\` block with \`Date\`, \`Event ID\`, \`Computer\` and the message. grep with context reads them: the event's header is about 42 lines above a 4624's \`Source Network Address\`, so \`grep -B 42\` brings the date and the event ID along.

### The workstation

Type \`help\` for the tool list. Up and Down walk your history, Tab completes a path, and a click on a file in the evidence tree puts its path at the prompt. Each step offers starting commands: they type the command for you, and you still press Enter.`,
        checkpoint: {
          question: "You want the time, the originator, the port and the answer of every LLMNR, NBT-NS and mDNS row in a Zeek dns.log, with readable UTC times. Which command does it?",
          options: [
            "zeek-cut -u ts id.orig_h query answers < dns.log | grep -v ' 53 '",
            "zeek-cut -u ts id.orig_h id.resp_p query answers < dns.log | awk -F'\\t' '$3 != 53'",
            "zeek-cut ts id.orig_h query answers dns.log",
            "tshark -r dns.log -Y 'llmnr || nbns || mdns'",
          ],
          answer: 1,
          explanation: "The port has to be in the output to filter on it, so `id.resp_p` must be one of the columns, and dropping the rows for port 53 leaves 5355, 5353 and 137. The first command never printed the port, so it has nothing to filter on (and zeek-cut separates columns with tabs, not spaces). The third passes dns.log as a column name: zeek-cut only reads standard input. The fourth points tshark at a text log; tshark reads captures, not Zeek logs.",
        },
      },
      {
        type: "question" as const,
        id: "loud-neighbour-q2",
        question: "In a lab network's dns.log you find an NBT-NS row with id.orig_h 192.168.88.99, id.resp_h 192.168.88.10, id.orig_p and id.resp_p both 137, query egejemeffdeiebfcefcnepemeecacaaa (FILESHARE-OLD in NetBIOS encoding), qtype -, and answers 192.168.88.99. 192.168.88.10 is a Windows PC. What is the right reading?",
        options: [
          "192.168.88.99 told 192.168.88.10 that FILESHARE-OLD is 192.168.88.99: Zeek made the responder the originator because both ports are 137 and it sent the first packet of this flow",
          "192.168.88.99 asked 192.168.88.10 where FILESHARE-OLD is, and the answer field shows its own address by mistake",
          "192.168.88.10 is the FILESHARE-OLD server, because it is the responder",
          "The row is an NBT-NS registration in which 192.168.88.99 legitimately claims the name FILESHARE-OLD",
        ],
        answer: 0,
        explanation: "With port 137 on both sides Zeek cannot use a well-known port to decide direction, so the sender of the flow's first packet becomes id.orig_h: here that is the host sending the answer, and the answers column says what it claimed. The encoded name and the empty qtype say the same thing: Zeek saw only an answer in this flow, never a question. A query has no answers, so the second reading contradicts the row. The PC is the one that broadcast the question; being id.resp_h in this flow does not make it a server. A registration would be a broadcast to the subnet, not a unicast reply to one PC, and FILESHARE-OLD is a stale name that no live host owns.",
        xp: 30,
      },
      LOUD_NEIGHBOUR_M1,
      LOUD_NEIGHBOUR_M2,
      LOUD_NEIGHBOUR_M3,
      LOUD_NEIGHBOUR_M4,
    ],
  },
];
