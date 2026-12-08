# net-c2-beacon: an implant calling home on a timer (round 9)

Use case (Tal, round 9): network-level C2 detection is missing. This family is the HTTPS **beacon**: an
implant on one workstation checks in with its operator at a fixed sleep with jitter, gets nothing most of
the time, occasionally receives tasking (a larger response), and the operator's follow-on activity appears
on the endpoint. Sibling families in round 9 cover DGA (`c2-dga`) and DNS tunneling (`c2-tunnel`); the
existing solo story `dns-tunneling` is DNS-based and is not repeated here.

## One-family plan (author mode without a batch plan)

| | Team variant | Solo twin |
|---|---|---|
| id | `net-c2-beacon-proxy-api-poll` | `net-c2-beacon-direct-tls-sni` |
| mode / complexity | team / core | solo / core |
| companies | quantumbank (the only demo company with a web proxy, Zscaler ZIA) | nexacorp (PAN-OS, Sysmon, Windows DNS, MDE), globallogis (Cisco FTD, Sysmon, Windows DNS, Sophos) |
| path | Office GRE tunnel to the cloud proxy, TLS inspected: the proxy sees method, URL, user agent, sizes | Direct NGFW egress, TLS not inspected: the firewall session record shows the address, bytes and duration (no hostname on a PAN-OS TRAFFIC end record); Sysmon 22 and the DNS server name the host and Sysmon 3 ties the socket to a process |
| follow-on | Tasking, then discovery commands from the beacon process, output POSTed back, a short interactive phase | Tasking, then files copied from the file server, archived, and sent out over the same channel (Exfiltration Over C2 Channel) |
| category | `endpoint` ("Malware & endpoint", where `dns-tunneling` sits): mapped in `storyCategory.ts` BY_ID |  |

Data sources: Zscaler ZIA web log (native module `zscaler_zia`, card `proxy-zscaler-zia.md`), CrowdStrike
Falcon (`crowdstrike`, `edr-crowdstrike.md`), firewall (`paloalto` / `cisco_ftd` via the shared firewall
facts, `fw-paloalto.md`, `fw-cisco.md`), Sysmon (`sysmon`, `host-sysmon.md`), Windows DNS server analytic
log (`windows_dns`, `dns-windows.md`), EDR process rows (MDE / Sophos at the solo companies). Every source has
a native module; no module had to be built.

How the exercise admin reaches it: the team variant is listed for **QuantumBank** (Live-SOC company with
Zscaler ZIA), or for a named organisation whose stack includes a web proxy product (`orgRunsSource`:
`proxy` needs `stack.proxy`). No cloud platform is needed. The solo twin is drawn by the single-player
dashboard for NexaCorp and GlobalLogis.

## Research: real cases this is modelled on

- **Bumblebee to Cobalt Strike, The DFIR Report (2022-08-08)**: the Cobalt Strike beacon ran inside a
  signed Windows binary (wab.exe) over 443 to a domain on a hosting address from day 1, configured with a
  5 second sleep plus jitter; once the operators were active the beacon process ran `whoami`,
  `ipconfig /all`, `tasklist`, `systeminfo`, then `net group ... /domain`, `nltest /dclist`,
  `nltest /domain_trusts`. The team variant's discovery set and the "quiet channel first, hands-on later"
  shape come from this case.
- **SUNBURST, Mandiant and CISA AA20-352A (2020)**: C2 that "masquerades as the legitimate Orion
  Improvement Program", random delays between callouts (1 to 3 minutes and longer), GET for tasks, POST for
  results, `application/json` bodies, VPS addresses in the victim's own country. Lesson used twice: the C2
  hides inside what looks like vendor telemetry (so the benign look-alike must be telemetry in the same
  shape), and IP reputation and geography do not separate it.
- **Mandiant, "Defining Cobalt Strike Components"**: sleeptime and jitter define the callback window
  (10 s with 50 percent jitter gives 5 to 15 s); operators change sleep interactively once a session is
  live. Used for the cadence: about 60 s with roughly 15 percent jitter, then a few seconds while the
  operator works, then back.
- **Microsoft, "Looking for the Sliver lining" (2022)**: Sliver adopted by ransomware affiliates (DEV-0237)
  as a Cobalt Strike alternative; beacon mode checks in periodically, retrieves tasks and returns results;
  defenders should hunt behaviour (injection, odd parents), because customised builds break signatures.
- **Red Canary Threat Detection Report, Cobalt Strike**: rundll32.exe as a common beacon host; ransomware
  operators (LockBit, Royal) rely on it.
- **Microsoft Sentinel template "Palo Alto - potential beaconing detected"** (Azure-Sentinel repo): how a
  SIEM finds a beacon: deltas between connections of one source to one destination, keep deltas over 25 s,
  more than 30 events an hour, the most frequent delta over 80 percent of them; severity Low. Used to judge
  what the analyst must see (a dominant interval, steady sizes) and why the story does not carry a SIEM
  beacon alert (its threshold needs more rows than a feed can carry, R7).
- **Elastic rule "Cobalt Strike Command and Control Beacon"** and **MITRE DET0027 / AN0075**: web C2 from
  unusual processes (rundll32, PowerShell) with uncommon user agents or browser-mimicking traffic to unusual
  domains. Used for the tells: a browser user agent from a process that is not a browser.

Domain fronting (MITRE T1090.004) was considered and not used: the major CDNs stopped honouring a Host
header that differs from the SNI, so the realistic modern variant is a C2 domain simply **hosted behind a
CDN** (address reputation is useless, the hostname and the cadence are what matter). JA3 / JA4 were
considered and left out: none of the products these companies run (PAN-OS, Cisco FTD, Zscaler ZIA web log,
Sysmon, Falcon) writes a TLS client fingerprint in the logs used here.

## Team variant: `net-c2-beacon-proxy-api-poll` (QuantumBank)

### Premise
A risk analyst's workstation (`WKS-QB-033`, `e.steiner`) has carried a DLL implant since before the shift
(how it arrived is outside the window: Tier-3 must say so). At logon it runs as `rundll32.exe` from the
user's AppData. The bank sends web traffic from the office to Zscaler ZIA over its GRE tunnel with TLS
inspection on, so every check-in is a full web transaction in the proxy log: `GET` of a JSON "session" API
on `edge.kitecdn-assets.example`, a host on a CDN address, with a browser user agent, about once a minute.
After a while one response is large (tasking), discovery commands run from the beacon process, the output
goes back by `POST`, the check-ins speed up to a few seconds while the operator works, then settle back.
Falcon raises a detection on the discovery chain. The operator wants a foothold in the bank to plan the next
move (reconnaissance of the domain).

### Kill chain

| # | What happens | ATT&CK | Source | Operation / record | Actor as printed | Source address | What this row alone tells |
|---|---|---|---|---|---|---|---|
| 0 | The beacon process starts (`ncb-00`): rundll32 loading a DLL from the user's AppData, parent explorer.exe | T1218.011 | CrowdStrike | `ProcessRollup2` | QUANTUMBANK\e.steiner | 10.100.1.33 | A rundll32 started on a DLL in a user-writable folder with the DllRegisterServer entry point |
| 1 | Beacon process resolves its C2 host | T1071.001 | CrowdStrike | `DnsRequest` | rundll32.exe (ContextBaseFileName), host WKS-QB-033 | 10.100.1.33 | A rundll32 resolves a web host: rundll32 has no business browsing |
| 2 | Beacon opens TLS to the CDN address | T1071.001 | CrowdStrike | `NetworkConnectIP4` | rundll32.exe | 10.100.1.33 -> 198.51.100.59:443 | The same process, the address in the DNS answer |
| 3 | Check-ins, about 60 s apart with jitter, 8 rows | T1071.001 | Zscaler ZIA | web transaction `GET` `edge.kitecdn-assets.example/cdn/api/v2/session` | user e.steiner, devicehostname WKS-QB-033 | ClientIP 10.100.1.33 | Same URL, same old Chrome user agent, request and response sizes within a few bytes |
| 4 | Tasking | T1105 | Zscaler ZIA | `GET` same URL, response about 245 KB | same | same | One response two orders of magnitude larger than the rest |
| 5 | Discovery from the beacon process, 5 rows | T1033, T1016, T1082, T1018, T1069.002 | CrowdStrike | `ProcessRollup2` cmd.exe children of rundll32.exe: `whoami /all`, `ipconfig /all`, `systeminfo`, `nltest /dclist:`, `net group "domain admins" /domain` | QUANTUMBANK\e.steiner | 10.100.1.33 | rundll32 as a parent of shell commands is the endpoint confirmation |
| 6 | Output sent back | T1071.001 | Zscaler ZIA | `POST` `/cdn/api/v2/session` request about 19 KB | same | same | The first upload of the channel, right after the commands |
| 7 | Interactive phase, check-ins a few seconds apart, 3 rows | T1071.001 | Zscaler ZIA | `GET` same URL | same | same | Sleep shortened: an operator at the keyboard |
| 8 | Falcon detection | T1033 | CrowdStrike | Alerts API v2 resource (`product` epp, `type` ldt) | QUANTUMBANK\e.steiner | 10.100.1.33 | The alert most Tier-1s see first; it names rundll32 and the DLL path |
| 9 | Second output upload, then back to about 60 s, 3 rows | T1071.001 | Zscaler ZIA | `POST` then `GET` | same | same | The channel is still alive after the detection: containment is not done |

### What is deliberately not logged
- **The delivery of the DLL**: before the window; no row claims how it arrived (Tier-3 names it as an open
  question and asks for the EDR history of the file).
- **The firewall**: office web traffic rides the GRE tunnel to ZIA, so PAN-OS sees only the tunnel, never
  the C2 host. No PAN row is authored for the beacon.
- **The TLS fingerprint and certificate**: ZIA's web log has no JA3/JA4 or certificate field; not shown.
- **Every single check-in on the endpoint**: Falcon's `DnsRequest` fires on a lookup, and the answer is
  cached for its TTL, so the endpoint shows one lookup and one connection for many check-ins. The cadence
  is read in the proxy log.
- **Command output content**: only its size (`requestsize` of the POST).

### Benign look-alike
`LedgerLine Agent`, a licensed market-data entitlement client installed on trading and risk desks, polls
`api.ledgerline-data.example/v2/entitlements/heartbeat` through the same proxy every 300 s from several
desks (`WKS-QB-055`, `WKS-QB-012`), small JSON requests and responses. Same ZIA record, same fields, same
"API poll" shape. It differs only by context: an exact 300 s period with no jitter, many desks, its own
product user agent, a business category, the signed agent process in Falcon, and IT confirms it.

### Pivots
| Value kind | Value | Rows |
|---|---|---|
| C2 hostname | `edge.kitecdn-assets.example` | ncb-01 (DnsRequest), ncb-03 to ncb-11, ncb-17 to ncb-20, ncb-22 to ncb-24 (ZIA) |
| C2 address | 198.51.100.59 | ncb-01 (IP4Records), ncb-02 (RemoteAddressIP4), every ZIA attack row (`serverip`) |
| Host + address | WKS-QB-033 / 10.100.1.33 | every attack row |
| Beacon process | rundll32.exe, pid 6148, DLL `C:\Users\e.steiner\AppData\Local\FontCache\fntcache.dll` | ncb-00 (TargetProcessId), ncb-01 and ncb-02 (ContextProcessId), ncb-12 to ncb-16 (ParentProcessId), ncb-21 (alert `local_process_id`, `process_start_time`, `cmdline`) |
| User agent | `... Chrome/96.0.4664.110 ...` | every ZIA beacon row |
| Benign UA / host | `LedgerLine-Agent/7.4.2` / `api.ledgerline-data.example` | ncb-b01 (Falcon DnsRequest, llagent.exe), ncb-b02 to ncb-b04 (ZIA) |

### Roles
- **Tier-1** sees the Falcon detection on WKS-QB-033 (or, sharper, the stream of low-risk ZIA rows from one
  desk to one uncategorised host). Must not escalate the LedgerLine polls: same shape, explained.
- **Tier-2** establishes the beacon: same URL and user agent, sizes steady, intervals about a minute with
  jitter, one large response just before the commands, POST right after; ties the proxy rows to rundll32 via
  `serverip` = `RemoteAddressIP4` = the DNS answer.
- **Tier-3** confirms scope: first check-in in the window (dwell before the shift), one host only, the
  discovery reached the domain (nltest, Domain Admins), the channel was still alive after the alert, and the
  delivery is unknown.
- **SOC Manager** is asked to approve network containment of WKS-QB-033 in Falcon and a block of the
  hostname (not the address: it is a CDN address shared with other sites) at ZIA. The hard call: the desk is
  a risk analyst's during market hours, and blocking the address instead of the hostname would break other
  sites on the CDN.

## Solo twin: `net-c2-beacon-direct-tls-sni` (NexaCorp, GlobalLogis)

### Premise
A finance analyst's workstation (`WS-FIN-2847`, `j.chen`) runs `msupdsvc.exe` from `C:\ProgramData\MsUpdSvc`,
started by the Task Scheduler at logon. No proxy: it goes straight out through the firewall over TLS that is
not inspected, so the firewall knows only the address (198.51.100.169), bytes and duration; the hostname
`cdn.brightmeadow-static.example` is in Sysmon 22 and the DNS server log. Sessions repeat about every 45 s with jitter and nearly identical byte
counts. One session brings in 1.3 MB (tasking); the process then copies spreadsheets from the file server,
archives them with tar, and a long session sends about 38 MB out to the same host.

Different path from the team variant: direct egress instead of a proxy, SNI and session sizes instead of
URLs and user agents, an executable started by a scheduled task instead of rundll32, and exfiltration over
the channel instead of discovery. No person, address, domain or file is shared.

### Kill chain (summary)
Sysmon 1 (task start) -> Sysmon 22 + DNS server 257 (lookup, TTL 300) -> Sysmon 3 (socket to 198.51.100.169:443)
-> 7 firewall session ends about 45 s apart -> DNS 257 again at TTL
expiry -> firewall session with 1.3 MB in -> Sysmon 1 robocopy from `\\SRV-NXC-FS01\Finance`, Sysmon 3 SMB to
the file server -> Sysmon 1 tar -> EDR detection on the staging chain (`ncd-16a`, rendered as the company's own EDR:
Defender for Endpoint at NexaCorp, Sophos at GlobalLogis) -> firewall session with 38 MB out (the detection did
not stop the upload) -> a final check-in. ATT&CK: T1053.005,
T1071.001, T1105, T1039, T1560.001, T1041.

### Not logged
TLS is not inspected, so no URL path, method or user agent exists anywhere; no JA3/JA4 field; Sysmon 3 and 22
are per connection or lookup, not per check-in (DNS cache, connection reuse), so the cadence is read on the
firewall.

### Benign look-alike
`Kestrel Backup Agent` (`C:\Program Files\Kestrel\kbagent.exe`, signed) checks in with
`checkin.kestrelbackup.example` every 240 s (shown here on `WS-FIN-1193`, r.avraham's finance desk): the same firewall session record, same app,
same category, small steady sizes. Differs by period (exact, no jitter), process path and signer, many hosts.

### Pivots (solo)
| Value kind | Value | Rows |
|---|---|---|
| C2 hostname | `cdn.brightmeadow-static.example` | ncd-02 (QueryName), ncd-03 and ncd-12 (DNS server question) |
| C2 address | 198.51.100.169 | ncd-02 (QueryResults), ncd-03 and ncd-12 (answer), ncd-04 (DestinationIp), ncd-05 to ncd-11, ncd-13, ncd-17, ncd-18 (firewall dst) |
| Implant process | `C:\ProgramData\MsUpdSvc\msupdsvc.exe` | ncd-01 (Image), ncd-02, ncd-04, ncd-14 and ncd-16 (ParentImage) |
| Staging folder | `C:\ProgramData\MsUpdSvc\c` | ncd-14 (robocopy target), ncd-16 (tar source) |
| File server | SRV-NXC-FS01 | ncd-14 (UNC path), ncd-15 (DestinationHostname, port 445) |
| Benign | `checkin.kestrelbackup.example`, `kbagent.exe` | ncd-b01 to ncd-b04 |

## Known engine limitation (for Tal)

The team timeline (`buildTeamTimeline`) spreads a story's rows evenly over its band and derives every shown
time from feed position. The authored cadence (about 60 s with jitter, then a few seconds, then back) does
not survive: in the medium render the story rows land roughly 12 to 15 s apart. The beacon stays provable in
the team variant from what does survive: one URL and one user agent from one desk, steady request and
response sizes, the single large response before the commands, the POSTs after them, and the process ties
between Falcon and the proxy. A rule like `keepAuthBursts` that keeps authored spacing for a periodic run to
one destination would restore the interval evidence; it is a shared-engine change and was not made here.
The solo feed keeps authored spacing inside its phases, so the solo twin shows the cadence as written.
