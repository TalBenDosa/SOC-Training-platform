# net-c2-tunnel: protocol tunneling for remote access (round 9)

Scope rule for this family (owner decision, 2026-12-08, after a safety filter stopped an earlier draft): the
story is the trace in logs only, seen from the defender's side. No setup commands, no tool syntax, no
arguments and no tokens anywhere: not in rows, not in this brief, not in the evidence ledger. A process row
shows the image name and folder, hash, parent and account; its command line is the bare image path.

## One-family plan (author mode without a batch plan)

| Item | Decision |
|---|---|
| Coverage in the team pool | Missing. Existing neighbours: solo `dns-tunneling` (DNS as the channel), team `tech-support-scam` and `core-teams-helpdesk-vishing` (a remote support tool installed by a user). None shows a tunnel connector or an SSH tunnel giving inbound access, and none teaches loopback-sourced logons. |
| Family id | `net-c2-tunnel` (category set in `storyCategory.ts`: team `endpoint`, solo `exploit`) |
| Team variant | `net-c2-tunnel-connector-rdp-loopback`, advanced, nexacorp and medcore, seat `it`, own servers |
| Solo twin | `net-c2-tunnel-ssh-over-443`, core, rocketstack |
| Data sources | EDR (CrowdStrike authored, rendered as Defender for Endpoint / SentinelOne / CrowdStrike), Windows Security and System (4624, 7045), DNS server (Windows DNS / Infoblox), firewall (PAN-OS / Check Point / FortiGate), Sentinel SecurityAlert, Linux sshd (auth log via the linux_auditd module) and auditd PATH, ServiceNow change. All have native modules and schema cards. |
| Not available as a native source | TerminalServices-LocalSessionManager 21/25 and RemoteConnectionManager 1149 (no module). Left out; the 4624 pair carries the same facts (account, source 127.0.0.1, client name). Not dressed up as another source. |
| How a team reaches it | Workplace telemetry only, no platform needed: every named organization (any Environment) can select the team variant at hard difficulty; on the built-in companies it runs on NexaCorp and MedCore. GlobalLogis is left out (Sophos records no EDR network or DNS trail). |

## Team variant: Renamed Tunnel Connector on a Application Server, Remote Desktop from Loopback

**Premise.** An IT support account (the `it` seat) is used in the evening for a Remote Desktop session to a
Windows application server. In that session a new executable lands in `C:\ProgramData\SysHealth`, a service called
SysHealth is created for it, and the process at once looks up the Cloudflare Tunnel edge and holds a session
to it on TCP 7844: the same provider, port and behaviour as the connector IT installed, under its own name, on the
web server under change control earlier the same day (a different release, so the hash differs). In the night, Remote Desktop logons for the same account arrive on the
application server from 127.0.0.1 with a client name nobody owns, an archive of finance data is written, and the
firewall's session to the tunnel edge closes with 2.4 GB sent. The intruder wants a way back in that does not
depend on the VPN or the account staying enabled, and a quiet path out.

**Real cases it follows.**
- Akira (Recon InfoSec, 2023): services on several systems pointed at renamed copies of the tunnel connector
  under `C:\ProgramData\<name>\<name>.exe`, giving the operators a way back after other footholds were lost.
- Rapid7 IR case (2024): after its SSH tunnel attempts were blocked, the intruder installed the connector,
  which carried RDP and SSH sessions and served as a relay; Rapid7 lists "new RDP sessions" as a detection.
- Mandiant on RDP tunneling (2019): a 4624 type 10 whose source is a localhost address may indicate a logon
  routed from a local listening port to the RDP port.
- CISA AA24-241A (Iran-based actors) and AA23-320A (Scattered Spider): legitimate tunneling services used for
  outbound C2 and access (T1572).
- Splunk analytic "Windows Potential Cloudflared Tunnel Execution": the connector by name or renamed copy; its
  false-positive note is the approved administrator use this story's look-alike shows.

### Kill chain

| # | Attacker step | ATT&CK | Source | Record | Actor as printed | Source address | What this row alone tells |
|---|---|---|---|---|---|---|---|
| 1 | RDP to the application server with the IT account | T1078.002 | Windows Security | 4624 LogonType 10, User32 / Negotiate | NEXACORP\l.ferreira | the IT desk's internal address | an IT admin on a application server in the evening: ordinary on its face |
| 2 | Bring in the connector under a new name | T1105 | EDR | file created (DeviceFileEvents / File Creation) | explorer.exe in the session | server | a new executable in ProgramData whose hash is unknown to the inventory; the approved connector's |
| 3 | Make it a service | T1543.003 | System log | 7045 ServiceName SysHealth, ImagePath in ProgramData, LocalSystem | Service Control Manager | server | a service named after no installed product |
| 4 | Run it | T1036.003 | EDR | process created, parent services.exe, SYSTEM | SYSTEM | server | a SYSTEM service image in ProgramData named after no installed product |
| 5 | Reach the provider | T1572 | EDR + DNS server | DNS query region2.v2.argotunnel.com | SysHealth.exe | server | the renamed image looks up the tunnel edge |
| 6 | Hold the tunnel | T1572 | EDR | network connection to 198.41.200.13:7844 TCP | SysHealth.exe | server | tunnel edge port, from the renamed image |
| 7 | Come back through it (NLA) | T1021.001 | Windows Security | 4624 LogonType 3, NTLM, IpAddress 127.0.0.1, WorkstationName DESKTOP-7JQ2R4M | l.ferreira | 127.0.0.1 | a network logon from loopback with an unknown client |
| 8 | Desktop opens | T1021.001 | Windows Security | 4624 LogonType 10, IpAddress 127.0.0.1 | l.ferreira | 127.0.0.1 | RDP that did not cross the network |
| 9 | Detection | T1572 | Sentinel | SecurityAlert "Remote Desktop logon from a loopback address" (scheduled analytic) | Sentinel | n/a | the first alert; its entities name the host and the account |
| 10 | Stage data | T1560.001 | EDR | file created q4-ledger.7z (2.1 GB) by 7zG.exe | l.ferreira's session | server | an archive in Public Documents at night |
| 11 | Send it out | T1041 | Firewall | TRAFFIC end to 198.41.200.13:7844, app ssl, about 8.5 h, 2.4 GB sent | server | server | the tunnel session ends with an outbound-heavy byte count |

### What is deliberately not logged
- The connector's own configuration and credential: never written to any row (scope rule). In a real case the
  service ImagePath carries it; here ImagePath is the bare image path. Stated in `unverified` in the ledger.
- How the file arrived inside the RDP session (clipboard or drive redirection) leaves no network record here;
  the EDR file event names explorer.exe as the writer.
- LocalSessionManager 21/25 and RemoteConnectionManager 1149: no native module; the two 4624 rows carry the
  account, the loopback source and the client name instead.
- The intruder's own traffic to the provider: outside the company, invisible by nature.

### Benign look-alike
IT's approved connector: ServiceNow CHG0071344 (approved, Implement) to publish the visitor booking portal,
then on SRV-NXC-WEB01 the 7045 for service `Cloudflared` with its image in `C:\Program Files (x86)\cloudflared`,
the process under services.exe, the DNS lookup of region1.v2.argotunnel.com, the EDR connection to
198.41.192.27:7844 and the firewall session end. Same sources, same record kinds, same provider and port as the
application server's SysHealth.exe. Told apart only by context: the change, the server, the vendor's own
name and folder, and that no logon ever came from loopback on WEB01.

### Pivots
- SHA256 of the renamed copy: nct11, nct13, nct14, nct16 (a different hash from the approved connector on nct03).
- Renamed image path `C:\ProgramData\SysHealth\SysHealth.exe`: nct11, nct12, nct13, nct14, nct16.
- Tunnel edge 198.41.200.13 and region2.v2.argotunnel.com: nct14, nct15, nct16, nct24.
- Source 127.0.0.1 with WorkstationName DESKTOP-7JQ2R4M: nct20, nct21, nct22.
- Account l.ferreira (re-homed to the IT seat): nct10, nct11, nct20, nct21, nct22, nct23.
- Host SRV-NXC-APP03: every attack row.

### Roles
- **Tier-1** sees the alert on the loopback RDP logon, or the DNS lookup of a tunnel domain from an application server.
  The trap: the same lookup and the same 7844 session from WEB01 are IT's, with a change.
- **Tier-2** establishes the chain on the application server: the evening RDP, the new file, the service, the renamed image reaching the same provider and port as the approved connector
  to the approved connector, the edge session, the loopback logons with an unknown client.
- **Tier-3** scopes it: any other host whose EDR shows this hash, or any image outside Program Files reaching the tunnel edge, other 7844 sessions, the
  archive, and the byte count of the tunnel session (what left).
- **SOC Manager** is asked to approve isolating SRV-NXC-APP03, disabling the IT account and blocking the tunnel
  edge. The hard call: blocking 7844 at the firewall also cuts the approved visitor portal on WEB01, and the
  application server is a shared business system; a per-host rule or isolation is the narrower choice.

## Solo twin: Outbound SSH on Port 443 from a Linux Build Server, Logins from Localhost

**Premise.** A Linux build server publishes SSH for the build pipeline. The `deploy` account logs in with its
key from an outside address. Minutes later the server's SSH client opens a connection to another outside address
on port 443; the firewall's application identification calls it SSH on the HTTPS port, and the session stays
open for more than a day. During two nights the same key logs in again, from 127.0.0.1, and the deploy
account's crontab is written. Different person, tool, operating system, addresses and path from the team
variant: here the channel is an SSH session the server opens itself, and the evidence is the firewall's
app-versus-port mismatch and the key fingerprint. Modeled on the ESXi SSH tunnels Sygnia described (2025, a
remote forward bound to 127.0.0.1 kept as a semi-persistent way in) and the MITRE T1572 SSH procedure examples.

| # | Step | ATT&CK | Source | Record | What this row alone tells |
|---|---|---|---|---|---|
| 1 | Inbound SSH to the published build server | T1133 | Firewall | traffic, inbound, port 22, allowed | an outside address on the published port |
| 2 | Key login | T1078.003 | sshd (auth log) | Accepted publickey for deploy from the outside address, fingerprint | which key, from where |
| 3 | Server opens SSH outward on 443 | T1572 | EDR | network connection, process ssh (/usr/bin/ssh), to the relay :443 | the SSH client, not a browser, on 443 |
| 4 | Logins through it | T1021.004 | sshd | Accepted publickey for deploy from 127.0.0.1, same fingerprint | a login that did not cross the network |
| 4a | Detection | T1572 | SIEM analytic | "SSH login from the loopback address on a server" (SOC-authored rule on sshd) | the first alert |
| 5 | Keep it | T1053.003 | auditd PATH | /var/spool/cron/crontabs/deploy CREATE | the deploy account's crontab changed |
| 6 | Second night | T1021.004 | sshd | same as 4 | it is a pattern |
| 7 | Session ends | T1572 | Firewall | traffic end, app SSH, service HTTPS, about 31 h, 742 MB sent | SSH on 443, long, outbound-heavy |

Not logged: the content of the crontab line (PATH records the file, not the line); the commands run in the
loopback sessions (no EXECVE rows are authored, by scope rule). Look-alike: storage vendor support under
CHG0058812 on SRV-NXC-LNX03: the SSH client connects to the vendor gateway on 22, the vendor engineer logs in
from 127.0.0.1, the firewall session ends at the end of the window. Same record kinds, including the loopback
login, and the same SIEM analytic fires on it (a benign positive the trainee closes with the change). Pivots: the deploy key fingerprint (nst11, nst13, nst15), the relay address (nst12, nst16), the build
server's address.

The solo twin runs on RocketStack only: its EDR records Linux network connections; GlobalLogis's (Sophos) does
not.
