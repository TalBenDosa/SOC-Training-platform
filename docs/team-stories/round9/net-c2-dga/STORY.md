# net-c2-dga: command and control over a domain generation algorithm

Round 9, network C2. Team variant `net-c2-dga-dns-burst` (core), solo twin `net-c2-dga-wordlist-sysmon` (core).
Code: `src/app/(app)/dashboard/net-stories/net-c2-dga.ts`, test `net-c2-dga.test.ts` next to it.

## One-family plan

| Item | Value |
| --- | --- |
| Use case | Network-level C2 detection was missing from the team pool. This family covers C2 rendezvous through a DGA: malware asks for many generated names, most get no answer (NXDOMAIN), and one name that the operator registered resolves to the C2 address. |
| Catalog check | Team pool: no DGA story. The solo pool has `dns-tunneling`, which moves data inside DNS queries to one domain. That is a different technique (T1071.004) with a different signal (long encoded labels under one zone). This family is about the rendezvous: many dead names and one live one (T1568.002). Neither variant repeats the dns-tunneling plot. |
| Family id | `net-c2-dga`. Category `endpoint` (the BY_ID map in `src/lib/team/storyCategory.ts`; the family has no `cloud-` or `ai-` prefix). |
| Complexity | Both `core`, so they show at medium. |
| Companies | Team: nexacorp and medcore, the two companies whose stacks have a DNS server log (windows_dns and infoblox). Solo: nexacorp and globallogis, the two companies that run Sysmon. |
| Data sources | Team: DNS server query and response log (`dns` rows, rendered as Windows DNS Server Analytical event 257 at nexacorp and Infoblox NIOS `named` response lines at medcore), EDR process and network (MDE at nexacorp, SentinelOne at medcore), firewall TRAFFIC end (PAN-OS), Sentinel SecurityAlert. Solo: Sysmon 1, 22 and 3, firewall TRAFFIC end, Sentinel SecurityAlert. |
| Emitters | `mdeProcess`, `mdeNetwork` (mde.ts), `sysmonProcess`, `sysmonDns`, `sysmonNetwork` (sysmon.ts), `panConnection` (paloalto.ts), `sentinel()` (wave4-shared.ts). There is no DNS-server emitter, so the local helper `dnsAnswer()` builds `dns` rows in the shape that both DNS native modules read. |
| Native modules | All exist: windows_dns, infoblox, sysmon, mde, sentinelone, paloalto, sentinel_alert. No new module was needed. Schema cards: `docs/log-schemas/` (DNS, Sysmon, MDE, PAN-OS, Sentinel). |
| Admin reach | Team: the exercise admin gets it at medium on nexacorp or medcore. A named organisation on the default Environment (Azure) is offered it as well; no extra platform is needed. The round test checks this with TENANT_TEMPLATE and DEFAULT_ENV. Solo: Live Feed on nexacorp or globallogis. |

## Real cases this family is modelled on

- **Conficker C (2009)**: built 50,000 candidate domains a day across 116 TLD suffixes and queried 500 of them. Nearly every query got NXDOMAIN, and the NXDOMAIN volume was the practical detection (SRI addendum C, S6).
- **Necurs**: Microsoft's 2020 disruption predicted more than six million domains that the DGA would create over 25 months and had them blocked before registration (S7).
- **QakBot, Ursnif, Bazar and Conficker** are the procedure examples in MITRE T1568.002. The page's detection strategy looks for high-entropy names and bursts of NXDOMAIN from one host (S1).
- **SUNBURST / SolarWinds (2020)**: encoded DGA subdomains under avsvmcloud.com, then a CNAME answer that handed off to the second stage, after a 12 to 14 day dormancy (Mandiant S4, CISA AA20-352A S5). This shows that one answered name after the failures is the moment that matters.
- **Wordlist DGAs (Matsnu, Suppobox, Gozi)**: names joined from dictionary words. Gozi took its words from the US Declaration of Independence, and 74 percent of Suppobox names collide with real registered domains (Plohmann et al., USENIX Security 2016, S13). Dictionary DGAs slip past character-entropy detectors (S15). The solo twin takes this path: the names do not look random, so the analyst has to rely on the failure count and the process, not on how the names look.

## Team variant: `net-c2-dga-dns-burst`, "DGA Call-Home: A Burst of Dead Names, Then One Answers"

### Premise

An HR employee (authored as d.cohen on WS-HR-1182 and re-homed to a roster person per session) has an unsigned helper, `pqassist.exe`, in their roaming profile. Explorer starts it at sign-in. The helper looks up character-random names under .com, .net and .org. The company DNS server answers NXDOMAIN to twelve of them in about three minutes. The thirteenth name resolves to an address, and the same process opens TLS sessions to that address, which the firewall records. A tuned DNS Essentials analytic in Sentinel raises the case on the client address. The attacker wants a C2 channel that survives the takedown of any single domain. How the helper reached the profile is outside this story (see "not logged").

### Kill chain

| Step | Attacker action | ATT&CK | Source | Operation as logged | Actor as printed | Address | What this row alone tells the analyst |
| --- | --- | --- | --- | --- | --- | --- | --- |
| t01 | Helper starts at sign-in | (context, untagged) | EDR | MDE `ProcessCreated` / S1 `Process Creation` | the user, parent explorer.exe | workstation | An unsigned binary is running from AppData\Roaming. |
| t03 to t14 | Walks the generated list | T1568.002 | DNS server | Win DNS 257 RCODE 3 / Infoblox `NXDOMAIN` | client address | workstation to DNS server | Twelve external names with no answer from one client, at irregular gaps of 9 to 22 s. |
| t15 | One generated name answers | T1568.002 | DNS server | 257 RCODE 0 / `NOERROR` with answer | client address | workstation | The C2 address appears for the first time. |
| t16 | Helper connects to it | T1071.001 | EDR | `ConnectionSuccess` to :443, RemoteUrl = the live name | pqassist.exe | workstation to C2 | Ties the DNS client address to the process. |
| t17, t18 | Short TLS sessions | T1071.001 | Firewall | TRAFFIC `end`, app ssl, allow | srcuser = the user | workstation to C2 (NAT egress) | Two sessions of 34 s and 31 s to the address that was just resolved. The firewall log has no domain. |
| t19 | Analytic fires | T1568.002 | Sentinel | SecurityAlert "Detect excessive NXDOMAIN DNS queries - Static threshold based (ASIM DNS Solution)" | CompromisedEntity = client address | n/a | Lists the 12 names, the count 12 and the threshold 10. |

### What is deliberately not logged

- **Delivery and installation of the helper**: no row. The story begins when the helper runs. The analyst can still prove the host is compromised from the process, the DNS and the sessions, and Tier-3 should flag the unknown entry point as an open scope question.
- **DNS analytic logging is off by default on Windows DNS Server** (S2). The story assumes the SOC turned it on, which is a precondition at nexacorp. Infoblox query and response logging is also a configured option.
- **The content of the C2 traffic**: TLS, so the firewall sees only bytes and duration, and the EDR sees only the connection.
- **The firewall TRAFFIC log has no domain field** (S18). The pivot from name to session goes through the DNS answer address, which must equal the firewall `dst`.

### Benign look-alike

Rows tb1 to tb3 come from another desk (s.patel on WS-ACC-4477), 25 minutes earlier. They show the same DNS record shape, RCODE 3 / NXDOMAIN and the same severity. They are Chrome's intranet redirect detector: at browser start it asks for three random single-label names of 7 to 15 letters (S11, policy S11b). The Windows resolver appends the primary DNS suffix (S12), so the company's own zone answers them: `AA=1` and `Zone=nexacorp.com` at nexacorp, the company domain at medcore. How to tell them apart by context: three names at the same instant, all under the internal domain, nothing resolves afterwards and no session follows. The attack rows are external TLDs, spread over minutes, followed by a NOERROR and TLS.

### Pivots

| Value | Rows |
| --- | --- |
| Client workstation address | t01 (src), t03 to t15 (DNS client), t16 LocalIP, t17/t18 `src`, t19 CompromisedEntity, Entities and DisplayName |
| C2 address 203.0.113.191 (re-drawn per render) | t15 answer, t16 RemoteIP, t17/t18 `dst` |
| Live name rkxwqvzmtbhpnl.com | t15 query, t16 RemoteUrl |
| Process pqassist.exe, pid 7316, path | t01, t16 InitiatingProcess* |
| The 12 failed names | t03 to t14 queries, t19 Custom Details DNSQueries (same names, same order) |
| User | t01, t16, t17/t18 `srcuser` |

### Roles

- **Tier-1**: sees the Medium alert, opens the DNS log for the client address and finds twelve NXDOMAINs to external random names. Has to rule out the Chrome probe rows that are also NXDOMAIN, then escalates.
- **Tier-2**: finds the NOERROR right after the failures and pivots the answer address to the EDR network row and the firewall sessions. Names the process and its path and establishes that the host is beaconing to C2.
- **Tier-3**: scope. Are other clients asking for any of the 12 names or connecting to the C2 address? None do. Is the helper unsigned and in the roaming profile? It is, which suggests it may follow the user to other machines. The entry point is unknown.
- **SOC Manager**: approves isolating the workstation and blocking the C2 address at the firewall. The hard call: the host belongs to HR and is in use. Blocking only the address while leaving the host connected means the DGA will find the next live name, and the generated names cannot all be blocked ahead of time.

## Solo twin: `net-c2-dga-wordlist-sysmon`, "Wordlist DGA: Dictionary-Word Domains from a Tray App"

### Premise

A sales employee (a.kaplan on WS-SALES-1876) runs a tray app, `notesnap.exe`, from AppData\Local\Programs. It looks up names built from whole and clipped dictionary words, which do not look random, so an entropy rule would miss them. Sysmon Event 22 ties every failed lookup (QueryStatus 9003) to that one process. One name resolves, and Sysmon Event 3 and the firewall show the session. The DNS Essentials "Potential DGA" static-threshold analytic, tuned by the SOC, raises it. The twin shares the class (DGA rendezvous) with the team variant and nothing else: a different person, host, process, names, C2 address, evidence path (endpoint Sysmon instead of the DNS server) and analytic.

### Kill chain

| Step | Action | ATT&CK | Source | Operation | Actor | Address | Learnable alone |
| --- | --- | --- | --- | --- | --- | --- | --- |
| s01 | Tray app starts | (context) | Sysmon | Event 1 | the user, parent explorer.exe | workstation | Unsigned, user-writable path, ProcessGuid. |
| s04 to s13 | Wordlist names, no answer | T1568.002 | Sysmon | Event 22, QueryStatus 9003 | Image notesnap.exe, same ProcessGuid | workstation | Ten failed lookups from one process. |
| s14 | One name resolves | T1568.002 | Sysmon | Event 22, status 0, QueryResults = the address | same process | workstation | C2 address. |
| s15 | Connects | T1071.001 | Sysmon | Event 3 to :443 | same process | workstation to C2 | Process-level proof. |
| s16 | Session ends | T1071.001 | Firewall | TRAFFIC end, ssl | srcuser | workstation to C2 | 42 s, bytes. |
| s17 | Analytic fires | T1568.002 | Sentinel | "Potential DGA(Domain Generation Algorithm) detected via Repetitive Failures - Static threshold based (ASIM DNS Solution)" | client address | n/a | 10 names, count 10, threshold 8, Query Period 10 days. |

### Not logged (solo)

Sysmon Event 3 is off in the default configuration (S3); the story assumes a SOC configuration that enables it. Delivery is not shown. TLS content is not visible. Sysmon Event 22 depends on the Windows DNS client: a process that does its own DNS would not appear.

### Look-alike (solo)

Rows s02 and s03: signed msedge.exe in Program Files resolves `d2k7x9qm4fz1ab.cloudfront.net`. A CloudFront distribution's assigned name is "d" plus random characters under cloudfront.net (S14). The address 52.84.150.23 is in Amazon's published CLOUDFRONT range 52.84.0.0/15 (ip-ranges.json). It is random-looking but ordinary: one lookup, answered first time, by the browser. The same Event 22 / Event 3 shape as the attack rows.

### Pivots (solo)

ProcessGuid {6f2c41a8-3d1e-...} and Image path (s01, s04 to s15); C2 address (s14 QueryResults, s15 DestinationIp, s16 dst); the 10 names (s04 to s13, s17 DNSQueries); client address (all rows, s17 CompromisedEntity).

## Sources

S1 to S18 are listed with URLs in `evidence.json`.
