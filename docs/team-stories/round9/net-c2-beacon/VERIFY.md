# VERIFY: net-c2-beacon (round 9)

Stories: `net-c2-beacon-proxy-api-poll` (team, core, quantumbank, 29 rows) and
`net-c2-beacon-direct-tls-sni` (solo, core, nexacorp and globallogis, 23 rows). The sources (S1 to S19) are
listed in `evidence.json`.

## Level 1: each row on its own

| Rows | Record | Checked against | Result |
|---|---|---|---|
| ncb-03 to ncb-11, ncb-17 to ncb-20, ncb-22 to ncb-24, ncb-b02 to ncb-b04 | Zscaler ZIA NSS web feed | S12 field list, card `proxy-zscaler-zia.md` | Every key is a feed field; `requestmethod` GET/POST; `urlcategory` "Miscellaneous or Unknown" / "Professional Services" are ZIA category names on the card; `contenttype` application/json because the path holds `/api/`; `ssldecrypted` Yes (TLS inspection is on at the bank). The benign and attack rows have the identical key set (the test asserts it). |
| ncb-00, ncb-12 to ncb-16 | Falcon `ProcessRollup2` | card `edr-crowdstrike.md` 3b | String values, `\Device\HarddiskVolume3\...` image path, `TargetProcessId` / `ParentProcessId` join. Commands checked: `nltest /dclist:` (S14), the discovery list (S10). |
| ncb-01, ncb-b01 | Falcon `DnsRequest` | card 3c | `DomainName`, `IP4Records` with trailing `;`, `ContextProcessId` to the start row. |
| ncb-02 | Falcon `NetworkConnectIP4` | card | `ConnectionDirection` 0 (outbound), `RemoteAddressIP4` = the DNS answer. |
| ncb-21 | Falcon Alerts API v2 resource | card (Elastic `test-alert.log` key list) | `product` epp, `type` ldt, `severity_name` High, tactic/technique of T1033; `local_process_id` and `process_start_time` from the ncb-00 row. Name wording is unverified (Falcon names are not published). |
| ncd-01, ncd-14, ncd-16 | Sysmon event 1 | S11, card `host-sysmon.md` | Task Scheduler parent `svchost.exe -k netsvcs -p -s Schedule`; robocopy syntax (S13); tar flags (S16, bsdtar). |
| ncd-02 | Sysmon event 22 | S11 | `QueryResults` in `::ffff:` form with `;`. |
| ncd-04, ncd-15, ncd-b01 | Sysmon event 3 | S11 | Initiated true, port 443 / 445. |
| ncd-16a | EDR alert (authored as Falcon, rendered as the company's EDR: MDE AlertEvidence at NexaCorp, Sophos detection at GlobalLogis) | cards of the three EDR modules | Names the process, its folder, hash and command line; the title is descriptive and unverified. Comes after the tar row it describes (asserted in the test). |
| ncd-03, ncd-12 | Windows DNS analytic 257 | S15, card `dns-windows.md` | Event 257 RESPONSE_SUCCESS; analytic logging is not on by default (stated in STORY.md). |
| ncd-05 to ncd-11, ncd-13, ncd-17, ncd-18, ncd-b02 to ncd-b04 | PAN-OS TRAFFIC end (nexacorp) / FTD 430003 (globallogis) | S3, cards `fw-paloalto.md`, `fw-cisco.md` | `bytes_sent` / `bytes_received` / `elapsed` (PAN), `InitiatorBytes` / `ResponderBytes` (FTD); no hostname is claimed from a TRAFFIC record (PAN-OS TRAFFIC has none). |

All 52 rows render natively with zero `validateNative` violations on every listed company (round test).

Known module-level blind spots (not story defects, left as they are): PAN `packets` derive from bytes and
run low for the large sessions; the Windows DNS server `Computer` renders `DC01.nexacorp.com`; ZIA
`department` renders "None".

## Level 2: the logs as a story

- **Tier-1 first sign without the answer.** Two ways in: the Falcon alert (High) on the desk, or the stream
  of ZIA rows from one desk to one uncategorised host with a browser user agent. The trap is real: the
  LedgerLine rows are the same record, the same "API poll" shape, also small JSON and also repeating, on the
  same proxy. They differ by context only: their own product user agent, a business category, several desks,
  the signed agent in Falcon.
- **Every kill-chain step provable.** Process start (ncb-00) -> lookup (ncb-01) -> connect (ncb-02) ->
  check-ins (ncb-03 to ncb-10) -> large response (ncb-11) -> five discovery children of the same rundll32
  (ncb-12 to ncb-16) -> POST (ncb-17) -> quicker GETs (ncb-18 to ncb-20) -> alert (ncb-21) -> POST (ncb-22)
  -> GETs again (ncb-23, ncb-24). Pivot values match: `serverip` = `RemoteAddressIP4` = `IP4Records`; the
  process id chain; one user agent; one URL (asserted in the test).
- **Physically possible order.** The DLL host starts before it resolves; it resolves before it connects; the
  large response comes before the commands; the POST after them; the alert after the commands it describes.
- **No contradictions.** One host, one address, one user per variant after re-homing (the render shows
  l.brunner / WKS-QB-020 / 10.100.1.20 throughout, the benign agent on LAP-QB-4471 for m.huber).
- **No claim without a row.** Earlier drafts claimed an SNI host on a PAN TRAFFIC row and carried a firewall
  URL row; both were removed. Descriptions name no pid and no clock time.
- **Would the product alert like this?** Falcon raises behavioural detections on suspicious process trees;
  the exact name is not public, so it is descriptive and listed as unverified. No SIEM beaconing alert is
  authored: the real Sentinel template (S2) needs more than 30 events an hour with one dominant interval,
  more rows than the feed carries (R7).

### Finding: the team feed does not keep the cadence

`buildTeamTimeline` spreads the story over its band; in the medium render the story rows are 12 to 15 s
apart, with a few gaps of about 28 s or 42 s where feed noise sits between them. The authored about-60 s
rhythm and the quicker interactive phase are not visible in the team variant. What survives is enough to
prove the beacon (identical URL and user agent, sizes within a few bytes, one large response, uploads after
the commands, the process ties), but the interval argument itself is lost. A shared-engine change (keep
authored spacing for a periodic run to one destination, the way `keepAuthBursts` does for login bursts) is
proposed to Tal and not made here. On **hard** difficulty a pinned core story produced no rows at all; this
is the engine's difficulty draw (hard draws advanced), as designed.

### Fixes made while gating

- The solo twin had no row a SOC would be paged on (investigability gate). Added `ncd-16a`, an EDR detection on
  the staging chain; the upload that follows shows the detection did not stop it.
- The solo C2 address was already an attacker address in two other stories (reuse gate); moved to an address
  no story uses. The engine re-draws it per render anyway.
- The solo look-alike desk was not its user's own desk (story-consistency gate); moved to r.avraham's
  finance desk `WS-FIN-1193`.
- Two rows repeated an earlier row's description (technical-integrity repeat check); reworded.

## Team render (quantumbank, medium, seed `ncb-verify-1`)

Built with `buildTeamTimeline` and `nativeView`, story rows found by `answer.original_id`. Feed position,
time, gap from the previous story row, the neutral team description, then the native record (Falcon
records cut at 260 characters, ZIA rows as a compact line). Benign agent: m.huber on LAP-QB-4471. Victim
after re-homing: l.brunner on WKS-QB-020. The engine re-drew the C2 domain to
`edge.assets-kitecdn.example` and the address to 203.0.113.124.

```
##### quantumbank medium: 152 feed rows
16 ncb-b01__16 2026-01-01T08:03:37.969Z +0s edr dns_query host=LAP-QB-4471 | LAP-QB-4471 looked up api.ledgerline-data.example
     {"ComputerName":"LAP-QB-4471","ConfigBuild":"1007.3.0019807.1","ConfigStateHash":"3502006513","ContextBaseFileName":"llagent.exe","ContextProcessId":"264208343449","ContextThreadId":"171703444127","ContextTimeStamp":"1767254617.969","DnsRequestCount":"1",
17 ncb-b02__17 2026-01-01T08:03:51.022Z +13.053s proxy http_request host=LAP-QB-4471 | m.huber browsed to api.ledgerline-data.example
     ZIA datetime=2026-01-01 08:03:51 GET api.ledgerline-data.example/v2/entitlements/heartbeat req=588 resp=1174 serverip=203.0.113.140 ua=LedgerLine-Agent/7.4.2 (Windows NT 10.0;
19 ncb-00__19 2026-01-01T08:04:18.119Z +27.097s edr process_create host=WKS-QB-020 | explorer.exe started rundll32.exe on WKS-QB-020
     {"AuthenticationId":"5340505","AuthenticodeHashData":"9ec2039d9f0c79b87ec197070f2841dbfc83c13b73cb338e4ebf5485e02c8a37","CommandLine":"\"C:\\Windows\\System32\\rundll32.exe\" \"C:\\Users\\l.brunner\\AppData\\Local\\FontCache\\fntcache.dll\",DllRegisterSer
20 ncb-01__20 2026-01-01T08:04:30.449Z +12.33s edr dns_query host=WKS-QB-020 | WKS-QB-020 looked up edge.assets-kitecdn.example
     {"ComputerName":"WKS-QB-020","ConfigBuild":"1007.3.0019807.1","ConfigStateHash":"486292130","ContextBaseFileName":"rundll32.exe","ContextProcessId":"293681431622","ContextThreadId":"114413419451","ContextTimeStamp":"1767254670.449","DnsRequestCount":"1","
21 ncb-02__21 2026-01-01T08:04:45.556Z +15.107s edr net_connection host=WKS-QB-020 | WKS-QB-020 connected to edge.assets-kitecdn.example
     {"ComputerName":"WKS-QB-020","ConfigBuild":"1007.3.0019807.1","ConfigStateHash":"486292130","ConnectionDirection":"0","ConnectionFlags":"0","ContextBaseFileName":"rundll32.exe","ContextProcessId":"293681431622","ContextTimeStamp":"1767254685.556","Effecti
23 ncb-03__23 2026-01-01T08:05:13.112Z +27.556s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:05:13 GET edge.assets-kitecdn.example/cdn/api/v2/session req=418 resp=331 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
24 ncb-04__24 2026-01-01T08:05:28.477Z +15.365s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:05:28 GET edge.assets-kitecdn.example/cdn/api/v2/session req=421 resp=331 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
25 ncb-b03__25 2026-01-01T08:05:40.614Z +12.137s proxy http_request host=WKS-QB-012 | p.meier browsed to api.ledgerline-data.example
     ZIA datetime=2026-01-01 08:05:40 GET api.ledgerline-data.example/v2/entitlements/heartbeat req=591 resp=1174 serverip=203.0.113.140 ua=LedgerLine-Agent/7.4.2 (Windows NT 10.0;
28 ncb-05__28 2026-01-01T08:06:19.000Z +38.386s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:06:19 GET edge.assets-kitecdn.example/cdn/api/v2/session req=418 resp=333 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
29 ncb-06__29 2026-01-01T08:06:31.113Z +12.113s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:06:31 GET edge.assets-kitecdn.example/cdn/api/v2/session req=423 resp=331 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
30 ncb-07__30 2026-01-01T08:06:44.371Z +13.258s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:06:44 GET edge.assets-kitecdn.example/cdn/api/v2/session req=419 resp=332 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
31 ncb-b04__31 2026-01-01T08:06:59.741Z +15.37s proxy http_request host=LAP-QB-4471 | m.huber browsed to api.ledgerline-data.example
     ZIA datetime=2026-01-01 08:06:59 GET api.ledgerline-data.example/v2/entitlements/heartbeat req=588 resp=1174 serverip=203.0.113.140 ua=LedgerLine-Agent/7.4.2 (Windows NT 10.0;
33 ncb-08__33 2026-01-01T08:07:27.868Z +28.127s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:07:27 GET edge.assets-kitecdn.example/cdn/api/v2/session req=418 resp=331 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
34 ncb-09__34 2026-01-01T08:07:40.507Z +12.639s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:07:40 GET edge.assets-kitecdn.example/cdn/api/v2/session req=422 resp=334 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
35 ncb-10__35 2026-01-01T08:07:53.338Z +12.831s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:07:53 GET edge.assets-kitecdn.example/cdn/api/v2/session req=418 resp=331 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
38 ncb-11__38 2026-01-01T08:08:21.282Z +27.944s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:08:21 GET edge.assets-kitecdn.example/cdn/api/v2/session req=420 resp=245906 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
39 ncb-12__39 2026-01-01T08:08:33.748Z +12.466s edr process_create host=WKS-QB-020 | rundll32.exe started cmd.exe on WKS-QB-020
     {"AuthenticationId":"5340505","AuthenticodeHashData":"40c76f214a22a13cda12182d269d2fed42d9273c95e3f37ff71156a77ad68053","CommandLine":"C:\\Windows\\system32\\cmd.exe /C whoami /all","ComputerName":"WKS-QB-020","ConfigBuild":"1007.3.0019807.1","ConfigState
40 ncb-13__40 2026-01-01T08:08:47.866Z +14.118s edr process_create host=WKS-QB-020 | rundll32.exe started cmd.exe on WKS-QB-020
     {"AuthenticationId":"5340505","AuthenticodeHashData":"40c76f214a22a13cda12182d269d2fed42d9273c95e3f37ff71156a77ad68053","CommandLine":"C:\\Windows\\system32\\cmd.exe /C ipconfig /all","ComputerName":"WKS-QB-020","ConfigBuild":"1007.3.0019807.1","ConfigSta
41 ncb-14__41 2026-01-01T08:09:00.735Z +12.869s edr process_create host=WKS-QB-020 | rundll32.exe started cmd.exe on WKS-QB-020
     {"AuthenticationId":"5340505","AuthenticodeHashData":"40c76f214a22a13cda12182d269d2fed42d9273c95e3f37ff71156a77ad68053","CommandLine":"C:\\Windows\\system32\\cmd.exe /C systeminfo","ComputerName":"WKS-QB-020","ConfigBuild":"1007.3.0019807.1","ConfigStateH
42 ncb-15__42 2026-01-01T08:09:15.775Z +15.04s edr process_create host=WKS-QB-020 | rundll32.exe started cmd.exe on WKS-QB-020
     {"AuthenticationId":"5340505","AuthenticodeHashData":"40c76f214a22a13cda12182d269d2fed42d9273c95e3f37ff71156a77ad68053","CommandLine":"C:\\Windows\\system32\\cmd.exe /C nltest /dclist:quantumbank.ch","ComputerName":"WKS-QB-020","ConfigBuild":"1007.3.00198
45 ncb-16__45 2026-01-01T08:09:57.685Z +41.91s edr process_create host=WKS-QB-020 | rundll32.exe started cmd.exe on WKS-QB-020
     {"AuthenticationId":"5340505","AuthenticodeHashData":"40c76f214a22a13cda12182d269d2fed42d9273c95e3f37ff71156a77ad68053","CommandLine":"C:\\Windows\\system32\\cmd.exe /C net group \"domain admins\" /domain","ComputerName":"WKS-QB-020","ConfigBuild":"1007.3
47 ncb-17__47 2026-01-01T08:10:26.208Z +28.523s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:10:26 POST edge.assets-kitecdn.example/cdn/api/v2/session req=19214 resp=318 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
48 ncb-18__48 2026-01-01T08:10:38.930Z +12.722s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:10:38 GET edge.assets-kitecdn.example/cdn/api/v2/session req=417 resp=331 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
49 ncb-19__49 2026-01-01T08:10:51.299Z +12.369s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:10:51 GET edge.assets-kitecdn.example/cdn/api/v2/session req=419 resp=331 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
52 ncb-20__52 2026-01-01T08:11:33.544Z +42.245s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:11:33 GET edge.assets-kitecdn.example/cdn/api/v2/session req=418 resp=332 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
53 ncb-21__53 2026-01-01T08:11:48.720Z +15.176s edr edr_alert host=WKS-QB-020 | Alert: Discovery commands launched by rundll32 on WKS-QB-020
     {"agent_id":"dc7e663e8234c7a412bc03a5d0a84b2c","aggregate_id":"aggind:dc7e663e8234c7a412bc03a5d0a84b2c:91253442646","alleged_filetype":"exe","cid":"d4eaa1f99f1803c2cac7f32ca85cc11b","cloud_indicator":"false","cmdline":"\"C:\\Windows\\System32\\rundll32.ex
54 ncb-22__54 2026-01-01T08:12:03.011Z +14.291s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:12:03 POST edge.assets-kitecdn.example/cdn/api/v2/session req=41877 resp=318 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
55 ncb-23__55 2026-01-01T08:12:16.176Z +13.165s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:12:16 GET edge.assets-kitecdn.example/cdn/api/v2/session req=421 resp=331 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
57 ncb-24__57 2026-01-01T08:12:45.025Z +28.849s proxy http_request host=WKS-QB-020 | l.brunner browsed to edge.assets-kitecdn.example
     ZIA datetime=2026-01-01 08:12:45 GET edge.assets-kitecdn.example/cdn/api/v2/session req=418 resp=333 serverip=203.0.113.124 ua=Mozilla/5.0 (Windows NT 10.0; Win64; x64
##### quantumbank hard: 100 feed rows
```

## Gate note

`intelStory.test.ts` ("an address whose released row states a country or network reads the same in the
lookup") fails after this family is registered and passes on the base. The failing row is not in this family:
adding two stories changes which story the solo test shifts draw (seeds 1 to 3), and the shift for
rocketstack / medium / seed 3 now draws `rocketstack-chain-a`, whose Tor sign-in address is labelled
"Tor exit relay" by the intel lookup (`src/lib/edr/iocIntel.ts`) while the rows state "tor exit node"
(`src/lib/sim/docAddresses.ts`). A pre-existing wording mismatch in the shared engine, exposed by the draw;
not changed here (shared files, parallel builders).
