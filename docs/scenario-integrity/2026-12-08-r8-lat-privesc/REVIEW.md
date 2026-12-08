# Scenario integrity review: solo round 8, lateral movement and privilege escalation

Run 2026-12-08, worktree C:/dev/soc-latpe (feat/solo-lat-privesc), mode fix. Companies: nexacorp (MDE), medcore (SentinelOne), globallogis (Sophos).
Stories: lat-local-admin-reuse, lat-winrm-hop-chain, pe-weak-service-system, pe-ad-delegated-group-add.
Also reviewed: the two engine changes on the branch (attackStories.ts realm harvest, windows_security.ts machine SIDs).

Kit (integrity.sh) before fixes: 0 errors, 0 warnings on all four stories. All remarks below come from the professional read of the source and of rows rendered on all three companies.

## Engine changes on the branch

| change | verdict |
|---|---|
| attackStories.ts: realm harvest skips story host names | Correct. A local account's realm (TargetDomainName = the computer) is no longer rewritten to the company NetBIOS domain. Corpus sweep: across all ATTACK_STORIES, only the r8 stories have a *DomainName or DOMAIN\user token equal to a story host, so no other story changes. |
| windows_security.ts: machine-local accounts keep a per-computer machine SID | Correct. RID kept, one machine id per company+host, a Builtin-group member with MemberName "-" gets the same machine SID, group TargetSid untouched. Side-effect sweep over BENIGN_EVENTS, COMPANY_EVENTS and the scenario packs: one row (b_wev_10, a 4798 on WS-HR-1142) has a realm equal to its host, and it carries no SID field, so its render does not change. |

## lat-local-admin-reuse: PASS WITH REMARKS (fixed)

| id | area | row | problem | why | fix | status |
|---|---|---|---|---|---|---|
| INT-001 | log | lla2a/3a/4a | 4624 for the built-in Administrator over the network showed ElevatedToken %%1843 (No) | RID 500 is exempt from UAC remote restrictions, so its network logon gets a full token. That is why the reuse works. https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction | ElevatedToken %%1842 | fixed |
| INT-002 | log | lla2b/3b/4b | 5145 SubjectLogonId differed from the 4624 TargetLogonId of the same SMB session | One session, one logon id. The join an analyst makes from 5145 to 4624 broke | Same logonIdFor() on both | fixed |
| INT-003 | order | lla10 | Only the SAM hive was saved | The SAM hashes are encrypted with the boot key in the SYSTEM hive, so a real dump saves both. https://attack.mitre.org/techniques/T1003/002/ | Added lla12 `reg.exe save HKLM\SYSTEM` | fixed |
| INT-004 | edr | lla2e/3e/4e | Alert name "PassTheHashRemoteServiceExecution" | An EDR sees an admin-share write and a service start. It cannot know whether a hash or a password was used, so the name stated the story's conclusion (C.4) | Renamed RemoteServiceFromAdminShare | fixed |
| INT-005 | log | lla46/lla48 | cmd.exe rows carried `net user ... /add` as cmd.exe's own command line, and there were two cmd instances | cmd.exe's command line is `cmd.exe /c ...`. Two cmd pids under one service also left the alert's parent ambiguous | One `cmd.exe /c net user ... & net localgroup ...` (pid 4480). Alert points at it | fixed |
| INT-006 | log | lla47/lla49 | 4720/4732 Subject SYSTEM had SubjectDomainName = the computer. The 4720 UPN rendered helpdesk.local@nexacorp.com and DisplayName was set | On a domain member, SYSTEM is COMPUTER$ in the domain realm. A local SAM account has no UPN ("-") and DisplayName is "<value not set>" (%%1793). https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720 | SubjectDomainName NEXACORP (re-homed), SubjectLogonId 0x3e7, UPN "-", DisplayName %%1793 | fixed |
| INT-007 | log | lla4a | Two rows shared id lla4a (the hop's 4624 and the account alert) | Duplicate ids break the answer key and pivots | Alert renamed lla4f. Test now asserts unique ids | fixed |
| INT-008 | world | lla04 | Look-alike named WorkstationName "WS-OPS-2214" literally. That field is not re-homed, so a NexaCorp host showed in MedCore/GlobalLogis rows, and on nexacorp it collided with the hop-1 victim WS-OPS-2214 | No cross-company leak; one host, one role | Removed the literal workstation name. The row keeps the technician's IP | fixed |
| INT-009 | log | lla04, lwh10, pdg10, pdg20 | RDP type 10 4624 rendered ProcessId of winlogon but ProcessName "-" | The emitter writes "-" when no processName is passed, which overrides the native default. A type 10 logon is made by winlogon.exe | processName winlogon.exe on these rows. Emitter default left as is (see Open) | fixed |
| INT-010 | order | lla49/lla4f | 4732 came 5 s after the 4720 although one cmd ran both | Timing should follow the command | 4732 at +1 s, alert at +3 s | fixed |

Verified as correct: 4624 type 3 NTLM fields (NtLmSsp, NTLM V2, KeyLength 128, LogonGuid zeros, Subject NULL SID), ADMIN$ 5145 WriteData (0x2, %%4417) then 7045 demand-start LocalSystem from %SystemRoot%\Temp (the remote-service pattern, https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145), per-host machine SIDs, the LSASS read kill on the finance desktop with nothing from that pid afterwards, the look-alike client push (Kerberos, domain account, ccmsetup).

## lat-winrm-hop-chain: PASS WITH REMARKS (fixed)

| id | area | row | problem | why | fix | status |
|---|---|---|---|---|---|---|
| INT-011 | world/engine | lwh10 (also pdg10, core-stories/endpoint.ts) | The authored VPN-pool address 10.10.200.x was remapped into the office /24 (10.10.20.57 on nexacorp, 192.168.10.57 on medcore) while the description still said "an address in the VPN pool" | The decisive tell (a late RDP from the VPN pool) became false. NexaCorp's own noise uses 10.10.200.0/24 for GlobalProtect | Engine: remapIp keeps 10.10.200.x as <two subnet octets>.200.x on every company. Test asserts it on all three | fixed |
| INT-009 | log | lwh10 | see above | | | fixed |

Verified: hop order (Kerberos 4624 type 3 from the previous hop before each wsmprovhost.exe -Embedding under svchost), the backup file created by sqlservr.exe before the C$ read, exfil size after the read, and the vssadmin kill with nothing from that pid afterwards.

## pe-weak-service-system: PASS WITH REMARKS (fixed)

| id | area | row | problem | why | fix | status |
|---|---|---|---|---|---|---|
| INT-012 | log/engine | pws01 vs pws15 | The look-alike ftsync.exe (four days earlier) and the restarted ftsync.exe rendered with the same pid on all three EDRs | A stop and start is a new process. The instance split refused to separate them because the alert on one of two cmd.exe instances could not resolve its parent | Merged the two cmd.exe into one (INT-013). The split now applies. Test asserts different pids | fixed |
| INT-013 | log | pws20/pws22/pws24 | Same as INT-005 | | One `cmd.exe /c net user ... & net localgroup ...` | fixed |
| INT-014 | log | pws21/pws23 | Same as INT-006 | | | fixed |
| INT-019 | log/engine | pws15, pws16, pws20, pws25 | The native records of the restarted service (every EDR, and Sysmon) carried the vendor's signed hash, not the unsigned file the user wrote. That erased the story's decisive tell | The thread pass kept one hash per host+path, so the first hash seen (the look-alike's vendor build) won. A binary overwritten on disk and run again has two hashes in real telemetry | `_proc-identity.ts`: when the story's file rows write two different hashes to one path and the image is split into instances, each instance keeps its own row's hash. Everywhere else one hash per path stays (lolbins and webshell-rce still normalise). The gates in `endpointConsistency.test.ts` allow exactly that case (one hash per run; two hashes only when both are writes the story shows). A story test asserts the unsigned hash on every product | fixed |
| INT-015 | log | pws30/pws31 | The new admin's 4624 was a console (User32) logon while j.chen sat at the desk. No logon id was shared with 4672, the subject was empty, and ElevatedToken was No | Using a new account from your own session is Secondary Logon (runas): LogonProcessName seclogo, ProcessName svchost.exe, Subject = the requesting user, full token for an admin, 4672 on the same logon id | seclogo, svchost.exe, subject j.chen (domain realm), %%1842, shared logon id | fixed |

Verified: the rename-then-write of a running service binary (a running image can be renamed but not overwritten), a standard user stopping and starting the service (the story states the service DACL allows it, and the user reads it with sc sdshow first), services.exe running the unsigned binary as SYSTEM, the SAM save kill (reg.exe, nothing from it afterwards; ftsync itself is not shown acting later), and the signed-updater look-alike.

## pe-ad-delegated-group-add: PASS WITH REMARKS (fixed)

| id | area | row | problem | why | fix | status |
|---|---|---|---|---|---|---|
| INT-016 | edr | pdg13 | The EDR alert said the group's "members hold administrative rights on servers", at High | An endpoint sensor sees net.exe group /add /domain. It does not know what a custom group grants (an identity product does), and adding a member from an IT support session is routine-looking, so Medium is the honest severity (no pop-up). The Sentinel identity alert pdg15 keeps High | Behaviour-only detail, Medium. Test now requires a pop only for High/Critical | fixed |
| INT-017 | log | pdg16 | klist purge mapped to T1550.003 Pass the Ticket | Purging your own tickets so the next TGT carries the new group is not ticket reuse | T1078.002 | fixed |
| INT-018 | log | pdg20/pdg21 | 4624 type 10 and 4672 on the file server did not share a logon id | Same session | Shared logonIdFor("pdg20") | fixed |

Verified: a 4728 with Subject = Member is right for delegated Write Members (net group /add /domain over SAMR, logged on the DC; Write Members lets the holder add any member, itself included). klist purge does drop the cached tickets, and the next request gets a TGT whose PAC holds the new group. Robocopy /B needs SeBackupPrivilege, which an SRV-Admins member (local Administrators on the server) holds in an elevated session; the 4672 shows it. 4729 removal ten minutes later on the same group SID.

## Engine and gate fixes made during the gate run

| id | file | problem | fix |
|---|---|---|---|
| INT-020 | `src/app/(app)/dashboard/noiseDeck.ts` | `backfill()` (the warm-up rows) ignored `avoidAlarmsOn`. The MedCore FP row mc_fp_003 (a Medium bulk AD password reset by admin.vandenberg) landed on WS-MED-IT-02, the desk of the running IT-seat attack (lat-winrm-hop-chain, pe-ad-delegated-group-add), and broke noiseTruth | The warm-up skips rows the deck is set to avoid, as `next()` does. Open: the live server path (`src/lib/dashboard/shiftTimeline.ts`) calls backfill before a story is dealt, so in production the warm-up can still put such a row on a desk that is attacked later. That belongs to the dashboard ops team |
| INT-021 | `src/lib/logs/native/sources/windows_security.qa.test.ts` | "one account, one SID" keyed accounts by name only, so the three machine-local Administrators (three computers, three SIDs, which is correct) failed it after the branch's machine-SID change | The key is realm + name when the realm is the writing computer |

## Kit leads dismissed

None. The kit raised no leads before or after the fixes.

## Open, for the builder or Tal

1. Emitter default (shared, not changed here): `winLogon` writes ProcessName "-" when none is passed, which hides the native winlogon/svchost default on every type 2/10/11 4624 in the catalog. Fix in `src/lib/sim/emitters/windowsSecurity.ts`, then re-run every story that uses it.
2. pws11 shows the rename as a file create of ftsync.exe.old. MDE would write FileRenamed with PreviousFileName. The engine only half supports `file_rename` (MDE only, PreviousFileName null), so this needs engine work across Falcon, S1 and Sophos.
3. `net user <name> /add` with no password (house "effects only" rule, also in round6-azure) would fail under a domain password-complexity policy. A decision for Tal: keep, or show a masked value.
4. No VPN gateway record backs "from the VPN pool" (there is no VPN emitter). A GlobalProtect/AnyConnect login row for the account from an outside address would make the tell checkable in a second source.
5. pe-ad-delegated-group-add on globallogis lands the file server on SRV-GL-SAP01 (server role mapping). It is readable but not a file server; a server-role question for the world-consistency owner.
6. Teaching coverage was not re-checked in this run (D.3); the techniques (T1021.002 remote service, T1574.010, T1098.007) should be confirmed against the lessons by soc-content-coverage-auditor.
