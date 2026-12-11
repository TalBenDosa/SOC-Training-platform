# Scenario integrity: Tal's decisions of the 2026-12-08 solo sweep

Branch `fix/scenario-integrity`, working tree only (not committed). Mode: fix.
Kit runs: `kit/` (before my fixes, on the caller's working tree) and `kit-final/` (after). Errors 0 in both; warnings 207 then 200. Compared with the sweep's `kit-final`, the only new leads left are EDR-01 "alert names a process no earlier row ran" on chain rows, all dismissed below.

## 1. Dealing rule (INT-010 / INT-011)

`storyFitsOrg` now gates solo dealing (`soloShift.soloCandidates`), the test kit (`playShift`), the realism live collector and Team Training's own-products path. Measured per company and level (fixed draw plus five seeded draws, to check the fit does not depend on the variation layer):

| company | solo easy / medium / hard | team easy / medium / hard | newly dropped |
|---|---|---|---|
| nexacorp | 15 / 47 / 21 | 13 / 36 / 33 | none |
| rocketstack | 12 / 44 / 17 | 11 / 33 / 27 | cloud-aws-sso-device-code-analyst (solo), cloud-aws-sso-device-code-admin (team) |
| medcore | 14 / 42 / 21 | 13 / 29 / 27 | none |
| globallogis | 15 / 43 / 19 | 11 / 33 / 29 | none |
| quantumbank | 10 / 34 / 8 | 11 / 30 / 22 | ai-deepfake-exec-call-payment-fraud (solo) |

- No level is thin; the smallest pool is quantumbank solo hard with 8, unchanged by the rule.
- The fallback `fitting.length ? fitting : all` cannot fire: every pool keeps at least 8 fitting stories, and the fit is stable across draws (no story fits on one seed and not another).
- edge-vpn-cve-exploit and esxi-ransomware were already excluded by the old lock rule (dropped on nexacorp, medcore, globallogis hard under both rules).
- impossible-travel-basic without rocketstack: the kit shows it on nexacorp, medcore, globallogis, quantumbank, and the relabel errors of the sweep (evt_itb_08/09 as Google Workspace) are gone.
- Fixed in the test kit (INT-111): the fit check drew from the shift's seeded `Math.random`, so any added row reshuffled the whole 45-shift sample. It now uses a fixed draw, as production does.

Verdict: PASS.

## 2. blend_note (INT-020)

Each moved row is an attack step, not a look-alike:

| row | why it is the attack |
|---|---|
| evt_sc_01_update_dl | the download of the trojanised package (delivery of the supply-chain compromise) |
| evt_sc_02_install | the trojanised installer running (the caller's list says evt_sc_01c; the diff moves evt_sc_02_install, which is the right row) |
| mfa_01_signin_fail_01 | first of the nine scripted failures from the attacker's address |
| mfa_03_push_denied_01 | first denial of the attacker's push flood |
| asrep_05_impacket_tool | GetNPUsers.py itself |
| ntlm_03_victim_smb_session | the victim's SMB session to the poisoner, the captured authentication |
| k8s_01_kubectl_exec | the stolen CI token replayed from a hosting address |
| k8s_01b_pod_spec_review | the attacker's discovery read, same source address |
| k8s_05_sts_verify | node role credentials used from outside AWS |
| oauth_02_mail_access_1 | the malicious app reading mail |
| aitm_06 | the AiTM proxy's sign-in with the relayed MFA |

ntlm_01_dns_nxdomain left as fp: right. The NXDOMAIN is the user's typo, not attacker activity. The inconsistency is ntlm_02 (the same lookup seen by Falcon), which is graded as attack: INT-122, decision for Tal.

Consumers checked: every path that strips `fp_explanation` by name now strips `blend_note` (solo wire is an allow-list, so it never had a way out; team `toPublicEntry`, `TEAM_ANSWER_FIELDS`, `KIND_COVER_SKIP`, ms_graph `ANSWER_FIELDS`, the scenarios page, `serverReport` and the leak test). Two guards did not know it: the R9 realism checker and `scripts/check-client-answer-leak.mjs`. Both fixed (INT-110). `isAttackEvent`, `reportEvidence.isDecoy`, `itVerify`, `storyTruth`, `variation`, `pace`, `noiseDeck`, `feedEngine` all key on `fp_explanation` and correctly ignore `blend_note`. `instantiateStory` substitutes names in it.

Side effect fixed (INT-108): asrep-roasting, oauth-consent, k8s-pod-escape and supply-chain lost or never had a benign look-alike. Added two new look-alike rows and explained the two baseline rows that already are the look-alike. INT-109: technique on the rows that became attack rows.

## 3. Chain slices and PAM rows

### medcore-chain-a: PASS WITH REMARKS
Order now: phish 08:08, macro PowerShell 08:14, C2 DNS 08:16, LSASS dump 08:27 (S1 suspicious, not mitigated), NTLM logon k.devries to EMR01 08:46:57, PSEXESVC 08:47:00, ransomware killed 08:49. Fixed INT-101 (elevation premise and S1 confidence) and INT-102 (logon seconds before the service install). Rendered on medcore: host and victim remap consistently (WS-NURS-044 / l.jansen in every record, WorkstationName included), 4624 type 3 NtLmSsp on EMR01's own Security log, 7045 in the System channel.

### globallogis-chain-b: PASS WITH REMARKS
mimikatz quarantined 07:40, reg save SECURITY 07:46, reg save SYSTEM 07:46:09, svc-wms logon 07:55, export 08:10, exfil 08:22. Fixed INT-103 (both hives) and INT-104 (password, not hash). Remark: how the attacker reached an Administrator console on the terminal is outside the story (kit lead dismissed).

### quantumbank-chain-a: PASS WITH REMARKS
One intrusion now: Outlook child beacon 08:31, PAN alert-only C2 08:34 (pan.action alert, real THREAT action value), MFA fatigue 08:55, CoreBanking token 09:15 on the same Okta externalSessionId. Remarks INT-120 (profile says FIDO2-only, decision) and INT-123 (Falcon severity and detect-only).

### quantumbank-chain-b: PASS WITH REMARKS
Vault checkout 11:00, RDS change 11:08, DLP block 11:20, PSM connect 11:27, Falcon logon 11:27:20, wevtutil killed 11:32. Fixed INT-105 (impossible RDS action), INT-106 (PSM station and address), INT-107 (logon type 10). Remark INT-121 (UserIsAdmin always 0 in the module).

### qb-swift-wire-fraud, qb-fraud-monitoring-tampering, qb-cyberark-mule-payout: PASS
`event.outcome` "success" on the four check-in / session-start rows is right: ECS allows success, failure, unknown (https://www.elastic.co/guide/en/ecs/current/ecs-allowed-values-event-outcome.html); the anomaly lives in `session.state` and `cyberark.session.recorded`. The CyberArk module renders them as 24 / 300 records, where outcome is not a field anyway.

### Stories touched by blend_note
| story | verdict |
|---|---|
| aitm-token-theft | PASS (look-alike elsewhere in the story; STORY-03 leads are context rows, as in the sweep) |
| ntlm-relay | PASS WITH REMARKS (INT-122) |
| asrep-roasting | PASS (INT-108 look-alike added) |
| k8s-pod-escape | PASS (INT-108, INT-109, INT-112) |
| mfa-fatigue | PASS (no company deals it in solo; edits are truth-only) |
| oauth | PASS WITH REMARKS (no look-alike, pre-existing, not touched by this change) |
| oauth-consent | PASS (INT-108 look-alike added) |
| supply-chain | PASS (INT-108, INT-109) |
| impossible-travel-basic | PASS WITH REMARKS (no look-alike, pre-existing) |

## Remarks

See `findings.json` (INT-101 to INT-123; 15 fixed, 4 open).

## Kit leads dismissed

- EDR-01 "alert names X but no earlier row ran it" on mc_a3b (rundll32), mc_a4 (taskhost), qb_b4 / qbwf9 / qbmp8 (wevtutil), ntlm_09 (rundll32): the alert is the first record of its own process; the engine adds the process start (src/lib/edr/processStart.ts). mc_a4's parent psexesvc now has its 7045 before it.
- EDR-01 "first story row on the host" gl_b1, qb_a1: initial access is outside the story (an attacker console on the terminal; an Outlook attachment, whose parent OUTLOOK.EXE is in the record).
- STORY-01 on the chain slices, the qb PAM stories, oauth and impossible-travel-basic: pre-existing, listed in the sweep (INT-030..034 area), not created by these changes.
- STORY-03 context rows (process trees, firewall legs) on ntlm-relay, aitm-token-theft, asrep-roasting: pre-existing, dismissed in the sweep.
- NATIVE-01 legacy raw warnings (asrep_01_mdi_alert, ntlm_03 on Sophos): coverage gaps, not relabels.

## Gates

- `npx tsc --noEmit -p .`: clean.
- `npx vitest run src/app/(app)/dashboard src/lib/dashboard src/lib/logs/native src/lib/edr src/lib/sim src/lib/team src/lib/logs/realism --maxWorkers=3`: 235 files, 2868 passed, 1 skipped, 0 failed. No snapshot updated.
- `check:client-answers` needs `.next/static` (a build); not run.
- Baseline at HEAD (scratch worktree, since removed): clientAnswerKeyGuard, intelStory, storyRoleWords, endpointConsistency, threatNames all pass with low load. With the caller's changes only intelStory failed for real (5 tests); the endpointConsistency / threatNames / storyRoleWords / clientAnswerKeyGuard failures reproduce only under heavy parallel load (timeouts), not as assertions.
