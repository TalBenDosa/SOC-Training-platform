# Solo scenario integrity sweep, 2026-12-08

- Repo: C:/dev/soc-integrity, branch fix/scenario-integrity (local, not pushed)
- Scope: solo (136 stories), mode fix
- Kit: `~/.claude/agents/soc-scenario-integrity/integrity.{sh,test.ts}`
- Runs: `kit/` (first run, original kit), `kit2/` (improved kit, before fixes), `kit-final/` (improved kit, after fixes)

## Numbers

| Run | Errors | Warnings |
|---|---|---|
| kit (original kit) | 191 | 730 |
| kit-final (improved kit + repo fixes) | 9 | 828 |

Warnings in kit-final: STORY-03 589, NATIVE-01 96, STORY-01 66, EDR-01 61, EDR-03 16.

Where the 191 errors went:

| Group | Count | Outcome |
|---|---|---|
| ORDER-02 child before parent | 71 | Kit false positive (see Kit changes). 0 real. |
| ORDER-03 action after prevention | 2 | Kit false positive (detect-only alerts read as prevented). |
| STORY-02 malicious word in benign | 4 | Kit false positive (vendor enum words). |
| ORDER-01 out of order | 1 | Real, fixed (INT-001). |
| EDR-01 alert with no host activity | 7 | 1 by design (sensor silence), 1 linked by IP, 5 self-grounded detections: now WARN leads. |
| NATIVE-01 no native record | ~100 | Re-split: legacy raw under its own product is WARN (coverage gap list below). Relabelled over the authored raw is ERROR: 9 left, all one root cause (INT-010, decision for Tal). |
| EDR product-name rewrite (found by review, not kit) | 31 rows | Real, fixed (INT-003). |
| Sentinel alert rows rendered blank | 3 | Real, fixed (INT-002). |

## Root causes

1. **RC-1 Stack relabel over a record the product cannot write.** Solo dealing checks only `storyHonoursLocks` (src/lib/dashboard/soloShift.ts:112), not `storyFitsOrg`. A story authored for one product (FortiGate admin login, Exchange UAL, MDO) is dealt to a company whose stack has another product, and the row is relabelled while its raw block stays the authored product. 9 errors in kit-final, plus mfa-fatigue on rocketstack (Exchange and SharePoint rows shown as Google Workspace, not caught by the kit because a native record exists). Decision for Tal (INT-010, INT-011).
2. **RC-2 EDR product-name rewrite was too greedy.** The bare "Defender" pair rewrote Microsoft Defender for Identity / Office 365 / Cloud Apps / Cloud into the company EDR ("SentinelOne Singularity for Identity"). Fixed (INT-003). A sibling bug in `rewriteProductText`: under an MDE stack "Windows Defender flagged ..." became "Windows Microsoft Defender for Endpoint flagged ...". Fixed (INT-004).
3. **RC-3 Workload identities re-homed onto people.** `NON_HUMAN_RE` did not know GCP service accounts, so `data-pipeline-sa@...iam.gserviceaccount.com` became person j.lee. Fixed (INT-005).
4. **RC-4 Attack steps authored with `fp_explanation`.** `groundTruth.isAttackEvent` treats any row with fp_explanation as not attack, and `reportEvidence.ts` then counts values unique to that row as decoys. Eleven real attack steps are authored that way. Grading risk. Decision for Tal (INT-020).
5. **RC-5 Company chain slices (20 x 4-row "core" stories in companyProfiles.ts)** have causality gaps and no look-alikes. Not edited (these arrays feed other consumers). Listed (INT-030..INT-034).
6. **RC-6 Native coverage gaps.** Rows with no native module stay in the legacy raw view. By design, but some rows claim a product (S1, Sophos) for a record that product never writes. Listed (coverage table).

## Fixes (commits on fix/scenario-integrity)

| Id | Commit | Change |
|---|---|---|
| INT-001 | bd4ed33a | esxi-ransomware: the ten SSO spray sample rows moved before their summary row (ORDER-01). |
| INT-002 | 6c9f6edb | impossible-travel-basic evt_itb_07, linux-privesc-suid lpe_10, dns-tunneling evt_dns_03: added ProductName / ProviderName / Tactics so `isSentinelSecurityAlert` holds and the SecurityAlert record renders. |
| INT-003 | 50eb0751 | attackStories.ts instantiate: "Defender for Endpoint" added to EDR_PRODUCT_NAMES; Defender for Identity, Office 365, Cloud Apps, Cloud, IoT and XDR (with and without "Microsoft ") are parked behind private-use markers before the bare "Defender" pair runs. Scan: 31 bad rewrites before, 0 after. |
| INT-005 | 92655826 | nonHuman.ts: `*.gserviceaccount.com` and `*-sa` / `*_sa` / `*.sa` accounts are non-human. gcp-sa-key-theft keeps its SA and re-homes only the developer. |
| INT-004 | 76f9add9 | stack.ts rewriteProductText: the built-in AV names (Windows Defender, Defender Antivirus, ...) are kept under every EDR, MDE included. Test added in stack.test.ts. |

Gates after the fixes: `tsc --noEmit` exit 0; vitest over the four dashboard gate files, src/lib/logs/native and src/lib/sim: 93 files, 760 tests passed (rerun after INT-004, see final note).

## Per-story verdicts (professional review)

Reviewed: the stories with real errors plus 16 samples across categories. Order, logs, EDR match and teaching checked on the rendered timeline (scratch dumps of instantiateStory + nativeView per company).

| Story @ company | Cat | Verdict | Remarks |
|---|---|---|---|
| esxi-ransomware @ medcore | ransomware | PASS WITH REMARKS | INT-001 fixed. EDR-01 on evt_12_edr_silence is a sensor-silence alert by design. |
| impossible-travel-basic @ all | identity | PASS WITH REMARKS | INT-002 fixed. On rocketstack evt_itb_08/09 (Exchange UAL) shown as Google Workspace: INT-010. |
| linux-privesc-suid @ rocketstack | endpoint | PASS WITH REMARKS | INT-002 fixed. lsp_14b cron syslog labelled auditd (INT-041). |
| dns-tunneling @ nexacorp | network | PASS WITH REMARKS | INT-002 fixed. dns_06 Sentinel incident has no native module (legacy view). |
| edge-vpn-cve-exploit @ nexacorp, medcore, globallogis | exploit | FAIL (decision) | INT-010: FortiGate admin login evt_02/evt_03 shown as Palo Alto / Check Point / FTD, hostname FGT-VPN-01 under a Palo Alto label. |
| ai-deepfake-exec-call-payment-fraud @ quantumbank | AI | PASS WITH REMARKS (decision) | INT-010: aidf6 MDO record shown as Proofpoint. |
| gcp-sa-key-theft @ rocketstack | cloud | PASS (after fix) | Was FAIL: SA re-homed to a person. INT-005 fixed. Google SCC rows legacy view. |
| kerberoasting @ medcore | AD | PASS WITH REMARKS | MDI label was rewritten to the EDR name (INT-003 fixed); MDI alerts stay legacy view. |
| ntlm-relay @ globallogis | AD | PASS WITH REMARKS | cs() tree rows have one-line descriptions; no EDR alert on the comsvcs lsass dump; cleartext svc-deploy password appears after an lsass dump; ntlm_03 victim SMB session is authored with fp_explanation (INT-020). |
| dcsync @ nexacorp | AD | PASS WITH REMARKS | "Windows Defender flagged ..." read "Windows Microsoft Defender for Endpoint flagged ..." (INT-004 fixed). Rendered wdhelper.exe pid looked the same (1900) on both runs while authored pids are 4872 / 5230 (INT-042, to verify). Internet RDP straight to a DC is a teaching shortcut. Defender "NotBlocked" keeps the attack going: consistent. |
| phishing-malware @ nexacorp | email | PASS | |
| clickfix-fake-captcha @ medcore | endpoint | PASS WITH REMARKS | S1 has no RunMRU registry_set / file_access record (coverage). |
| usb-malware @ medcore | endpoint | PASS WITH REMARKS | USB PnP rows typed nac_allow (should read device_connect); S1 registry_set has no native record. Order and quarantine timing consistent. |
| lolbins @ globallogis | endpoint | PASS WITH REMARKS | Sysmon rows next to Sophos rows on the same host (two sensors, acceptable); chain certutil > regsvr32 > mshta consistent; ML/PE-A detection not blocked is consistent with the story. |
| webshell-rce @ quantumbank | web | PASS WITH REMARKS | Strong causality (WAF allow > IIS 200 > SQL audit > upload > w3wp child > Falcon alert). W3CIISLog rows (9) have no native module. PCI ASV scan look-alike is good. |
| aws-key-leak-s3-exfil @ rocketstack | cloud | PASS WITH REMARKS | GitHub Advanced Security row legacy view. |
| aitm-token-theft @ nexacorp | identity | FAIL (grading) | aitm_06_entra_signin, the AiTM proxy sign-in, is authored with fp_explanation and grades as a decoy (INT-020). |
| helpdesk-mfa-reset @ nexacorp | identity | PASS WITH REMARKS | WS-SALES-1876 used as an AVD host; IP 10.10.20.5 vs .224 for the same host (INT-043). |
| mfa-fatigue @ rocketstack | identity | FAIL (decision) | MailItemsAccessed, SharePoint FileDownloaded and Outlook inbox rule rows shown as Google Workspace on a Google Workspace company while the story says "Okta-federated Microsoft 365 tenant" (INT-011). Baseline mfa_00b reads "Okta sign-on policy Administrator role" on host aad.rocketstack.io (IDP rewrite artifact, INT-044). mfa_01 / mfa_03 first rows authored with fp_explanation (INT-020). |
| ai-llm-loader-public-api @ nexacorp | AI | PASS | Minor: no row shows the extraction itself. |
| ai-claude-shared-secret @ rocketstack | AI | PASS WITH REMARKS | Claude Enterprise and Thinkst Canary have no native module (legacy view). |
| ransomware @ globallogis | ransomware | PASS WITH REMARKS | File server re-homed onto warehouse terminal WH-TERM-005; Sophos network row; evt_04b user field t.braun on da-backup's TGT (INT-045). |
| medcore-chain-a, globallogis-chain-b, quantumbank-chain-a, quantumbank-chain-b, qb-cyberark-mule-payout | chain | PASS WITH REMARKS | INT-030..INT-034. |

Counts: 23 verdict lines (27 story/company pairs). PASS 3, PASS WITH REMARKS 17, FAIL 3 (edge-vpn-cve-exploit, aitm-token-theft, mfa-fatigue on rocketstack; all three need a decision from Tal, not a content fix).

## Remarks table

| Id | Area | Row | Problem | Why / source | Fix | Status |
|---|---|---|---|---|---|---|
| INT-001 | order | esxi evt_03a_sso_spray_01..10 | Sample rows after their summary | A summary of a burst comes after the burst | Rows moved | fixed bd4ed33a |
| INT-002 | native | evt_itb_07, lpe_10, evt_dns_03 | Sentinel alert row had no SecurityAlert identity, rendered as legacy | SecurityAlert schema: https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityalert | ProductName, ProviderName, Tactics added | fixed 6c9f6edb |
| INT-003 | world | 31 rows in 10 stories | "Defender for Identity" etc. rewritten to the company EDR | MDI, MDO, MDCA are separate products: https://learn.microsoft.com/defender-for-identity/what-is | Marker protection | fixed 50eb0751 |
| INT-004 | world | dcsync evt_dc_02 (any MDE company) | "Windows Microsoft Defender for Endpoint flagged" | Built-in AV keeps its name | BUILTIN_AV kept under MDE | fixed 76f9add9 |
| INT-005 | world | gcp-sa-key-theft | Service account re-homed to person j.lee | GCP SA format: https://cloud.google.com/iam/docs/service-account-overview | NON_HUMAN_RE | fixed 92655826 |
| INT-010 | stack | edge-vpn evt_02/03; itb_08/09 (rocketstack); aidf6 (quantumbank) | Row relabelled to a product that cannot write the authored record | soloShift.ts:112 uses storyHonoursLocks only | Decision: lock these stories to their product, or use storyFitsOrg in solo dealing | open (Tal) |
| INT-011 | stack | mfa-fatigue @ rocketstack | M365 mail and SharePoint rows shown as Google Workspace | rocketstack runs Google Workspace | Decision: exclude rocketstack, or author a GWS variant | open (Tal) |
| INT-020 | grading | aitm_06, ntlm_03, asrep_05, k8s_01, k8s_01b, k8s_05, mfa_01_*_01, mfa_03_*_01, oauth_02_mail_access_1, evt_sc_01/02 | Attack steps with fp_explanation grade as non-attack, their values as decoys | groundTruth.isAttackEvent; reportEvidence.ts blamedDecoys | Move the text to an analyst-note field, keep the rows as attack | open (Tal) |
| INT-030 | story | medcore-chain-a | Ransomware on EMR01 with no credential theft or lateral logon before it; "mitigated" with 847 files encrypted | Kill-chain causality | Add prerequisite rows | open |
| INT-031 | story | globallogis-chain-b | mimikatz quarantined, the svc-wms hash used 15 minutes later | A quarantined tool yields no hash | Show partial run or other source of the hash | open |
| INT-032 | story | quantumbank-chain-a | MFA fatigue mixed with an unrelated Outlook dropper | One story, one intrusion path | Split or link | open |
| INT-033 | story | quantumbank-chain-b | wevtutil by a.keller on ADMIN01 with no logon | Every action needs a session | Add 4624 | open |
| INT-034 | native | qb-cyberark-mule-payout | "event.outcome": "anomalous" | ECS allows success, failure, unknown: https://www.elastic.co/guide/en/ecs/current/ecs-allowed-values-event-outcome.html | Use "unknown" plus a risk field | open |
| INT-041 | native | linux-privesc-suid lsp_14b | cron syslog labelled auditd | Different sources | Relabel | open |
| INT-042 | edr | dcsync evt_dc_02a / 04a | Rendered pid looked identical across two runs | Authored 4872 / 5230 | Verify the EDR pid remap | open |
| INT-043 | world | helpdesk-mfa-reset | Same host two IPs | One host, one IP per shift | Align | open |
| INT-044 | world | mfa-fatigue mfa_00b | Entra role baseline rewritten into "Okta sign-on policy Administrator role", host aad.* | IDP_TO_OKTA rewrite of "Conditional Access Administrator" | Lock baseline wording | open |
| INT-045 | story | ransomware @ globallogis evt_04b | user field t.braun on da-backup's TGT | TGT belongs to the requesting account | Fix user field | open |

## Kit leads dismissed

- ORDER-02 (all 71): the old check kept the latest time per pid and ignored baseline parents. A reused pid or a baseline parent row made every child look early.
- ORDER-03 r5lm08, r5pa08: detect-only alerts; the old check matched "quarantine.status" anywhere in the JSON.
- STORY-02 malicious-macro, clickfix, medcore-chain-a, ai-chat-harvest-extension: the word "malicious" is a real vendor value (ATT&CK technique names, S1 confidenceLevel, STIX malicious-activity).
- EDR-01 evt_12_edr_silence (esxi): sensor-silence alert, no activity is the point.
- EDR-01 qbmp8: host activity exists, linked by IP.
- EDR-01 mc_a4, gl_b1, qb_a2, qb_b4, r5fw07: the alert carries its own process and command line; now a WARN lead.

## Kit changes (C:/Users/Talma/.claude/agents/soc-scenario-integrity/integrity.test.ts)

- ORDER-02: a child is judged once, by its first row, and fails only if its parent pid on the same host has a process_create / process_start row (baseline included) later than that row. Alerts excluded.
- ORDER-03: action read from `edrFacts(e).detection?.action`, not from the whole JSON.
- STORY-02: vendor words removed before the test (ATT&CK "User Execution: Malicious ...", S1 confidenceLevel "malicious", STIX "malicious-activity").
- EDR-01: host activity counted by hostname or by the host's private src_ip. Self-grounded alerts and sensor-silence / tamper alerts are WARN.
- NATIVE-01: ERROR only when the row is relabelled to another product over the authored raw block; legacy raw under its own product is WARN. Teams, SharePoint, Exchange Online and OneDrive count as Microsoft 365.
- STORY-01: a look-alike is any row with fp_explanation that is expected_verdict fp or not an attack.
- Backup of the original: scratchpad integrity.test.ts.orig.

## Native coverage gaps (WARN, by design, listed)

- No module: Anthropic Claude Enterprise (aicld, aicas, aicak), Thinkst Canary, AWS Cost Anomaly Detection, AWS CloudWatch, GitHub Advanced Security, GitHub vcs (rscp2), Purview DLP non-rule-match (aicld8/14), Purview IRM (aicop8), AWS WAF named rows (aiag2-5), Azure Front Door (aiasb2/9), Google SCC (gcpkey_08/09), Graph Security incident (amia_08).
- Sentinel tables: W3CIISLog (webshell-rce, 9 rows), Sentinel incident (evt_efe_08, dns_06).
- MDI alerts (asrep_01, kerberoasting x2); TerminalServices (bf_05c, bf_06b).
- Module documents no such record: S1 registry_set (usb, bext, tik, clickfix RunMRU); file_access on all EDRs; Sophos network and Linux rows (linux-ssh-persistence, ntlm_03, ransomware evt_05, lpe_06); Windows Security 4779 (evt_00b); golden-saml rows; Entra audit rows (aiba6-8, mc_b3); Okta rsoc5; GWS rows.
- Remark: Sophos- or S1-labelled rows for records the product never writes are themselves unrealistic.

## Warnings (listed, not fixed)

- STORY-03: 589, mostly attack rows without MITRE (supporting telemetry) and 18 short descriptions on cs()-generated tree rows (asrep, ntlm, k8s).
- STORY-01: 66 stories without a benign look-alike (kit-final/integrity.md).
- EDR-01: 61 leads (self-grounded alerts; check how the attacker reached the host).
- EDR-03: 16 stories with endpoint execution and no authored EDR alert (dns-tunneling, scheduled-task-persistence, impossible-travel-basic, aitm-token-theft, helpdesk-mfa-reset, golden-saml, rocketstack-chain-b, medcore-chain-c, globallogis-chain-a, qb-fraud-monitoring-tampering, ai-shadow-chat-upload, ai-svg-invoice-lure, ai-mcp-tool-poisoning, ai-agent-public-pr-from-private-reads, cloud-gcp-startup-script-batch-vm, cloud-az-identity-vm-reach). The engine adds one at the first trigger; acceptable.

## Decisions for Tal

1. INT-010 / INT-011: solo dealing ignores product fit. Either lock edge-vpn-cve-exploit to FortiGate companies, impossible-travel-basic and mfa-fatigue away from Google Workspace companies, ai-deepfake away from Proofpoint companies, or switch soloShift.ts:112 to storyFitsOrg. This changes which companies run a story.
2. INT-020: eleven attack steps carry fp_explanation and grade as decoys. Proposal: a separate analyst-note field. This changes how these stories are graded.
3. INT-030..033: add prerequisite rows to four company chain slices in companyProfiles.ts (shared with other consumers).

## Left to do

- INT-030..INT-034, INT-041..INT-045 (open content remarks above).
- Professional review of the remaining ~110 stories not sampled.
