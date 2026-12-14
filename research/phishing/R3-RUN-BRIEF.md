# Round 3 run brief (lead, 2026-12-11): level rework and new cases

Branch `feat/phishing-investigation` in `C:/dev/soc-phishing`. Local only: never commit, never push, never merge (the lead commits after review). Six designers (A to F) work in parallel, each on its own cases.

## Read first
1. `research/phishing/PLAYTEST-R2-2026-12-11-fixes.md`, section 4 (level separation, rules per level, the case-by-case plan) and section 2 (the findings behind it).
2. `src/lib/phishing/types.ts` (current model) and `src/lib/phishing/levelRule.ts` (the new level rule, L1 to L5).
3. `research/phishing/WAVE4-RUN-BRIEF.md` "World rules" and "Domains" (all still apply, except the stamp rule below), `research/phishing/CASE-DESIGN.md` sections 1, 5, 7, 8, 9.
4. `scripts/validate-phishing.ts` (the gate).
5. The existing case and key files you rework, and the templates named in your assignment.

## What changed in round 3 (Tal's decisions 2026-12-11, final)
- **Our gateway's stamp is shown at EVERY level**, as in a real mailbox (`clientCase` merges `artifact.gateway.stamp` at all levels). So at advanced and expert a malicious email must not be decided by a failing stamp alone. Make those levels hard in other ways: malicious mail where authentication PASSES (a compromised real mailbox, a look-alike domain with its own valid SPF/DKIM/DMARC), the signature check, ARC.
- **Verify signatures.** The Headers tool has a "Verify signatures" button. Its output comes from `src/lib/phishing/verify.ts`: derived per DKIM-Signature from the DNS data and our stamp's `dkim=` result, and per ARC instance (seal verified by default). Where the derived output is not the truth of your case (a body hash that breaks on a list, a broken ARC chain), author `artifact.verify` (and `verify` on a `ThreadMessage`) with `SigVerify` entries. Raw verifier output only, never a judging word.
- **Every earlier message in mail search carries our stamp** (`Authentication-Results` in its `rawHeaders`), gate D6.
- **New label** `credentials_submitted` ("The user sent a password, code or card data"): use it for every POST row of a form (proxy) and for a record that the data arrived; `accept: ["form_offsite", "credential_request"]` on those rows.
- **Clears in malicious keys earn a bonus** (up to 2 points with decoys): list `clears` in a malicious key for benign spots a good analyst checks (the genuine earlier texts in the thread, the user's own normal sign-in rows). Decoys marked "Checked: benign" earn it too.
- **Level rule (`levelRule.ts`, gate codes L1 to L5, FAIL in strict mode).** In every malicious key at intermediate and above, mark the indicator(s) that decide the verdict with `decides: true`. Each must be required, its `proof` must name the tool (Domain lookup / WHOIS, DNS query, Headers, Verify signatures, URLs tool / sandbox, Proxy, Sign-ins, Endpoint, Mail search, Records, Message trace, IP lookup, Page source), and its type must need a tool (see `TOOL_PROVEN`) or all its spots must be header lines or tool rows. The ticket must not paste a URL or name a blocked domain the artifact does not show; an expert ticket must not narrate the outcome. Loud artifact cues among REQUIRED indicators (`LOUD_ON_ARTIFACT`): at most 1 at intermediate, 0 at advanced and expert (keep them as bonus if they exist).
- **Beginner** sees a shorter grouped action list (`src/lib/phishing/guidance.ts` `BEGINNER_ACTIONS`); a beginner key's required actions must be in it.
- **Scope collapses** when the learner's verdict is legitimate or spam (non-malicious keys still carry `scope` at advanced and expert as before; it is scored full when both verdicts are non-malicious).

## Rules per level (from the R2 fix list, section 4)
- **Beginner.** The decisive cues are on the artifact. Plain action ids, no targets, no scope.
- **Intermediate.** At least one decisive fact exists only in a tool. At most one loud artifact cue, and it must be one that genuine mail also shows. Plain action ids, no targets, no scope.
- **Advanced.** The artifact passes a careful read: the right sender domain or a plausible one, no link-text mismatch, Reply-To only in the headers. The verdict comes from a tool. Scope and targeted actions.
- **Expert.** Artifact and ticket neutral (the user's own words only, no pasted link, no outcome). The verdict needs a join of two sources on a shared value (IP, token, session id, hash, time). Scope and targeted actions.

## Set-wide patterns to break (each assignment says what your case does)
- "New domain = malicious": some malicious cases on old or compromised domains or with no attacker domain at all, some non-malicious ones on new domains.
- "Malicious = one colleague loaded the page and sent nothing": vary it (no second user, a second user who also submitted, a second copy that was quarantined).

## Safety filter (Tal, final)
If you are stopped on a case, do not retry it and do not reword it to get around the stop. Leave that case's files exactly as they were before you started (or delete your new files for a new case), write one line in your notes ("stopped on <case>"), and go on with your next case.

## Files you may touch
- The case and key files of YOUR cases (`src/lib/phishing/cases/<id>.ts`, `src/lib/phishing/keys/<id>.ts`); new ones for new cases.
- `src/lib/phishing/cases/index.ts` and `src/lib/phishing/keys/index.ts` for a NEW case only: small Edit calls (others edit them at the same time; re-read before each edit; never rewrite the whole file).
- `research/phishing/domain-checks-r3<letter>.json` (same format as `domain-checks.json`, which you must not edit) and `research/phishing/r3-notes-<letter>.md` (for the lead: organisation rows, case notes, authentication rows, references, the deciding evidence per case, what changed and why, anything open).
- Nothing else. If the model lacks something, say so in your notes and work around it.

## Allocations (one IP = one ASN and one country across the set)
- A: IPs 192.0.2.200 to .214, 203.0.113.161 to .175; ASNs AS64650 to AS64655.
- B: IPs 192.0.2.215 to .229, 203.0.113.176 to .190; ASNs AS64656 to AS64661.
- C: IPs 192.0.2.230 to .244, 203.0.113.191 to .205; ASNs AS64662 to AS64667.
- D: IPs 198.51.100.220 to .236, 203.0.113.206 to .217; ASNs AS64668 to AS64673.
- E: IPs 198.51.100.237 to .254, 203.0.113.218 to .229; ASNs AS64674 to AS64679.
- F: IPs 192.0.2.245 to .254, 203.0.113.234 to .254; ASNs AS64680 to AS64686.
A reworked case may keep the IPs and ASNs it already has.

## Acceptance (run before you hand over; failures in another designer's case are not yours)
```
PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts
npx tsc --noEmit
npx vitest run src/lib/phishing
npx eslint src/lib/phishing
```

## Hand-over report (your final message)
Per case: id, level, channel, verdict, organisation, what changed, the deciding evidence (which rows or lookups, and why the ticket and artifact alone do not decide), required indicators (mark the deciding ones), required actions with targets, scope, clears, domains checked, the reference. Then anything open for the lead, and any case you were stopped on.
