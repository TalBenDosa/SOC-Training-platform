# Security review: Phishing Investigation, pre-release (2026-12-14)

- Branch `feat/phishing-investigation`, HEAD `d919ba42`, merge-base with `origin/main` `5b766c3d` (121 commits).
- Method: white-box, read-only. Nothing in the worktree was edited. No database was touched (`.env.local` was not read; the worktree has none). Migration 0156 was exercised only in the in-memory PGlite harness (`scripts/test-phishing-xp-db.mjs`).
- A production build of **committed HEAD** was made in a scratch copy outside the worktree (`next build`, exit 0) and its output was searched. The working tree could not be built at the time (see I-9).

## Bottom line

**Release-blocking findings: NO.** No Critical or High. The answer keys do not reach the browser: not in the client bundle, not in the page payloads, not in source maps, and not before grading. The migration is sound.

Two **Medium** findings should be fixed before the push. Both are small:

1. **M-1:** The grade API does not check the `phishing` feature flag.
2. **M-2:** XP crediting fails open. If the attempt cannot be recorded, the full debrief (the answer key) is still returned and nothing is stored, so the next attempt counts as the "first" one.

M-1 does not block this rollout, because the feature will be on for every organisation. M-2 does not block it as long as **0156 is applied to production before the code is deployed**. That ordering is a hard release gate.

## Threat model (summary)

| Asset | Threat (STRIDE) | Attacker | Control found |
|---|---|---|---|
| Answer keys (`src/lib/phishing/keys/*`) | Information disclosure | Any signed-in learner | `import "server-only"` (`keys/index.ts:1`); only `api/phishing/[id]/grade/route.ts:3` imports it; returned only after a graded POST |
| XP / profiles.xp (feeds rank, certificates) | Tampering / repudiation | Learner farming XP | Server-computed score and XP, `record_phishing_attempt` (service role only), first attempt kept by PK |
| Feature/plan boundary per org | Elevation of privilege | Member of an org whose plan has `phishing` off | Page layout gate only (`layout.tsx:10`); **API not gated (M-1)** |
| phishing_progress rows | Information disclosure across users/orgs | Another learner, another org | RLS read-own; no client writes |
| Grade endpoint availability | DoS | Signed-in learner | Middleware 100 req/min per user + 600/min per IP; zod array caps; CSRF check |

## Findings

| # | Severity | Title | File:line | Failure scenario | Fix | Status |
|---|---|---|---|---|---|---|
| M-1 | **Medium** | Grade API ignores the `phishing` feature flag | `src/app/api/phishing/[id]/grade/route.ts:74-93` (no `featuresForOrg` call); gate exists only in `src/app/(app)/phishing/layout.tsx:10` | The super-admin switches `phishing` off for college X (`organizations.branding.features.phishing=false`). A student of X POSTs `{"verdict":"malicious","flags":[],"actions":[]}` to `/api/phishing/mailbox-storage-notice/grade` (case ids are stable slugs). The route grades the submission, returns the full debrief and credits XP into `profiles.xp` through `record_phishing_attempt`. Neither the middleware nor the route refuses. This fails the stated requirement that a user of an org with the feature off must be refused. | At the top of `POST`: `const user = await getAuthedUser(); if (user?.orgId && !user.isPlatformAdmin && !(await featuresForOrg(user.orgId)).phishing) return NextResponse.json({ error: "Not available in your plan." }, { status: 403 });`. This has the same semantics as `requireFeature` (no org = B2C passes; super-admin passes). Reuse `user` in `creditXp`. Add a route test with the feature off. | Open |
| M-2 | **Medium** | XP credit fails open and reveals the key without recording the attempt | `route.ts:86-91` (grade built and returned first), `route.ts:96-108` (`getAuthedUser()` null, admin client null, or any RPC error → `xp: null`, HTTP 200 with full debrief) | (a) **Deploy order:** the code goes live before 0156 is applied to prod (the migration header says it is not applied anywhere). Every learner then gets every case's key via the debrief and no row is written. After the migration lands, each learner replays every case with the known answers as their "first" attempt and gets maximum XP. (b) Transient: a Supabase timeout or an RPC error on one request has the same effect for that case. (c) A learner who notices (b) can retry until an error occurs. That is hard to force, so (c) is Low on its own. | 1. **Release gate:** apply 0156 to prod (staging first) **before** deploying the code, then run `tools/prod-schema-check/check.cjs`. 2. Fail closed for a signed-in, non-tutorial request: call `record_phishing_attempt` before building the response. If `user` is null, the admin client is missing, or the RPC errors, return `503 {"error":"Could not record your attempt, try again."}` **without** the grade. The "database without 0156 still returns the grade" test then changes meaning; keep that fallback only behind an explicit dev flag. | Open |
| L-1 | Low | Feature gate lives only in the layout (Next.js partial rendering) | `src/app/(app)/phishing/layout.tsx:10`; pages `src/app/(app)/phishing/page.tsx:10`, `[id]/page.tsx:12` do not call `requireFeature` | Next.js does not re-run a shared layout when the client says it already holds it. A hand-built RSC request to `/phishing/<id>` with a `Next-Router-State-Tree` header that already contains the `phishing` layout segment renders only the page segment, so a member of an org with the feature off can still receive the case content (not the key). This is the same pattern as every other feature layout on main (`rooms`, `scenarios`, `quizzes`...). | Also call `await requireFeature("phishing")` at the top of both pages (it is `cache()`-backed through `getValidatedAuth`, so the cost is negligible). Consider a platform-wide follow-up for the other feature layouts. | Open |
| L-2 | Low | Table grants narrower than the 0087 pattern | `supabase/migrations/0156_phishing_progress_xp.sql:43-46` | `revoke insert, update, delete ... from authenticated` leaves the Supabase default `TRUNCATE`, `REFERENCES` and `TRIGGER` on `phishing_progress` for `authenticated` (and for `public` if it was ever granted). `TRUNCATE` is not subject to RLS. It cannot be reached through PostgREST, so there is no practical path today. Defence in depth only (0070 has the same gap; 0087 does not). | Replace lines 43-45 with `revoke all on public.phishing_progress from public, anon, authenticated; grant select on public.phishing_progress to authenticated;` (as in `0087_team_session_xp.sql:21-22`). | Open |
| L-3 | Low | `security definer` search_path does not pin `pg_temp` last | `0156...sql:53`, `0156...sql:105` | With `search_path = public`, Postgres still searches `pg_temp` first for relation names. A caller who can create temp tables could shadow an unqualified name. The functions qualify everything as `public.*`, and only `service_role` can execute them, so this is not exploitable. It matches the existing functions. | `set search_path = public, pg_temp` (or `= ''`, since all names are already qualified). | Open |
| I-1 | Info | Header spots in some email cases are all graded items | 8 of 23 email cases with header spots (e.g. `ergonomic-chair-sale`, `ceo-quick-task`, `voicemail-notification`): every `headerSpots` entry is a key indicator, clear or decoy | The shipped `headerSpots` list says which header lines are clickable. Where all of them are graded items, the list is a weak hint. It is not a key leak: decoys are mixed in, and flagging a decoy costs points. Tool-row ids carry no such hint (`withRowSpots` neutral ids; checked across 46 cases: no id prefix separates key rows from the others). | Design choice. Optionally add one neutral header spot to those 8 cases. | Info |
| I-2 | Info | Comment and test describe a guest path that production refuses | `route.ts:18-23`, `route.test.ts:21` | In production the middleware refuses unauthenticated `/api/*` with 401 (`src/middleware.ts` default-deny), and pages require sign-in. The "guest" grade exists only in local mode without Supabase. The client handles the 401 (`PhishInvestigation.tsx:163`). Not a vulnerability. | Fix the comment and test name if M-2 is fixed. | Info |
| I-3 | Info | `phishing_progress` missing from the org data export | `src/app/api/superadmin/orgs/[id]/export/route.ts:53-62` | An organisation's export (portability, offboarding) omits phishing attempts (it already omits `team_session_xp`). `profiles.xp` in the export includes phishing XP, so totals are not reconcilable from the export. Privacy-regulation completeness item, not an exposure. | Add `byOrg("phishing_progress", ["user_id","case_id"])` to the export. | Info |
| I-4 | Info | No explicit request-body byte cap | `route.ts:80` | `req.json()` parses the whole body before zod applies its array caps (flags ≤120, targets ≤12×24, scope ≤3×60, strings ≤300). Vercel caps bodies at 4.5 MB and the user rate limit is 100/min, so the impact is negligible. | Optional: reject when `content-length` > 64 KB before parsing. | Info |
| I-5 | Info | Several accounts per person can pre-learn keys | design | A person with two accounts sees the key on one and scores 100 on the other. This is inherent to any debrief-after-grading design and is the same for quizzes and scenarios. | None (accepted). | Info |
| I-6 | Info | GH013 push-protection scan: clean | see section "GH013" | No real-shaped secrets in the tree or in the 121 branch commits. | None required. | Info |
| I-7 | Info | Public media is the practice case only | `public/phishing/how-it-works.{mp4,vtt,-poster.jpg}`; `phishing-film/scripts/capture.mjs:3,68` | The middleware matcher excludes `mp4/vtt/jpg`, so these are public by design. They show the tutorial case (`how-it-works`), which is never credited (`route.ts:91`). Nothing sensitive in the VTT. | None. | Info |
| I-8 | Info | Brief vs project rule on fake AWS key ids | `scripts/phish-gate-r6.ts:21,151-158` (gate G39 forbids both real-shaped literals and `EXAMPLE`) | The release brief says fake AWS keys must end in `EXAMPLE`. The project gate requires a run-time join instead (`sso-session-page.ts:55`). Both are push-safe; they are just inconsistent. | Pick one rule. The current run-time join is fine for GH013. | Info |
| I-9 | Info | Working tree did not compile at review time | parallel edits: `cases/sso-session-page.ts:248`, `cases/staff-portal-login.ts:167`, `cases/voice-message-link.ts:298`, `cases/voicemail-notification.ts:353` (stray `,` after `firstSeen`) | A `next build` of the working tree (11:28) failed with syntax errors from the in-progress case edits. HEAD builds. | Make sure the final tree builds and the gates pass before the push; rerun the bundle check below on the final commit. | Info |

## Requested checks, item by item

### 1. Answer keys stay on the server: PASS
- `src/lib/phishing/keys/index.ts:1` imports `server-only`. A client import fails the build.
- The only importer of `@/lib/phishing/keys` in `src/` is `src/app/api/phishing/[id]/grade/route.ts:3` (tests aside). Client components under `src/components/phishing/*` (all `"use client"`) import `grade.ts`, `collect.ts`, `guidance.ts`, `types.ts`, `tour.ts` and others. None of these imports keys or cases (import graph checked module by module).
- RSC props: the list page ships `{id,title,channel,level,org,brief}` only (`page.tsx:11-13`). The case page ships `clientCase(c)` (`[id]/page.tsx:23`), which drops `gateway` (`clientCase.ts:85`).
- Payload check (script against all 47 keys including the tutorial): `JSON.stringify(clientCase(case))` contains no key field (`indicators`, `decoys`, `decides`, `followUp`, `keyTerms`, `skills`, `firstStep`, `mxHop`, `gateway`), no `verdict:` field, and none of 943 key texts (summary, reference, indicator/decoy/clear/first-step explanations). Result: 0 problems.
- Build of HEAD: 667 key-text probes grepped in `.next/static/**`: **0 hits**. Case-only strings (domain names such as `dunwray`, `cloisend`) are also absent from client chunks, so case data reaches the browser only as the RSC payload of its own page. Server hits: `server/app/api/phishing/[id]/grade/route.js` (expected) and the cases chunk `server/chunks/992.js`. The 3 matches there are key explanations that quote visible case text word for word, not key data; that chunk has no `decoys` and no key verdicts (its `verdict:` values are domain-reputation engine results, i.e. case evidence).
- Source maps: `productionBrowserSourceMaps: false`; no `.map` files in `.next/static`.
- API: only `POST` is exported (no GET of a key). The key-derived debrief is returned only after a valid graded submission. Error bodies are fixed strings (`Not found.`, `Invalid JSON.`, `Invalid submission.`), and the RPC error message only goes to the server log (`route.ts:106`).

### 2. Grade route
| Item | Result | Evidence |
|---|---|---|
| Authentication | Pass (production): middleware default-deny returns 401 without a session; licence-locked orgs get 403 | `src/middleware.ts` API block (`getApiAuth`, `licenceLocked`) |
| Authorization / feature gate | **Fail: M-1** | `route.ts:74-93` |
| Input validation and size | Pass: zod enums for verdict/types/reasons/actions, string caps 40/255/300, array caps, duplicate and per-spot caps (`route.ts:24-72`). See I-4 | |
| Rate limiting | Pass: 100/min per user, 600/min per IP flood ceiling (not "expensive": no LLM) | `src/middleware.ts` |
| XP first attempt only, server-computed | Pass in the DB (PK + `on conflict do nothing`, clamped) and in code (`phishXp(c.level, r.score)` from the server case level, `xp.ts:10-13`). **But fails open: M-2** | `0156...sql:113-127`, `route.ts:96-108` |
| Service role only on the server | Pass: `getSupabaseAdminClient()` only in the route (`route.ts:99`); `record_phishing_attempt` and `recompute_user_xp` granted only to `service_role` | `0156...sql:86-87,135-136` |
| IDOR | Pass: `p_user` comes from the validated session (`getAuthedUser`), never from the body; the body has no user or org field | `route.ts:97-103` |
| Errors do not leak the key | Pass | above |
| B2B/B2C separation | Pass: `p_org` is the DB-revalidated active org (`apiGuard.ts:93`); no cross-org reads; the table is read-own only | |
| CSRF | Pass: `isCrossSiteWrite` (Sec-Fetch-Site / Origin) on all `/api/*` writes | `src/lib/security/csrf.ts:11-19` |

### 3. Migration 0156: PASS (L-2 and L-3 are hardening)
- RLS is enabled; one policy, `select to authenticated using (user_id = auth.uid())` (`:38-42`); no insert/update/delete grant to clients (`:43-45`, see L-2).
- `record_phishing_attempt`: `security definer`, `set search_path = public`, all names qualified, inputs clamped (`:108-109`), execute revoked from `public, anon, authenticated` and granted to `service_role` only (`:135-136`). The "caller check" is the grant: only the server's service role can call it, and the route passes the session's user id.
- `recompute_user_xp`: diffed against the last definition on `origin/main` (`0087_team_session_xp.sql:62-98`; no later migration on main redefines it). The **only** changes are the comment and one added term, `+ coalesce((select sum(xp_earned) from public.phishing_progress where user_id = p_user), 0)`. The lock, offset, guard flag, revoke and grant are identical.
- The trigger reuses `trg_recompute_user_xp()` (`0008`, security definer, search_path set). Insert and delete only; xp_earned never changes.
- Idempotent (`if not exists`, `drop ... if exists`, `create or replace`) and non-destructive (new empty table; no profile xp changes when applied).
- PGlite harness: 14/14 pass (applies cleanly, client insert denied, client RPC denied, first attempt only, clamping, read-own, other learner reads none).
- No migration-number clash: no other local or remote branch has 0153-0169 except `0153`/`0154`/`0155` on other branches; 0156 exists only on `feat/phishing-investigation` and `feat/phishing-wave-d`.

### 4. Client-side XSS / HTML injection: PASS
- No `dangerouslySetInnerHTML`, `innerHTML`, `srcDoc`, `<iframe>`, `eval` or `new Function` in `src/components/phishing/**`, `src/app/(app)/phishing/**` or `src/lib/phishing/**`.
- Page source viewer: plain React text in `<pre>` (`ToolsPanel.tsx:181`). Raw headers: React text (`ToolsPanel.tsx:334-383`).
- Links in case artifacts are **not** anchors: `Spot` renders a `<button>`-like element whose `href` is only shown as text in the status line (`spots.tsx:42-65`, `ArtifactViews.tsx:43-49`). A click calls `preventDefault`. No navigation to case URLs is possible.
- Inline `style` values come from authored theme constants, not user input (`ArtifactViews.tsx:147-152`).
- The only dynamic `RegExp`s are built from authored case data (`clientCase.ts:25,90`) or are escaped (`collect.ts:286`). Learner input never reaches a regex (no ReDoS).
- Learner progress in `localStorage` (`progress.ts`) is display-only; XP is never read from it.

### 5. Media and static files: PASS
`public/phishing/` holds only `how-it-works.mp4` (9.2 MB), `how-it-works.vtt` and `how-it-works-poster.jpg`, made from the practice case. `phishing-film/` is a separate, non-deployed package (excluded in `tsconfig.json`); its committed voice mp3s are narration and `voice.mjs` uses keyless edge-tts. No secrets.

### 6. GH013 push-protection scan: CLEAN
Scanned: every file changed since the merge-base (working tree and untracked), and `git log -p` of all 121 branch commits. Patterns: AWS (`AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA`+16), Slack `xox?-` and webhooks, GitHub `gh[pousr]_`/`github_pat_`, Google `AIza`/`ya29.`, PEM private keys, JWT `eyJ...eyJ`, Stripe `sk_/rk_live_`, Anthropic/OpenAI `sk-`, GitLab, npm, Twilio, SendGrid, Azure `AccountKey=`/SAS, Discord webhooks, mixed-case 40-hex.

| File:line (HEAD) | String shape | Risk | Action |
|---|---|---|---|
| `src/lib/phishing/cases/sso-session-page.ts:25` | `AROA` + 17 (an AWS **role unique id**, 21 chars) | Not an access key; push protection's AWS detector targets `AKIA/ASIA` key ids paired with a secret. Low. | None needed. If you want zero risk, build it with the same run-time join as line 55. |
| `src/lib/phishing/cases/sso-session-page.ts:55` | `["ASIA","Q4XN…"].join("")` | No literal in the source, so not detectable. | None (see I-8). |
| `src/lib/phishing/cases/sso-session-page.ts:33` | Long URL-encoded `state=` value | Generic random string, not a provider pattern. | None. |
| branch history (`9955abe4`, `2860d5be`) | `ASIA2XKQ7W3NJEXAMPLE` | Ends in `EXAMPLE`, which GitHub ignores. | None. |
| `cases/guest-photos-page.ts:33`, `cases/meeting-app-download.ts:19,37,460,462,482,484` | 40-hex | All **lowercase** SHA-1 values (no mixed case). | None. |
| several case notes (history) | `password=Test1234` in sandbox notes | Not a credential pattern. | None. |

Nothing needs fixing before the push.

### 7. Security headers and CSP: PASS, no change needed
- Pages: the per-request nonce CSP from the middleware covers `/phishing` and `/phishing/[id]`. `media-src 'self' blob:` and `img-src 'self'` allow the self-hosted mp4/vtt/poster. No external origins were added. No new inline scripts.
- API: `/api/phishing/*` gets the API CSP `default-src 'none'; frame-ancestors 'none'` plus the global headers (HSTS, XFO DENY, nosniff, COOP, Referrer-Policy) from `next.config.mjs`.
- Static media bypass the middleware (matcher excludes `mp4|vtt|jpg`) and receive the global headers from `next.config.mjs`.

## The 15 baseline items (applicable subset)
| Item | Status | Evidence |
|---|---|---|
| 1 RLS on every table | Pass | 0156 `:38-42` |
| 2 Service role server-only | Pass | `route.ts:99`; grants `:86-87,135-136` |
| 3 Rate limit | Pass | middleware 100/min/user |
| 4 Server-side validation | Pass | zod `route.ts:24-72` |
| 5 Password change ends sessions | N/A | no auth change |
| 6 No account enumeration | N/A | no auth change |
| 7 Authorization on every API route | **Partial: M-1** | `route.ts` |
| 8 Secrets not in code | Pass | GH013 scan |
| 9 Errors do not leak | Pass | fixed error strings |
| 10/11/15 Uploads | N/A | no uploads |
| 12 CSRF | Pass | `csrf.ts` |
| 13 Headers/CORS | Pass | section 7 |
| 14 Audit logging | N/A for learner grading (consistent with quizzes/scenarios); RPC failures are logged without secrets (`route.ts:106`) | |
| Iron rule: no cross-org leakage | Pass | read-own RLS; org from DB-validated claim |

## Not checked, and why
- Dynamic tests (live RSC-header bypass for L-1, live 403/401 behaviour): this was a read-only, no-database review. They should be confirmed on staging or localhost.
- The working tree's final content: another agent is editing `cases/` and `keys/`. The bundle and payload checks used HEAD `d919ba42` (build) and the working tree at ~11:30 (payload script). Rerun the bundle grep on the final commit.
- B2C paid plans (Paddle): not on this branch or main. If phishing becomes a paid feature later, the route and pages need the entitlement check too.
- `npm audit`: no root dependency changes on this branch (`package.json` and `package-lock.json` unchanged).

## For the penetration tester (dynamic, staging only)
1. Org with `features.phishing=false`: POST to `/api/phishing/<id>/grade` and expect 403 after M-1. Then try an RSC fetch of `/phishing/<id>` with a crafted `Next-Router-State-Tree` and expect a redirect after L-1.
2. Before and after 0156: confirm that a grade request with the RPC failing returns 503 and no debrief (after M-2).
3. Concurrent first submissions (10 parallel POSTs for one case): exactly one `first_attempt=true`, and `profiles.xp` rises once.
4. As `authenticated` through PostgREST: `insert`/`update`/`delete` on `phishing_progress` and `rpc/record_phishing_attempt` are refused; `select` returns only your own rows.
5. Cross-site POST (no `Sec-Fetch-Site: same-origin`) is refused with 403.
6. View the page source and the RSC flight data of `/phishing/<id>` for 3 cases, and grep for strings from the matching key file: expect none.

## Verdict
**Release-blocking findings: NO.**
Required before deploy: apply 0156 to prod first (M-2 gate), and fix M-1 and M-2 in code (each a few lines) before the push. The Lows can follow.
