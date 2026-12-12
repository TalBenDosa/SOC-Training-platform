# Phishing Investigation: onboarding spec (flow bar, mark affordance, tour, demo video, list strip)

Status: design only, nothing built. Audited 2026-12-12 from the code in `src/components/phishing/*` (read-only; another agent is building in this worktree).
Language: English UI only. No em dashes in any copy. Premium and clean: reuse existing tokens (`bg-bg-panel`, `border-border`, `text-cyber-300`, `bg-cyber-500 text-on-accent`, `cn()`), no new colours.

Tal's three complaints, restated as defects:
1. D1: the verdict is the 2nd tab of the side panel, below the marks list, the worksheet and (in deep levels) scope. Nothing on screen says "this is where you decide".
2. D2: spots have no resting affordance. In `spots.tsx` the only cues are `cursor-pointer` and a hover ring. The ticket line that explains marking (PhishInvestigation.tsx ~L164) is a 40-word grey 12px sentence. Nobody reads it.
3. D3: no tour and no video. `guidance.ts` fades help by level, but only for content help (glossary, action lists), never for the interface itself.

## Ranking by impact on a first-time user

| Rank | Part | Why |
|---|---|---|
| 1 | A. Flow bar + Decision sheet | Fixes D1 and gives the learner a map for the whole page. Works for everyone, every visit, no reading. |
| 2 | B. Mark affordance + empty state | Fixes D2 at the source. Without it the tour is a patch over an invisible control. |
| 3 | C. Guided tour | Fixes D3 (pop-ups). Cheap once A and B exist, because it anchors to them. |
| 4 | E. List page strip | The first screen they see. Sets the 4 step vocabulary before the case opens. |
| 5 | D. Demo video | Highest effort, lowest marginal gain once A to C exist. Build last, but Tal asked for it, so it is in scope. |

Build order: A, B, C, E, D. A and B share one data model (below), so build them together.

## One shared vocabulary (single source of truth)

New file `src/lib/phishing/tour.ts` exports `FLOW_STEPS`, used by the bar, the tour, the list strip and the video captions, so the four names never drift.

| # | Name | One line (strip and tour) |
|---|---|---|
| 1 | Read the report | Read the ticket and the message. |
| 2 | Mark evidence | Click any part and say what it shows. |
| 3 | Check with tools | Look things up to back up your marks. |
| 4 | Decide and respond | Choose a verdict and your actions. |

The list page today says "Flag, Prove, Decide". Replace it with these names. One vocabulary everywhere.

---

## A. Always-visible flow: Flow bar + Decision sheet

### A1. Layout recommendation (the verdict leaves the tab)

Yes, the verdict leaves the tab. Recommended layout:

- A sticky **Flow bar** under the Topbar, full width of the page container, always visible.
- The side panel (`aside`) holds **Tools only**. The "Findings and verdict" tab is removed. After the case is closed, a 2 tab switch (Tools, Debrief) appears, because the debrief needs a home. Before closing there are no tabs.
- A **Decision sheet** ("Decide and respond") opens from the bar's primary **Decide** button. On xl it is a non-modal slide-over, 480px wide, covering the aside, with no backdrop, so the artifact stays visible and clickable on the left (the learner can still mark a part while the sheet is open; the label popover is z-50, the sheet z-40). Below xl it is a full-height bottom sheet (modal).
- Sheet content, in this order: Your marks (compact list, editable, moved from the old Findings tab), Authentication worksheet (email only; the same component, `bare`), Verdict, Scope (advanced and expert only), Response actions, sticky footer with **Close the case**. This is the existing JSX, moved, not rewritten.

Why this and not the alternatives:
- Verdict as a permanent bar widget: too heavy. Three definitions, scope and 15 plus actions do not fit in a bar, and a one click verdict invites guessing before looking.
- A third tab "Decide": still hidden behind a tab, and the artifact and tools compete for the same 440px column. Tal's complaint stays.
- A separate page: loses the artifact, and the learner needs it to justify the verdict.
- Slide-over: it has a name (step 4), a button (Decide) and a title, so "where do I make the final call" has one answer: the button that says Decide.

### A2. Flow bar anatomy

Position: `sticky top-[60px] z-30` inside the page container, below the ticket on first paint, then pinned. Height 52px desktop, 48px mobile. `rounded-xl border border-border bg-bg-panel/95 backdrop-blur`, same radius as the ticket card.

Left to right (desktop):
1. Four step pills: `1 Read the report`, `2 Mark evidence`, `3 Check with tools`, `4 Decide and respond`. Joined by a thin line. Each pill is a button (see A3 for what it does). Number in a 20px circle.
2. Status cluster (text-[12px] text-slate-300, tabular-nums), separated from the pills by a divider:
   - `Marks 3` (chip, opens a popover listing marks, same list as in the sheet)
   - `Verdict: not chosen` or `Verdict: Malicious`
   - `Actions 2`
3. Right: ghost button `How it works` (icon `CircleHelp`), then primary `Decide` (icon `ArrowRight`), `bg-cyber-500 text-on-accent`, the only filled button in the bar.

Step states (derived only from the learner's own actions, never from the answer):

| Step | Current (cyan ring, white text) | Done (check icon, slate text) | Upcoming (muted) |
|---|---|---|---|
| 1 Read | on arrival | after the first mark, or the first tool opened | n/a |
| 2 Mark | after step 1 is done | when marks >= 1 | otherwise |
| 3 Tools | when a tool tab has been opened (use `seen`/`ran` from `toolsFound`) and no verdict | when >= 1 tool opened | otherwise |
| 4 Decide | when the sheet is open or a verdict is chosen | when the case is closed | otherwise |

Steps are not gates. Any pill is clickable at any time. The "current" pill is simply the furthest step the learner has reached, and it can move back. Never show "done" because something was found; only because the learner did the action.

Verdict text colour: neutral (`text-slate-200`) even for Malicious. No red, no amber, no green in the bar (no-hints rule). The coloured selected state stays only inside the sheet, as it is today, and only after the learner picks it.

Copy for the status cluster:
- zero marks: `Marks 0`
- verdict unset: `Verdict: not chosen`
- actions zero: `Actions 0`

Decide button states:

| State | Look | Behaviour |
|---|---|---|
| default | cyan filled, label `Decide` | opens the sheet, focus moves to the sheet heading |
| verdict chosen | label becomes `Review and close` | same |
| sheet open | `aria-expanded=true`, label `Back to the message` (toggle), ghost style | closes the sheet |
| busy (submitting) | spinner, disabled | n/a |
| closed case | bar shows `Score 82` chip, Decide becomes `Debrief` | opens Debrief |

The Decide button is never disabled and never changes colour with marks count. An enabled-only-when-ready button would hint that "enough" was found.

### A3. What each pill does

1. Read the report: scrolls to top of the artifact and moves focus to the artifact region (`tabIndex=-1`).
2. Mark evidence: scrolls to the artifact, and runs the "show clickable parts" reveal once (B3). If the sheet is open, closes it.
3. Check with tools: on xl focuses the tools tablist; below xl scrolls the Tools panel into view. Closes the sheet.
4. Decide and respond: same as the Decide button.

### A4. Mobile (below `md`, and the bar below `xl` is compact)

- Bar becomes a bottom-fixed strip (above the safe area), 56px: left `Step 2 of 4 · 3 marks` (tappable, expands a small sheet showing the four steps, verdict and actions), right the `Decide` button. `How it works` moves into that expanded sheet and into the page's top-right overflow.
- The Topbar stays. The ticket card scrolls away normally.
- Decision sheet is a full-height modal bottom sheet, drag handle, close `X`, `Close the case` in a sticky footer with `pb-[env(safe-area-inset-bottom)]`.
- Body gets `pb-24` so the bar never covers the last content.

### A5. A11y

- Bar: `nav` with `aria-label="Investigation progress"`, steps as an `ol`; current pill `aria-current="step"`. Status cluster is `aria-live="polite"` for the marks count only (announces "Marks 3"), throttled to one announcement per second.
- Sheet: `role="dialog"`, `aria-labelledby` = its heading "Decide and respond". On xl non-modal (`aria-modal="false"`), Esc closes it and returns focus to the Decide button. Below xl modal with a focus trap, Esc closes.
- Decide has `aria-controls` = sheet id, `aria-expanded`.
- Respect `prefers-reduced-motion`: sheet appears without the slide (opacity only, 0ms).

### A6. No-hints audit for A

Safe: counts of the learner's own marks, the learner's own verdict text, neutral colours, an always-enabled Decide.
Do not add: a "required indicators found" counter, a "ready to decide" state, a warning like "you have not checked the headers", a different bar colour for malicious. Do not show tool usefulness. Existing `needsTarget` amber note stays inside the sheet (it is a form validation, not a hint).

---

## B. Clickability affordance on the artifact

Today (spots.tsx): spot = role=button, `cursor-pointer`, hover `bg-sky-400/15 ring-1 ring-sky-500/60`. No resting cue.

### B1. Hover and cursor

- Keep `cursor-pointer`. Add `cursor: crosshair`? No: crosshair implies drawing. Keep pointer.
- Hover (existing sky ring) stays. Add a tiny tag that appears on hover at the spot's top-left, outside the spot, 10.5px, `bg-bg-elevated text-slate-100 border-border rounded px-1.5 py-0.5`: copy `Mark this`. Shown for the first 5 hovers per session (counter in `sessionStorage`), then never again. It is implemented in `Spot` with a CSS-only `::after` on `[data-spot]:hover` when the root has `data-mark-hint="on"`. Tag must be identical on every spot, including tool rows (rows: show it at the row's left edge).
- Focus-visible: existing `ring-2 ring-sky-500` stays. Keyboard users: Tab order follows DOM order; unchanged.
- Active (mouse down): `ring-sky-400`, `scale` none (a scale would shift layout in text).
- Already marked: unchanged (amber ring + badge for indicators, sky ring + tick for benign). Note both marked states are the learner's own marks.

### B2. First-visit sweep (subtle, premium, then fades)

On the first case visit on this device (key `hts.phish.tour.v1`.`swept`), at beginner and intermediate only (B6), after the page paints and the tour is closed or skipped, run a single **sweep**:
- Every `[data-spot]` in the artifact and the open tool panel gets a 1px dashed `sky-400/55` outline and a `sky-400/8` fill.
- Staggered in DOM order, 35ms apart, each fading in over 250ms, holding for 1.4s, fading out over 600ms. Total under 3s for a typical case. Capped: stagger cap 1.2s so long tables do not drag.
- Stagger is by DOM order (top to bottom), never by "importance". Uniform style for every spot (rule B5).
- Implementation without touching every `Spot`: the artifact wrapper gets `data-reveal="sweep"`; in a `useLayoutEffect` set `style.setProperty("--i", index)` on each `[data-spot]` (cap at 30), CSS `[data-reveal=sweep] [data-spot] { animation: spot-sweep 2.4s ease-out both; animation-delay: calc(var(--i) * 35ms); }`. Keyframes `spot-sweep` added to `tailwind.config.ts` (or the global stylesheet). Remove the attribute on `animationend` of the last one.
- Reduced motion: no animation. Instead the outline is shown static for 3s and removed (still discoverable), or skip entirely if the user has already toggled B3.

### B3. Persistent, learner controlled: "Show clickable parts"

A small toggle button on the artifact header strip (the line above the email/SMS/page, right aligned): icon `MousePointerClick`, label `Show clickable parts`, `aria-pressed`. On: the same dashed outline on every spot, steady, until toggled off or the case is closed. State kept in `sessionStorage`. This replaces the need for the paragraph at ticket L164, which is deleted.
Also triggered once by pill 2 in the Flow bar and by tour step 2.

### B4. Empty state when nothing is marked

A slim card pinned to the top of the artifact column, inside the artifact container (not in the side panel):
- Icon `MousePointerClick` in a cyan 28px circle, then: **`Nothing marked yet`** (13px, white) and under it `Click any part of the message to mark it.` (12.5px, slate-400). Right side: ghost button `Show clickable parts`.
- Channel wording: email `message`, sms `text message`, web `page` (the existing `thing` variable).
- Disappears at the first mark (fade 150ms). Does not return after marks are removed (so it does not nag), except on "Investigate again".
- At expert: shown too. It describes the interface, not the content. See B6.
- The side panel's old empty line ("Nothing flagged yet...") moves into the sheet's Your marks section with the same copy as the card: `Nothing marked yet. Click any part of the message to mark it.`

### B5. Rule: spot positions never give the answer away

- Coverage rule (build a gate test in `src/lib/phishing/`, next to `grade.test.ts`): every element a learner could reasonably inspect must be a spot, whether or not it is an indicator: every link, button, logo/brandmark, banner, QR, form field, address bar, footer link, and every header row that has a value in the headers view. A missing spot must never mean "benign". The test walks each case artifact and fails when an `Inline` link, `button`, `logo`, `brandmark`, `banner` or `qr` block has no spot id.
- Density rule: no case may have fewer than 5 spots; indicator spots must be at most about half of all spots in beginner and no more than a third at expert (the grading keys already carry decoys; the test reads the key server-side only, never the client).
- Visual rule: one style for all spots in every state before submit. The sweep, the toggle, the hover tag and the empty state use the same classes for decoys, benign parts and indicators. The only difference between spots allowed pre-submit is the learner's own marks.
- Tool rows (`row` spots) get the same treatment: whole row outline, no per-row emphasis.
- Debrief colours (emerald, rose, amber) stay post-submit only (already true: `MARK_CLS` is gated on `marks`).

### B6. Behaviour per level

Interface affordances describe the UI, not the content, so they stay at every level (hover tag, empty state, toggle, Flow bar). The automatic first-visit sweep is help, so it fades like the rest of `guidance.ts`:

| Level | Hover tag | Empty state | Toggle | Auto sweep (first visit) |
|---|---|---|---|---|
| beginner | yes | yes | yes | yes |
| intermediate | yes | yes | yes | yes |
| advanced | yes | yes | yes | no (toggle only) |
| expert | yes | yes | yes | no (toggle only) |

Open question 2 (below) asks Tal to confirm that "expert, no help" does not extend to the interface.

---

## C. Guided tour with coach marks

Built in-house: `PhishTour.tsx`. No new dependency. Reasoning: react-joyride is heavy and ships its own tooltip look, driver.js is small but still needs custom styling, a focus trap, reduced motion and mobile sheet handling for our design system. We already have the hard part (anchored placement that follows scroll and resize, in `SpotPicker.place`). Extract that placement maths into a pure helper `src/lib/phishing/placeNear.ts` and use it in both. Estimated 250 lines.

### C1. When it runs

| Level | First visit to any case (this device) | Later |
|---|---|---|
| beginner | auto-starts 600ms after paint | replay via `How it works` |
| intermediate | auto-starts | replay |
| advanced | does not auto start; a quiet chip appears once, bottom left: `New here? Take the 30 second tour` with `Start` and `Dismiss` | replay via `How it works` |
| expert | offer only: no chip, no auto start; the `How it works` button in the Flow bar is the only entry | same |

"First visit" means the first investigation page opened on this device at any level, not per case, because the interface is identical across cases. The seen flag is global. If someone first opens an advanced case, then a beginner case, the beginner case still does not auto-start (the flag is set when the advanced chip is dismissed or the tour is finished or skipped). Opening an advanced case and ignoring the chip leaves the flag unset, so a later beginner case auto-starts. Acceptable.

Storage: `localStorage["hts.phish.tour.v1"] = { "status": "done" | "skipped", "at": <ms>, "swept": true }`. Read in `useEffect` (never during render, to avoid hydration mismatch), wrapped in try/catch like `progress.ts`. Private mode with storage blocked: the tour simply auto-starts each visit at beginner, and Skip still works for the page's lifetime.

Never start while the label picker is open, a result exists, or `prefers-reduced-data`? (ignore the latter). Never start twice on the same mount.

### C2. The steps (order, anchor, copy)

Card layout: step counter `2 of 6` (11px caps, cyan), title (15px semibold white), body (13px slate-300, max 2 short lines, 46ch), footer: `Skip tour` (text button, left), `Back` (ghost, hidden on step 1), `Next` (primary; `Got it` on the last). A line of dots under the title is optional; the counter is enough.

| # | Anchor (`data-tour`) | Title | Body |
|---|---|---|---|
| 1 | `ticket` (the ticket card) | Start with the report | A user sent this in. Read the ticket, then the message below. |
| 2 | `artifact` (the whole artifact card; the sweep runs here) | Click any part to mark it | Links, senders, logos, buttons, header lines. Every part is clickable. Try one now. |
| 3 | `artifact`, with a static mini illustration of the label popover inside the card (not the real one; no spot is opened) | Say what it shows | Add up to three labels, or mark it Checked: benign with a reason. Both count. |
| 4 | `tools` (the tools tablist) | Check with tools | Headers, URLs, domains and logs. Use them to back up your marks. |
| 5 | `stepbar` (the Flow bar status cluster) | Your progress stays here | Marks, verdict and actions are always in view. Click a step to jump to it. |
| 6 | `decide` (the Decide button) | Decide when you are ready | Choose Malicious, Spam or Legitimate, tick your actions, then close the case. You can still change your marks. |

Step 2 is interactive: the spotlight cutout leaves the artifact clickable (`pointer-events` pass through the cutout), and if the learner clicks a spot during the tour, the label popover opens and the tour waits (hidden, state kept) until the popover closes, then resumes at step 3. Marks made during the tour are real marks; this is fine, it is the learner's own action. If this is judged confusing in testing, fall back to a non-interactive spotlight.

Never mention a concrete indicator ("check the sender domain", "look at the link"). Steps describe the interface only (no-hints).

Footer microcopy on every card (11px slate-500): `Replay any time from How it works.` (only on step 1 and 6, to avoid clutter).

### C3. Controls and how to skip and replay

- `Skip tour` on every step. Esc also skips. Both set `status: "skipped"` and show a 4s toast chip: `Tour skipped. Replay it from How it works.` pointing at the button (the bar's `How it works` gets a 1.2s soft cyan pulse, once).
- `How it works` button in the Flow bar opens a small menu (not the tour directly): `Take the tour` and `Watch the 60 second demo`. Both items always available at all levels. Replay does not change `seen`.
- Keyboard: `Right` / `Enter` next, `Left` back, `Esc` skip. Buttons are real buttons.
- Finishing sets `status: "done"`.

### C4. Visuals

- Spotlight: a fixed rounded rectangle positioned over the anchor's rect (+6px padding), `box-shadow: 0 0 0 9999px rgba(7,10,16,0.62)`, 1px `cyan-400/50` ring, radius 12px. Moves between steps with a 220ms transform and size transition.
- Card: same surface as `SpotPicker` (`rounded-xl border border-border-strong bg-bg-elevated p-4 shadow-2xl`), 340px wide, small arrow notch toward the anchor.
- Placement via the shared `placeNear` helper (below, above, then beside; re-placed on scroll and resize; `scrollIntoView({block:"center"})` for the anchor on each step).
- Z-index above the sheet and popover (z-[60]), below nothing.
- Reduced motion: no spotlight transition, no smooth scroll, no arrow animation; steps change instantly.

### C5. Mobile

- Spotlight is the same. The card docks as a bottom sheet (full width, 16px margins, above the safe area), so it never sits on the anchor. The anchor is scrolled into the upper 40% of the viewport first.
- On mobile step 4 anchors to the Tools panel, scrolling to it; step 6 anchors to the bottom bar's Decide button (the card docks above it).
- Touch targets in the card at least 44px high.

### C6. A11y

- `role="dialog" aria-modal="true" aria-labelledby aria-describedby` on the card. Focus moves to the card heading (`tabIndex=-1`) on open and on each step change.
- Focus trap: Tab and Shift+Tab cycle inside the card (Skip, Back, Next). The rest of the page gets `inert` while the tour runs, except during interactive step 2 where only the artifact is left active (set `inert` on the aside and bar, not on the artifact). Esc closes and restores focus to the element that had it before, or to `How it works` if it was opened from there.
- `aria-live="polite"` region announces `Step 2 of 6: Click any part to mark it`.
- Contrast: card text on `bg-bg-elevated` meets 4.5:1 (slate-300 is used already elsewhere).
- Reduced motion handled in C4.

---

## D. Demo video (45 to 75 seconds, silent, captions)

Target 65s, 1280x720, 30fps, H.264, under 8MB (promo films hit a 30MiB cap before; stay far under). No voice-over, no paid API, no music requirement (optional royalty free quiet bed is skipped; silent is the brief). Captions are burned in and also exported as a `.vtt` track (`<track kind="captions" srclang="en" default>`), so they can be toggled and read by assistive tech.

### D1. Source material

Built with Remotion from **real screenshots** of the page, captured at 2x (2560x1440) from the running page by a small Playwright script, so the video stays truthful when the UI changes (re-run the script after UI changes).

Which case to capture: do not use a real list case (it would spoil that case and it shows real answers). Recommended: a **tutorial case** `how-it-works` (fictional brand, 8 spots, a plain harmless-looking message, hidden from the list and excluded from XP and `orderedPhishCases`). It is also the natural landing for the tour's step 2 if Tal wants a "try it" practice. See open question 1. If Tal declines, capture a beginner case but only show marks on parts the video chooses neutrally and never open the debrief.

The video can run without the tutorial case if a mock page is used (a static fixture route `/phishing/_demo-fixture` behind a dev flag). Pick the tutorial case; it is useful twice.

### D2. Shot list

All shots: screenshot fills 1280x720, a soft cyan rounded-rect highlight draws around the active region, an animated cursor (white arrow, 24px, soft shadow) moves along a bezier and clicks with a ripple. Crossfade between shots, 12 frames. Captions: bottom centre, 26px, white on `rgba(7,10,16,0.78)` pill, max 2 lines, 42 characters per line, minimum 3.5s on screen. Small step badge top left (`1 of 4`) matching the Flow bar pill style.

| # | Time | Screen | Action | Caption |
|---|---|---|---|---|
| 1 | 0 to 5s | List page `/phishing`, the strip (E) | Cursor moves to the first card, clicks `Investigate` | `How a phishing investigation works` |
| 2 | 5 to 13s | Case page, full view; highlight on the ticket then the message | Slow push in on the ticket, then pan to the message | `1. Read the report. A user sent this in.` |
| 3 | 13 to 22s | Artifact; the sweep runs (dashed outlines appear top to bottom) | Cursor hovers a link: the `Mark this` tag shows | `2. Mark evidence. Every part of the message is clickable.` |
| 4 | 22 to 30s | Click a part; the label popover opens; type in the search; pick a label; press Done; the Flow bar shows `Marks 1` | Zoom to the popover, then to the bar | `Say what it shows. Up to three labels per part.` |
| 5 | 30 to 36s | Another part; switch to `Checked: benign`, choose a reason | Popover tab switch | `Checked it and it is fine? Mark it benign, with a reason.` |
| 6 | 36 to 46s | Tools panel: open `Headers`, then `Domain lookup`, type a domain, results show | Cursor clicks tabs and types | `3. Check with tools. Look things up to back up your marks.` |
| 7 | 46 to 57s | Click `Decide`; the sheet slides in; verdict chosen (neutral choice shown, not hinting: the video picks the tutorial case's own answer); two actions ticked; `Close the case` | Slide-over zoom | `4. Decide and respond. Pick a verdict and your actions.` |
| 8 | 57 to 65s | The result banner and the Debrief tab appear (blurred text apart from the score ring and section titles) | Gentle zoom to the banner | `Every score comes with a full debrief. Ready? Open your first case.` |

Caption copy follows `FLOW_STEPS` (shared file) so the video, the bar and the strip say the same words. Re-render when `FLOW_STEPS` changes (the Remotion project imports it).

Last frame: end card with the Phishing Investigation title and a `Start your first case` plate (static; the real button on the page does the work).

### D3. Where it plays

- `How it works` menu in the Flow bar: `Watch the 60 second demo` opens a modal video player.
- List page strip: `Watch the 60 second demo` button (E).
- Player: `<video controls playsInline preload="metadata" poster>` inside a modal (`role="dialog" aria-modal`, focus trap, Esc closes, focus returns to the opener). No autoplay. Captions track on by default. Size: 16:9, max-w 960px, full width on mobile.
- Reduced motion: the video is user started, so nothing changes; the poster is a static first frame. Do not autoplay or loop anywhere, including the list strip.
- Hosting: same pipeline as the existing films (Supabase storage), served with a path and cache header like `LessonVideo`; keep it out of the git tree if big. Preview first, per "preview media before prod".

### D4. Remotion project

New folder `phishing-film/` (sibling of the other Remotion projects, with its own `package.json`, like `hacksoc-promo/`), not part of the app bundle. Compositions: `HowItWorks` (65s). Inputs: `screens/*.png` produced by `scripts/capture-phish-screens.mjs`, `captions.json` generated from `FLOW_STEPS` plus per shot text. Output `public/phishing/how-it-works.mp4`, `how-it-works.vtt`, `how-it-works-poster.jpg`.

---

## E. List page: "How an investigation works"

File: `src/components/phishing/PhishList.tsx`. Replace the three cards (Flag, Prove, Decide) in the hero with the shared 4 step strip.

Anatomy:
- Heading (13px caps, slate-400): `How an investigation works`.
- 4 step tiles in a row (`grid sm:grid-cols-4`, 2 by 2 on mobile), each with the numbered circle, icon, name and one line from `FLOW_STEPS`. Same visual language as the Flow bar pills so the learner recognises them in the case. Lines between tiles on desktop.
- Actions under the strip: primary `Start here` button (exists today, `isNew`), secondary `Watch the 60 second demo` (icon `PlayCircle`, opens the modal).

States:
| State | Behaviour |
|---|---|
| first time (`isNew`) | strip fully expanded, `Start here` primary, demo button visible |
| returning (has progress) | strip collapses to a single line `How an investigation works: Read, Mark, Check, Decide` with a chevron to expand, plus `Continue` button |
| loading (`progress === null`) | render the strip expanded (SSR safe), no buttons yet (as today) |

Mobile: tiles in 2 columns, the demo button full width under `Start here`. The illustration (`IsoScene`) stays desktop only.
A11y: strip is an `ol` with `aria-label="How an investigation works"`; the chevron is a `button aria-expanded`. Demo opens the shared modal (D3).

Also in the list: the level blurbs (`LEVEL_TEXT`) mention "Verify signatures" and others; leave for now (content, not onboarding).

---

## Files the build will touch

Edit:
- `src/components/phishing/PhishInvestigation.tsx`: state for `sheetOpen`, `tourOpen`, `reveal`; remove the `findings` tab for the pre-submit state; mount Flow bar, Decision sheet, tour, empty state; delete the ticket paragraph (L164); `data-tour` anchors (`ticket`, `artifact`, `tools`); post-submit: tabs Tools and Debrief only; extract `AuthWorksheet`, `ScopeStep`, `TargetPicker` (below L736) with `export` so the sheet can import them.
- `src/components/phishing/spots.tsx`: hover tag, `data-reveal` support, no per-spot differences.
- `src/components/phishing/ArtifactViews.tsx`: artifact header strip with the `Show clickable parts` toggle, empty state card slot, `data-tour="artifact"`.
- `src/components/phishing/ToolsPanel.tsx`: `data-tour="tools"` on the tablist; row spots get the same reveal (no code change expected beyond the attribute).
- `src/components/phishing/PhishList.tsx`: the strip, collapse logic, demo button and modal.
- `src/lib/phishing/guidance.ts`: add `tourPolicy(level)` returning `"auto" | "offer" | "button"` and `autoSweep(level)`; keep the existing glossary logic untouched.
- `tailwind.config.ts` (or the global CSS): `spot-sweep` and `coach-pulse` keyframes.
- `src/lib/phishing/progress.ts`: no change; tour storage lives in `tour.ts`.

Create:
- `src/lib/phishing/tour.ts` (FLOW_STEPS, TOUR_STEPS copy, `readTour`, `writeTour`).
- `src/lib/phishing/placeNear.ts` (pure placement helper, also adopted by `SpotPicker`).
- `src/components/phishing/PhishFlowBar.tsx` (bar, mobile bottom strip, status popover).
- `src/components/phishing/PhishDecisionSheet.tsx` (moved findings list, worksheet, verdict, scope, actions, footer).
- `src/components/phishing/PhishTour.tsx` (spotlight, card, focus trap, advanced chip).
- `src/components/phishing/HowItWorksMenu.tsx` (the button and its two items).
- `src/components/phishing/PhishDemoModal.tsx` (video modal with captions track).
- `src/components/phishing/PhishFlowStrip.tsx` (list strip, also reusable).
- `src/lib/phishing/spotCoverage.test.ts` (coverage and density gate, B5).
- `src/lib/phishing/tour.test.ts` (policy by level, storage failure).
- If the tutorial case is approved: `src/lib/phishing/cases/how-it-works.ts` and its key, excluded in `order.ts`, `xp.ts` and the list.
- `phishing-film/` (Remotion project), `scripts/capture-phish-screens.mjs`, output `public/phishing/*` or storage upload.

Do not touch: `grade.ts`, the grade route, case files, keys. Nothing in this spec changes scoring.

## Verification checklist for the builder

- At every level, open a case with a clean `localStorage`: beginner and intermediate auto-start the tour, advanced shows the chip, expert shows nothing but the `How it works` button.
- Skip, Esc, Finish each set the flag; reload does not restart; `How it works` replays.
- Tab key stays inside the tour card; the page behind is inert; focus returns on close.
- Reduced motion on: no sweep animation, no smooth scroll, no sheet slide.
- Mobile 390px: bottom bar, sheet, tour card docked at the bottom, nothing covered by the bar.
- Screenshot every spot style pre-submit for one case and confirm decoy, benign and indicator spots are pixel-identical in the idle, hover and sweep states.
- Run the spot coverage gate over all cases and report cases that fail.
- Check no new string contains an em dash.

## Open questions for Tal

1. A hidden tutorial case ("how-it-works", fictional brand, not scored) used for the video screenshots and optionally as a practice step at the end of the tour: yes or no? Without it the video must use a real case and spoil it.
2. Expert has "no help". Should the interface cues (Flow bar, hover tag, empty state, Show clickable parts) also be hidden at expert? The spec keeps them everywhere because they describe the UI, not the answer. The only things that fade by level are the auto sweep and the tour auto-start.
3. The seen flag is per device, not per account, so signing in elsewhere shows the tour again. Is that fine, or should it be saved to the profile (needs a migration)?
