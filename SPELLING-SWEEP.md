# Spelling sweep: learner-visible text, American English

Branch `fix/spelling-sweep`, worktree `C:/dev/soc-spelling`. Follows 928607ca (practise -> practice).

## Summary

| Category | Count |
|---|---|
| British -> American conversions | **4,497** (269 distinct word forms, about 455 files) |
| Genuine typos / misspellings found | **0** (see "Typo hunt" below) |
| Candidates deliberately left alone | 1,159 (739 in code comments, the rest identifiers, log/vendor data, proper nouns) |
| Narration fingerprints refreshed | 207 room readings (see "Room narration") |
| Tests updated for the new spelling | 4 assertions |

Split by area (conversions): lessons and quizzes 1,956 · rooms and missions 1,822 · team / dashboard / sim / logs 478 · UI chrome, API messages, emails 226 (these include matching test names and fixtures).

## How it was done

1. A word-extraction script listed every word form in `src` with a British pattern (-ise/-isation, -our, -re, -ence, -ogue, doubled l, -yse) and kept the forms whose American spelling is already used in the repo, plus a hand list (artefact, judgement, enrol/enrolment, programme, grey, sceptical, maths, cheque, mould, fulfil, acknowledgement, jewellery, kilometre, theatre ...).
2. A tokenizer classified every hit by where it sits: string literal, template literal, code, comment, or regex. It also tracked the object key path, so a hit inside `raw: {...}`, `cmdline`, `query`, `record`, `fields`, `lines`, vendor keys with a dot (`servicenow.work_notes`) and so on was reviewed by hand rather than changed.
3. Prose strings were converted automatically. Every hit in code, a single-token string (ids, slugs, enum values, URLs), a hyphen/underscore/@/dot neighbour, or a log context was reviewed one by one. Proper nouns were protected by pattern.
4. "analyses" was converted only where it is a verb (10 cases). The noun plural stays.
5. Derived files were regenerated: `generate-rooms-meta`, `generate-scenarios-meta`, `generate-catalog-meta`, `generate-library-index`.

## British words converted (count per word form)

behaviour->behavior 606, organisation->organization 542, authorised->authorized 280, recognise->recognize 172, defence->defense 141, behavioural->behavioral 138, organisations->organizations 124, labelled->labeled 100, tunnelling->tunneling 92, catalogue->catalog 89, artefact->artifact 82, analyse->analyze 78, recognising->recognizing 78, licence->license 64, judgement->judgment 64, artefacts->artifacts 55, recognises->recognizes 55, normalised->normalized 51, organised->organized 51, centre->center 49, defences->defenses 48, favourite->favorite 44, behaviours->behaviors 40, normalisation->normalization 38, authorisation->authorization 37, recognised->recognized 37, unauthorised->unauthorized 37, favour->favor 35, normalise->normalize 32, travelling->traveling 31, enrolment->enrollment 30, analysing->analyzing 26, categorised->categorized 25, colour->color 25, organisational->organizational 25, recognisable->recognizable 24, prioritise->prioritize 22, summarise->summarize 21, neighbour->neighbor 21, analysed->analyzed 20, labelling->labeling 20, memorising->memorizing 20, catalogued->cataloged 19, memorise->memorize 19, summarised->summarized 18, internalise->internalize 18, travelled->traveled 18, prioritised->prioritized 17, neighbours->neighbors 17, centres->centers 16, acknowledgement->acknowledgment 15, maths->math 15, normalises->normalizes 14, authorises->authorizes 14, catalogues->catalogs 14, uncategorised->uncategorized 14, weaponised->weaponized 13, prioritisation->prioritization 13, authorise->authorize 13, summarises->summarizes 13, enrol->enroll 12, cancelled->canceled 12, standardised->standardized 12, traveller->traveler 11, categorise->categorize 11, organises->organizes 11, unrecognised->unrecognized 11, analogue->analog 10, anonymising->anonymizing 10, analyses->analyzes (verb) 10, memorised->memorized 9, synchronised->synchronized 9, specialised->specialized 9, anonymised->anonymized 9, neighbouring->neighboring 9, dialled->dialed 9, licences->licenses 8, virtualisation->virtualization 8, colours->colors 8, honour->honor 8, honoured->honored 8, organise->organize 8, programmes->programs 7, centralised->centralized 7, neutralises->neutralizes 7, theatre/theatres->theater/theaters 6, and about 170 further forms with 1-6 hits each (normalising, totalling, modelled, summarising, minimise, honours, characterise, tunnelled, programme, flavour, unsanitised, synchronise, randomisation, summariser, analyser, unlabelled, jewellery, modelling, personalised, defenceless, grey/greyed, optimised, cheque, fibre, signalling, kilometres, sceptical/scepticism, harbour (lowercase), mould, misspelt->misspelled, anaesthetist, fulfil, skilfully, labour, rigour, offence, licenced->licensed, litres, colourful, rumours, fuelling, jeweller, apologise and the other -ise/-isation forms).

Full machine list: produced by the sweep scripts (per-word JSON) and reproducible from the diff.

## Typo hunt (category 1)

Checks run over all string and JSX text in `src`:

- Doubled words (`the the`, `is is`, ... 40 function words): every hit was legitimate ("sign-in in", "differs from From", "Which one a packet is is", KQL `and and AND`).
- A list of about 250 common English and security-domain misspellings (recieve, seperate, occured, definately, priviledge, persistance, reconnaisance, malicous, phising, credentails, etc.): no hits.
- Confusions: its/it's, then/than after comparatives, affect/effect, lose/loose, principal/principle, complement/compliment, breach/breech, there/their/they're, your/you're, a/an, lead/led: no errors found.
- Edit-distance scan: every rare word (1-6 hits) one edit away from a common word (8+ or 60+ hits), about 2,400 candidates reviewed. All were real words, names, product or field names, regex fragments (`\binvestigat`, `confiden`), or deliberate look-alikes the lessons teach (gooogle.com, reqeusts, scvhost.exe, kworkerr, "Pemberton Llbraries", "conect fail retry" YARA string, dispostable.com).

Result: no genuine typos left after 928607ca. The real defects were the British spellings above.

## Deliberately left alone

- **Code comments** (739 hits): not shown to anyone.
- **Identifiers and data a program reads**: variable and constant names (`cancelled`, `WIRE_COLOURS`, `SECURITY_PRODUCTS_BEHAVIOUR`, `ASSET_CONTEXT_PRIORITISATION`, `fwFlavour`), object keys and enum values (`behaviour`, `artefact`, `minimise` used as ids or bucket names), event types (`session.end_cancelled`), route and file names (`middleware.licence.test.ts`, `0137_enrolment_never_expires.sql`, `assetContextPrioritisation.ts`), room slugs (`security-products-behaviour`, `asset-context-prioritisation`, `firewall-and-network-defence`) and every storage URL built from them, `aria-labelledby`, the CSS class `face grey`, the ServiceNow state map key `cancelled`.
- **Log and vendor data**: raw blocks and native fields (`emr.authorised_by`, `meta_licence`, `Product Name`, `servicenow.work_notes`, `zscaler.prompt_req`, the ServiceNow ticket text in the AI help-desk story), command lines (`--anonymise`), IAM role and session names (`gm-newsroom-summariser`, `svc-summariser-prod`, `app-summariser`), domains and mail addresses (`enrol.brightpath-benefits.example`, `harbour-desk.example`, `licence.vendor.example`, `catalogues@...`), file names (`Leisure-Centre-Rota-October.xlsx`, `Programme_v13.xlsx`, `hall2_rack14_licence.pcapng`, `catalogue.ini`), Defender `SCAN_CANCELLED`, the Cisco ISE message text, email subjects inside stories, the chat transcript rows in the LLM-risks room (they are evidence the learner reads), the Wi-Fi SSID `Harbour_Cafe_FREE`, password `Harbour2026!`, the CASB catalog record, the column header `behaviour` in a log table, the `Uncategorised` proxy category cell.
- **Proper nouns**: UK National Cyber Security Centre, European Journalism Centre, Rabobank's Cyber Defence Centre/Center (the DeTT&CT origin, spelled both ways in the lessons; left as written), Fibre Channel, Amazon FSx for Lustre, fictional company and place names (Harbour Fibre Ltd, Harbour City, Harbour VDR, Harbour Road, Harbour bid, Meseta Home Fibre, Harbour Names Ltd, Greywake Datacentres, Old Colour Picker app), and in the private-hospital room the job title "Theatre Manager" and room "Theatre 2", which match the directory record shown in the same room (lowercase "operating theaters", "theater nurse/team" were converted).
- **Test fixtures that mirror stored data**: `src/lib/team/report/__fixtures__/ended-session.json` (recorded session payloads).
- **Words kept on purpose**: "dialogue" (correct American for conversation), "analyses" as a noun plural, "greylisting" (the anti-spam technique name), "burnt", "speciality", "lorry" (vocabulary, not spelling), Hebrew text.
- **Outside `src`**: `public/lesson-decks/*.html` (generated slide decks, about 100 files still carry British spellings; they need a regeneration pass), `supabase/migrations` (SQL error strings and seeds, would need a migration), `scripts/`, docs. Section films and narration audio say the words aloud, so they are unaffected.

## Room narration

Room readings play a neural recording only while the reading's word fingerprint (`w` in `src/data/roomNarration.ts`) matches. The spelling changes broke 207 fingerprints, so coverage fell from above 90% to 56% and those readings would have dropped to the browser voice. A script compared each reading before and after the sweep and refreshed `w` only where every changed word is one of the British -> American pairs above, which are pronounced the same (maths -> math was excluded; it did not occur in narrated readings). `h` and the audio file names are unchanged. 6 readings were already stale before the sweep and were not touched. The file header says it is pipeline-generated: the next narration pipeline run will produce the same fingerprints from the new text.

## Things to know before merge

- Some strings are used as lookup keys and were changed consistently everywhere in `src`: scenario titles (`ATTACK_NAMES` keys in `dashboard/attackNames.ts`, e.g. "Behavioral EDR alert on an engineering workstation", "Overnight behavior alert ..."), team report labels ("Team organized", "Time to organize the team"), story phase names ("Defense Success"). If any of these strings is also stored in the database (old team sessions, saved reports), old rows keep the British text; the effect would be cosmetic (an attack name falling back to the scenario title).
- Lesson and room titles changed (for example "The Math You Actually Meet in the SOC", "Firewalls and Network Defense", "Subnet Math"); slugs did not.

## Gates

- `npx tsc --noEmit -p .`: pass (exit 0).
- `npx eslint` on the 452 changed .ts/.tsx files: 0 errors (pre-existing unused-variable warnings only).
- `npm run validate:content`: PASS, 0 errors, 13 warnings (unchanged; the validator's concept regexes accept both spellings).
- `npx vitest run`: see final results below.

Full run (415 files): 20 failed / 5,367 passed. The failures were timeouts from a full parallel run on a loaded machine ("Test timed out"), not assertion errors, with one exception listed below. Every failing file was rerun on its own:

- roomNarration, middleware.licence, apiGuard.db, errors, team builder, storyRoleWords, lineage, threatNames, clientAnswerKeyGuard, src/lib/sentinel: pass (17 of 18 files). The one remaining failure is the next item.
- `roomNarration.test.ts` coverage assertion: 554/616 = 0.8994, against a threshold of 0.9. This fails the same way at HEAD before the sweep (also 0.8994), so the sweep did not cause it. Without the `w` fingerprint refresh, the sweep would have dropped coverage to 0.56. 207 fingerprints were refreshed, so the recorded films still play.
- endpointConsistency, SentinelConsole.realdata, team/environment, sentinel/correlation, sentinel/hunting: pass (399/399 tests).
- `XdrNaming.render.test.ts` "says XDR, never Sentinel": times out at 20s even when run alone (about 22s). It passes with `--testTimeout=120000` (6/6). This is slowness, not a spelling regression.

## Commits

- 62572e9e: UI chrome, API messages and emails
- 1471cbdf: room readings, tasks and experiences
- 7739eaca: lessons, quizzes and the MITRE library
- 076f150a: team training, dashboard and scenario text
- (this report): docs commit adding SPELLING-SWEEP.md

All commits are on fix/spelling-sweep. Nothing was pushed.
