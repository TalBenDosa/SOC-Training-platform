/**
 * Writes a blind play pack for phishing playtests: one JSON per case with exactly what the
 * learner's browser holds (the visible case file, no key), plus a README with the answer form.
 * Usage: npx tsx scripts/phish-playpack.ts <outDir>
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PHISH_CASES } from "../src/lib/phishing/cases";
import { orderedPhishCases } from "../src/lib/phishing/order";
import { INDICATOR_TYPES, RESPONSE_ACTIONS } from "../src/lib/phishing/types";
import { AUTH_FIELDS } from "../src/lib/phishing/grade";

const out = process.argv[2];
if (!out) throw new Error("out dir required");
mkdirSync(join(out, "cases"), { recursive: true });
const list = orderedPhishCases(PHISH_CASES);
for (const c of list) writeFileSync(join(out, "cases", `${c.id}.json`), JSON.stringify(c, null, 2));
const md: string[] = [];
md.push("# Phishing Investigation - blind play pack", "");
md.push("Each file in cases/ is exactly what the learner's page holds for one case: the ticket, the artifact (email, SMS or web page) and every tool result (headers, URL sandbox, domain WHOIS/RDAP, DNS query results, IP lookup, attachment sandbox, QR decoder, message trace, proxy logs). There is NO answer in it.", "");
md.push("## How the page works", "");
md.push("- The learner reads the ticket, then the artifact. Everything with a `spot` id is clickable on the page (header values, sender, links, buttons, logos, phone numbers, attachments, form fields, page elements). Clicking a spot and choosing an indicator type flags it. Benign spots exist too: flagging a harmless or decoy spot costs points.");
md.push("- Tools tab: Headers (raw message source, header values clickable), URLs (breakdown + sandbox detonation), Domain lookup (WHOIS/RDAP, age, certificate, reputation), DNS query (TXT/MX/A for SPF, DKIM selector, DMARC), IP lookup, Attachments (raw sandbox report, never a verdict), QR decoder, Message trace, Proxy logs.");
md.push("- Email cases with headers also have an authentication worksheet (below).");
md.push("- Then the learner picks a verdict (malicious / spam / legitimate) and response actions, and submits.", "");
md.push("## Cases in page order", "", "| # | id | level | channel | title |", "|---|---|---|---|---|");
list.forEach((c, i) => md.push(`| ${i + 1} | ${c.id} | ${c.level} | ${c.artifact.kind} | ${c.title} |`));
md.push("", "## Indicator types (the label menu)", "");
for (const [k, v] of Object.entries(INDICATOR_TYPES)) md.push(`- \`${k}\` (${v.family}): ${v.label}`);
md.push("", "## Response actions", "");
for (const [k, v] of Object.entries(RESPONSE_ACTIONS)) md.push(`- \`${k}\`: ${v}`);
md.push("", "## Authentication worksheet (email cases)", "");
for (const f of AUTH_FIELDS) md.push(`- \`${f.key}\` (${f.kind}): ${f.label}`);
md.push("", "dmarcPolicy is one of none / quarantine / reject / absent. Booleans are true/false.");
md.push("", "## Submission format (one per case)", "", "```json", JSON.stringify({ case: "<id>", verdict: "malicious|spam|legitimate", flags: [{ spot: "<spot id>", type: "<indicator type>", evidence: "<which tool result proves it>" }], actions: ["<action>"], auth: { sendingIp: "", envelopeDomain: "", fromDomain: "", dkimDomain: "", spfAuthorizes: true, dkimValid: true, spfAligned: true, dkimAligned: true, dmarcPolicy: "reject", dmarcPass: true }, confidence: "low|medium|high", minutes: 0 }, null, 2), "```");
writeFileSync(join(out, "README.md"), md.join("\n"));
console.log(`pack: ${list.length} cases -> ${out}`);
