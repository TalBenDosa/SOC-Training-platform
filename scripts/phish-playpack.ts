/**
 * Writes a blind play pack for phishing playtests: one JSON per case with exactly what the
 * learner's browser holds (clientCase(): the visible case file as the page ships it, no key, no
 * hidden gateway stamp), plus a `ui` block with what the page derives from it (the URLs tool
 * rows, the labels and actions offered for the channel, the scope and target choices), and a
 * README with the answer form.
 * Usage: npx tsx scripts/phish-playpack.ts <outDir>
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PHISH_CASES } from "../src/lib/phishing/cases";
import { clientCase } from "../src/lib/phishing/clientCase";
import { scopeCandidates, targetCandidates, urlToolEntries } from "../src/lib/phishing/collect";
import { orderedPhishCases } from "../src/lib/phishing/order";
import { actionOffered, actionTargets, CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS, type ResponseAction } from "../src/lib/phishing/types";
import { AUTH_FIELDS, MAX_LABELS_PER_SPOT, SCOPE_KINDS } from "../src/lib/phishing/grade";

const out = process.argv[2];
if (!out) throw new Error("out dir required");
mkdirSync(join(out, "cases"), { recursive: true });
const list = orderedPhishCases(PHISH_CASES);
for (const raw of list) {
  const c = clientCase(raw);
  const deep = c.level === "advanced" || c.level === "expert";
  const scope = scopeCandidates(c);
  const targets = targetCandidates(c);
  const actions = (Object.keys(RESPONSE_ACTIONS) as ResponseAction[]).filter(a => actionOffered(a, c.channel));
  const ui = {
    // The URLs tool lists these rows (QR payloads appear once decoded; here they are all listed).
    urlsTool: urlToolEntries(c).map(u => ({ url: u.url, where: u.where })),
    labelsOffered: Object.keys(INDICATOR_TYPES).filter(t => (INDICATOR_TYPES[t as keyof typeof INDICATOR_TYPES].channels as readonly string[]).includes(c.channel)),
    actionsOffered: actions.map(a => ({ action: a, label: RESPONSE_ACTIONS[a].label, ...(deep && actionTargets(a).length ? { targetKinds: actionTargets(a) } : {}) })),
    ...(c.artifact.kind === "email" ? { gatewayStamp: c.artifact.stampView === "shown" ? "shown in rawHeaders" : "not part of this copy" } : {}),
    ...(deep && Object.values(scope).some(v => v.length) ? { scopeChoices: scope } : {}),
    ...(deep ? { targetChoices: targets } : {}),
  };
  writeFileSync(join(out, "cases", `${c.id}.json`), JSON.stringify({ ...c, ui }, null, 2));
}

const md: string[] = [];
md.push("# Phishing Investigation - blind play pack", "");
md.push("Each file in cases/ is exactly what the learner's page holds for one case (the ticket, the artifact and every tool result), plus a `ui` block with what the page derives from it. There is NO answer in it.", "");
md.push("## How the page works", "");
md.push("- The learner reads the ticket, then the artifact. Everything with a `spot` id is clickable on the page (header values, sender, links, buttons, logos, phone numbers, attachments, form fields, page elements, and rows in the log tools). Clicking a spot offers two things:");
md.push(`  - **Indicator**: up to ${MAX_LABELS_PER_SPOT} labels per spot, from the labels offered for the channel (\`ui.labelsOffered\`). One label claims one indicator. A spot that is not an indicator costs points.`);
md.push("  - **Checked: benign**: the learner checked the spot and it shows the message is NOT an attack, with one reason (below). A right legitimate or spam verdict needs at least one right \"Checked: benign\" mark, otherwise it counts as a guess.");
md.push("- Tools: Headers (raw message source), URLs (`ui.urlsTool`, with sandbox detonation), Domain lookup (WHOIS/RDAP, certificate, reputation), DNS query (TXT/MX/A), IP lookup, Attachments, QR decoder, Message trace, Proxy logs, Mail search, Sign-ins, Endpoint, Records (when the case has them).");
md.push("- Our gateway's verification stamp (Authentication-Results and Received-SPF; an ARC set only where our gateway seals, which Exchange Online does not do for mail to its own mailboxes) is in the headers at beginner and intermediate and NOT at advanced and expert (`ui.gatewayStamp`). It sits next to our MX's Received line: above it on Exchange Online and Postfix, below it on Google. Exchange Online writes no authserv-id (its Authentication-Results starts with spf=) and its Received-SPF names receiver=protection.outlook.com; a gateway that writes one (Postfix with OpenDMARC, Google) starts the line with its own host name. A result line anywhere else, or with another authserv-id, was written by someone else and proves nothing (RFC 8601).");
md.push("- Email cases have an authentication worksheet (below).");
md.push("- Then the learner picks a verdict (malicious / spam / legitimate) and response actions (`ui.actionsOffered`). At advanced and expert the learner also fills a **scope** step (`ui.scopeChoices`) and aims each action that takes a target (`targetKinds`, choices in `ui.targetChoices`).", "");
md.push("## Cases in page order", "", "| # | id | level | channel | title |", "|---|---|---|---|---|");
list.forEach((c, i) => md.push(`| ${i + 1} | ${c.id} | ${c.level} | ${c.artifact.kind} | ${c.title} |`));
md.push("", "## Indicator labels (the label menu; each case lists the ones offered for its channel)", "");
for (const [k, v] of Object.entries(INDICATOR_TYPES)) md.push(`- \`${k}\` (${v.family}; ${v.channels.join(", ")}): ${v.label}`);
md.push("", "## \"Checked: benign\" reasons", "");
for (const [k, v] of Object.entries(CLEAR_REASONS)) md.push(`- \`${k}\`: ${v.label}. ${v.help}`);
md.push("", "## Response actions (each case lists the ones offered for its channel)", "");
for (const [k, v] of Object.entries(RESPONSE_ACTIONS)) md.push(`- \`${k}\` (${v.channels.join(", ")}${"targets" in v ? `; target: ${(v.targets as readonly string[]).join(" or ")}` : ""}): ${v.label}`);
md.push("", "## Scope step (advanced and expert)", "");
for (const k of SCOPE_KINDS) md.push(`- \`${k.key}\`: ${k.label}. ${k.help}`);
md.push("", "## Authentication worksheet (email cases)", "");
for (const f of AUTH_FIELDS) md.push(`- \`${f.key}\` (${f.kind}): ${f.label}. ${f.help}`);
md.push("", "dmarcPolicy is one of `none` / `quarantine` / `reject` / `no record`. dmarcResult is one of `pass` / `fail` / `none` (none = no DMARC record, so DMARC is not applied). Booleans are true/false.");
md.push("", "## Submission format (one JSON file per case)", "");
md.push(`Flags: one entry per label; the same spot may appear up to ${MAX_LABELS_PER_SPOT} times with different labels. Actions: a plain id, or at advanced and expert \`{ "action": ..., "targets": [...] }\` with targets copied from \`ui.targetChoices\`. Scope values are copied from \`ui.scopeChoices\`; leave a group empty when nothing in it is affected.`, "");
md.push("```json", JSON.stringify({
  case: "<id>",
  verdict: "malicious|spam|legitimate",
  flags: [{ spot: "<spot id>", type: "<label>", evidence: "<which tool result proves it>" }, { spot: "<same spot id>", type: "<second label>", evidence: "..." }],
  clears: [{ spot: "<spot id>", reason: "<clear reason>", evidence: "<which tool result proves it is fine>" }],
  actions: ["<action>", { action: "<action with a target>", targets: ["<value from ui.targetChoices>"] }],
  scope: { recipients: ["<value>"], accounts: [], hosts: [] },
  auth: { sendingIp: "", envelopeDomain: "", fromDomain: "", dkimDomain: "", spfAuthorizes: true, dkimValid: true, spfAligned: true, dkimAligned: true, dmarcPolicy: "reject|quarantine|none|no record", dmarcResult: "pass|fail|none" },
  confidence: "low|medium|high",
}, null, 2), "```");
writeFileSync(join(out, "README.md"), md.join("\n"));
console.log(`pack: ${list.length} cases -> ${out}`);
