/**
 * shadow-ai-detection, wave 2 signature (SIMILARITY.md section 5: the graded output is the sanction
 * decision per tool, not a third KQL hunt with a false-positive budget). The learner reads a week of
 * gateway rows, finds the unsanctioned tools that received uploads, decides each tool's status with
 * the supplier review and the team's need, and writes one inventory entry. Applies shai-r1 (the
 * gateway row) and shai-r3 (from findings to an inventory and a decision).
 */
import type { MissionTask } from "../types";

const ROWS = [
  "# Zscaler Internet Access web log export · urlcategory \"AI and ML Applications\" · 2026-11-23 to 2026-11-27 (UTC)",
  "# datetime, user, department, hostname, appname, requestmethod, requestsize, responsesize, action",
  "2026-11-23 08:14:02, j.okoro@northwick-logistics.example, Accounts Payable, app.scribepilot.example, ScribePilot, POST, 9412880, 18204, Allowed",
  "2026-11-23 09:40:51, c.reyes@northwick-logistics.example, Customer Service, assist.loadwise.example, Loadwise Assist, POST, 3104220, 2210, Allowed",
  "2026-11-23 11:02:17, l.baines@northwick-logistics.example, Customer Service, app.tonefix.example, ToneFix, POST, 61200, 1880400, Allowed",
  "2026-11-24 07:55:43, m.hollis@northwick-logistics.example, Accounts Payable, app.scribepilot.example, ScribePilot, POST, 6420310, 9120, Allowed",
  "2026-11-24 10:21:09, s.kaur@northwick-logistics.example, Customer Service, app.tonefix.example, ToneFix, POST, 48800, 2210900, Allowed",
  "2026-11-24 13:30:26, t.wexley@northwick-logistics.example, Marketing, app.slidegen.example, SlideGen, POST, 14820005, 40122, Allowed",
  "2026-11-25 08:02:31, j.okoro@northwick-logistics.example, Accounts Payable, app.scribepilot.example, ScribePilot, POST, 7330190, 15006, Allowed",
  "2026-11-25 12:44:58, r.amadi@northwick-logistics.example, Operations, news.aiweekly.example, AI Weekly, GET, 1420, 3880210, Allowed",
  "2026-11-26 09:17:40, l.baines@northwick-logistics.example, Customer Service, app.tonefix.example, ToneFix, POST, 72310, 2004500, Allowed",
  "2026-11-26 15:05:12, p.marsh@northwick-logistics.example, Finance, news.aiweekly.example, AI Weekly, GET, 1388, 2961004, Allowed",
  "2026-11-27 10:48:33, a.mensah@northwick-logistics.example, Customer Service, app.tonefix.example, ToneFix, POST, 55020, 2390110, Allowed",
].join("\n");

const CONTEXT = [
  "Sanctioned AI tools (inventory, status Sanctioned): Loadwise Assist (assist.loadwise.example), Microsoft 365 Copilot",
  "",
  "Supplier reviews and needs, gathered by IT this week:",
  "- ScribePilot: review PASSED (SOC 2 Type II report, EU data residency, no training on customer data). Accounts Payable uses it to pull line items out of supplier invoices; no sanctioned tool does this. Owner if sanctioned: the Accounts Payable manager.",
  "- ToneFix: review FAILED (trains on submitted text by default, no business terms). Customer Service uses it to soften customer delay notices; Loadwise Assist does the same job and Customer Service already has it.",
  "- SlideGen: review FAILED (no security documentation, consumer terms only). One Marketing user turned a product deck into slides; Marketing has Microsoft 365 Copilot in PowerPoint.",
  "- AI Weekly: a news site about AI tools. Reading only: no account, no uploads. Staff read it for product news.",
].join("\n");

export const SHAI_INVENTORY: MissionTask = {
  type: "mission",
  id: "shai-mx1",
  heading: "From a Week of Rows to Four Decisions",
  mentor: "Priya Natarajan, IT Manager, Northwick Logistics",
  story: "Friday. Priya wants this week's AI findings turned into inventory entries before the review meeting. \"Find what is really being sent where,\" she says, \"then give each tool a status. And remember: if we block something a team relies on, we hand them the replacement the same day.\"",
  objective: "Find the unsanctioned tools that received uploads, decide each tool's status, and write one inventory entry.",
  artifacts: [
    { id: "rows", title: "Gateway rows, AI and ML Applications, one week", format: "mono", body: ROWS },
    { id: "context", title: "Sanctioned list, supplier reviews and needs", format: "text", body: CONTEXT },
  ],
  steps: [
    {
      kind: "fields",
      id: "decide",
      xp: 35,
      prompt: "1. Find every unsanctioned host to which one user sent more than 1 MB in the week (requestsize, summed per user and host).\n2. For each of the four tools, choose one status from the supplier review and the team's need.",
      artifactIds: ["rows", "context"],
      fields: [
        {
          id: "uploads", label: "Unsanctioned hosts that received more than 1 MB from one user", format: "set", item: "domain",
          placeholder: "Hostnames, separated by commas",
          accept: ["app.scribepilot.example", "app.slidegen.example"],
          coach: "Sum requestsize, not responsesize: the request is what left Northwick. Leave out the tools on the sanctioned list.",
          traps: [
            { value: "app.tonefix.example", item: true, say: "Add up its requestsize per user: each POST sends only tens of kilobytes. The megabytes are in responsesize, the rewritten text coming back." },
            { value: "assist.loadwise.example", item: true, say: "Loadwise Assist is on the sanctioned list." },
            { value: "news.aiweekly.example", item: true, say: "Those are GET requests: large responses, almost nothing sent." },
          ],
        },
        {
          id: "scribe", label: "ScribePilot", format: "choice", options: ["Sanction", "Allow with limits", "Block"], accept: ["Sanction"],
          coach: "The supplier passed review and there is a real need that no sanctioned tool meets.",
        },
        {
          id: "tone", label: "ToneFix", format: "choice", options: ["Sanction", "Allow with limits", "Block"], accept: ["Block"],
          coach: "It failed review, and the team already has a sanctioned tool that does the same job.",
        },
        {
          id: "slide", label: "SlideGen", format: "choice", options: ["Sanction", "Allow with limits", "Block"], accept: ["Block"],
          coach: "It failed review, and Marketing has an approved tool for slides.",
        },
        {
          id: "news", label: "AI Weekly", format: "choice", options: ["Sanction", "Allow with limits", "Block"], accept: ["Allow with limits"],
          coach: "People only read it. There is nothing to buy and no reason to block reading; control uploads in case that changes.",
        },
      ],
      hint: "Uploads are requestsize. Then, per tool: did the supplier pass review, and does a sanctioned tool already do the job?",
      where: "The requestsize column per user and host, the sanctioned list, then each tool's review line.",
      worked: "Uploads over 1 MB from one user: **app.scribepilot.example** (j.okoro about 16.7 MB, m.hollis about 6.4 MB) and **app.slidegen.example** (t.wexley about 14.8 MB). ToneFix sends tens of kilobytes per request; its megabytes are responses. Decisions: ScribePilot **Sanction** (passed review, unmet need); ToneFix **Block** with Loadwise Assist as the replacement; SlideGen **Block** with Copilot in PowerPoint; AI Weekly **Allow with limits** (reading only, uploads controlled).",
      debrief: "The bytes that matter for data loss are the request bytes; a chat tool's replies are often bigger than what was sent. The decision then rests on two questions from the reading: does the supplier pass review, and is the need already met by an approved tool. A tool that passes and fills a gap is sanctioned, not punished.",
    },
    {
      kind: "report",
      id: "entry",
      xp: 30,
      prompt: "Write the inventory entry for ToneFix, the tool a whole team relies on. One slot per part of the entry.",
      slots: [
        {
          id: "who", label: "Users and data observed", maxWords: 40, placeholder: "Team, how many people, what was sent",
          checks: [
            { label: "Names Customer Service", anyOf: ["customer service"] },
            { label: "Says what was sent (delay notices, small text uploads)", anyOf: ["notice", "kb", "kilobyte", "small", "text"] },
          ],
        },
        {
          id: "decision", label: "Status and reason", maxWords: 40, placeholder: "The status, and why",
          checks: [
            { label: "Block", anyOf: ["block"] },
            { label: "Gives the reason: failed review or trains on submitted text", anyOf: ["review", "trains", "training", "terms"] },
          ],
        },
        {
          id: "replace", label: "Replacement and enforcement", maxWords: 50, placeholder: "What the team uses instead, and how the block is applied",
          checks: [
            { label: "Names Loadwise Assist as the replacement", anyOf: ["loadwise"] },
            { label: "Says the replacement comes first or at the same time", anyOf: ["first", "before", "same day", "together", "at the same time"] },
          ],
          forbidden: [
            { pattern: "re:\\bdisciplin|\\bpunish|\\bwarning letter", say: "The reading's advice is no-blame: five people using one tool is an unmet need, not misconduct." },
          ],
        },
        {
          id: "review", label: "Owner and next review", maxWords: 30, placeholder: "Who owns the entry, and when it is checked again",
          checks: [
            { label: "Names an owner", anyOf: ["owner", "manager", "lead", "it "] },
            { label: "Gives a review date", anyOf: ["re:\\b(20\\d\\d|january|february|march|april|may|june|july|august|september|october|november|december|week|month|days)\\b"] },
          ],
        },
      ],
      solution: {
        slots: {
          who: "Customer Service, five people, small text uploads of customer delay notices (tens of KB per request).",
          decision: "Block: the supplier failed review and trains on submitted text by default.",
          replace: "Give Customer Service Loadwise Assist for this job first, then tag ToneFix Unsanctioned with the Zscaler integration so the tag becomes a block.",
          review: "Owner: the Customer Service manager with IT. Next review: 11 December 2026, by rerunning discovery.",
        },
      },
      hint: "The entry fields from the reading: users and data, status, the replacement, the owner and the next review.",
      where: "Your step 1 answers, the ToneFix review line, and the reading's table of what an entry holds.",
      worked: "Users and data: Customer Service, five people, short delay notices (tens of KB per request).\nStatus: Block, failed review (trains on submitted text).\nReplacement: Loadwise Assist for the same job, given before the block; the Unsanctioned tag enforced through Zscaler.\nOwner and review: Customer Service manager and IT; rerun discovery on a set date.",
      debrief: "An inventory entry is a decision someone can act on and revisit: who uses the tool, what it receives, the status with its reason, the replacement, and a date to check again. Writing the replacement into the entry is what keeps a block from pushing the same people onto the next tool you cannot see.",
    },
  ],
};
