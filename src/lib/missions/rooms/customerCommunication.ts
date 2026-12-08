/**
 * Room "customer-communication" (an MSSP serving GlobalFinance Inc.): the signature deliverable.
 *
 *   cc-mx1  the P1 client notice for a ransomware detection: deadline, channel, who approves,
 *           then the follow-up email in plain words, inside the SLA            (fields, report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Dmitri Asante, Client Services Lead, MSSP SOC";

export const CC_P1_NOTICE: MissionTask = {
  type: "mission",
  id: "cc-mx1",
  heading: "The P1 Client Notice, Written Inside the SLA",
  mentor: MENTOR,
  story: "18:07 UTC. EDR isolated WKSTN-GF-FINANCE-07 at GlobalFinance Inc. at 18:04 after a ransomware detection. You are the Tier 1 analyst on the account. The contract, the runbook and the client's contact matrix are open in front of you. The client's finance director reads every word you send, and is not technical.",
  objective: "Set the deadline, the channel and the approver for the P1 notice, then write the follow-up email the client reads after the call.",
  artifacts: [
    {
      id: "ticket", title: "INC0051206 (ServiceNow, key fields)", format: "mono",
      body: [
        "opened_at 2026-06-19 18:04:00   priority 1   cmdb_ci WKSTN-GF-FINANCE-07   caller d.levy (finance analyst)",
        "short_description: Ransom:Win64/BlackCat.B detected on WKSTN-GF-FINANCE-07, host isolated by EDR",
        "18:04 soc.automation: EDR isolated the host. Threat Ransom:Win64/BlackCat.B, no encryption observed.",
        "      First malicious process 6 minutes before isolation (17:58).",
      ].join("\n"),
    },
    {
      id: "contract", title: "GlobalFinance contract and MSSP runbook (extract)", format: "text",
      body: "Contract: P1 includes any confirmed ransomware detection on a client endpoint. P1 incidents must be communicated to the client within 15 minutes of confirmation, by phone to the security contact, followed by a written notice. Runbook: a P1 client notice needs the Tier 2 lead's approval before the call. Confirmation time is the ticket's opened_at.",
    },
    {
      id: "contacts", title: "GlobalFinance contact matrix", format: "mono",
      body: [
        "role                    name            phone (24x7)       email",
        "Security contact (P1)   Hana Weiss      +1 555 0142        h.weiss@globalfinance.example",
        "IT service desk         (queue)         +1 555 0100        servicedesk@globalfinance.example",
        "Finance director        Omar Haddad     business hours     o.haddad@globalfinance.example",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "clock", xp: 20,
      prompt: "1. Work out when the call must be made, in UTC.\n2. Choose the channel and the person you call.\n3. Choose who must approve the notice first.",
      artifactIds: ["ticket", "contract", "contacts"],
      fields: [
        {
          id: "due", label: "Call due by (UTC)", format: "utc", placeholder: "hh:mm", accept: ["18:19"], tolerance: 0,
          coach: "The clock starts at confirmation, which the runbook defines as opened_at. Add the contract's window.",
          traps: [
            { value: "18:22", say: "That starts the clock at 18:07, when you looked. The runbook starts it at opened_at, 18:04." },
            { value: "18:13", say: "That starts the clock at the first malicious process. The contract counts from confirmation." },
          ],
        },
        {
          id: "who", label: "Call", format: "choice",
          options: ["Hana Weiss, security contact, by phone", "Omar Haddad, finance director, by email", "The IT service desk queue, by ticket", "d.levy, the user of the workstation, by phone"],
          accept: ["Hana Weiss, security contact, by phone"],
          coach: "The contract names the channel and the role for a P1.",
          traps: [{ value: "Omar Haddad, finance director, by email", say: "Email is the P2 channel and can sit unread; the contract asks for a phone call to the security contact. The finance director is copied on the written notice." }],
        },
        {
          id: "approve", label: "Approves the notice first", format: "choice",
          options: ["The Tier 2 lead on shift", "No one: Tier 1 calls under the contract", "The client's finance director", "The SOC manager, next business day"],
          accept: ["The Tier 2 lead on shift"],
          coach: "Read the runbook line, not the contract line.",
        },
      ],
      hint: "Confirmation time plus 15 minutes; the contract says how; the runbook says who first.",
      where: "opened_at, the contract clause and the runbook line.",
      worked: "Due 18:19 UTC (opened_at 18:04 plus 15 minutes). Phone Hana Weiss, the P1 security contact. The Tier 2 lead approves first, now, because fewer than 12 minutes remain.",
      debrief: "An SLA clock starts at the moment the contract names, not when you noticed. The runbook decides who signs off, the contract decides the channel and the contact. All three are known before you write a word.",
    },
    {
      kind: "report", id: "email", xp: 35,
      prompt: "Write the written notice that follows the call, to Hana Weiss with Omar Haddad copied. Plain words; no internal jargon.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 50, placeholder: "In words a finance director understands",
          checks: [
            { label: "Names the computer", anyOf: ["wkstn-gf-finance-07"] },
            { label: "Says ransomware, in plain words", anyOf: ["ransomware", "malicious software that locks", "locks files"] },
            { label: "Says it was caught before files were locked or encrypted", anyOf: ["before", "no files", "not encrypted", "no encryption", "were not locked"] },
          ],
          forbidden: [
            { pattern: "re:\\bT\\d{4}(\\.\\d{3})?\\b", say: "ATT&CK technique IDs mean nothing to a finance director. Say what happened in plain words." },
            { pattern: "re:\\b(ioc|ioa|edr telemetry|lateral movement|c2|beacon)\\b", say: "Internal jargon. Translate it: what happened to which computer, and what it means for them." },
            { pattern: "re:\\b(apt\\d*|nation[- ]state|russian|chinese|north korean)\\b", say: "Nothing in the ticket says who is behind it. Attribution in a client notice becomes a fact in their minds." },
          ],
        },
        {
          id: "done", label: "What we have done", maxWords: 35, placeholder: "Actions and times (UTC)",
          checks: [{ label: "The isolation at 18:04", anyOf: ["18:04", "isolat", "cut off", "disconnected"] }],
        },
        {
          id: "ask", label: "What you need to do now", maxWords: 45, placeholder: "Concrete actions with a time",
          checks: [
            { label: "A concrete client action", anyOf: ["password", "do not reconnect", "don't reconnect", "keep it disconnected", "do not turn", "leave it", "internal ir", "incident response", "tell staff", "d.levy"] },
            { label: "A time or deadline for it", anyOf: ["re:\\b\\d{1,2}:\\d{2}\\b", "today", "now", "immediately", "within", "by "] },
          ],
        },
        {
          id: "unknown", label: "What we do not know yet", maxWords: 35, placeholder: "Honest unknowns",
          checks: [{ label: "At least one honest unknown (how it arrived, whether other computers or data were touched)", anyOf: ["how it", "how the", "other computer", "other machines", "other devices", "whether", "not yet known", "do not know", "don't know", "investigating", "data"] }],
          forbidden: [{ pattern: "re:\\bno data (was|has been) (accessed|stolen|taken|exfiltrated)\\b", say: "Six minutes of activity have not been reviewed yet. You cannot promise that no data was touched." }],
        },
        {
          id: "next", label: "Next update", maxWords: 15, placeholder: "When you will write again",
          checks: [{ label: "A time for the next update", anyOf: ["re:\\b\\d{1,2}:\\d{2}\\b", "within the hour", "in one hour", "in 1 hour", "tomorrow"] }],
        },
      ],
      solution: { slots: {
        what: "At 17:58 UTC ransomware started on one finance computer, WKSTN-GF-FINANCE-07. It was stopped before it locked any files.",
        done: "At 18:04 UTC our tools isolated the computer from your network, and we have opened incident INC0051206.",
        ask: "Please keep the computer disconnected, give d.levy a spare laptop, and start your internal incident response today.",
        unknown: "We do not know yet how it arrived or whether other computers were touched. We are investigating.",
        next: "Next update by 19:30 UTC.",
      } },
      hint: "Five short parts. Lead with what happened to them, not with what the tool saw.",
      where: "The ticket's work note and the contract clause.",
      worked: "What happened: at 17:58 UTC ransomware started on one finance computer, WKSTN-GF-FINANCE-07, and was stopped before it locked any files. Done: 18:04 our tools cut it off from your network. You: keep it disconnected, give d.levy a spare laptop, start your internal incident response today. Unknown: how it arrived, whether other computers were touched. Next update by 19:30 UTC.",
      debrief: "A client notice is judged by what the reader can do with it: what happened to them, what is already done, what they must do now, what nobody knows yet, and when they will hear next. What it leaves out, jargon, technique IDs, guesses about who did it, matters as much.",
    },
  ],
};

showArtifactsOnReports(CC_P1_NOTICE);
