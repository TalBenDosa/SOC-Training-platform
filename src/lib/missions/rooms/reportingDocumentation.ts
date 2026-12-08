/**
 * Room "reporting-documentation" (Brackenridge Mutual Housing SOC): the signature deliverable.
 *
 *   rep-mx1  repair the closure record of INC0049173 before Legal reads it: summary, a UTC
 *            timeline with actors, the evidence register line for the memory dump, open items
 *                                                                                      (report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Aroha Tremblay, SOC Team Lead, Brackenridge Mutual Housing";

export const REP_FIX_TICKET: MissionTask = {
  type: "mission",
  id: "rep-mx1",
  heading: "Fix the Ticket Before Legal Reads It",
  mentor: MENTOR,
  story: "Legal has put INC0049173 on hold: the finance user's mailbox may be part of a dispute, and counsel will read the ticket next week. The record you just read is thin: one-line work notes, a memory dump nobody can trace, no times on the close notes. Aroha asks you to add the correction entry that makes the ticket stand on its own. You add; you never edit or delete what j.smith wrote.",
  objective: "Write the correction entry for INC0049173: summary, timeline in UTC with who did what, the evidence line for the memory dump, and what is still open.",
  artifacts: [
    {
      id: "ticket", title: "INC0049173 as resolved (key fields)", format: "mono",
      body: [
        "opened_at 2026-06-24 09:14:00   resolved_at 2026-06-24 11:39:00   assigned_to j.smith   cmdb_ci WS-FINANCE-042",
        "description: Encoded PowerShell on WS-FINANCE-042; download cradle fetching a Cobalt Strike beacon from 203.0.113.100.",
        "IOCs: 203.0.113.100, payload.ps1, beacon_x64.dll, sha256 f7b63c44b8e2b9971038b203697077bd8efb008c439bc08d79ca702884769afd",
        "work_notes: 09:31 Host isolated from network. | 09:45 Memory dump collected. | 09:52 Malicious IP 203.0.113.100 blocked in firewall.",
        "            11:00 Host reimaged. | 11:20 User m.torres credentials reset.",
      ].join("\n"),
    },
    {
      id: "evidence", title: "What you found when you asked around", format: "mono",
      body: [
        "EDR action log: 09:31:12 Isolate WS-FINANCE-042, requested by j.smith, Succeeded 09:31:40",
        "Evidence share \\\\BMH-EVID01\\cases\\INC0049173\\WS-FINANCE-042_mem.raw  (written 09:58 by j.smith)",
        "  SHA-256 4e1a0c77d2b95f3e8a61c0d94b27f5e6a1c3d8f07b92e4a5c6d1e0f3a7b8c9d2  (computed 10:02 by j.smith, Get-FileHash)",
        "Firewall change FW-2291: deny 203.0.113.100 any, by n.osei (network team) at 09:52",
        "Mail gateway: the phishing message to m.torres, Message-ID <7741.finops@invoices-portal.example>, delivered 08:49",
        "Not yet done: no search for the same message in other mailboxes; no review of m.torres mailbox access after 08:49",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "report", id: "entry", xp: 50,
      prompt: "Write the correction entry in four parts. Times in UTC, every action with who did it, every claim with its record.",
      slots: [
        {
          id: "summary", label: "Summary", maxWords: 45, placeholder: "What happened, in two sentences",
          checks: [
            { label: "Names the host", anyOf: ["ws-finance-042"] },
            { label: "Says how it started (phishing attachment)", anyOf: ["phish", "attachment", "email"] },
            { label: "Names the C2 address", anyOf: ["203.0.113.100"] },
          ],
          forbidden: [{ pattern: "re:\\bno (data|files?|mail(box)?)\\b[^.]{0,30}\\b(accessed|taken|stolen|read|exfiltrated)\\b", say: "Nobody has reviewed the mailbox or searched for data access. Writing that nothing was accessed is a claim the record cannot support, and it is the first line counsel will test." }],
        },
        {
          id: "timeline", label: "Timeline (UTC, who)", maxWords: 90, placeholder: "hh:mm UTC, action, by whom",
          checks: [
            { label: "Isolation at 09:31 by j.smith", anyOf: ["re:09:31[^\\n]{0,80}(j\\.smith|smith)|(j\\.smith|smith)[^\\n]{0,80}09:31"] },
            { label: "Firewall block at 09:52 by the network team (n.osei)", anyOf: ["re:09:52[^\\n]{0,80}(osei|network)|(osei|network)[^\\n]{0,80}09:52"] },
            { label: "Reimage at 11:00", anyOf: ["11:00"] },
            { label: "Credential reset at 11:20", anyOf: ["11:20"] },
            { label: "Says the times are UTC", anyOf: ["utc", "re:\\d\\dz\\b"] },
          ],
        },
        {
          id: "dump", label: "Evidence line: the memory dump", maxWords: 50, placeholder: "Collector, time, location, hash",
          checks: [
            { label: "Collector", anyOf: ["j.smith", "smith"] },
            { label: "Storage location", anyOf: ["bmh-evid01", "evidence share", "cases\\inc0049173", "mem.raw"] },
            { label: "The SHA-256", anyOf: ["4e1a0c77d2b95f3e8a61c0d94b27f5e6a1c3d8f07b92e4a5c6d1e0f3a7b8c9d2"] },
          ],
          forbidden: [{ pattern: "f7b63c44b8e2b9971038b203697077bd8efb008c439bc08d79ca702884769afd", say: "That is the hash of the malicious payload, an IOC. The evidence line needs the hash of the memory image itself." }],
        },
        {
          id: "open", label: "Open items", maxWords: 45, placeholder: "What is not done yet, and who owns it",
          checks: [
            { label: "Search other mailboxes for the same message", anyOf: ["other mailbox", "message-id", "same message", "same email", "purge", "search"] },
            { label: "Review m.torres mailbox access", anyOf: ["m.torres", "mailbox access", "mailbox audit", "mailitemsaccessed"] },
          ],
        },
      ],
      solution: { slots: {
        summary: "A phishing attachment opened by m.torres ran encoded PowerShell on WS-FINANCE-042, which downloaded a Cobalt Strike beacon from 203.0.113.100.",
        timeline: "All times UTC. 08:49 phishing message delivered. 09:14 ticket opened. 09:31 host isolated by j.smith (EDR, succeeded 09:31:40). 09:45 memory dump by j.smith. 09:52 203.0.113.100 blocked by n.osei, network team (FW-2291). 11:00 host reimaged. 11:20 m.torres credentials reset.",
        dump: "WS-FINANCE-042_mem.raw, collected by j.smith, stored on \\\\BMH-EVID01\\cases\\INC0049173 at 09:58, SHA-256 4e1a0c77d2b95f3e8a61c0d94b27f5e6a1c3d8f07b92e4a5c6d1e0f3a7b8c9d2.",
        open: "Search all mailboxes for the same Message-ID and purge; review m.torres mailbox access after 08:49. Owner: SOC Tier 2.",
      } },
      hint: "Ask of every line: could a lawyer who was not there check it against a record?",
      where: "The evidence you gathered fills each gap in j.smith's notes.",
      worked: "Summary: a phishing attachment opened by m.torres ran encoded PowerShell on WS-FINANCE-042, which pulled a Cobalt Strike beacon from 203.0.113.100. Timeline (UTC): 08:49 delivery; 09:31 isolation by j.smith; 09:45 memory dump by j.smith; 09:52 block by n.osei (FW-2291); 11:00 reimage; 11:20 reset of m.torres. Evidence: WS-FINANCE-042_mem.raw on BMH-EVID01, collected by j.smith, SHA-256 4e1a0c77d2b9... Open: search other mailboxes for the Message-ID; review m.torres mailbox access.",
      debrief: "A ticket that stands up later answers who, what, when and where for every action, ties each piece of evidence to a collector, a location and a hash, and says plainly what was not done. The correction is added as a new entry, so the original stays as it was written.",
    },
  ],
};

showArtifactsOnReports(REP_FIX_TICKET);
