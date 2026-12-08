/**
 * Room "escalation-procedures" (night shift at an MSSP SOC): the signature deliverable.
 *
 *   esc-mx1  page the right person at 02:30: priority from the matrix, the on-call who is
 *            really reachable tonight, then the escalation message           (fields, report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Night-shift runbook, MSSP SOC";

export const ESC_PAGE: MissionTask = {
  type: "mission",
  id: "esc-mx1",
  heading: "Page the Right Person at 02:30",
  mentor: MENTOR,
  story: "Sunday 21 June, 02:30 UTC. You are the only analyst on shift. Ransomware was confirmed at 02:22 and is still spreading; EDR has isolated some hosts on its own, but the rest needs authority you do not hold. The day shift starts at 07:00. You have the SOAR record, the escalation matrix and the on-call roster.",
  objective: "Set the priority, page the on-call who can actually answer tonight, and write the escalation message they read on the way to the keyboard.",
  artifacts: [
    {
      id: "soar", title: "SOAR incident record at 02:30 (client Harbor Freightlines)", format: "mono",
      body: [
        "incident.type                      ransomware_active",
        "incident.confirmed_at              2026-06-21T02:22:00Z",
        "asset.criticality                  high (finance VLAN 10.10.5.0/24, file server FS-HFL-02 reachable)",
        "escalation.affected_hosts_count    12",
        "escalation.new_hosts_last_5min     3",
        "escalation.isolation_completed     7",
        "escalation.isolation_pending       5",
        "escalation.c2_ip                   203.0.113.47",
        "escalation.c2_ip_blocked           false",
        "escalation.lateral_movement_active true",
        "ticket                             INC0005120 (opened 02:24 by you; IOCs matched in threat intel)",
      ].join("\n"),
    },
    {
      id: "matrix", title: "Escalation matrix (priority = severity x asset criticality)", format: "mono",
      body: [
        "severity \\ criticality   low   medium   high",
        "critical (active spread) P2    P1       P1",
        "high (confirmed, static) P3    P2       P1",
        "medium                   P4    P3       P2",
        "",
        "P1: phone the Tier 2 on-call now, acknowledge within 10 minutes; if no acknowledgment, phone the secondary.",
        "P2: page the Tier 2 on-call, acknowledge within 30 minutes. P3/P4: queue for the day shift.",
      ].join("\n"),
    },
    {
      id: "roster", title: "Tier 2 on-call roster, week of 15 June", format: "mono",
      body: [
        "role        name           contact                     note",
        "primary     r.goldberg     +1 555 0181                 ON LEAVE 20 to 24 June, swapped with m.oyelaran (approved 18 June)",
        "primary*    m.oyelaran     +1 555 0177                 covering 20 to 24 June",
        "secondary   k.tanaka       +1 555 0190",
        "manager     d.reyes        +1 555 0102                 P1 lasting over 60 minutes, or client media contact",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "route", xp: 20,
      prompt: "1. Read severity and asset criticality from the SOAR record and look up the priority.\n2. Choose who you phone first tonight, from the roster.\n3. Give the time by which they must acknowledge (UTC).",
      artifactIds: ["soar", "matrix", "roster"],
      fields: [
        {
          id: "prio", label: "Priority", format: "choice", options: ["P1", "P2", "P3", "P4"], accept: ["P1"],
          coach: "Active spread is critical severity; the finance VLAN with a reachable file server is high criticality.",
          traps: [{ value: "P2", say: "Three new hosts in five minutes is active spread: critical, not high. Critical on a high-criticality asset is P1." }],
        },
        {
          id: "who", label: "Phone first", format: "account", placeholder: "name from the roster", accept: ["m.oyelaran"],
          coach: "Read the note column: who is primary on 21 June?",
          traps: [
            { value: "r.goldberg", say: "r.goldberg is on leave from 20 to 24 June. Paging the name the tool remembers loses ten minutes you do not have." },
            { value: "d.reyes", say: "The manager comes in when a P1 lasts over an hour. The Tier 2 on-call is the first call." },
            { value: "k.tanaka", say: "The secondary is the call if the primary does not acknowledge. Try the covering primary first." },
          ],
        },
        {
          id: "ack", label: "Must acknowledge by (UTC)", format: "utc", placeholder: "hh:mm", accept: ["02:40"], tolerance: 1,
          coach: "P1 asks for acknowledgment within 10 minutes of the call. You call now, at 02:30.",
        },
      ],
      hint: "Matrix first, roster second, clock third.",
      where: "incident.type, asset.criticality, and the roster's note column.",
      worked: "P1: critical (active spread, 3 new hosts in 5 minutes) on a high-criticality asset. Phone m.oyelaran, covering for r.goldberg who is on leave. Acknowledgment due 02:40; if none, phone k.tanaka.",
      debrief: "Routing is part of escalation: the right priority from the matrix, the person who is really on call tonight, and a clock for the fallback. The name a tool remembers is often last week's roster.",
    },
    {
      kind: "report", id: "page", xp: 35,
      prompt: "Write the escalation message m.oyelaran reads first. Four short parts; no one should have to call you back to understand it.",
      slots: [
        {
          id: "what", label: "What, where, since when", maxWords: 45, placeholder: "Priority, client, scope, times (UTC)",
          checks: [
            { label: "P1 and ransomware", anyOf: ["re:p1[\\s\\S]*ransomware|ransomware[\\s\\S]*p1"] },
            { label: "Scope: 12 hosts and still spreading", anyOf: ["re:\\b12\\b"] },
            { label: "Confirmed at 02:22", anyOf: ["02:22"] },
          ],
        },
        {
          id: "done", label: "What has been done", maxWords: 40, placeholder: "By you and by the tools",
          checks: [
            { label: "Ticket opened (INC0005120)", anyOf: ["inc0005120", "ticket"] },
            { label: "7 hosts isolated by EDR", anyOf: ["re:\\b7\\b[^.]{0,30}isolat|isolat[^.]{0,30}\\b7\\b"] },
          ],
        },
        {
          id: "need", label: "What I need from you", maxWords: 40, placeholder: "The decisions and actions only you can take",
          checks: [
            { label: "Isolate the remaining hosts (5 pending plus new ones)", anyOf: ["re:isolat[^.]{0,40}(remaining|pending|5|eight|8)", "re:(5|8)[^.]{0,30}isolat"] },
            { label: "Block the C2 address 203.0.113.47", anyOf: ["203.0.113.47"] },
          ],
        },
        {
          id: "next", label: "What I do next and when we talk", maxWords: 35, placeholder: "Your next check-in",
          checks: [
            { label: "Stays engaged with a time (next check-in)", anyOf: ["re:\\b0?[23]:\\d{2}\\b", "every 10 minutes", "every 15 minutes", "on the bridge", "stay on"] },
          ],
        },
      ],
      solution: { slots: {
        what: "P1 ransomware at Harbor Freightlines, confirmed 02:22 UTC: 12 hosts on finance VLAN 10.10.5.0/24, 3 new in the last 5 minutes, still spreading.",
        done: "INC0005120 opened 02:24, IOCs matched in threat intel. EDR isolated 7 hosts on its own.",
        need: "Approve and isolate the 5 pending and 3 new hosts, and block C2 203.0.113.47 at the firewall.",
        next: "I keep watching for new hosts and will update the ticket at 02:45; I stay on the call.",
      } },
      hint: "What is happening, what is done, what only they can do, when you talk next.",
      where: "The SOAR record and the actions Tier 1 cannot take.",
      worked: "P1 ransomware at Harbor Freightlines since 02:22 UTC: 12 hosts on 10.10.5.0/24, 3 new in 5 minutes. Done: INC0005120 opened, IOCs matched, EDR isolated 7. Need: isolate the 5 pending and new hosts, block 203.0.113.47. Next: I watch for new hosts and update at 02:45; I stay on the line.",
      debrief: "An escalation is a handover of authority, not of the case. It says what is happening, what is done, the exact decisions the receiver must take, and when you will speak next, because the first analyst keeps context nobody else has.",
    },
  ],
};

showArtifactsOnReports(ESC_PAGE);
