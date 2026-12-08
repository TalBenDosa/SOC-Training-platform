/**
 * containment-decisions-business (room review wave 2).
 *  - IRDEC_CC1: the decision-log check before the release verdict (irdec-ac3).
 *  - IRDEC_MX1 (signature): the second decision of the night. After the rollback, find every flow the
 *    interface engine really needs from its channel list, say who decides, and write the priced
 *    decision brief that goes back to the signer.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRDEC_CC1: MissionTask = changeCheck({
  id: "irdec-cc1",
  heading: "Before the Verdict: Does the Decision Log Back the Release?",
  story: "03:02 UTC. St. Brendan's custom detection Isolation released on a Clinical Tier A device fires. The machine action's comment cites a decision and a change, but a comment is typed by whoever pressed the button. The decision log is the record. Find the entry that orders this release before you classify it.",
  alert: {
    title: "Defender machine action (trimmed)",
    body: [
      "type: Unisolate   status: Succeeded   computerDnsName: sbh-hl7-01.stbrendans.example",
      "requestor: t.quintrell@stbrendans.example",
      "requestorComment: INC0093318 D-09 rollback per CHG0061247 backout step 1, ordered by H. Bellamy 03:01",
      "creationDateTimeUtc: 2026-12-01T03:01:37.4419026Z   lastUpdateDateTimeUtc: 2026-12-01T03:02:41.1180573Z",
    ].join("\n"),
  },
  calendar: {
    title: "Decision log INC0093318 (times UTC, 1 December)",
    body: [
      "ID   | Time  | Decision                                                                  | By",
      "D-05 | 01:13 | Isolate SBH-FS-FIN01 under PA-2                                            | Thandiwe Quintrell (SOC)",
      "D-07 | 02:12 | Option B for SBH-HL7-01; compensating controls C1 to C4 under CHG0061247    | Selwyn Ollerenshaw (signed)",
      "D-08 | 02:40 | Release isolation of SBH-HL7-02 (test engine) after its configuration check | Haruto Bellamy (IC)",
      "D-09 | 03:01 | Blood bank orders failing since 02:51: invoke backout step 1 of CHG0061247, | Haruto Bellamy (IC)",
      "     |       | release SBH-HL7-01; FortiGate deny and watch rule C4 stay                    |",
    ].join("\n"),
  },
  recordNoun: "decision",
  record: ["D-09", "D09"],
  coachRecord: "Two decisions release an isolation. Which one names sbh-hl7-01?",
  nearMiss: {
    id: "D-08",
    reason: "It names a different device",
    say: "D-08 is also a release ordered by the IC, but for SBH-HL7-02, the test engine. The machine action released SBH-HL7-01.",
  },
  otherTraps: [{ value: "D-07", say: "D-07 is the signed choice of option B. It authorizes the controls, not their release." }],
  reasonOptions: ["It names a different device", "It was made after the release", "It was made by someone without authority", "Nothing, it covers the release as well"],
  coachReason: "Both releases come from the IC. Compare the device.",
  hint: "Device, time, who ordered it: the decision must match the action, not only the comment.",
  where: "computerDnsName and creationDateTimeUtc in the action; every row of the decision log.",
  worked: "D-09 backs it: the IC ordered the release of SBH-HL7-01 at 03:01 under backout step 1 of CHG0061247, and the action was created at 03:01:37. D-08 is a release of a different device, SBH-HL7-02.",
  debrief: "The comment named D-09, and the log confirms it. Had the log shown no release for SBH-HL7-01, the comment would have been the only authority for taking a Tier A server out of isolation, and that is an escalation.",
});

const CHANNELS = [
  "Interface engine SBH-HL7-01, channel list exported 03:15 UTC by Emeka (enabled channels only)",
  "",
  "Channel               | Direction | Peer                 | Port  | Messages since 00:00",
  "LIS_RESULTS_IN        | Inbound   | 10.20.40.21 (LIS)    | 6661  | 1,204",
  "EHR_ORDERS_IN         | Inbound   | 10.20.30.11 (EHR)    | 6662  | 2,318",
  "EHR_RESULTS_OUT       | Outbound  | 10.20.30.11 (EHR)    | 6670  | 1,198",
  "BLOODBANK_ORDERS_OUT  | Outbound  | 10.20.40.30 (BBIS)   | 6675  | 46",
  "PHARMACY_ORDERS_OUT   | Outbound  | 10.20.40.44 (PhIS)   | 6680  | 311",
  "LIS_ORDERS_OUT        | Outbound  | 10.20.40.21 (LIS)    | 6671  | 1,407",
  "",
  "Exclusion rule HL7-CLINICAL as saved at 02:18: remote IPs 10.20.40.21, 10.20.30.11; inbound and outbound.",
  "Pharmacy note (Lowenna): pharmacy orders queue on the engine when the PhIS is unreachable and are sent on release; blood bank orders do not.",
  "Acceptance RA for option B, condition 2: void if any clinical flow fails under the controls.",
].join("\n");

export const IRDEC_MX1: MissionTask = {
  type: "mission",
  id: "irdec-mx1",
  heading: "The Second Brief of the Night",
  story: "03:15 UTC. SBH-HL7-01 is out of isolation after the rollback, the FortiGate deny and the watch rule still hold, and pkgsvc.exe is quarantined. The interface engine has no isolation at all until someone decides again. Haruto wants re-isolation with a corrected exclusion rule, and he wants it priced and signed properly this time.",
  objective: "Find every peer the interface engine must keep reaching, say who signs the new decision, then write the decision brief.",
  artifacts: [{ id: "channels", title: "Channel list and notes", format: "mono", body: CHANNELS }],
  steps: [
    {
      kind: "fields",
      id: "flows",
      prompt: [
        "1. In the channel list, find every peer the engine talks to.",
        "2. Type the remote IPs the corrected exclusion rule must allow.",
        "3. Pick who must sign the new decision.",
      ].join("\n"),
      artifactIds: ["channels"],
      fields: [
        { id: "peers", label: "Remote IPs for the corrected rule", format: "set", item: "ip", accept: ["10.20.40.21", "10.20.30.11", "10.20.40.30", "10.20.40.44"],
          coach: "Count the distinct peers across all enabled channels, inbound and outbound.",
          traps: [{ value: "203.0.113.88", item: true, say: "203.0.113.88 is the C2 address. It is blocked on the FortiGate and must never be in an exclusion." }] },
        { id: "signer", label: "Who signs the new decision", format: "choice",
          options: [
            "Selwyn Ollerenshaw, because a condition voiding his acceptance has occurred",
            "Haruto alone, because rollback was already in the backout plan",
            "Thandiwe, because isolation is a SOC action",
            "Nobody, because the original acceptance still covers re-isolation",
          ],
          accept: ["Selwyn Ollerenshaw, because a condition voiding his acceptance has occurred"],
          coach: "Read condition 2 of the acceptance.",
          traps: [
            { value: "Nobody, because the original acceptance still covers re-isolation", say: "Condition 2 voids the acceptance when a clinical flow fails under the controls. The blood bank flow failed at 02:51, so the decision goes back to the signer." },
            { value: "Haruto alone, because rollback was already in the backout plan", say: "The backout plan let Haruto release. Re-isolating a Clinical Tier A server under a voided acceptance goes back to the signer." },
          ] },
      ],
      xp: 20,
      hint: "Four distinct peers. The first rule had two.",
      where: "The Peer column; the acceptance condition under the list.",
      worked: "The rule needs four peers: 10.20.40.21 (LIS), 10.20.30.11 (EHR), 10.20.40.30 (blood bank) and 10.20.40.44 (pharmacy). The first rule missed two; pharmacy orders were only queuing, which is why nobody noticed. Condition 2 is met, so the acceptance is void and the decision goes back to Selwyn.",
      debrief: "The first rule was built from what people remembered. The channel list is the engine's own record of its peers, and it found a second missing flow that was failing quietly.",
    },
    {
      kind: "report",
      id: "brief",
      prompt: "Write the decision brief for Selwyn: one screen, bottom line first. The checklist reads for facts, not length.",
      slots: [
        {
          id: "brief", label: "Decision brief", maxWords: 150, placeholder: "Decision and deadline; what changed; options with their prices; recommendation with rollback; what you need from him.",
          checks: [
            { label: "the decision needed, with a deadline", anyOf: ["by 0", "deadline", "decide by", "decision by", "before 0"] },
            { label: "what changed: the blood bank flow failed and the acceptance is void", anyOf: ["blood bank", "void", "condition 2", "transfusion"] },
            { label: "option: re-isolate with the corrected rule (four peers, including pharmacy)", anyOf: ["re-isolate", "reisolate", "isolate again", "corrected rule", "four peers", "10.20.40.44", "pharmacy"] },
            { label: "option: stay released until 07:00, with its price (the intruder keeps the server reachable inside)", anyOf: ["07:00", "stay released", "remain released", "leave it released", "no isolation", "keep it released"] },
            { label: "the recommendation, with a rollback trigger", anyOf: ["recommend", "rollback", "roll back", "backout", "if any flow fails", "if a flow fails"] },
            { label: "what you need from him: a choice and a signature", anyOf: ["sign", "your decision", "your choice", "approve", "accept the risk"] },
          ],
          forbidden: [{ pattern: "re:\\b(no|zero) (clinical )?risk\\b", say: "Every option carries a price. A brief that promises no risk is not a brief." }],
        },
      ],
      hint: "Lead with the ask and the time; the signer reads the first line first.",
      where: "Your answers to the step before; the brief format and acceptance rules in the second reading; rollback in the third.",
      worked: "**Decision needed by 03:45:** re-isolate SBH-HL7-01 or leave it released until 07:00.\n**What changed:** blood bank orders failed at 02:51 under the first isolation; we rolled back at 03:02 (D-09). Condition 2 voids acceptance D-07. The channel list shows the rule missed two peers: blood bank 10.20.40.30 and pharmacy 10.20.40.44, whose orders were queuing.\n**Options:** A, re-isolate with a corrected rule for all four peers: intruder cut off; price, a risk that a flow outside the channel list breaks. B, stay released until 07:00 with the FortiGate deny, quarantine and watch rule: no clinical impact; price, the server stays reachable inside the network for nearly four hours.\n**Recommendation:** A, with the same rollback: if any clinical flow fails, release and keep the deny.\n**Needed from you:** your choice and signature on a new acceptance.",
      debrief: "Selwyn gets the facts, both prices and a way back on one screen. The brief also records why the first decision failed, which is what makes the second one defensible.",
      solution: { slots: {
        brief: "Decision needed by 03:45: re-isolate SBH-HL7-01 or not. The blood bank flow failed and the acceptance is void. Option A: re-isolate with the corrected rule for four peers, including pharmacy 10.20.40.44. Option B: stay released until 07:00; the intruder can still reach the server inside. I recommend A, with rollback if any flow fails. I need your choice and signature.",
      } },
      xp: 30,
    },
  ],
};
