/**
 * ai-attacks-soc-detection (room review wave 2), signature: hunt model extraction in the gateway logs.
 * The learner reads a per-subscription baseline over six hours of Azure API Management gateway logs
 * for Lindqvist Analytics' product model, separates the extraction campaign from the busy partner and
 * the scheduled test, and picks the response. Shown as a query and its result (artifact).
 */
import type { MissionTask } from "../types";

const QUERY = [
  "// Six hours of the product model API, one row per subscription, with each subscription's own 30-day baseline",
  "let window_start = datetime(2026-11-03 00:00:00); let window_end = datetime(2026-11-03 06:00:00);",
  "let baseline = ApiManagementGatewayLogs",
  "    | where TimeGenerated between (window_start - 30d .. window_start) and ApiId == \"lq-forecast-model\"",
  "    | summarize DailyAvg30d = count() / 30 by ApimSubscriptionId;",
  "ApiManagementGatewayLogs",
  "| where TimeGenerated between (window_start .. window_end) and ApiId == \"lq-forecast-model\"",
  "| sort by ApimSubscriptionId asc, TimeGenerated asc",
  "| extend GapSec = iff(prev(ApimSubscriptionId) == ApimSubscriptionId, (TimeGenerated - prev(TimeGenerated)) / 1s, real(null))",
  "| summarize Requests = count(), CallerIPs = dcount(CallerIpAddress), TopCallerIp = take_any(CallerIpAddress),",
  "            MedianGapSec = percentile(GapSec, 50), StdevGapSec = stdev(GapSec), AvgRequestSize = avg(RequestSize)",
  "    by ApimSubscriptionId",
  "| join kind=leftouter baseline on ApimSubscriptionId",
].join("\n");

const RESULT = [
  "ApimSubscriptionId   Requests  CallerIPs  TopCallerIp      MedianGapSec  StdevGapSec  AvgRequestSize  DailyAvg30d",
  "sub-partner-halden     38412          3  198.51.100.21            0.40         1.90            2118       141300",
  "sub-trial-0917         40006          1  203.0.113.140            0.54         0.03             612          118",
  "sub-mobile-app          9880       2410  198.51.100.77            1.60         4.80            1410        39600",
  "sub-int-qa              1440          1  10.30.2.15              15.00         0.02             955         5760",
].join("\n");

const ACCOUNTS = [
  "Subscription register, lq-forecast-model product (extract)",
  "sub-partner-halden   Halden Freight, enterprise contract, batch forecasting integration from its three office egress addresses",
  "sub-trial-0917       Self-service trial, created 28 Oct 2026, card on file, contact address at a free mail provider",
  "sub-mobile-app       Lindqvist's own mobile app, end users' phones",
  "sub-int-qa           Internal QA harness, scheduled regression test every 15 seconds from the build network 10.30.2.0/24",
].join("\n");

export const AISOC_MX1: MissionTask = {
  type: "mission",
  id: "aisoc-mx1",
  heading: "Hunt Model Extraction in the Gateway Logs",
  story: "Lindqvist Analytics sells access to its forecasting model through Azure API Management. Finance noticed compute cost for the night of 3 November was almost double the usual. The hypothesis on your hunt ticket: someone is querying the model systematically to train a copy of it. You ran the per-subscription baseline query for the six hours from midnight.",
  objective: "Name the subscription that behaves like an extraction script, and what proves it; then pick the response.",
  artifacts: [
    { id: "query", title: "Hunt query (KQL)", format: "mono", body: QUERY },
    { id: "result", title: "Query result, 3 Nov 2026 00:00 to 06:00 UTC", format: "mono", body: RESULT },
    { id: "accounts", title: "Subscription register", format: "mono", body: ACCOUNTS },
  ],
  steps: [
    {
      kind: "fields",
      id: "find",
      prompt: [
        "1. Compare each subscription's Requests with its own DailyAvg30d (six hours is a quarter of a day).",
        "2. Look at how regular its timing is: a person or a real integration has uneven gaps; a script has almost none.",
        "3. Check the register: is the volume what that customer is there to do?",
        "4. Type the subscription and its caller address, and say what separates it from the busiest customer.",
      ].join("\n"),
      artifactIds: ["query", "result", "accounts"],
      fields: [
        { id: "sub", label: "Subscription that behaves like an extraction script", format: "text", accept: ["sub-trial-0917"],
          coach: "Volume alone does not decide it. Which row is far above its own baseline AND as regular as a metronome?",
          traps: [
            { value: "sub-partner-halden", say: "Halden is the busiest, but 38,412 in six hours is about a quarter of its usual 141,300 a day: its normal batch integration, from its own offices, with uneven gaps." },
            { value: "sub-int-qa", say: "The QA harness is perfectly regular, but it runs at its usual volume (1,440 in six hours is a quarter of 5,760) from the build network, as the register says." },
          ] },
        { id: "ip", label: "Its caller address", format: "ip", accept: ["203.0.113.140"], coach: "Read TopCallerIp on the same row; CallerIPs says it is the only one." },
        { id: "why", label: "What separates it from sub-partner-halden", format: "choice",
          options: ["Its request volume alone", "Near-constant gaps and volume hundreds of times its own baseline", "Its average request size", "That it has only one caller address"],
          accept: ["Near-constant gaps and volume hundreds of times its own baseline"],
          coach: "Both rows are busy. Which two measures differ between them in kind, not just in degree?",
          traps: [{ value: "Its request volume alone", say: "The two have almost the same volume in these six hours. A global volume threshold would flag the paying partner too; per-identity baselines and timing are what separate them." }] },
      ],
      xp: 35,
      hint: "Baseline each identity against itself, then look at the regularity of its gaps.",
      where: "Requests against DailyAvg30d / 4 on each row, and StdevGapSec.",
      worked: "sub-trial-0917 from 203.0.113.140: 40,006 requests in six hours against a baseline of 118 a day (about 30 per six hours), a median gap of 0.54 s with a standard deviation of 0.03 s, one caller, a trial created a week earlier. sub-partner-halden has the same volume but it is a quarter of its normal day and its gaps vary (stdev 1.9 s).",
      debrief: "Extraction rarely looks bad in one request. It shows in per-identity rate against that identity's own history and in machine-regular timing. A single global threshold would have paged on the partner and the QA harness and still not told you which one matters.",
    },
    {
      kind: "fields",
      id: "act",
      prompt: [
        "1. Pick the first response for the subscription you found, one that stops the harvest and keeps the evidence.",
        "2. Type the MITRE ATLAS technique for this behavior, as the reading names it.",
      ].join("\n"),
      artifactIds: ["accounts"],
      fields: [
        { id: "action", label: "First response", format: "choice",
          options: [
            "Suspend the subscription key and keep its gateway logs for the case",
            "Lower the global rate limit for every subscription",
            "Block 203.0.113.140 at the firewall and keep the key active",
            "Delete the trial subscription and its logs",
          ],
          accept: ["Suspend the subscription key and keep its gateway logs for the case"],
          coach: "Stop this identity, not every customer, and do not lose the evidence of what was queried.",
          traps: [
            { value: "Lower the global rate limit for every subscription", say: "That throttles the paying partner and the mobile app while the trial keeps going below the new limit. Limit or suspend the one identity." },
            { value: "Block 203.0.113.140 at the firewall and keep the key active", say: "The key is the identity; the script can move to another address in minutes and carry on." },
            { value: "Delete the trial subscription and its logs", say: "Deleting destroys the record of what was harvested, which the case and any legal follow-up need." },
          ] },
        { id: "atlas", label: "MITRE ATLAS technique", format: "text", accept: ["AML.T0024.002", "re:^aml\\.t0024(\\.002)?\\b"],
          coach: "The reading names the technique for exfiltration through the inference API and its model-extraction sub-technique." },
      ],
      xp: 20,
      hint: "Contain the identity that did it; keep what proves it.",
      where: "The reading on model theft and extraction names the ATLAS technique.",
      worked: "Suspend the sub-trial-0917 key in API Management and preserve its gateway logs; then add a per-subscription quota for trials. ATLAS AML.T0024.002 Extract AI Model (under AML.T0024 Exfiltration via AI Inference API).",
      debrief: "Per-identity limits are the control OWASP recommends for LLM10:2025 Unbounded Consumption; the hunt you just ran is the detection that proves why.",
    },
  ],
};
