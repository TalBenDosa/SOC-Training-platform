/**
 * Learning Rooms -- Batch 70: Field Drills for the Shift Analyst program
 *
 * Rooms in this batch:
 *  1. edge-firewall-drill -- Field Drill: The Edge Firewall's Night
 *  2. logon-trail-drill   -- Field Drill: A Logon Trail Across Two Servers
 *  3. siem-queue-drill    -- Field Drill: Monday's SIEM Queue
 *
 * A Field Drill is one environment, one opening brief and ten consecutive one-fact
 * mission steps, with no teaching readings. It practises a skill the learner has
 * already studied, for speed with accuracy, and sits in the Shift Analyst program right
 * after the room that taught it (firewall-network-security, identity-basics,
 * siem-fundamentals). Each step is graded on the server, like every mission.
 *
 * Environments:
 *  - edge-firewall-drill: workstation image of GlobalLogis's FortiGate forward-traffic
 *    log (src/lib/missions/machines/edgeFirewallDrill.ts), grep/awk/sed/sort/uniq.
 *  - logon-trail-drill: workstation image with two MedCore Security.evtx files
 *    (src/lib/missions/machines/logonTrailDrill.ts), EvtxECmd to CSV, then awk/cut.
 *  - siem-queue-drill: NexaCorp's Sentinel workspace (SecurityIncident, SecurityAlert,
 *    SigninLogs; src/lib/missions/datasets/siemQueueDrill.ts), KQL.
 */
import { EDGE_FIREWALL_DRILL_M1, EDGE_FIREWALL_DRILL_M2, EDGE_FIREWALL_DRILL_M3, EDGE_FIREWALL_DRILL_M4, EDGE_FIREWALL_DRILL_M5, EDGE_FIREWALL_DRILL_M6 } from "@/lib/missions/rooms/edgeFirewallDrill";
import { LOGON_TRAIL_DRILL_M1, LOGON_TRAIL_DRILL_M2, LOGON_TRAIL_DRILL_M3, LOGON_TRAIL_DRILL_M4, LOGON_TRAIL_DRILL_M5, LOGON_TRAIL_DRILL_M6 } from "@/lib/missions/rooms/logonTrailDrill";
import { SIEM_QUEUE_DRILL_M1, SIEM_QUEUE_DRILL_M2, SIEM_QUEUE_DRILL_M3, SIEM_QUEUE_DRILL_M4, SIEM_QUEUE_DRILL_M5 } from "@/lib/missions/rooms/siemQueueDrill";

export const roomsBatch70 = [
  {
    id: "edge-firewall-drill",
    title: "Field Drill: The Edge Firewall's Night",
    description: "A field drill on one night of raw FortiGate forward-traffic logs from a logistics company's edge firewall. Ten questions in a row, one fact each, answered on your workstation with grep, awk, sed, sort and uniq: the denials, a port sweep, SMB going out, a beacon and a large upload. Then one sheet for the morning shift: every address that mattered, sorted into the pile that decides its next step. No reading: this is speed with accuracy on what the firewall room taught.",
    difficulty: "beginner" as const,
    category: "Network Security",
    estimatedMinutes: 35,
    xp: 240,
    icon: "🧱",
    prerequisites: ["firewall-network-security"],
    tasks: [
      {
        type: "reading" as const,
        id: "edge-firewall-drill-r1",
        heading: "The Brief",
        content: `**Field drill: the edge firewall's night.** GlobalLogis's night shift lead, Lena Hofmann, has left you the edge FortiGate's forward-traffic log for last night (20:00 to 06:30 local time) and ten questions she needs answered before the morning handover: how many sessions were denied and by whom, how wide one port sweep went and which port answered, which inside PC tried SMB to the internet, which PC called one address on tcp/8443 all night, and where the night's largest upload went. The log is at /cases/edge-firewall-drill/fgt-gl-edge01/forward-traffic.log on your workstation, with the README (address plan, the scheduled backup) and the policy list beside it. Every answer is one fact you can count or read with grep, awk, sed, sort and uniq; each step offers a starting command. The firewall reading is the one you already practiced; some of the text tools are new here (grep -c, -o and -v, sort -u and -nr, sed -E), and each step's first hint shows the one you need. Last comes the handover sheet: you sort the night's seven key addresses into piles, each with its own next step.`,
      },
      EDGE_FIREWALL_DRILL_M1,
      EDGE_FIREWALL_DRILL_M2,
      EDGE_FIREWALL_DRILL_M3,
      EDGE_FIREWALL_DRILL_M4,
      EDGE_FIREWALL_DRILL_M5,
      EDGE_FIREWALL_DRILL_M6,
    ],
  },
  {
    id: "logon-trail-drill",
    title: "Field Drill: A Logon Trail Across Two Servers",
    description: "A field drill on the Security event logs of a hospital's remote desktop server and file server. Ten questions in a row, one fact each: parse the .evtx files with EvtxECmd and follow failed logons, the one that worked, its desktop session and the share it opened next, then write the whole trail with the logon id that ties each hop to the next. No reading: this is speed with accuracy on 4624, 4625 and logon types.",
    difficulty: "beginner" as const,
    category: "Identity",
    estimatedMinutes: 40,
    xp: 270,
    icon: "🔑",
    prerequisites: ["identity-basics"],
    tasks: [
      {
        type: "reading" as const,
        id: "logon-trail-drill-r1",
        heading: "The Brief",
        content: `**Field drill: the logon trail.** On Saturday night MedCore's remote desktop server, MC-RDS-02, logged a run of failed logons from the staff VPN pool, and the helpdesk has no ticket that explains it; the night analyst, Ade Mensah, copied the Security logs of MC-RDS-02 and of the file server behind it, MC-FS-01, to your workstation (/cases/logon-trail-drill) and wants ten facts: how many logons failed and from where, how many names the source tried and what its machine called itself, which account got in and as what kind of logon, that session's logon id and when it ended, and where the account went next on the file server. Parse each .evtx with EvtxECmd to a CSV in /tmp, then cut the columns you need with awk, cut, sort and uniq. Every step offers a starting command. The 4624/4625 and logon-type reading is the one you practiced; EvtxECmd, awk and cut, the logoff events (4647, 4634) and the share event (5140) are new here, and each step's coach line shows what you need.`,
      },
      LOGON_TRAIL_DRILL_M1,
      LOGON_TRAIL_DRILL_M2,
      LOGON_TRAIL_DRILL_M3,
      LOGON_TRAIL_DRILL_M4,
      LOGON_TRAIL_DRILL_M5,
      LOGON_TRAIL_DRILL_M6,
    ],
  },
  {
    id: "siem-queue-drill",
    title: "Field Drill: Monday's SIEM Queue",
    description: "A field drill in a Microsoft Sentinel workspace after a weekend of alerts. Ten questions in a row, one fact each, answered with KQL over SecurityIncident, SecurityAlert and SigninLogs: what is still untouched, what to pick first, the spray behind it, and the noisiest rule for the tuning meeting. One short brief, then ten questions in a row: the queries from the Sentinel rooms, plus one new idiom the brief shows you (arg_max per incident).",
    difficulty: "intermediate" as const,
    category: "SIEM",
    estimatedMinutes: 35,
    xp: 200,
    icon: "📥",
    prerequisites: ["siem-fundamentals"],
    tasks: [
      {
        type: "reading" as const,
        id: "siem-queue-drill-r1",
        heading: "The Brief",
        content: `This is a **field drill**: you answer a shift lead's questions about a real-looking Sentinel incident queue by writing KQL against three tables.
By the end of it you will be able to count and prioritize incidents, trace an incident to its alerts and sign-ins, and pull tuning facts from the queue, quickly and exactly.

**Field drill: Monday's SIEM queue.** It is 08:30 on Monday at NexaCorp and the weekend has left a pile in the Sentinel incident queue; the shift lead, Priya Raman, wants ten facts before the stand-up: how many incidents there are and which are still untouched, which High one to pick first and how many alerts it holds, the address behind that password spray and the account it got into, the error code most of its attempts got and how many accounts it tried, and, for the tuning meeting, the noisiest analytics rule and how many incidents were closed as false positives. Everything is in the workspace you query in each step (SecurityIncident, SecurityAlert and SigninLogs). Some steps grade your query on a second copy of the workspace with different values, so write it to answer the question, not to repeat a value you saw. The filter, scope and summarize are the ones you already practiced; the one new idiom, arg_max per incident, is shown below.

### The three tables and the columns you will need

| Table | One row is | Columns for this drill |
| --- | --- | --- |
| SecurityIncident | One version of an incident: every update writes a new row | IncidentNumber, Title, Severity, Status (New, Active, Closed), Owner, Classification, AlertIds, CreatedTime, LastModifiedTime |
| SecurityAlert | One alert raised by a rule or a Microsoft product | SystemAlertId, AlertName, AlertSeverity, ProductName, CompromisedEntity, TimeGenerated |
| SigninLogs | One interactive Entra ID sign-in | TimeGenerated, UserPrincipalName, IPAddress, ResultType (text: "0" is success), AppDisplayName |

**The trap in SecurityIncident.** Because every change to an incident adds a row, counting rows counts versions, not incidents. Keep the latest version of each first:

\`\`\`
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
\`\`\`

From there, Status and Owner say whether anyone has touched it, Classification says how a closed one was judged, and AlertIds lists the SystemAlertId values to look up in SecurityAlert.

**Why it matters in an investigation:** the stand-up wants facts, and a fact taken from the wrong version of an incident, or from a count of failures instead of accounts, sends the whole shift the wrong way. Every answer you give should be one you can rerun.`,
      },
      SIEM_QUEUE_DRILL_M1,
      SIEM_QUEUE_DRILL_M2,
      SIEM_QUEUE_DRILL_M3,
      SIEM_QUEUE_DRILL_M4,
      SIEM_QUEUE_DRILL_M5,
    ],
  },
];
