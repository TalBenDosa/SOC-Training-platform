/**
 * edge-case-usecases: the room's practical missions.
 *
 *  - edge-mx2 "Which Ticket, and How Early?": before the regsvr32 verdict the learner matches the
 *    registration to the change list (near misses) and measures how early it ran.
 *  - edge-mx1 (SIGNATURE) "Tune the Travel Rule Without Blinding It": a week of impossible-travel
 *    alerts; the learner finds which ones the corporate egress explains, the one that must still
 *    fire, and writes a narrow, justified exception.
 */
import type { MissionTask } from "../types";

const MENTOR = "Ifeoma Larsen";

export const EDGE_MX2: MissionTask = {
  type: "mission",
  id: "edge-mx2",
  heading: "Which Ticket, and How Early?",
  mentor: MENTOR,
  story: "5 November, 19:57 UTC. Defender fires on SRV-APP-0044: t.mendes ran regsvr32.exe /s C:\\AppDeploy\\ReportEngine\\ReportViewerCtl.dll at 19:55:03 from cmd.exe /c deploy_report_engine.bat. Ifeoma opens the change list for the server: \"Which ticket covers it, and did it run inside the window? If not, by how much?\"",
  objective: "Name the change that covers the registration and how many seconds before its window it ran.",
  artifacts: [
    {
      id: "chg",
      title: "ServiceNow change requests, cmdb_ci = SRV-APP-0044 (extract; times UTC)",
      format: "mono",
      body: [
        "number      short_description                         assigned_to  state      start_date           end_date",
        "CHG0041790  Patch OS, November cycle                  r.osei       Scheduled  2024-11-09 01:00:00  2024-11-09 03:00:00",
        "CHG0041823  Deploy ReportEngine on SRV-APP-0044       t.mendes     Scheduled  2024-11-05 20:00:00  2024-11-05 22:00:00",
        "CHG0041851  Remove ReportEngine 3.x viewer control    t.mendes     New        2024-11-19 20:00:00  2024-11-19 21:00:00",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Find the change whose description, assignee and date fit the registration.\n2. Compare the run time with its window.\n3. Enter how many seconds early the registration ran.",
      artifactIds: ["chg"],
      fields: [
        {
          id: "chg", label: "Covering change", format: "text",
          accept: ["CHG0041823"],
          coach: "What is being installed, by whom, on which day?",
          traps: [
            { value: "CHG0041851", say: "Same engineer and product, but it removes the control on 19 November and is not yet approved." },
            { value: "CHG0041790", say: "OS patching on 9 November, by someone else." },
          ],
        },
        {
          id: "early", label: "Seconds before the window opened", format: "int",
          accept: ["297"],
          coach: "Subtract the run time from the planned start, minutes and seconds included.",
          traps: [{ value: "300", say: "Close, but the run was at 19:55:03, not 19:55:00." }],
        },
      ],
      hint: "Only one row installs ReportEngine on 5 November. Then only one end of its window matters.",
      where: "short_description, assigned_to and start_date.",
      worked: "CHG0041823 deploys ReportEngine on SRV-APP-0044, assigned to t.mendes, window 20:00 to 22:00 on 5 November. The run at 19:55:03 was 4 minutes 57 seconds, 297 seconds, before it opened.",
      debrief: "The ticket fits on every column but the clock, and five minutes early is a process finding for the change manager, not a sign of an attack. That difference is what the verdict has to weigh.",
    },
  ],
};

export const EDGE_MX1: MissionTask = {
  type: "mission",
  id: "edge-mx1",
  heading: "Tune the Travel Rule Without Blinding It",
  mentor: MENTOR,
  story: "Monday review. The Okta impossible-travel rule raised eight alerts last week and the shift closed most of them as VPN noise. Ifeoma wants it tuned, not muted: \"Write me an exception that removes the noise the VPN explains and nothing else. And show me the alert it must never hide.\"",
  objective: "Decide which alerts the corporate egress explains, find the one that must still fire, and write a narrow exception.",
  artifacts: [
    {
      id: "egress",
      title: "Corporate egress register (network team)",
      format: "mono",
      body: [
        "AS64500  NexaCorp Ltd - Corporate VPN Egress EMEA   198.51.100.16/28   GlobalProtect pool nexacorp-vpn-emea-dublin-01",
        "AS64501  NexaCorp Ltd - Corporate VPN Egress US     198.51.100.32/28   GlobalProtect pool nexacorp-vpn-us-chicago-01",
      ].join("\n"),
    },
    {
      id: "alerts",
      title: "Impossible-travel alerts, 4 to 10 November (second sign-in shown; UTC)",
      format: "mono",
      body: [
        "#  user          first sign-in            second sign-in  IP              asNumber  asOrg                                         minutes",
        "1  k.oconnell    Chicago 198.51.100.230   Dublin          198.51.100.20   64500     NexaCorp Ltd - Corporate VPN Egress EMEA       11",
        "2  a.nwosu       London 192.0.2.44        Chicago         198.51.100.37   64501     NexaCorp Ltd - Corporate VPN Egress US         7",
        "3  p.haldane     Boston 192.0.2.91        Amsterdam       203.0.113.140   64510     Kestrel Cloud Hosting B.V.                     14",
        "4  k.oconnell    Chicago 198.51.100.230   Dublin          198.51.100.22   64500     NexaCorp Ltd - Corporate VPN Egress EMEA       9",
        "5  m.ferrante    Madrid 192.0.2.150       Dublin          198.51.100.58   64500     NexaCorp Ltd - Corporate VPN Egress EMEA       12",
        "6  s.ikeda       Tokyo 192.0.2.201        Chicago         198.51.100.40   64501     NexaCorp Ltd - Corporate VPN Egress US         19",
        "7  l.brandt      Berlin 192.0.2.17        Dublin          198.51.100.27   64500     NexaCorp Ltd - Corporate VPN Egress EMEA       6",
        "8  j.whitlock    Denver 192.0.2.83        Lagos           203.0.113.201   64511     Harbourline Residential Broadband              31",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "sort", xp: 35,
      prompt: "1. For each alert, check whether the second sign-in comes from a registered egress: the AS number and the IP must both fit a row in the register.\n2. Count the alerts the egress explains.\n3. Find the alert whose AS number claims to be NexaCorp's but whose IP is outside every registered range.",
      artifactIds: ["egress", "alerts"],
      fields: [
        {
          id: "explained", label: "Alerts the registered egress explains (alert numbers)", format: "set", item: "int",
          accept: ["1", "2", "4", "6", "7"],
          coach: "Both the AS number and the IP must fit one register row.",
          traps: [
            { value: "5", item: true, say: "AS64500 is claimed, but 198.51.100.58 is outside 198.51.100.16/28, which ends at .31. The AS label alone does not explain it." },
            { value: "3", item: true, say: "A hosting provider, not NexaCorp's egress." },
            { value: "8", item: true, say: "A residential network, not NexaCorp's egress." },
          ],
        },
        {
          id: "odd", label: "User whose alert claims the corporate AS but not a registered IP", format: "account",
          accept: ["m.ferrante"],
          coach: "Check every IP against its /28: 16 addresses from the network address.",
        },
        {
          id: "scope", label: "Narrowest exception that removes the explained alerts", format: "choice",
          options: ["Suppress when asOrg contains \"NexaCorp\"", "Suppress when the second IP is in 198.51.100.16/28 or 198.51.100.32/28", "Suppress when the second country is Ireland or the United States", "Suppress for users in the travel group"],
          accept: ["Suppress when the second IP is in 198.51.100.16/28 or 198.51.100.32/28"],
          coach: "Which condition is controlled by NexaCorp, and which is just a label in a lookup?",
          traps: [{ value: "Suppress when asOrg contains \"NexaCorp\"", say: "That would also have hidden alert 5, whose IP is outside the egress ranges. A name in a lookup is weaker evidence than the addresses the network team owns." }],
        },
      ],
      hint: "A /28 holds 16 addresses: .16 to .31 and .32 to .47. Read the IP, not only the label.",
      where: "The register's ranges; each alert's IP, asNumber and asOrg.",
      worked: "Alerts 1, 4 (.20, .22 in .16/28), 7 (.27) and 2, 6 (.37, .40 in .32/28) come from registered egress. Alert 5 says AS64500 but 198.51.100.58 is in neither range. Alerts 3 and 8 are hosting and residential networks. An exception on the two ranges removes the five explained alerts and leaves 3, 5 and 8 firing.",
      debrief: "The asOrg text is what the geolocation provider says about an address; the ranges are what the network team actually operates. An exception built on the label would have hidden alert 5, which is exactly the kind of sign-in the rule exists for.",
    },
    {
      kind: "report", id: "exception", xp: 30,
      prompt: "Write the exception record for the detection backlog.",
      slots: [
        {
          id: "cond", label: "Condition and reason", maxWords: 60, placeholder: "Suppress when ... because ...",
          checks: [
            { label: "The EMEA range", anyOf: ["198.51.100.16/28"] },
            { label: "The US range", anyOf: ["198.51.100.32/28"] },
            { label: "Reason: corporate VPN egress", anyOf: ["VPN", "egress", "GlobalProtect"] },
          ],
          forbidden: [{ pattern: "re:asOrg\\s*(contains|=|==|has)", say: "Do not build the exception on the asOrg label; alert 5 shows why." }],
        },
        {
          id: "guard", label: "What it must not hide, and the review", maxWords: 60, placeholder: "Still fires for ... Review when ...",
          checks: [
            { label: "Names the alert that must still fire", anyOf: ["m.ferrante", "alert 5", "198.51.100.58"] },
            { label: "Review when the egress ranges change, or on a date", anyOf: ["review", "re-check", "recheck"] },
          ],
        },
      ],
      solution: {
        slots: {
          cond: "Suppress impossible-travel alerts when the second sign-in IP is in 198.51.100.16/28 or 198.51.100.32/28, the GlobalProtect VPN egress ranges in the network team's register.",
          guard: "Alerts outside those ranges still fire, including AS64500-labeled addresses such as m.ferrante's 198.51.100.58, which is now escalated. Review whenever the egress register changes and every quarter.",
        },
      },
      hint: "Condition, reason with its source, what still fires, and when the exception is checked again.",
      where: "Your field answers and the fifth reading on VPN false positives.",
      worked: "Condition: second IP in 198.51.100.16/28 or 198.51.100.32/28 (VPN egress per the network register).\nGuard: still fires outside those ranges, including m.ferrante's 198.51.100.58 under an AS64500 label; review when the register changes and quarterly.",
      debrief: "An exception is a control change with an owner, a reason and an expiry, not a mute button. Writing what it must not hide is what makes the next reviewer trust it.",
    },
  ],
};
