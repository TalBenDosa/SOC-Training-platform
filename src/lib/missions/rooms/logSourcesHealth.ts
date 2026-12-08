/**
 * Room "log-sources-integration", signature exercise (room review wave 2): the
 * morning source health check. A SIEM data-source health table, the Winlogbeat
 * service and log tail from the quiet file server, a raw-versus-parsed pair from
 * the branch firewall, and one syslog line from a Tokyo server. The learner finds
 * the silent feed and since when, its cause, the feed that arrives unparsed and
 * where to fix it, and the UTC time of the Tokyo event.
 */
import type { MissionTask } from "../types";

const HEALTH = [
  "SIEM data sources: ingestion health, checked 2025-06-24 15:00 UTC",
  "",
  "source                              collector                 expected lag  last event (UTC)      events 24h   7-day daily avg",
  "Windows Security  DC01, DC02        Winlogbeat 8.14           5 min         2025-06-24 14:59:12   1,912,440    1,880,300",
  "Windows Security  FS01              Winlogbeat 8.14           5 min         2025-06-23 21:14:07      41,220      455,300",
  "PAN-OS traffic    PA-HQ-EDGE01      syslog-col-01 (CEF)       5 min         2025-06-24 14:59:58   3,104,882    3,021,550",
  "FortiGate traffic FGT-TKY-01        syslog-col-01 (syslog)    5 min         2025-06-24 14:59:41     622,905      609,780",
  "Linux syslog      tky-app-01..04    rsyslog -> syslog-col-01  5 min         2025-06-24 14:59:30      88,412       90,115",
  "Microsoft 365 audit (Management API) API poller            60 min        2025-06-24 14:12:44     240,118      236,904",
].join("\n");

const FS01 = [
  "PS C:\\> Get-Service winlogbeat",
  "",
  "Status   Name               DisplayName",
  "------   ----               -----------",
  "Running  winlogbeat         winlogbeat",
  "",
  "PS C:\\> Get-Content C:\\ProgramData\\winlogbeat\\logs\\winlogbeat-20250624.ndjson -Tail 2",
  "{\"log.level\":\"error\",\"@timestamp\":\"2025-06-24T14:57:41.102Z\",\"log.logger\":\"publisher_pipeline_output\",\"message\":\"Failed to connect to backoff(async(tcp://siem-ingest-01.corp.local:5044)): tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time 2025-06-24T14:57:41Z is after 2025-06-23T21:14:00Z\",\"service.name\":\"winlogbeat\",\"ecs.version\":\"1.6.0\"}",
  "{\"log.level\":\"info\",\"@timestamp\":\"2025-06-24T14:57:41.102Z\",\"log.logger\":\"publisher_pipeline_output\",\"message\":\"Attempting to reconnect to backoff(async(tcp://siem-ingest-01.corp.local:5044)) with 1388 reconnect attempt(s)\",\"service.name\":\"winlogbeat\",\"ecs.version\":\"1.6.0\"}",
].join("\n");

const PAIR = [
  "Raw, as received on syslog-col-01 (UDP 514) from FGT-TKY-01:",
  "<189>CEF:0|Fortinet|Fortigate|v7.2.5|00013|traffic:forward deny|3|deviceExternalId=FG100FTK21000123 FTNTFGTlogid=0000000013 cat=traffic:forward FTNTFGTsubtype=forward FTNTFGTlevel=notice src=10.80.4.20 spt=51544 dst=198.51.100.23 dpt=3389 proto=6 act=deny deviceInboundInterface=port2 deviceOutboundInterface=wan1 FTNTFGTpolicyid=0",
  "",
  "Same event, as stored in the SIEM:",
  "{",
  "  \"@timestamp\": \"2025-06-24T14:59:41.000Z\",",
  "  \"host.name\": \"FGT-TKY-01\",",
  "  \"log.syslog.priority\": 189,",
  "  \"event.dataset\": \"syslog\",",
  "  \"message\": \"CEF:0|Fortinet|Fortigate|v7.2.5|00013|traffic:forward deny|3|deviceExternalId=FG100FTK21000123 FTNTFGTlogid=0000000013 cat=traffic:forward ... src=10.80.4.20 spt=51544 dst=198.51.100.23 dpt=3389 proto=6 act=deny ...\"",
  "}",
  "",
  "For comparison, a PAN-OS event from the same collector as stored: source.ip, destination.ip, destination.port, event.action and rule.name are separate fields.",
].join("\n");

const TOKYO = [
  "Raw line from tky-app-02 (RFC 3164 syslog, no time zone in the header). Asset record: tky-app-02, Tokyo data center, system time zone Asia/Tokyo (UTC+9, no daylight saving).",
  "",
  "<38>Jun 24 23:30:00 tky-app-02 sshd[2241]: Accepted publickey for deploy from 10.80.2.5 port 50122 ssh2: ED25519 SHA256:q3Vf0mXo9b1kQ7d2Lw8RtYp4Zc6Hn5Ue1Ja3Ks7Bx0M",
].join("\n");

export const LOG_SRC_HEALTH: MissionTask = {
  type: "mission",
  id: "log-src-health",
  heading: "The Morning Source Health Check",
  mentor: "Hana Sato, SIEM Engineer",
  story: "Every morning someone checks that the SIEM still sees what it should. A detection rule cannot fire on logs that never arrived, and a dashboard full of zeros looks exactly like a quiet night. Hana hands you the health table and what she pulled from the servers. \"Compare each source with its own normal, not with the others. Then tell me what broke, since when, and where the fix goes.\"",
  objective: "Find the silent feed, its cause and start, the feed that arrives unparsed and where to fix it, and the true time of one Tokyo event.",
  artifacts: [
    { id: "health", title: "Data-source health table", format: "mono", body: HEALTH },
    { id: "fs01", title: "FS01: Winlogbeat service and its own log", format: "mono", body: FS01 },
    { id: "pair", title: "FGT-TKY-01: raw line and stored event", format: "mono", body: PAIR },
    { id: "tokyo", title: "tky-app-02: one syslog line", format: "mono", body: TOKYO },
  ],
  steps: [
    {
      kind: "fields", id: "silent", xp: 35,
      prompt: "1. For each source, compare **last event** with **expected lag**, and **events 24h** with the **7-day average**.\n2. Name the host whose feed went silent, and the UTC time its last event arrived.\n3. Read that host's agent evidence and pick the cause.",
      artifactIds: ["health", "fs01"],
      fields: [
        {
          id: "host", label: "Host whose feed is silent", format: "host", accept: ["FS01"],
          coach: "One source's last event is many hours older than its expected lag, and its 24-hour count is a tenth of its normal.",
          traps: [{ value: "Microsoft 365 audit", say: "The Microsoft 365 feed's last event is 47 minutes old, inside its 60-minute expected lag: the Management API delivers in batches. That is normal for this source." }],
        },
        { id: "since", label: "Last event received (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2025-06-23 21:14"], tolerance: 1, coach: "The last event column of the silent source." },
        {
          id: "cause", label: "Cause", format: "choice",
          options: [
            "The Winlogbeat service stopped",
            "The certificate the agent checks when it connects to the SIEM ingest server expired",
            "The Security log on the server stopped recording events",
            "A network firewall started dropping UDP 514",
          ],
          accept: ["The certificate the agent checks when it connects to the SIEM ingest server expired"],
          coach: "Get-Service says Running, so the agent is up. Read its own error line: what does it fail to do, and why?",
          traps: [
            { value: "The Winlogbeat service stopped", say: "Get-Service shows the service Running. A running agent that cannot deliver is the more common failure, and the agent's own log says why." },
            { value: "A network firewall started dropping UDP 514", say: "Winlogbeat ships over TCP 5044 to the ingest server, not syslog over UDP 514, and its log shows a TLS certificate failure, not a timeout." },
          ],
        },
      ],
      hint: "Line up three numbers per row: how old the last event is, how late this source is allowed to be, and today's count against its normal.",
      where: "One row's last event is hours older than its expected lag and its 24-hour count is about a tenth of its average. Then read that server's agent log: the error names what it cannot do.",
      worked: "**FS01** has been silent since **2025-06-23 21:14** UTC. Winlogbeat is Running, but its log says the TLS connection to siem-ingest-01 fails: **the certificate expired** at 21:14:00, seven seconds before the last event arrived. The Microsoft 365 feed looks late but is inside its 60-minute API lag.",
      debrief: "A silent source is rarely a stopped service. It is usually an agent that runs but cannot deliver: an expired certificate, a changed password, a full disk queue. Check the agent's own log before restarting anything. Since FS01's events stay in its Security log, they can be re-sent once the certificate is renewed, if the log has not rolled over.",
    },
    {
      kind: "fields", id: "parse", xp: 35,
      prompt: "1. Compare the raw line from **FGT-TKY-01** with how the SIEM stored it.\n2. Pick where the fix belongs.\n3. Convert the **tky-app-02** syslog time to UTC.",
      artifactIds: ["pair", "tokyo", "health"],
      fields: [
        {
          id: "fix", label: "Where to fix the FortiGate feed", format: "choice",
          options: [
            "On the collector: parse that input as CEF instead of plain syslog",
            "On the FortiGate: switch its log format from CEF to plain syslog",
            "On the network: move the feed from UDP to TCP",
            "In every search: extract the fields with a regex at query time",
          ],
          accept: ["On the collector: parse that input as CEF instead of plain syslog"],
          coach: "The raw line is valid CEF and it arrived. The fields were lost at the step that reads the line and splits it.",
          traps: [
            { value: "On the network: move the feed from UDP to TCP", say: "Transport is how the bytes travel, and they all arrived: the whole CEF line is in message. The fields were lost in parsing, which is the collector's job." },
            { value: "In every search: extract the fields with a regex at query time", say: "That works for one search and breaks every rule and dashboard that expects source.ip. Fix it once, where the event is parsed." },
          ],
        },
        {
          id: "utc", label: "The Tokyo event in UTC", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2025-06-24 14:30"], tolerance: 0,
          coach: "The header time is the server's local time. Tokyo is nine hours ahead of UTC.",
          traps: [{ value: "2025-06-25 08:30", say: "That adds nine hours. Tokyo is AHEAD of UTC, so UTC is nine hours EARLIER than Tokyo time." }],
        },
      ],
      hint: "Same collector, two firewalls: one stored with fields, one as one string. What differs is the parser each input uses, shown in the collector column of the health table.",
      where: "The health table says syslog-col-01 (CEF) for PAN-OS and syslog-col-01 (syslog) for FGT-TKY-01. 23:30 Tokyo minus 9 hours.",
      worked: "The FortiGate feed is set up on the collector as plain **syslog**, so the CEF body lands whole in message. **Parse that input as CEF on the collector.** The Tokyo line's 23:30:00 is local time, UTC+9: **2025-06-24 14:30 UTC**.",
      debrief: "Transport, format and parsing are three separate layers. When the raw text is all there but the fields are missing, the problem sits in parsing, and the fix belongs at ingestion so every rule benefits. RFC 3164 syslog carries no time zone, so the collector must be told each source's zone, or the sources must send UTC; otherwise a timeline built across regions is wrong by hours.",
    },
  ],
};
