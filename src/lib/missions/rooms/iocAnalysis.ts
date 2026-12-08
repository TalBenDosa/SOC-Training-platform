/**
 * Room "ioc-analysis": retro-hunt a partner feed in Kestrel Vale's own telemetry before deploying it.
 *
 *   ioc-mx1  the feed against 30 days of proxy, DNS and file events: which hosts touched a live
 *            indicator, which feed items are noise here, where the hash sits on disk     (fields)
 *            then the deploy list: what goes to the proxy, firewall and EDR, and what must not  (iocs)
 *
 * Rows are vendor-native exports already matched against the feed. A KQL version over a mission
 * dataset needs a registry entry in src/lib/missions/datasets/index.ts (shared file).
 * Answers are server-side.
 */
import type { MissionTask } from "../types";

const HASH_LOADER = "1bdcbd9bd4b8f87066099969112cb435fb3d4eabf7b5bfeebb82cb6f955a9295";
const HASH_NOHIT = "61e316d0c7d0a0b13801a890aa56c10479ed59df91fa887111f0357eda01f003";

const FEED = [
  "InsurSec ISAC partner feed, TLP:AMBER, pulled 2026-12-01 (CSV)",
  "indicator,type,first_seen,last_seen,confidence,description",
  "lattice-docshare.example,domain,2026-10-28,2026-11-30,high,Claims-document phishing landing page",
  "https://lattice-docshare.example/claims/view.php,url,2026-10-28,2026-11-30,high,Lure URL in emails to insurers",
  "203.0.113.201,ipv4,2026-11-02,2026-11-29,high,Loader C2 (dedicated VPS)",
  "192.0.2.150,ipv4,2026-11-05,2026-11-06,low,Hosted the loader for one day",
  "198.51.100.77,ipv4,2025-06-14,2025-07-02,medium,C2 of an older campaign",
  "kvx-telemetry.example,domain,2026-09-30,2026-11-12,high,C2 (sinkholed by the registrar 2026-11-12)",
  `${HASH_LOADER},sha256,2026-11-03,2026-11-28,high,Loader DLL dropped from the lure`,
  `${HASH_NOHIT},sha256,2026-11-20,2026-11-27,medium,Second-stage loader variant`,
].join("\n");

const PROXY = [
  "CommonSecurityLog (web proxy, CEF), 2026-11-01 to 2026-11-30, RequestURL or DestinationIP matches a feed indicator",
  "TimeGenerated     SourceIP     SourceUserName   RequestURL                                              DestinationIP    DeviceAction  RequestMethod",
  "11-18 09:02:41  10.40.3.57   j.okafor         https://lattice-docshare.example/claims/view.php?c=88213   203.0.113.201  Allowed  GET",
  "11-18 09:03:07  10.40.3.57   j.okafor         https://lattice-docshare.example/claims/doc/88213.zip      203.0.113.201  Allowed  GET",
  "11-18 09:06:52  10.40.3.57   j.okafor         https://203.0.113.201/api/v1/poll                          203.0.113.201  Allowed  POST",
  "11-18 09:07:52  10.40.3.57   j.okafor         https://203.0.113.201/api/v1/poll                          203.0.113.201  Allowed  POST",
  "   ... the same POST every 60 s until 11-18 11:40:12 (154 rows) ...",
  "11-21 14:10:18  10.40.3.88   m.duarte         https://lattice-docshare.example/claims/view.php?c=90417   203.0.113.201  Allowed  GET",
  "",
  "Summary rows for the two other feed IPs (same 30 days):",
  "DestinationIP   distinct SourceIP  RequestURL hosts seen                                      DeviceAction",
  "192.0.2.150     37                 static.typecdn.example, img.newswire.example, js.formkit.example  Allowed",
  "198.51.100.77   12 (all Finance)   portal.paybridge.example (the payroll provider)                 Allowed",
].join("\n");

const DNS = [
  "DnsEvents (internal resolvers), QueryName or IPAddresses matches a feed indicator",
  "TimeGenerated     Computer        ClientIP     Name                        IPAddresses",
  "11-18 09:02:40  KV-DC01         10.40.3.57   lattice-docshare.example    203.0.113.201",
  "11-18 09:02:40  KV-DC01         10.40.0.10   lattice-docshare.example    203.0.113.201",
  "11-21 14:10:17  KV-DC02         10.40.3.88   lattice-docshare.example    203.0.113.201",
  "11-21 14:10:17  KV-DC02         10.40.0.11   lattice-docshare.example    203.0.113.201",
  "",
  "10.40.0.10 is KV-DC01 and 10.40.0.11 is KV-DC02, the internal resolvers (they forward client queries upstream).",
].join("\n");

const FILES = [
  "DeviceFileEvents, SHA256 matches a feed indicator",
  "Timestamp           DeviceName    ActionType    FolderPath                                                 SHA256            InitiatingProcessFileName",
  `2026-11-18 09:03:31  KV-LT-0219   FileCreated   C:\\Users\\j.okafor\\AppData\\Local\\Temp\\cvx64.dll          ${HASH_LOADER.slice(0, 16)}...  7zFM.exe`,
  "",
  "DHCP: 10.40.3.57 = KV-LT-0219 (j.okafor, Claims). 10.40.3.88 = KV-LT-0244 (m.duarte, Claims).",
].join("\n");

export const IOC_MX1: MissionTask = {
  type: "mission",
  id: "ioc-mx1",
  heading: "Retro-Hunt the Feed Before You Deploy It",
  mentor: "Bao Lindgren, Threat Intel Analyst",
  story: "The insurance ISAC sends Kestrel Vale a feed about a crew that targets insurers. The network team wants to load it into the proxy and firewall today. Bao: \"First we ask our own logs. Who already touched these, which of them are noise in our network, and only then what we deploy.\"",
  objective: "Match the feed against 30 days of proxy, DNS and file events, name the hosts that touched a live indicator, set aside the noise, then build the deploy list.",
  artifacts: [
    { id: "feed", title: "Partner feed (CSV)", format: "mono", body: FEED },
    { id: "proxy", title: "Proxy matches (CommonSecurityLog)", format: "mono", body: PROXY },
    { id: "dns", title: "DNS matches (DnsEvents)", format: "mono", body: DNS },
    { id: "files", title: "File matches (DeviceFileEvents)", format: "mono", body: FILES },
  ],
  steps: [
    {
      kind: "fields", id: "hunt", xp: 45,
      prompt: "1. Read the feed: note each indicator's dates and confidence.\n2. Read the proxy, DNS and file matches.\n3. Name the workstations that reached a live indicator.\n4. Name the feed IPs that are noise in our network.\n5. Give the path where the feed's hash sits on disk.",
      artifactIds: ["feed", "proxy", "dns", "files"],
      fields: [
        {
          id: "hosts", label: "Workstations that reached a live indicator (host names, comma separated)", format: "set", item: "host",
          accept: ["KV-LT-0219", "KV-LT-0244"],
          coach: "Map the SourceIP and ClientIP values to host names with the DHCP line.",
          traps: [
            { value: "KV-DC01", item: true, say: "KV-DC01 is the internal resolver. It shows up because it forwarded the laptop's query upstream, not because it browsed there." },
            { value: "KV-DC02", item: true, say: "KV-DC02 is the internal resolver forwarding m.duarte's query. The client is the workstation behind it." },
          ],
        },
        {
          id: "noise", label: "Feed IPs that are noise here (comma separated)", format: "set", item: "ip",
          accept: ["192.0.2.150", "198.51.100.77"],
          coach: "Compare what our hosts reached on each IP with what the feed says, and check the dates.",
          traps: [
            { value: "203.0.113.201", item: true, say: "That is the dedicated VPS behind the lure and the 60-second polls. It is the most live indicator in the feed." },
          ],
        },
        {
          id: "path", label: "Path of the file whose hash is in the feed", format: "text",
          accept: ["C:\\Users\\j.okafor\\AppData\\Local\\Temp\\cvx64.dll", "re:^c:\\\\users\\\\j\\.okafor\\\\appdata\\\\local\\\\temp\\\\cvx64\\.dll$"],
          coach: "DeviceFileEvents gives the FolderPath.",
        },
      ],
      hint: "An indicator is live when our traffic to it matches what the feed describes, on its dates. Shared hosting and recycled addresses carry other people's traffic.",
      where: "The proxy rows and what followed each one; the summary rows for the two other feed IPs; the DHCP line under the file matches.",
      worked: "Live: KV-LT-0219 (j.okafor) opened the lure on 11-18, downloaded a zip, dropped **C:\\Users\\j.okafor\\AppData\\Local\\Temp\\cvx64.dll** (the feed's loader hash) and polled 203.0.113.201 every 60 s for two and a half hours. KV-LT-0244 (m.duarte) opened the lure on 11-21 but nothing followed. Noise: **192.0.2.150** is a shared CDN address that 37 hosts reached for fonts, news images and forms, and the feed's low confidence and one-day window fit that; **198.51.100.77** was last seen in July 2025 and now serves the payroll provider. The DCs only forwarded queries.",
      debrief: "A retro-hunt turns a feed into a case before it becomes a rule: KV-LT-0219 is now an incident, and KV-LT-0244 needs a check. It also protects the business: loading 198.51.100.77 into the firewall today would have cut Finance off from payroll.",
    },
    {
      kind: "iocs", id: "deploy", xp: 35,
      prompt: "1. Build the deploy list: every indicator the proxy, firewall or EDR should block or alert on.\n2. Leave out the noise and anything of ours.\n3. Add each one to the notebook with its type.",
      artifactIds: ["feed", "proxy", "dns", "files"],
      expect: [
        { type: "domain", value: "lattice-docshare.example", label: "the lure domain" },
        { type: "url", value: "https://lattice-docshare.example/claims/view.php", label: "the lure URL" },
        { type: "ip", value: "203.0.113.201", label: "the dedicated C2 address" },
        { type: "sha256", value: HASH_LOADER, label: "the loader hash seen on disk" },
      ],
      forbidden: [
        { value: "192.0.2.150", say: "A shared CDN address: blocking it breaks fonts, images and forms for 37 hosts and stops nothing the attacker still uses." },
        { value: "198.51.100.77", say: "Last seen in July 2025 and now the payroll provider. A stale IP on the firewall cuts Finance off from payroll." },
        { value: "portal.paybridge.example", say: "That is Kestrel Vale's payroll provider, a business service." },
        { value: "static.typecdn.example", say: "That is an honest CDN host that happens to share 192.0.2.150." },
        { value: "10.40.3.57", say: "That is KV-LT-0219, our own laptop. It goes in the case for isolation, not on a block list." },
        { value: "10.40.0.10", say: "That is KV-DC01, our own resolver." },
      ],
      hint: "Deploy what is specific to the attacker and current. Leave what is shared, stale or ours.",
      where: "The feed rows with high confidence and recent dates that our hunt confirmed, plus the hash found on disk.",
      worked: "Deploy: `lattice-docshare.example`, `https://lattice-docshare.example/claims/view.php`, `203.0.113.201` and the loader SHA256 `1bdcbd9b...9295` for the EDR. Optional: `kvx-telemetry.example` (sinkholed, no hits) and the second hash (no hits) can sit on a watchlist. Never deploy: `192.0.2.150` (shared CDN), `198.51.100.77` (stale, now payroll), or our own addresses.",
      debrief: "Every entry on a block list is a promise that it breaks nothing you need. Hashes and IPs sit low on the Pyramid of Pain, so they buy time while the case on KV-LT-0219 finds the behavior worth a lasting detection.",
    },
  ],
};
