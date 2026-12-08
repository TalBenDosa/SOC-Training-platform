/**
 * Room "dns-deep-dive", signature exercise (room review wave 2): one morning of
 * resolver logs, four hosts, four stories. A Zeek dns.log extract (zeek-cut output)
 * from Ardley Foods' internal resolver tap holds a DGA host, a TXT tunnel, a CDN with
 * random-looking names that resolve, and a security server doing reputation lookups.
 * The learner separates them by behavior, not by entropy, then writes the sinkhole
 * and isolation request.
 *
 * The room-review proposal grades the hunt with KQL steps on a mission dataset; that
 * needs a new entry in the shared dataset registry, so this version reads the log.
 */
import type { MissionTask } from "../types";

const LOG = [
  "$ zeek-cut -d ts id.orig_h query qtype_name rcode_name answers < dns.log   (resolver tap, 2026-02-03, extract sorted by host)",
  "",
  "2026-02-03T09:00:02  10.30.1.5    3f9a1c0be47d2a58e6b1d904c3f7a2e1.rep.avscan-cloud.example     TXT   NOERROR   \"0\"",
  "2026-02-03T09:00:02  10.30.1.5    b81d47e2a09c3f65d7e2a1b04c9f8e37.rep.avscan-cloud.example     TXT   NOERROR   \"0\"",
  "2026-02-03T09:00:03  10.30.1.5    0c4e9b7f12a3d856e0f1b2c7d49a6e83.rep.avscan-cloud.example     TXT   NOERROR   \"0\"",
  "2026-02-03T09:00:03  10.30.1.5    e7a21d9c0b4f83e56a1c2d7b9f04e1a6.rep.avscan-cloud.example     TXT   NOERROR   \"2\"",
  "2026-02-03T09:14:10  10.30.2.20   d3k9x2pq7vz1.cdn.mediastream-edge.example                     A     NOERROR   198.51.100.30,198.51.100.31",
  "2026-02-03T09:14:11  10.30.2.20   f8w2m6ty0rqa.cdn.mediastream-edge.example                     A     NOERROR   198.51.100.30,198.51.100.32",
  "2026-02-03T09:14:11  10.30.2.20   b1n7c4uz9ehs.cdn.mediastream-edge.example                     A     NOERROR   198.51.100.31,198.51.100.33",
  "2026-02-03T09:14:12  10.30.2.20   q5g0j3kx8lpd.cdn.mediastream-edge.example                     A     NOERROR   198.51.100.30,198.51.100.33",
  "2026-02-03T09:20:41  10.30.5.41   qxvhtrplmazb.example                                          A     NXDOMAIN  -",
  "2026-02-03T09:20:41  10.30.5.41   zmwkfoeyrtup.example                                          A     NXDOMAIN  -",
  "2026-02-03T09:20:42  10.30.5.41   lbvnqsdhwxcj.example                                          A     NXDOMAIN  -",
  "2026-02-03T09:20:42  10.30.5.41   tropyxwkzmea.example                                          A     NXDOMAIN  -",
  "2026-02-03T09:20:43  10.30.5.41   gjhdyqwvnlko.example                                          A     NXDOMAIN  -",
  "2026-02-03T09:20:43  10.30.5.41   kfjzwqpelrou.example                                          A     NOERROR   203.0.113.91",
  "2026-02-03T09:20:44  10.30.5.41   ycrnhvmtadsq.example                                          A     NXDOMAIN  -",
  "2026-02-03T09:20:44  10.30.5.41   wepzkbvloqif.example                                          A     NXDOMAIN  -",
  "  ... 10.30.5.41: 1,412 queries 09:20 to 09:21, 1,411 NXDOMAIN, every name a different second-level domain",
  "2026-02-03T09:31:05  10.30.7.12   mzxw6ytboi2dmnzq.gezdgnbvgy3tqojq.cdn-sync-telemetry.example  TXT   NOERROR   \"aGVsbG8=\"",
  "2026-02-03T09:31:07  10.30.7.12   onswg4tfmrzxg5dj.nzsxg6lbmfzgkzlo.cdn-sync-telemetry.example  TXT   NOERROR   \"b2s=\"",
  "2026-02-03T09:31:09  10.30.7.12   ojsxg5dfmrxw4zlt.mfzgkzloorzxi2lo.cdn-sync-telemetry.example  TXT   NOERROR   \"b2s=\"",
  "2026-02-03T09:31:11  10.30.7.12   mfzgg2lpnzsxg5dj.orsxg5bamfzxg5bn.cdn-sync-telemetry.example  TXT   NOERROR   \"b2s=\"",
  "  ... 10.30.7.12: 2,960 TXT queries 09:31 to 11:10, every one a new 33-character label pair under cdn-sync-telemetry.example, one every 2 seconds",
  "",
  "Asset list: 10.30.1.5 SEC-AV-01 (antivirus management server; vendor reputation service rep.avscan-cloud.example)",
  "            10.30.2.20 WKS-MKT-11 (marketing, video streaming in use)   10.30.5.41 WKS-HR-03   10.30.7.12 WKS-ENG-09",
].join("\n");

export const DNS_RESOLVER_HUNT: MissionTask = {
  type: "mission",
  id: "dns-hunt",
  heading: "One Morning of Resolver Logs: Four Hosts, Four Stories",
  mentor: "Oskar Bello, Network Forensics Lead",
  story: "Oskar's hypothesis for the hunt: \"If anything on this network is using DNS as a channel or looking for its controller, the resolver saw it.\" He pulled the morning's busiest unusual hosts. \"All four have random-looking names. Entropy alone would flag every one of them. Tell them apart by what the answers say: do the names resolve, how many parents, which record type, how steady, and who is asking.\"",
  objective: "Separate the DGA host and the tunnel from the CDN and the security server, then write the sinkhole and isolation request.",
  artifacts: [{ id: "log", title: "Zeek dns.log extract", format: "mono", body: LOG }],
  steps: [
    {
      kind: "fields", id: "hunt", xp: 45,
      prompt: "1. For each host, read the **rcode**, the **record type**, and how many **parent domains** its names sit under.\n2. Name the host running a **DGA** and the one domain it **reached**.\n3. Name the host **tunneling** over DNS and the **parent domain** of the tunnel.",
      artifactIds: ["log"],
      fields: [
        {
          id: "dgaHost", label: "DGA host (IP)", format: "ip", accept: ["10.30.5.41"],
          coach: "A DGA tries many made-up domains until one is registered: almost all fail, each is a different domain.",
          traps: [{ value: "10.30.2.20", say: "10.30.2.20's names look random, but they all sit under one CDN parent and every one resolves (NOERROR, shared edge addresses). That is a CDN naming its objects." }],
        },
        {
          id: "dgaHit", label: "Domain the DGA reached", format: "domain", accept: ["kfjzwqpelrou.example"],
          coach: "In 1,412 tries, one name answered NOERROR with an address.",
        },
        {
          id: "tunnelHost", label: "Tunneling host (IP)", format: "ip", accept: ["10.30.7.12"],
          coach: "Steady TXT queries with long encoded labels, for over an hour, under one parent that is not a known service.",
          traps: [{ value: "10.30.1.5", say: "10.30.1.5 is the antivirus server asking its vendor's reputation service about file hashes: a known parent, a short burst, a one-digit verdict back. Tunnels look like that on purpose, so the asset list and the parent decide it." }],
        },
        {
          id: "tunnelParent", label: "Parent domain of the tunnel", format: "domain", accept: ["cdn-sync-telemetry.example"],
          coach: "The registered domain every tunnel query ends in.",
          traps: [{ value: "rep.avscan-cloud.example", say: "That is the antivirus vendor's reputation service, used by SEC-AV-01." }],
        },
      ],
      hint: "Four patterns: mostly failures across many domains; endless new labels under one parent; many names that all resolve under one parent; a short burst from a known server to its vendor.",
      where: "Compare NXDOMAIN against NOERROR per host, and count distinct parent domains. The summary lines under two of the hosts give the totals.",
      worked: "**10.30.5.41** (WKS-HR-03) is the DGA: 1,411 of 1,412 lookups NXDOMAIN, each a new domain; it reached **kfjzwqpelrou.example** (203.0.113.91). **10.30.7.12** (WKS-ENG-09) tunnels over TXT under **cdn-sync-telemetry.example**, every 2 seconds for two hours. 10.30.2.20 is a CDN (all resolve, one parent); 10.30.1.5 is the antivirus server's reputation lookups.",
      debrief: "High entropy was true of all four hosts and decided nothing. What decided it was behavior: failures across many domains (DGA), unbounded unique labels with TXT under one unknown parent (tunnel), successful lookups under one known parent (CDN), and a known server talking to its own vendor (reputation lookups).",
    },
    {
      kind: "report", id: "request", xp: 40,
      prompt: "Write the change request for the network team: what to sinkhole, what to isolate, and the evidence line for each.",
      slots: [
        {
          id: "sinkhole", label: "1. Domains to sinkhole at the resolver", maxWords: 40, placeholder: "Each domain, and why",
          checks: [
            { label: "The tunnel's parent domain", anyOf: ["cdn-sync-telemetry.example"] },
            { label: "The domain the DGA reached", anyOf: ["kfjzwqpelrou.example"] },
          ],
          forbidden: [
            { pattern: "mediastream-edge", say: "mediastream-edge.example is the CDN marketing uses: its names resolve and nothing points to abuse." },
            { pattern: "avscan-cloud", say: "Sinkholing the antivirus vendor's reputation service would blind your own antivirus." },
          ],
        },
        {
          id: "isolate", label: "2. Hosts to isolate", maxWords: 30, placeholder: "Each host",
          checks: [
            { label: "The DGA host", anyOf: ["10.30.5.41", "WKS-HR-03"] },
            { label: "The tunneling host", anyOf: ["10.30.7.12", "WKS-ENG-09"] },
          ],
          forbidden: [
            { pattern: "re:\\b(10\\.30\\.1\\.5|SEC-AV-01)\\b", say: "SEC-AV-01 is the antivirus server doing its job." },
            { pattern: "re:\\b(10\\.30\\.2\\.20|WKS-MKT-11)\\b", say: "WKS-MKT-11 is streaming video from a CDN." },
          ],
        },
        {
          id: "evidence", label: "3. Evidence", maxWords: 60, placeholder: "One line per host",
          checks: [
            { label: "NXDOMAIN rate for the DGA host", anyOf: ["nxdomain"] },
            { label: "TXT queries for the tunnel", anyOf: ["txt"] },
            { label: "Cites the source", anyOf: ["zeek", "dns.log", "resolver"] },
          ],
        },
        {
          id: "also", label: "4. Also block", maxWords: 30, placeholder: "The address the DGA reached",
          checks: [{ label: "The DGA domain's address", anyOf: ["203.0.113.91"] }],
        },
      ],
      solution: {
        slots: {
          sinkhole: "cdn-sync-telemetry.example (DNS tunnel parent) and kfjzwqpelrou.example (the DGA's live controller domain).",
          isolate: "WKS-HR-03 (10.30.5.41) and WKS-ENG-09 (10.30.7.12).",
          evidence: "Zeek dns.log: 10.30.5.41 had 1,411 NXDOMAIN of 1,412 across distinct domains, one resolved. 10.30.7.12 sent 2,960 TXT queries with encoded labels under one parent, every 2 seconds.",
          also: "Block 203.0.113.91 at the firewall.",
        },
      },
      hint: "Only what the evidence ties to the two bad hosts goes in the request.",
      where: "The tunnel parent and the one resolved DGA name from step 1, the two hosts, and the address that name returned.",
      worked: "Sinkhole cdn-sync-telemetry.example and kfjzwqpelrou.example; isolate WKS-HR-03 and WKS-ENG-09; evidence from Zeek dns.log (NXDOMAIN burst, TXT tunnel); block 203.0.113.91.",
      debrief: "A sinkhole turns the channel into a sensor: any other host that tries those two names tomorrow shows up in the resolver's sinkhole hits. Keeping the CDN and the vendor service out of the request is what keeps the network team trusting the next one.",
    },
  ],
};
