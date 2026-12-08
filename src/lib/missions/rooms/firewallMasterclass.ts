/**
 * firewall-masterclass, signature exercise (room review wave 2): "Rule Base Review".
 * The learner walks a FortiGate policy list top-down to find which policy each observed session
 * matches, finds the deny rule that a broad temporary rule shadows, and writes the change request
 * that closes the path. Replaces fw-q2 (stateful vs ACL recall), fw-q3 (beacon in prose) and
 * fw-f1 (byte arithmetic). Split from firewall-network-security (SIMILARITY.md section 5): this
 * room owns rule base hygiene (shadowed and any-any rules, hit counts); that room writes a new
 * least-privilege rule.
 *
 * Sources: Fortinet FortiOS Administration Guide (policy match order by sequence, first match,
 * implicit deny policy 0, logtraffic all/utm/disable, policy hit count and last used); NIST
 * SP 800-41 Rev. 1 (firewall policy review, rule ordering, shadowed rules); CIS Controls v8
 * safeguard 4.4 and 13.4 (firewall rule review).
 */
import type { MissionTask } from "../types";

export const FWMC_RULE_REVIEW: MissionTask = {
  type: "mission",
  id: "fwmc-m1",
  heading: "Rule Base Review: How Did the Beacon Get Out?",
  mentor: "Gideon Achterberg",
  story: "The campus network sensor caught a workstation in the bursar's office calling 203.0.113.77 on 443 every five minutes. The FortiGate has no traffic log for it at all. Gideon exports the outbound policy list with hit counts. \"Policy 2 is supposed to stop direct web from the LAN. Something above it is letting things through and not writing it down. Walk the list the way the firewall does, top to bottom, first match wins.\"",
  objective: "Match each observed session to the policy that decides it, find the rule that never fires, and write the change request that closes the path.",
  artifacts: [
    {
      id: "fwmc-m1-obj", title: "Address and service objects (config firewall address / service custom)", format: "mono",
      body: [
        "LAN_NET     10.0.0.0/16        (all campus LAN subnets)",
        "FIN_NET     10.0.40.0/24       (bursar's office)",
        "DMZ_DNS     10.20.0.53/32      (internal resolver)",
        "DMZ_PROXY   10.20.0.80/32      (web proxy)",
        "BANK_SFTP   198.51.100.20/32   (bank file exchange)",
        "VENDOR_LIB  192.0.2.44/32      (library system vendor)",
        "all         0.0.0.0/0",
        "Services: DNS udp/tcp 53 | HTTP tcp 80 | HTTPS tcp 443 | PROXY-8080 tcp 8080 | SSH tcp 22 | ALL any",
      ].join("\n"),
    },
    {
      id: "fwmc-m1-pol", title: "show firewall policy (outbound section, in sequence order) with hit counts", format: "mono",
      body: [
        "seq  id  name                 srcintf  dstintf  srcaddr   dstaddr     service     action  logtraffic  hits     last used",
        "1    3   lan-to-resolver      lan      dmz      LAN_NET   DMZ_DNS     DNS         accept  all         9.8M     2025-11-04",
        "2    8   lan-to-proxy         lan      dmz      LAN_NET   DMZ_PROXY   PROXY-8080  accept  all         4.1M     2025-11-04",
        "3    11  bursar-bank-sftp     lan      wan1     FIN_NET   BANK_SFTP   SSH         accept  all         2,204    2025-11-04",
        "4    14  vendor-temp-2024     lan      wan1     all       all         ALL         accept  disable     18,412   2025-11-04",
        "5    2   lan-direct-web-deny  lan      wan1     LAN_NET   all         HTTP HTTPS  deny    all         0        never",
        "6    5   library-vendor-ssh   lan      wan1     LAN_NET   VENDOR_LIB  SSH         accept  all         0        never",
        "-    0   implicit deny        any      any      all       all         ALL         deny    disable     -        -",
        "",
        "Change record for policy 14: CHG-2024-0318 \"Temporary: library vendor remote support, remove after go-live (2024-05-31)\"",
      ].join("\n"),
    },
    {
      id: "fwmc-m1-conn", title: "Campus sensor, Zeek conn.log (selected sessions, 2025-11-04 UTC)", format: "mono",
      body: [
        "#fields ts                 uid                 id.orig_h    id.orig_p  id.resp_h       id.resp_p  proto  service  orig_bytes  resp_bytes",
        "A  1762245307.204      CQm1xJ2u7ZcW0aP3dc  10.0.40.21   51544      203.0.113.77    443        tcp    ssl      412         1847",
        "B  1762245390.877      Cf8kQ0aV1lTz3bR6w1  10.0.40.15   40212      198.51.100.20   22         tcp    ssh      88214       3121",
        "C  1762245402.015      CzT4pW9mE2dYh7Lk52  10.0.7.33    58810      10.20.0.53      53         udp    dns      41          173",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "lookup", xp: 30,
      prompt: "1. For each session, note the source, destination, port and which interface pair it crosses (LAN to DMZ, or LAN to the internet on wan1).\n2. Walk the policy list from sequence 1 down. A policy matches only if interfaces, source, destination and service all match.\n3. The first policy that matches decides the session; stop there.\n4. Then find the policy that can never match because a policy above it always matches first.",
      artifactIds: ["fwmc-m1-pol", "fwmc-m1-obj", "fwmc-m1-conn"],
      fields: [
        { id: "a", label: "Session A (the beacon) is decided by policy ID", format: "int", placeholder: "policy ID", accept: ["14"], coach: "10.0.40.21 is in FIN_NET, but 203.0.113.77 is not BANK_SFTP and 443 is not SSH, so policy 11 does not match. Keep walking.", traps: [{ value: "2", say: "Policy 2 would deny it, but it sits at sequence 5. Something above it matches first." }, { value: "11", say: "Policy 11 needs destination BANK_SFTP on SSH. This session goes to 203.0.113.77 on 443." }] },
        { id: "b", label: "Session B is decided by policy ID", format: "int", placeholder: "policy ID", accept: ["11"], coach: "Source in FIN_NET, destination BANK_SFTP, port 22: check sequence 3." },
        { id: "c", label: "Session C is decided by policy ID", format: "int", placeholder: "policy ID", accept: ["3"], coach: "10.20.0.53 is in the DMZ, so this session crosses lan to dmz." },
        { id: "shadow", label: "The deny policy that can never match (policy ID)", format: "int", placeholder: "policy ID", accept: ["2"], coach: "Look for a deny with 0 hits whose traffic is already accepted by a broader policy above it.", traps: [{ value: "5", say: "Policy 5 also has 0 hits, and it is shadowed too, but it is an accept for the vendor. The question asks for the deny that should be stopping direct web." }] },
      ],
      hint: "Sequence order decides, not the policy ID. Sequence 4 accepts anything from anywhere to anywhere.",
      where: "The policy table from seq 1 down, with the objects list for what each address name holds.",
      worked: "A: policy 14 (vendor-temp-2024, all to all, ALL services) at sequence 4, with logtraffic disable, which is why the FortiGate has no log of the beacon. B: policy 11. C: policy 3. Policy 2, the direct-web deny at sequence 5, has 0 hits: policy 14 above it accepts everything it would deny.",
      debrief: "A firewall evaluates policies in sequence and the first full match wins. One broad accept above a deny silently turns the deny off, and hit counts show it: 0 hits on a deny that should be busy is a finding. A rule with logging disabled also blinds the SOC, which is how a beacon can run for days with no firewall log.",
    },
    {
      kind: "report", id: "change", xp: 35,
      prompt: "Write the change request that closes the beacon's path. Keep each slot short.\n1. Change: what you do to which policy.\n2. Risk: what else might be using that policy today, and how you protect it.\n3. Verify: how you prove after the change that the beacon is blocked and the deny now works.",
      slots: [
        {
          id: "change", label: "Change", maxWords: 50, placeholder: "Which policy, what change",
          checks: [
            { label: "Names policy 14 (vendor-temp-2024)", anyOf: ["re:\\b14\\b", "vendor-temp"] },
            { label: "Disables, removes or narrows it", anyOf: ["disable", "delete", "remove", "narrow", "restrict", "limit", "scope"] },
          ],
          forbidden: [
            { pattern: "re:\\b(disable|delete|remove)\\w*\\s+(policy\\s+)?(id\\s+)?2\\b", say: "Policy 2 is the deny you want working. Removing it opens direct web from the whole LAN." },
            { pattern: "re:move\\s+(policy\\s+)?14\\s+(below|under|after)", say: "Moving an all-to-all accept lower still leaves it accepting everything the rules above it do not catch. Remove or narrow it." },
          ],
        },
        {
          id: "risk", label: "Risk", maxWords: 50, placeholder: "Who might depend on it, and how you check",
          checks: [
            { label: "Notes the rule is still in use (18,412 hits, or traffic depends on it)", anyOf: ["18,412", "18412", "hits", "hit count", "in use", "still used", "depend", "relies", "rely"] },
            { label: "Says how to protect that traffic (temporary logging, review sessions, the vendor's own rule, a change window)", anyOf: ["logtraffic", "log all", "logging", "enable log", "review", "vendor_lib", "library-vendor", "policy 5", "window", "owner", "notify", "approval", "rollback", "roll back"] },
          ],
        },
        {
          id: "verify", label: "Verify", maxWords: 50, placeholder: "How you prove it worked",
          checks: [
            { label: "Checks the beacon destination is now denied", anyOf: ["203.0.113.77", "beacon"] },
            { label: "Uses a policy lookup, a test or the hit counts", anyOf: ["policy lookup", "lookup", "hit", "test", "diagnose", "traffic log", "deny log", "sensor", "conn.log"] },
          ],
        },
      ],
      solution: {
        slots: {
          change: "Disable policy 14 vendor-temp-2024 (CHG-2024-0318 expired 2024-05-31), then delete it after review. Isolate 10.0.40.21 for the beacon separately.",
          risk: "Policy 14 still has 18,412 hits, so other traffic relies on it. First set logtraffic all on 14 for a day and review the sessions with the owners; the vendor now has its own rule, policy 5. Do it in a change window with rollback.",
          verify: "Run a policy lookup for 10.0.40.21 to 203.0.113.77 tcp/443 and confirm policy 2 denies it; watch hit counts on policy 2 rise and the sensor show no more sessions to the beacon.",
        },
      },
      hint: "The fix removes the broad accept, not the deny. Hits on that accept mean someone will notice it is gone.",
      where: "Policy 14's row (logtraffic, hits, change record) and policy 5, the vendor's own narrow rule below it.",
      worked: "Change: disable policy 14 vendor-temp-2024, whose change CHG-2024-0318 expired in May 2024; delete it after review.\nRisk: 18,412 hits means traffic depends on it. Turn on logtraffic all for a short period, review the sessions with their owners, and move legitimate flows to narrow rules (the vendor already has policy 5). Use a change window with rollback.\nVerify: policy lookup for 10.0.40.21 to 203.0.113.77 tcp/443 shows policy 2 deny; hit counts on policy 2 start rising; the sensor shows no further sessions to 203.0.113.77.",
      debrief: "A rule base review ends in a change request, not a verdict: what changes, what could break, and how you prove it worked. Temporary rules that outlive their change record are one of the most common findings in a review; turning logging on before removing one tells you who would have broken.",
    },
  ],
};
