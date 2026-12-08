/**
 * Room "osint-fundamentals", signature exercise (room review wave 2): map a phishing
 * site's infrastructure from passive sources only. RDAP, certificate transparency,
 * passive DNS, a reverse-IP lookup and a scanner record for one lure domain. The
 * learner collects the attacker's domains and the address that is really theirs into
 * the case notebook, leaving out an old tenant of the address and a shared host's
 * neighbors, then names the pivot that ties them and what to block.
 */
import type { MissionTask } from "../types";

const RDAP = [
  "RDAP lookup: payroll-update-portal.example (from the registry's public RDAP service)",
  "",
  "ldhName:        payroll-update-portal.example",
  "status:         client transfer prohibited",
  "events:         registration 2026-04-02T09:14:51Z   last changed 2026-04-02T09:15:03Z",
  "entities:       registrar  Harbor Names Ltd (IANA 9917)",
  "                registrant REDACTED FOR PRIVACY   email: Please query the RDDS service of the registrar of record",
  "nameservers:    ns1.quickdns-host.example  ns2.quickdns-host.example",
].join("\n");

const CT = [
  "Certificate transparency search: payroll-update-portal.example (crt.sh-style results)",
  "",
  "crt.sh ID    Logged At            Issuer                 Not Before   SANs",
  "12880431997  2026-04-03 06:02:11  C=US, O=Let's Encrypt  2026-04-03   payroll-update-portal.example, hr-benefits-signin.example, staff-pay-review.example",
  "  SHA-256 fingerprint: 7C:41:9E:02:B3:58:D1:6A:0F:E4:2C:97:13:B8:5D:60:A1:3F:C9:72:4E:08:D6:BB:91:25:F0:3A:7E:C4:18:5D",
  "12991805422  2026-04-09 18:40:03  C=US, O=Let's Encrypt  2026-04-09   payroll-update-portal.example",
  "  SHA-256 fingerprint: 0B:93:6D:E1:44:7A:C2:58:39:FE:10:85:D4:6B:2E:77:C3:A9:5F:01:BE:64:72:D8:1C:93:4A:E7:06:5B:F2:89",
].join("\n");

const PDNS = [
  "Passive DNS (third-party sensor data)",
  "",
  "A records seen for 203.0.113.140",
  "  rrname                          first_seen   last_seen",
  "  florist-bloom.example           2023-02-11   2025-11-30",
  "  payroll-update-portal.example   2026-04-02   2026-04-21",
  "  hr-benefits-signin.example      2026-04-03   2026-04-21",
  "",
  "A records seen for staff-pay-review.example",
  "  rdata                           first_seen   last_seen",
  "  192.0.2.80                      2026-04-05   2026-04-21",
  "",
  "Reverse IP for 192.0.2.80 (domains resolving to it today): 312 domains, a shared web host. First ten:",
  "  bakery-hub.example, yoga-studio-lisbon.example, staff-pay-review.example, plumbing-quotes.example,",
  "  marlow-dentistry.example, cycle-tours.example, ...",
].join("\n");

const SCAN = [
  "Internet scanner host record: 203.0.113.140 (last scanned 2026-04-20)",
  "",
  "ASN:        AS64500  QuickVPS Hosting   Country: NL",
  "Hostnames:  payroll-update-portal.example, hr-benefits-signin.example",
  "22/tcp      OpenSSH 8.9p1 Ubuntu-3ubuntu0.6",
  "443/tcp     nginx 1.18.0   HTTP title: 'Sign in to your account'",
  "            TLS certificate SHA-256 7C:41:9E:02:B3:58:D1:6A:0F:E4:2C:97:13:B8:5D:60:A1:3F:C9:72:4E:08:D6:BB:91:25:F0:3A:7E:C4:18:5D",
  "            subject CN=payroll-update-portal.example",
].join("\n");

export const OSINT_INFRA_MAP: MissionTask = {
  type: "mission",
  id: "osint-infra",
  heading: "Map the Phishing Site's Infrastructure, Passively",
  mentor: "Maren Abiodun, OSINT Analyst",
  story: "A user reported a 'payroll update' email linking to payroll-update-portal.example. Before anyone visits it, Maren wants the rest of the operation found from what third parties already recorded. \"Pivot from what the attacker had to reuse: a certificate, an address, a registrant. And be careful what you call theirs. An address has old tenants, and a shared web host has hundreds of innocent neighbors. Put only what is really theirs in the notebook.\"",
  objective: "Collect the attacker's domains and their own address into the notebook, then name the pivot and what to block.",
  artifacts: [
    { id: "rdap", title: "RDAP: the lure domain", format: "mono", body: RDAP },
    { id: "ct", title: "Certificate transparency", format: "mono", body: CT },
    { id: "pdns", title: "Passive DNS and reverse IP", format: "mono", body: PDNS },
    { id: "scan", title: "Scanner host record", format: "mono", body: SCAN },
  ],
  steps: [
    {
      kind: "iocs", id: "infra", xp: 45,
      prompt: "1. Start from the lure domain's certificate: which other names did the attacker put on it?\n2. Resolve each name through passive DNS.\n3. Add to the notebook every **domain** that is the attacker's and every **IP address** that only the attacker uses **today**.\n4. Leave out past tenants and shared-host neighbors.",
      artifactIds: ["ct", "pdns", "scan", "rdap"],
      expect: [
        { type: "domain", value: "payroll-update-portal.example", label: "the reported lure" },
        { type: "domain", value: "hr-benefits-signin.example", label: "a second name on the same certificate" },
        { type: "domain", value: "staff-pay-review.example", label: "the third name on the same certificate" },
        { type: "ip", value: "203.0.113.140", label: "the attacker's own server" },
      ],
      forbidden: [
        { value: "florist-bloom.example", say: "florist-bloom.example used 203.0.113.140 until November 2025, months before the lure was registered. It is an old tenant of the address, not part of this operation." },
        { value: "192.0.2.80", say: "192.0.2.80 is a shared web host with 312 domains. Blocking it would cut off hundreds of innocent sites, and the attacker can move hosts in minutes. Block the domain, not the address." },
        { value: "bakery-hub.example", say: "bakery-hub.example shares a web host with one attacker domain; nothing ties it to the attacker." },
        { value: "yoga-studio-lisbon.example", say: "A neighbor on the shared host, nothing more." },
        { value: "ns1.quickdns-host.example", say: "A DNS provider's name server serves thousands of customers. It is where the domain is hosted, not an attacker indicator." },
      ],
      hint: "The certificate is the strongest link here: one certificate request listed three names.",
      where: "The first certificate's SAN list holds three names. Passive DNS puts two of them on one VPS address since April, and the third on an address shared with 312 sites.",
      worked: "Domains **payroll-update-portal.example**, **hr-benefits-signin.example** and **staff-pay-review.example** (one certificate, three SANs). Address **203.0.113.140**: a VPS that served only the attacker's two names since 2 April and presents the same certificate. Not in the notebook: florist-bloom.example (tenant until November 2025), 192.0.2.80 and its neighbors (shared host), the DNS provider's name servers.",
      debrief: "Every lookup here was passive: registry data, certificate logs, sensor DNS and a scanner's cache. The attacker saw nothing. The care is in the exclusions: an indicator list with an old tenant or a shared host in it blocks innocent sites and teaches the SOC to ignore the list.",
    },
    {
      kind: "fields", id: "pivot", xp: 25,
      prompt: "1. Name the link that ties the three domains together.\n2. Say what to block for the shared-host domain.",
      artifactIds: ["ct", "pdns", "rdap"],
      fields: [
        {
          id: "link", label: "What ties the three domains", format: "choice",
          options: ["One TLS certificate listing all three names", "The same registrant email", "The same IP address", "The same registrar"],
          accept: ["One TLS certificate listing all three names"],
          coach: "The registrant is redacted, and the three names do not share one address. What record lists all three together?",
          traps: [
            { value: "The same registrar", say: "A registrar has millions of customers. Sharing one proves nothing." },
            { value: "The same IP address", say: "staff-pay-review.example resolves to a different, shared address. Only the certificate lists all three." },
          ],
        },
        {
          id: "block", label: "For staff-pay-review.example, block", format: "choice",
          options: ["The domain at the proxy and DNS filter", "The address 192.0.2.80 at the firewall", "Both the domain and the address", "Nothing until someone visits the page"],
          accept: ["The domain at the proxy and DNS filter"],
          coach: "Who else lives on 192.0.2.80?",
        },
      ],
      hint: "Look at what each record proves, and what it would cost to act on it.",
      where: "The certificate's SAN list; the reverse IP count for 192.0.2.80.",
      worked: "**One certificate** with all three names in its SAN list ties them; the registrant is redacted and the addresses differ. For staff-pay-review.example, **block the domain**: its address is a shared host with 312 sites.",
      debrief: "Certificates are a strong pivot because an attacker who wants one certificate for several lure names has to list them together, in a public log. The next certificate (9 April) lists only one name, a sign they learned that lesson.",
    },
  ],
};
