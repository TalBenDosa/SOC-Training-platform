/**
 * Room "web-application-security", signature exercise (room review wave 2): an IDOR
 * hunt in the IIS access log. No attack string, no WAF match: the learner finds the
 * session reading other customers' invoices, its real address behind the load
 * balancer, and the count exposed, then writes the escalation.
 */
import type { MissionTask } from "../types";

const IIS = [
  "#Software: Microsoft Internet Information Services 10.0",
  "#Version: 1.0",
  "#Date: 2026-10-06 13:58:00",
  "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken X-Forwarded-For",
  "2026-10-06 13:58:12 10.0.3.20 GET /invoice.aspx id=88412 443 k.adeyemi 10.0.2.15 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/129.0.0.0+Safari/537.36 200 0 0 31 198.51.100.31",
  "2026-10-06 13:59:40 10.0.3.20 GET /support/invoice.aspx id=74003&case=C-55120 443 support.l.cho 10.0.2.15 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/129.0.0.0+Safari/537.36 200 0 0 31 10.40.1.22",
  "2026-10-06 13:59:58 10.0.3.20 GET /support/invoice.aspx id=81277&case=C-55121 443 support.l.cho 10.0.2.15 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/129.0.0.0+Safari/537.36 200 0 0 31 10.40.1.22",
  "2026-10-06 14:00:02 10.0.3.20 GET /invoice.aspx id=90110 443 m.howell 10.0.2.15 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/129.0.0.0+Safari/537.36 200 0 0 31 198.51.100.77",
  "2026-10-06 14:02:15 10.0.3.20 GET /invoice.aspx id=90111 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:16 10.0.3.20 GET /invoice.aspx id=90112 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:17 10.0.3.20 GET /invoice.aspx id=90113 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:18 10.0.3.20 GET /invoice.aspx id=90114 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:19 10.0.3.20 GET /invoice.aspx id=90115 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:20 10.0.3.20 GET /invoice.aspx id=90116 443 m.howell 10.0.2.15 python-requests/2.32.3 404 0 0 12 198.51.100.77",
  "2026-10-06 14:02:21 10.0.3.20 GET /invoice.aspx id=90117 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:22 10.0.3.20 GET /invoice.aspx id=90118 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:23 10.0.3.20 GET /invoice.aspx id=90119 443 m.howell 10.0.2.15 python-requests/2.32.3 404 0 0 12 198.51.100.77",
  "2026-10-06 14:02:24 10.0.3.20 GET /invoice.aspx id=90120 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:25 10.0.3.20 GET /invoice.aspx id=90121 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:26 10.0.3.20 GET /invoice.aspx id=90122 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:27 10.0.3.20 GET /invoice.aspx id=90123 443 m.howell 10.0.2.15 python-requests/2.32.3 404 0 0 12 198.51.100.77",
  "2026-10-06 14:02:28 10.0.3.20 GET /invoice.aspx id=90124 443 m.howell 10.0.2.15 python-requests/2.32.3 200 0 0 29 198.51.100.77",
  "2026-10-06 14:02:41 10.0.3.20 GET /support/invoice.aspx id=86650&case=C-55124 443 support.l.cho 10.0.2.15 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/129.0.0.0+Safari/537.36 200 0 0 31 10.40.1.22",
].join("\n");

const CONTEXT = [
  "Portal facts (app team wiki):",
  "- /invoice.aspx is the customer page. A customer may open only invoices on their own account. Account m.howell owns invoice 90110; k.adeyemi owns 88412.",
  "- /support/invoice.aspx is the support desk page, reachable only from the office network (10.40.0.0/16); every request must carry a case number.",
  "- 10.0.2.15 is the load balancer. The client address is in the X-Forwarded-For field.",
  "- The WAF in front of the portal logged every one of these requests as ALLOW, with no rule match.",
].join("\n");

export const WEBAPP_IDOR_HUNT: MissionTask = {
  type: "mission",
  id: "webapp-idor",
  heading: "The Attack the WAF Never Saw: Hunting an IDOR in the Access Log",
  mentor: "Kai Morgan, Application Security Engineer",
  story: "A Larkfield customer called: a stranger's invoice showed up in a screenshot posted online. The WAF has nothing. Kai pulls the IIS log for the invoice pages. \"Broken access control leaves no attack string. Every request is a normal GET with a normal session. What gives it away is whose data each session asked for. Find the session, its real address, and how many other customers' invoices it got.\"",
  objective: "Find the account enumerating invoices, its real client address and the number of other customers' invoices it received, then write the escalation to the app team.",
  artifacts: [
    { id: "iis", title: "IIS W3C log, portal web tier, 2026-10-06", format: "mono", body: IIS },
    { id: "context", title: "Portal facts", format: "mono", body: CONTEXT },
  ],
  steps: [
    {
      kind: "fields", id: "scope", xp: 40,
      prompt: "1. Read **cs-username**, **cs-uri-stem** and **cs-uri-query** together: which session asks for invoices that are not its own?\n2. Give its **real client address** (not the load balancer).\n3. Count the invoices of **other customers** it received (status 200).",
      artifactIds: ["iis", "context"],
      fields: [
        {
          id: "account", label: "Account enumerating invoices", format: "text", accept: ["m.howell"],
          coach: "One customer session walks invoice IDs one by one, a second apart, from a script.",
          traps: [{ value: "support.l.cho", say: "support.l.cho uses the support page from the office network with a case number on each request: that is the support desk doing its job." }],
        },
        {
          id: "client", label: "Real client address", format: "ip", accept: ["198.51.100.77"],
          coach: "The last field on the line.",
          traps: [{ value: "10.0.2.15", say: "10.0.2.15 is the load balancer: c-ip is the same on every line. The client is in X-Forwarded-For." }],
        },
        {
          id: "count", label: "Other customers' invoices received (200)", format: "int", accept: ["11"],
          coach: "Requests for IDs that are not the account's own, with status 200. A 404 returned nothing.",
          traps: [
            { value: "14", say: "14 is every request in the run. Three were 404: those IDs do not exist, so nothing was returned." },
            { value: "12", say: "12 counts the account's own invoice 90110 as well. That one is legitimately theirs." },
          ],
        },
      ],
      hint: "Same page, same session, the ID going up by one every second, and the user agent changing from a browser to a script.",
      where: "The /invoice.aspx lines from 14:00 onward; the context box says which invoice belongs to which account and what 10.0.2.15 is.",
      worked: "**m.howell** opened its own invoice 90110 in a browser at 14:00:02, then a python-requests client walked 90111 to 90124 from **198.51.100.77**, one per second: **11** returned 200 (90116, 90119 and 90123 were 404).",
      debrief: "This is an insecure direct object reference (broken object level authorization): the server checked that a session existed, not that the invoice belonged to it. Nothing in the request is malformed, which is why the WAF allowed it. The access log still tells the story, through who asked for what, how fast, and with which client.",
    },
    {
      kind: "report", id: "escalation", xp: 40,
      prompt: "Write the escalation to the app team and the privacy officer. One slot per question they will ask.",
      slots: [
        {
          id: "what", label: "1. What happened", maxWords: 50, placeholder: "The flaw and the page",
          checks: [
            { label: "Names the flaw (IDOR or broken access control)", anyOf: ["idor", "insecure direct object", "access control", "authorization", "bola"] },
            { label: "Names the page", anyOf: ["/invoice.aspx", "invoice.aspx"] },
          ],
          forbidden: [{ pattern: "re:\\bsql injection\\b(?![^.]{0,20}\\bnot\\b)", say: "No request carries an injection string: every one is a plain ID. This is an authorization flaw." }],
        },
        {
          id: "scope", label: "2. Scope", maxWords: 60, placeholder: "Account, address, time, invoices",
          checks: [
            { label: "The account", anyOf: ["m.howell"] },
            { label: "The client address", anyOf: ["198.51.100.77"] },
            { label: "The invoices exposed", anyOf: ["90111", "11 invoices", "eleven"] },
          ],
        },
        {
          id: "fix", label: "3. The fix", maxWords: 40, placeholder: "Where the check belongs",
          checks: [{ label: "A server-side ownership check on each request", anyOf: ["server-side", "server side", "ownership", "belongs to", "owner"] }],
          forbidden: [{ pattern: "re:\\bwaf\\b[^.]{0,40}\\b(fix|block|stop|rule)", say: "A WAF rule cannot know which invoice belongs to which customer. The check belongs in the application." }],
        },
        {
          id: "now", label: "4. Right now", maxWords: 40, placeholder: "Containment and notification",
          checks: [
            { label: "Suspends the account or its sessions", anyOf: ["suspend", "disable", "lock", "revoke", "terminate"] },
            { label: "Hands over the invoice list for customer notification", anyOf: ["notif", "privacy", "affected customers"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "IDOR on /invoice.aspx: the page returns any invoice ID to any signed-in customer without checking ownership.",
          scope: "Account m.howell from 198.51.100.77, 14:02:15 to 14:02:28 on 6 October, received 11 invoices of other customers (90111 to 90124, except 90116, 90119, 90123).",
          fix: "Add a server-side ownership check on every invoice request; consider non-sequential IDs as defense in depth.",
          now: "Suspend m.howell and revoke its sessions; give the privacy officer the 11 invoice IDs so the affected customers can be notified; search older logs for the same pattern.",
        },
      },
      hint: "The app team needs the flaw and the fix; the privacy officer needs exactly whose data left.",
      where: "Your step 1 answers, and the IDs on the 200 lines.",
      worked: "IDOR on /invoice.aspx; m.howell from 198.51.100.77 received 11 other customers' invoices in 14 seconds; fix with a server-side ownership check; suspend the account and hand the invoice list to the privacy officer.",
      debrief: "The WAF is the wrong control for this class: it sees requests, not ownership. The escalation names the exact records so notification is scoped to the customers who were exposed, and the fix lives where the knowledge of ownership lives.",
    },
  ],
};
