import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "portal-check-page",
  verdict: "legitimate",
  summary:
    "A real bot check in front of the supplier's trade portal. The first screen is the opening screen of a ClickFix page: a 'verify you are human' heading, an unfamiliar protection service, a reference number and one button. In ClickFix the button copies a command to the clipboard and the next screen tells the visitor to press Windows+R (or open a terminal), paste and press Enter, so the person runs the attacker's command. The look of the first screen decides nothing; what the page does after the button, and what ran on the laptop afterwards, decide. " +
    "What the page does: the page source is a loader, a small settings object and two scripts under /.vq/challenge/v3/ on the portal's own host, served by Velquard's edge (Server: velquard), as a copied check page's source would be too, so the source settles nothing. The sandbox does. It pressed the button: widget.js posted the answer to /.vq/challenge/v3/verify on portal.brontemar.com itself, the answer was a 302 back to the quote with a clearance cookie, and the quote for Brnistra Yachting opened. It recorded no clipboard call (navigator.clipboard 0, document.execCommand 0), an empty clipboard, no download and no process outside the browser. Her own browser did the same at 09:12: the 403 check page, the two scripts, the session call to challenge.velquard.net, the POST to verify answered with 302, then the 41,872-byte quote page and its script, and only portal and Velquard hosts. " +
    "Whose infrastructure: brontemar.com belongs to Brontemar S.p.A. since 2008, our approved supplier since 2019; the company DNS resolver shows portal.brontemar.com as a CNAME to brontemar.edge.velquard.net, addresses in Velquard's AS64796; velquard.net belongs to Velquard B.V. since 2013; the portal certificate names portal.brontemar.com. A check page on a host that points into the protection provider is how these services work: the provider answers first, then passes the visitor to the site. " +
    "Why the host alone is not enough: ClickFix pages often sit on real, old websites that were broken into, so the supplier's own domain does not clear a page by itself. The rows do: the same check, the same scripts and the same verify-then-302 sequence when she opened quote Q-26-03981 on 24 November and when l.mardesic opened order SO-26-11872 on 3 December; the quote mail of 09:05 from portal@brontemar.com passes DKIM (d=brontemar.com, s=bm2026), SPF for 198.51.100.189 and DMARC p=reject, aligned; and it answers her own RFQ-2026-0312 of 2 December in the ERP. " +
    "What ran afterwards: the EDR timeline of processes started by explorer.exe in her session shows Chrome and Teams before the visit and Excel opening her own parts list at 09:20; the hunting query over every process in her session from 09:11 to 09:45 finds only Chrome's own helper processes, Teams' web view and that Excel, no PowerShell, mshta, cmd, script host, rundll32 or installer under any account, and no file written to her Downloads folder; the only connections to the Velquard addresses are Chrome's at 09:12. The RunMRU key, where the Run dialog records every command it starts, last changed on 17 November ('control printers'). A ClickFix run would have left its trace in these same places: a clipboard write recorded by the sandbox, the pasted command as a new RunMRU value, and powershell.exe, mshta.exe or cmd.exe started by explorer.exe right after the visit. " +
    "The Defender alert on her laptop at 09:00 ('Suspicious process executed PowerShell command') is IT's daily Intune printer-driver remediation, started by AgentExecutor.exe as System, twelve minutes before the quote; the Intune record shows the run. Same title as a ClickFix alert, different process behind it. " +
    "Tell her it was the supplier's real protection check, that pressing a check button is fine, and that a check which asks her to paste or run anything is the one to stop at and report. Nothing to block, isolate or reset: blocking portal.brontemar.com stops purchasing from a supplier in the middle of the winter refit, blocking the Velquard addresses would cut every other site behind that provider, and isolating or rebuilding a laptop on which nothing ran costs a working day and proves nothing.",
  indicators: [],
  decoys: [
    { spot: "e30", explain: "A Defender alert with the same title as a paste-and-run chain raises, on her laptop, nine minutes before she opened the quote. Read the parent: powershell.exe was started by AgentExecutor.exe as System, which is how Intune runs IT's remediation scripts, and the script fetched a printer driver package from our own deploy host. A ClickFix command starts from explorer.exe in the user's session. The alert title is the same; the process behind it is not." },
    { spot: "s3", explain: "A 'check that you are a person' screen is the opening of a ClickFix page, and it is also what bot-management services show when they want proof of a real browser before a page loads. The screen is the same in both; the next step is not: a real check sends its answer back to the site, a ClickFix page puts a command on the clipboard and tells you to run it." },
    { spot: "s4", explain: "'Checking your browser' while a script runs is how these checks work: the script collects browser signals and solves a small proof-of-work before it enables the button. ClickFix pages copy the line for the same reason, because people have seen it before. On its own it proves nothing either way." },
    { spot: "s6", explain: "A reference ID is the provider's request ID, printed so the site owner can look the request up if a real visitor is wrongly stopped. ClickFix pages print made-up ones too, so it neither clears nor condemns the page; the sandbox run and the requests decide." },
    { spot: "s7", explain: "'Performance and security by' is the credit line a protection provider prints on its own check pages. A copied check prints the same line, so the credit says nothing about who serves the page; the resolver answer and the response headers do." },
    { spot: "s8", explain: "Velquard is not a name the user knows, but it is the supplier's protection provider: velquard.net is registered to Velquard B.V. since 2013, and the resolver log shows portal.brontemar.com pointing into its edge. An unfamiliar service name is normal on these pages; many sites use a provider their visitors have never heard of." },
    { spot: "e11", explain: "A 403 status on the first request looks like a refusal or a block. Bot-management services often answer an unknown browser with their check page under an error status (403 is common) and a header that marks the answer as a check (x-vq-mitigated: challenge here; the documented header of one large provider is cf-mitigated: challenge); the page loads with 200 once the clearance cookie is set, and her own row of 24 November shows the same 403." },
    { spot: "e13", explain: "A POST from her browser to another domain right after the page loaded can look like data leaving. It is the check's orchestrate.js asking the provider's service for a session (0.7 KB out, 1.3 KB back), the same call her browser made on 24 November and l.mardesic's on 3 December; nothing she typed is in it, because the page has no field to type in." },
    { spot: "e14", explain: "The 2.2 KB POST after she pressed the button is the check's answer (the reference ID, the context value and the proof-of-work result) going to /.vq/challenge/v3/verify on portal.brontemar.com itself, answered by a 302 back to the quote. A ClickFix button sends nothing to the site; it only fills the clipboard." },
  ],
  actions: {
    required: [
      "notify_user",
      { action: "verify_out_of_band", optional: true },
      { action: "confirm_with_user", optional: true },
    ],
    wrong: ["block_url", "block_ip", "block_sender", "isolate_host", "reimage_device", "revoke_device_token", "reset_credentials", "block_hash", "purge_mailboxes", "report_brand", "notify_partner", "warn_recipients"],
  },
  clears: [
    {
      spots: ["e31", "e30"], reason: "approved_change", accept: ["usual_pattern"],
      explain: "The 09:00 alert is IT's own scheduled remediation: Intune's 'Printer driver refresh' package (package ID 7c2e9a41-..., the folder name in the alert's command line) runs daily at 09:00 as System on every Split base laptop, and it ran on BY-NB-022 at 09:00:38, three seconds before the alert's first activity. It has nothing to do with the quote page she opened at 09:12.",
    },
    {
      spots: ["e14", "e15", "e12", "e34"], reason: "content_clean", accept: ["real_infrastructure"],
      explain: "What the page does: the sandbox pressed 'I am human': widget.js posted the answer to /.vq/challenge/v3/verify on the same host, 302 back to the quote with a clearance cookie, the quote page. It recorded navigator.clipboard 0 and document.execCommand 0, an empty clipboard, no download and no process outside the browser. Her proxy rows at 09:12 show the same sequence and nothing else: the 403 check page, its two scripts from the portal host, the session call, the POST to verify answered with 302, then the 41,872-byte quote page.",
    },
    {
      spots: ["w1", "w3", "e28"], reason: "real_infrastructure", accept: ["brand_owned_domain"],
      explain: "WHOIS: brontemar.com, registrant Brontemar S.p.A., registered 2008-03-11; velquard.net, registrant Velquard B.V., registered 2013-06-04. The company DNS resolver answered portal.brontemar.com with a CNAME to brontemar.edge.velquard.net and the addresses 203.0.113.190 and 203.0.113.191, in Velquard's AS64796; the check's session call went to challenge.velquard.net (203.0.113.192, same network). The portal certificate names portal.brontemar.com. The supplier's own DNS sends its portal through its protection provider, which is why the check appears.",
    },
    {
      spots: ["e25", "e26"], reason: "expected_by_user", accept: ["aligned_auth", "known_thread"],
      explain: "The link came in the 09:05 quote mail from portal@brontemar.com (open it from the mail search): DKIM d=brontemar.com s=bm2026 verifies against the published key and aligns with From, SPF passes for 198.51.100.189 (mx-out.brontemar.com, in the brontemar.com record), DMARC p=reject passes. It answers RFQ-2026-0312, which she sent through the supplier's portal on 2 December, quote due 9 December.",
    },
    {
      spots: ["e1", "e4", "e5", "e6", "e9", "e10", "e32", "e33", "e27"], reason: "usual_pattern", accept: ["real_infrastructure"],
      explain: "The check is not new: on 24 November her browser met the same 403 check page, the same script and the same POST to verify answered with 302 for quote Q-26-03981, and on 3 December l.mardesic's browser did the same for order SO-26-11872. The vendor master has Brontemar ordering through portal.brontemar.com since January 2022, with both of them as portal users.",
    },
    {
      spots: ["e22", "e20", "e21", "e29", "e35"], reason: "usual_pattern", accept: ["content_clean", "opened_no_data"],
      explain: "After the visit: the EDR timeline of processes that explorer.exe started in her session (which is where a Run-dialog command would appear) shows Chrome and Teams before 09:12 and then only Excel opening her own parts list at 09:20, no shell, script host or terminal; the connections to the portal edge and challenge.velquard.net come from chrome.exe only. The RunMRU query, which would hold a pasted Run command, returns one entry from 17 November ('control printers'). The hunting query over every process in her session from 09:11 to 09:45 returns Chrome's helper processes, Teams' web view and Excel, and nothing from a shell, script host, rundll32 or installer under any account; nothing was written to her Downloads folder. Nothing was pasted or run.",
    },
  ],
  scope: { recipients: [], accounts: [], hosts: [], optional: { recipients: ["t.vuletin@brnistra-yachting.com"] } },
  keyTerms: ["CNAME", "RunMRU"],
  skills: [
    "Telling a bot-management check from a ClickFix page: what the button does, not how the screen looks",
    "Reading a challenge page's requests and sandbox run: where the answer goes, which scripts load, clipboard calls",
    "Proving who runs a host: CNAME into a protection provider, WHOIS of both domains, certificate",
    "Checking the endpoint after a check page: processes started by explorer.exe and the RunMRU key",
    "Why an old, known domain does not clear a page alone (ClickFix on compromised sites)",
  ],
  reference:
    "ClickFix: Microsoft Threat Intelligence, 'Think before you Click(Fix): Analyzing the ClickFix social engineering technique' (21 August 2025): fake CAPTCHA and verification pages, often on compromised legitimate sites, copy a command with navigator.clipboard.writeText and tell the user to paste it into the Run dialog, Windows Terminal or PowerShell; hunt for RunMRU entries written by explorer.exe. " +
    "Proofpoint, 'Security Brief: ClickFix Social Engineering Technique Floods Threat Landscape' (November 2024), describes the 'Verify You Are Human' variant built on an open-source fake reCAPTCHA kit. HHS HC3 Sector Alert 'ClickFix Attacks' (29 October 2024, TLP:CLEAR) warns health organisations about the same technique, and New Zealand's NCSC alert 'Compromised Websites Serving ClickFix Pages' (2 September 2026) describes fake CAPTCHA and Turnstile pages on broken-into WordPress sites whose script copies a PowerShell or shell command to the clipboard. " +
    "Real checks are normal: bot-management services in front of a site answer unknown browsers with an interactive check page and a status that marks it (for example Cloudflare's challenge pages, served with the cf-mitigated: challenge header, documented in 'Detect a challenge page response'), then set a clearance cookie and pass the visitor on. Organisation, supplier and protection provider are fictional.",
};
