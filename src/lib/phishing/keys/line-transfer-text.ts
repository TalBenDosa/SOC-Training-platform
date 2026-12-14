import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "line-transfer-text",
  verdict: "malicious",
  summary:
    "Carrier-account smishing that prepares a SIM swap or a number transfer (port-out). The text uses Telvio's own 'Telvio:' prefix and the right last digits of a.feltgen's work line, and it arrives under the sender name 'Telvio', which anyone can type into a bulk-text service. Nothing on the screen gives it away: only the carrier's records show that Telvio texts this line from short code 4411 and never under a name. " +
    "It claims an eSIM transfer is under way and gives a link to cancel it. The link goes to telvio-esim.com, a domain registered on 7 December at Dominet (HK) Limited with the owner hidden, on a free certificate issued and logged the same morning, hosted on a cloud address where most neighbours are also December registrations. Telvio has held telvio.eu since 2006, and its help page describes texts whose links open pages on www.telvio.eu. " +
    "The carrier's own records settle the story: the Telvio Business line record shows no transfer request, no SIM or eSIM change and no open order on the line, and Telvio's help page says a real transfer request is texted from 4411. The page asks for the Telvio account number and the line's account PIN, which are exactly what a new operator or a Telvio shop needs to move the number. With the number, whoever holds it receives the line's SMS codes, and this line receives the bank's codes for treasury payment approvals. " +
    "The proxy shows that she opened the page at 07:58 and posted 164 bytes to its form at 07:59, then got a 'keep your phone switched on' page, the stall that keeps a victim from noticing the line go dead. A second line holder, y.brosius, opened his own copy of the link (number ending 12) at 08:11 and posted nothing. " +
    "Response: block telvio-esim.com at the proxy (never telvio.eu), call a.feltgen and have the fleet administrator change her line's account PIN and turn on the port-out and SIM change lock in Telvio Business now, search the proxy for everyone else who opened the domain and warn the other line holders (a text cannot be purged), and report the page and the sender number to Telvio. Nothing ran on the phone, so isolating or rebuilding it does nothing.",
  indicators: [
    {
      spots: ["s1", "s2", "e13"], type: "sender_number", accept: ["spoofed_sender_id"], weight: "required",
      explain:
        "Telvio texts from short code 4411, and its texts start with 'Telvio:'. This one copies the prefix and arrives under the sender name 'Telvio', which reads right but is not how Telvio texts this line: its help page names 4411, and the fleet portal's list of every text Telvio sent to the line shows only 4411 and no transfer notice today. A sender name is typed by whoever sends the text, so only the carrier's records can tell.",
      proof: "Telvio Business help page: texts from Telvio are sent from short code 4411. Fleet portal: every text Telvio sent to this line in the last 30 days came from 4411.",
    },
    {
      spots: ["s7", "e3", "e4", "e5", "e6", "e7", "e8"], type: "lookalike_domain", weight: "bonus",
      explain:
        "telvio-esim.com puts the carrier's name in front of a word that fits the story. On the screen that is a weak signal, because carriers do register topic domains; the ownership record (a hidden owner, registered the day before, against Telvio's own telvio.eu since 2006) is what shows this one is not Telvio's.",
      proof: "URLs tool and Domain lookup: telvio-esim.com is its own registered domain, not a name under telvio.eu.",
    },
    {
      spots: ["w1", "s7", "e3", "e4", "e5", "e6", "e7", "e8"], type: "new_domain", weight: "required", decides: true,
      explain:
        "The ownership record decides who runs the page. telvio-esim.com was created on 7 December, the day before the text, at a retail registrar with the owner hidden; its Let's Encrypt certificate was issued at 06:41 UTC the same day and first logged in certificate transparency that day. " +
        "A carrier that has held telvio.eu since 2006, with its own name servers and an organisation-validated certificate, does not put its account PIN form on a one-day-old domain with none of its fingerprints. Smishing kits register domains in bulk and drop them within days, so most of them have no intel note on day one: an empty intel record is the normal picture, not a sign the domain is fine.",
      proof:
        "Domain lookup / WHOIS: telvio-esim.com registered 2026-12-07, Dominet (HK) Limited, REDACTED FOR PRIVACY, ns1/ns2.alidns.com; certificate Let's Encrypt YR2, notBefore 2026-12-07 06:41 UTC, CT first seen 2026-12-07; no intel engine has a note on it. telvio.eu: 2006-04-07, Telvio Nederland B.V., ns1 to ns3.telvio.eu, Sectigo OV certificate.",
    },
    {
      spots: ["e14"], type: "unusual_request", accept: ["threat_consequence", "claim_contradicted"], weight: "required", decides: true,
      explain:
        "The transfer the text describes does not exist. The carrier's own record of the line, exported by the fleet administrator, shows no number transfer request in 90 days, no SIM or eSIM change since 2024 and no open order. Telvio texts the line from 4411 the moment a real request arrives, and none came. " +
        "The lure invents an urgent process so that the 'cancel' form can ask for the one secret that would make such a process possible: the line's account PIN.",
      proof: "Records: Telvio Business line ending 47: number transfer requests (last 90 days) None, SIM and eSIM changes None since 2024-05-13, open orders None. Telvio Business help: a transfer request is texted from 4411.",
    },
    {
      spots: ["s4"], type: "unusual_request", weight: "bonus",
      explain: "Cancelling a transfer through a link in a text is not how the carrier works: on a business line a transfer is stopped by the fleet administrator in Telvio Business or on 1244, and the lock prevents it outright.",
    },
    {
      spots: ["s5"], type: "urgency", weight: "bonus",
      explain: "A deadline two hours after the text leaves no time to call IT or the carrier first.",
    },
    {
      spots: ["s6"], type: "threat_consequence", weight: "bonus",
      explain: "Losing calls and texts on the work phone is the fear that makes the reader act. Ironically it is what happens if she does act: the PIN is what lets someone else move the number.",
    },
    {
      spots: ["s7"], type: "credential_request", weight: "bonus",
      explain: "Behind the link the form asks for the Telvio account number and the 6-digit account PIN. A carrier never needs your PIN to stop something; it is the key a new operator or a shop uses to confirm a transfer or a SIM change.",
      proof: "URLs tool: the page form asks for mobile number, Telvio account number and account PIN; form action https://telvio-esim.com/b/api/cancel.",
    },
    {
      spots: ["e5"], type: "credentials_submitted", weight: "bonus",
      explain: "Her phone posted 164 bytes to the page's form at 07:59:02, a minute after it opened the page, and the next page asked her to keep the phone switched on. The account number and PIN have left the phone. This is what makes her the affected account in the scope step.",
      proof: "Proxy: 07:59:02 POST https://telvio-esim.com/b/api/cancel, request 164 bytes, from KFS-MOB-0147.",
    },
    {
      spots: ["e3", "e7"], type: "user_clicked", weight: "bonus",
      explain: "Two phones opened the page: hers at 07:58:14 and y.brosius's at 08:11:40, each with its own link token. His rows stop after the page and its script; he typed nothing, but he got the text too, so other line holders likely did.",
      proof: "Proxy: GET /b/7Q2KDX from KFS-MOB-0147 at 07:58:14; GET /b/M4X9TQ from KFS-MOB-0112 at 08:11:40.",
    },
  ],
  decoys: [
    { spot: "s3", explain: "The last two digits are right: her line ends in 47. Mobile numbers are easy to find (directories, leaks, a contact page), and the operator often shows in the number range, so correct digits prove nothing about the sender." },
    { spot: "s8", explain: "1244 really is Telvio's customer service number, as the help page says. Lures copy the real help number to look complete; the link is what they want you to use." },
    { spot: "e11", explain: "This is l.olinger, the fleet administrator, signing in to Telvio Business from his laptop at 08:35 to export the line records for this ticket. A portal sign-in during the incident is not the attacker." },
  ],
  clears: [
    {
      spots: ["w2"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "telvio.eu has belonged to Telvio Nederland B.V. since 2006 (own name servers, OV certificate). It is the carrier's real domain, the yardstick the text's domain fails, and it must stay unblocked.",
    },
    {
      spots: ["e15", "e1", "e2"], reason: "known_thread", accept: ["real_infrastructure", "brand_owned_domain"],
      explain: "The genuine Telvio texts to her line came from 4411 (19 November roaming, 2 December data use) and their link went to telvio.eu; her phone opened that one on 2 December and landed on www.telvio.eu. That is what a real Telvio text looks like, and the reported one is none of it.",
    },
  ],
  actions: {
    required: [
      "block_url", "check_clicks", "warn_recipients", "contact_actor_user", "carrier_lock_line", "bank_secure_line", "report_brand",
      { action: "notify_user", optional: true }, { action: "verify_out_of_band", optional: true }, { action: "report_carrier", optional: true },
      { action: "block_number_mdm", optional: true }, { action: "report_junk_phone", optional: true }, { action: "block_ip", optional: true },
      { action: "user_guidance", optional: true },
      { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "isolate_host", "reimage_device", "text_stop", "bank_cancel_card", "genuine_go_ahead"],
  },
  // R7 playtest: the light intermediate scope step (accounts only). She posted the form; y.brosius only opened it.
  scope: { recipients: [], accounts: ["a.feltgen@kelsbour.lu"], hosts: [] },
  keyTerms: ["eSIM, port-out and SIM change lock"],
  skills: [
    "SIM swap and port-out preparation by text",
    "Sender number versus the carrier's short code",
    "Domain age with WHOIS, the certificate and CT",
    "Checking the claim against the carrier's own account records",
    "Containment when a carrier PIN was typed (PIN change and port-out lock)",
  ],
  reference:
    "SIM swapping and port-out fraud: FBI IC3 PSA I-020822-PSA, 'Criminals Increasing SIM Swap Schemes to Steal Millions of Dollars from US Public' (8 February 2022; phishing and social engineering to take over a number, then password resets through SMS); " +
    "FCC Report and Order FCC 23-95, 'Protecting Consumers from SIM-Swap and Port-Out Fraud' (adopted 15 November 2023, 88 FR 85794; carriers must notify customers of SIM change and port-out requests at once and offer a free lock against both); " +
    "ENISA, 'Countering SIM-Swapping' (6 December 2021; how the swap hands the attacker the victim's SMS one-time passwords, measures for operators, banks and customers in the EU, and app-based authentication as the way out of SMS codes). " +
    "Kit infrastructure: Palo Alto Networks Unit 42, 'The Smishing Deluge: China-Based Campaign Flooding Global Text Messages' (23 October 2025; Smishing Triad, about two thirds of root domains registered at Dominet (HK) Limited, most domains live for days, hyphenated brand-plus-word names). " +
    "Brands, the organisation and its people are fictional.",
};
