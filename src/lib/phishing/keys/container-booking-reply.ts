import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "container-booking-reply",
  verdict: "malicious",
  summary:
    "Reply-chain (thread hijacking) malware delivery from the partner's own, compromised mailbox. Someone holds Marta Lindholm's mail password: they read her October thread with Torben and answered it seven weeks later, " +
    "from her real address, through Nordhavn Shipping's own Postfix server. That is why SPF, DKIM and DMARC all pass and why nothing on the reading pane looks wrong: the right sender, the right thread, her own signature. " +
    "The proof is in the transport and in the file. Marta's genuine mail (two messages in the mail search) is submitted from Nordhavn's office line (gw.nordhavn-shipping.dk, 198.51.100.221) by Outlook, which writes a quoted display name, an Outlook Message-ID, a ----=_NextPart_ boundary and a Thread-Index. " +
    "The reply was submitted with her password (ESMTPSA) from 203.0.113.93, a residential proxy in Indonesia, by a script: the X-Mailer still says Outlook 16.0, but the boundary and the Message-ID are what Python's email library writes and there is no Thread-Index. " +
    "The ZIP holds Booking_48817_docs.pdf.js, a JScript downloader that fetches a loader DLL and runs it with rundll32: the Qakbot and Pikabot reply-chain playbook. " +
    "The reply went to everyone on the October thread, and Torben was not the only reader. His claim holds: his EDR timeline shows how an opened Outlook attachment looks (a FileCreated in Content.Outlook, then the viewer started by OUTLOOK.EXE) and nothing of the kind for the ZIP, so EQ-NB-0418 stays out of scope. " +
    "Jule Ostendorf, on Cc, opened it at 09:33, before Torben reported it: on EQ-NB-0377 Outlook saved Booking_48817_docs.zip (the attachment's hash), Explorer extracted Booking_48817_docs.pdf.js (the inner script's hash) and started wscript.exe, which connected to 203.0.113.86, wrote q8.dat (the hash of the DLL in the sandbox run) and started rundll32 on it, which then held TLS to 203.0.113.87:2222. Every value matches the sandbox run of the same file. " +
    "It did not stop there. Two minutes later rundll32 ran the loader's standard reconnaissance (whoami /all, ipconfig /all, nltest /domain_trusts, net view), copied the DLL to her roaming profile as Nvqdxe.dll and registered a scheduled task that starts it every 30 minutes; the beacon to 203.0.113.87:2222 runs every 61 seconds through the end of the timeline at 09:51. Nothing blocked or quarantined it: the host is still under the operator's control until it is isolated. " +
    "Her account is in scope because the code ran as her while she was signed in on that notebook (loaders of this family take browser passwords and cookies). Her sign-ins after 09:34 are still only her own Teams and Outlook on EQ-NB-0377 from the office address, so nobody has used the account elsewhere yet; reset it now, before anyone does. " +
    "Isolate EQ-NB-0377 (not Torben's notebook), reset Jule's password and sessions, purge both copies, block the payload, the download URL and the beacon address, and warn Nordhavn Shipping by phone that Marta's mailbox is in someone else's hands.",
  indicators: [
    {
      spots: ["h7"], type: "compromised_sender", accept: ["odd_timing", "account_misused", "sending_software"], weight: "required", decides: true,
      explain: "A real partner's mailbox in someone else's hands, and the place it shows: the message entered Nordhavn's server through an authenticated submission (ESMTPSA) with Marta's account from 203.0.113.93, a residential proxy in Indonesia. Marta's own mail always arrives from the office line in Esbjerg. A valid password used from somewhere else is what a stolen mailbox looks like from the outside.",
      proof: "Headers: Received: from DESKTOP-JQ4M0TA (unknown [203.0.113.93]) (Authenticated sender: m.lindholm@nordhavn-shipping.dk) ... with ESMTPSA. Mail search, m1 and m2: from NHPC-014 (gw.nordhavn-shipping.dk [198.51.100.221]). IP lookup: 203.0.113.93 AS64523, Indonesia, residential proxy exit.",
    },
    {
      spots: ["h5", "h8", "h9"], type: "sending_software", accept: ["brand_inconsistency"], weight: "required", decides: true,
      explain: "The X-Mailer claims Microsoft Outlook 16.0, but Outlook never writes a boundary of fifteen equals signs and nineteen digits, a Message-ID of the form <time.pid.random@DESKTOP-...>, or a reply without Thread-Index and Thread-Topic. Those are the defaults of Python's email library. Marta's genuine messages carry Outlook's own fingerprints. A header can be typed; the rest of the structure gives the software away.",
      proof: "Headers: boundary \"===============6647057940298581573==\", Message-ID <179671836255.6236.8944194919809382952@DESKTOP-JQ4M0TA>, no Thread-Index. Mail search m1 and m2: Message-ID <0001...$...$...$@nordhavn-shipping.dk>, boundary ----=_NextPart_000_..., Thread-Index, From with a quoted display name.",
    },
    {
      spots: ["a1"], type: "malicious_hash", weight: "required",
      explain: "The archive's only entry is a JScript file whose hash was first submitted this morning, once. An unknown hash proves nothing either way; the sandbox is the proof: detonated, it fetches a DLL and starts a beacon. No customs release looks like this.",
      proof: "Attachment tool: inner SHA-256 2570e299... (first submitted 2026-12-08 07:55 UTC, one upload); sandbox: wscript.exe, GET http://203.0.113.86/gate/q8.dat, rundll32 on q8.dat, TLS to 203.0.113.87:2222 every 60 seconds.",
    },
    {
      spots: ["a1"], type: "risky_attachment", weight: "required",
      explain: "A script inside a ZIP runs with the user's rights through Windows Script Host. Marta sends PDFs (m1 and m2 carry a bill of lading and an arrival notice as PDF), never archives.",
      proof: "Attachment tool: Zip archive with one entry, Booking_48817_docs.pdf.js, Windows Script Host JScript.",
    },
    {
      spots: ["s2", "h3", "s10", "s6"], type: "unexpected_thread", weight: "required",
      explain: "A thread that went quiet on 16 October gets an answer seven weeks later, after the container was collected on 21 October, and the answer only pushes an archive. Reply-chain attacks pick old threads from a stolen mailbox because a reply in a known conversation is opened without a second thought.",
      proof: "Headers: In-Reply-To and References point to the October messages; Mail search: nothing between 16 October and 8 December in this thread.",
    },
    {
      spots: ["a1"], type: "double_extension", weight: "bonus",
      explain: "Booking_48817_docs.pdf.js is shown as 'Booking_48817_docs.pdf' by Explorer, which hides known extensions by default. Double-clicking it runs a script, not a PDF reader.",
      proof: "Attachment tool: the entry name Booking_48817_docs.pdf.js and its type, Windows Script Host JScript.",
    },
    {
      spots: ["s1"], type: "compromised_sender", accept: ["unexpected_thread"], weight: "bonus",
      explain: "The From address is Marta's real address, and that is the point of this attack: her mailbox itself was taken over. The address alone proves nothing either way; the ESMTPSA hop from 203.0.113.93 and the script fingerprints show that someone else is using it.",
    },
    {
      spots: ["e17", "e18", "e19", "e20", "e21", "e22", "e23", "e24"], type: "payload_ran", accept: ["malicious_hash"], weight: "required", followUp: true,
      explain: "Follow-up: a second recipient ran it. Jule Ostendorf was on Cc of the October thread, so the reply reached her too (delivered 09:26:07, the same Message-ID). At 09:33:52 Outlook saved the ZIP on EQ-NB-0377 with the attachment's hash; at 09:34:09 Explorer extracted Booking_48817_docs.pdf.js with the inner script's hash and started wscript.exe on it; wscript connected to 203.0.113.86, wrote q8.dat with the DLL hash from the sandbox run, and started rundll32 on q8.dat,DllRegisterServer, which connected to 203.0.113.87:2222 and again a minute later. The loader is running on her notebook; isolate EQ-NB-0377.",
      proof: "Endpoint: EQ-NB-0377, j.ostendorf, 09:33:52 FileCreated Booking_48817_docs.zip SHA-256 c88555ff..., 09:34:09 wscript.exe on Temp1_Booking_48817_docs.zip\\Booking_48817_docs.pdf.js SHA-256 2570e299..., 09:34:11 ConnectionSuccess 203.0.113.86:80, 09:34:12 q8.dat SHA-256 e8345de5..., 09:34:14 rundll32.exe q8.dat,DllRegisterServer, 09:34:16 and 09:35:17 ConnectionSuccess 203.0.113.87:2222; Mail search: delivered to j.ostendorf@elbquai-spedition.de at 09:26:07; Attachment tool: the same three hashes and addresses in the sandbox run.",
    },
    {
      spots: ["e26", "e27", "e28", "e29", "e31", "e32", "e33", "e25", "e30", "e34",             "e47"], type: "payload_ran", weight: "required", followUp: true,
      explain:
        "What the loader did next, and that it is still running. At 09:36 the rundll32 process started whoami /all, ipconfig /all, nltest /domain_trusts /all_trusts and net view /all: who am I, what network, which domains, which machines, the first questions an operator asks before moving on. " +
        "At 09:37:58 it wrote the same DLL (same SHA-256 as q8.dat) to her roaming profile as Nvqdxe.dll, and at 09:38:02 created a scheduled task Nvqdxe that starts it every 30 minutes, so a reboot would not remove it. " +
        "Connections to 203.0.113.87:2222 are still logged at 09:51:33, the end of the timeline. No row shows a block, a quarantine or an isolation. EQ-NB-0377 must be isolated, and the task and the DLL go when it is cleaned.",
      proof:
        "Endpoint: EQ-NB-0377, j.ostendorf, parent rundll32.exe: 09:36:41 whoami.exe /all, 09:36:43 ipconfig.exe /all, 09:36:46 nltest.exe /domain_trusts /all_trusts, 09:36:50 net.exe view /all; 09:37:58 FileCreated C:\\Users\\j.ostendorf\\AppData\\Roaming\\Nvqdxe\\Nvqdxe.dll SHA-256 e8345de5... (the q8.dat hash); " +
        "09:38:02 schtasks.exe /Create /F /TN \"Nvqdxe\" ... /SC MINUTE /MO 30 and FileCreated C:\\Windows\\System32\\Tasks\\Nvqdxe; ConnectionSuccess rundll32.exe 203.0.113.87:2222 at 09:36:18, 09:37:19, 09:38:20 and still at 09:51:33.",
    },
    {
      spots: ["e17"], type: "user_clicked", weight: "bonus",
      explain: "Outlook saved the ZIP from the message into her profile at 09:33:52: she opened the attachment. The script it held ran 17 seconds later.",
    },
  ],
  decoys: [
    { spot: "h2", explain: "198.51.100.222 is Nordhavn's own mail server, in its SPF record, the same hop as in every genuine message from Marta." },
    { spot: "h6", explain: "The DKIM signature is Nordhavn's own (nh2026._domainkey.nordhavn-shipping.dk) and verifies: the server signs every message a logged-in user sends, including one sent with a stolen password." },
    { spot: "h4", explain: "Return-Path is Marta's own address, aligned with From. Nothing was changed there." },
    { spot: "s4", explain: "The external banner is correct and appears on every genuine mail from Nordhavn as well." },
    { spot: "s8", explain: "Marta's signature, copied from her own sent mail. It matches the genuine one, which is why a careful read of the body finds nothing." },
    { spot: "s15", explain: "The quoted signature in the October message is genuine; it came with the stolen thread." },
  ],
  clears: [
    { spots: ["h11", "h6"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for nordhavn-shipping.dk: the message really left the mail system of nordhavn-shipping.dk, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
    {
      spots: ["e4", "e2"], reason: "known_thread", accept: ["real_infrastructure", "aligned_auth"],
      explain: "Marta's genuine messages of 16 October and 19 November: submitted from the office line, written by Outlook, signed by Nordhavn's server, passed by our stamp. They are the yardstick for the reply.",
    },
    {
      spots: ["e8", "e9", "e10", "e11", "e12"], reason: "usual_pattern",
      explain: "Torben's morning on EQ-NB-0418: Outlook, an earlier PDF opened from Outlook (FileCreated in Content.Outlook, then the viewer), Excel. No FileCreated for Booking_48817_docs.zip, no wscript.exe: his claim that he did not open it holds.",
    },
    {
      spots: ["e5", "e6", "e7", "e15", "e49", "e50"], reason: "usual_pattern",
      explain: "Torben's own sign-ins and Jule's: the office address, their own compliant notebooks, Outlook and Teams, the same pattern every day. Jule's two rows after the script ran (09:39 Teams, 09:48 Outlook) still come from EQ-NB-0377 at the office: so far nobody has used her account from anywhere else. That does not take her account out of scope (the loader ran as her while she was signed in); it tells you the reset is in time. Nothing says our side of the thread leaked; the thread was read in Marta's mailbox.",
    },
  ],
  auth: {
    sendingIp: "198.51.100.222",
    envelopeDomain: "nordhavn-shipping.dk",
    fromDomain: "nordhavn-shipping.dk",
    dkimDomain: "nordhavn-shipping.dk",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "quarantine",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mail.nordhavn-shipping.dk (198.51.100.222)' is the hop into Microsoft (CIP:198.51.100.222); [203.0.113.93] below it is the client that logged in to Nordhavn's server with Marta's password (ESMTPSA). " +
      "SPF: Return-Path m.lindholm@nordhavn-shipping.dk; TXT nordhavn-shipping.dk is 'v=spf1 mx ip4:198.51.100.222 -all': authorised, aligned with From. " +
      "DKIM: d=nordhavn-shipping.dk s=nh2026, key published, signature verifies, aligned. DMARC (RFC 9989): _dmarc.nordhavn-shipping.dk p=quarantine, both pass aligned: pass. " +
      "Authentication proves that Nordhavn's server accepted the message from a client that knew Marta's password. It cannot say who that client was; the Received chain and the mail structure can.",
  },
  actions: {
    required: [
      { action: "isolate_host", targets: ["EQ-NB-0377"], wrongTargets: ["EQ-NB-0418"] },
      "purge_mailboxes",
      "block_hash",
      { action: "block_url", targets: ["http://203.0.113.86/gate/q8.dat"] },
      { action: "block_ip", targets: ["203.0.113.87"] },
      "notify_partner",
      "check_clicks",
      { action: "block_sender", targets: ["m.lindholm@nordhavn-shipping.dk"], wrongTargets: ["nordhavn-shipping.dk"], optional: true },
      { action: "reset_credentials", targets: ["j.ostendorf@elbquai-spedition.de"], wrongTargets: ["t.ahlgrimm@elbquai-spedition.de"] },
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "genuine_go_ahead"],
  },
  scope: {
    recipients: ["t.ahlgrimm@elbquai-spedition.de", "j.ostendorf@elbquai-spedition.de"],
    accounts: ["j.ostendorf@elbquai-spedition.de"],
    hosts: ["EQ-NB-0377"],
  },
  keyTerms: ["Windows Script Host", "X-Mailer / User-Agent"],
  skills: ["Thread hijacking from a compromised partner mailbox", "Reading the Received chain against the sender's earlier mail", "Sending-software fingerprints (boundary, Message-ID, Thread-Index)", "Script files inside archives", "Checking the user's claim on the endpoint", "Finding the second recipient who ran the payload (joining mail search, EDR and sandbox hashes)", "Reading what a loader did after it started (discovery, a scheduled task, the beacon) and whether it is still running", "Scoping the account of a user whose host ran the loader"],
  reference:
    "Qakbot and Pikabot reply-chain (thread hijacking) campaigns that answer stolen threads from compromised mailboxes with archive and script loaders (Proofpoint TA577 reporting 2022 to 2024; Sophos Qakbot research; CISA and FBI on the Qakbot infrastructure takedown, August 2023); " +
    "post-infection discovery commands (whoami /all, ipconfig /all, nltest /domain_trusts /all_trusts, net view) and scheduled-task persistence as documented for Qakbot and Pikabot (The DFIR Report, Qakbot intrusions 2022 to 2023; Elastic Security Labs and Zscaler ThreatLabz on Pikabot, 2023 to 2024); MITRE ATT&CK T1053.005 and T1482.",
};
