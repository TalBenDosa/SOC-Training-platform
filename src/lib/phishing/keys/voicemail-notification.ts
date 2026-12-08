import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "voicemail-notification",
  verdict: "malicious",
  summary:
    "Malware delivery dressed as a voicemail notice. The mail looks like our own telephony, but it was sent from the hijacked webmail account of a small Swiss real-estate firm, " +
    "which is why SPF, DKIM and DMARC all pass: they pass for alpenrand-immobilien.ch, not for QuantumBank. The .html attachment carries a base64 ISO that JavaScript rebuilds " +
    "inside the browser and saves to Downloads (HTML smuggling), so the proxy never sees a download. The ISO holds an LNK that runs rundll32 on a hidden DLL, which then beacons " +
    "to a domain registered nine days ago. The reporter double-clicked the downloaded file, and WKS-QB-033 has been beaconing since 08:24: this is an endpoint incident, not just a mail.",
  indicators: [
    {
      spots: ["a1"], type: "risky_attachment", weight: "required",
      explain: "A voicemail does not arrive as an .html file. An HTML attachment can run script in the browser and build any file locally.",
      proof: "Attachment tool: 1.4 MB script with a base64 blob decoded to VM_0812.iso and saved through a scripted <a download> click.",
    },
    {
      spots: ["a1"], type: "malicious_hash", weight: "required",
      explain: "The HTML is already known as a smuggler and the ISO, LNK and DLL it drops are the hashes to block on every endpoint.",
      proof: "Attachment tool: hash lookup Arclight malicious, Kestrel suspicious; sandbox shows the LNK running rundll32 on vm.dll and C2 traffic.",
    },
    {
      spots: ["s1", "h1"], type: "display_name_spoof", weight: "required",
      explain: "The display name says QuantumBank Voice, the address is info@ a real-estate firm. Mail clients show the name first; the address is what was really used.",
      proof: "Authentication-Results: header.from=alpenrand-immobilien.ch; Roundcube webmail login from 203.0.113.104, not a phone system.",
    },
    {
      spots: ["s4", "h2"], type: "external_origin", weight: "required",
      explain: "Our voicemail is delivered inside the tenant by Teams Phone. This message came from the internet through a Swiss hosting relay.",
      proof: "Headers: X-MS-Exchange-Organization-AuthAs Anonymous, CrossTenant-FromEntityHeader Internet, first hop mx-out02.helvetiamail.ch.",
    },
    {
      spots: ["s12"], type: "call_to_action", weight: "bonus",
      explain: "Everything in the mail leads to one action: open the attachment.",
    },
    {
      spots: ["s12"], type: "unusual_request", weight: "bonus",
      explain: "Real voicemail notifications let you play the message in Teams or by phone. 'Play it in your browser from an attachment' is not how our system works.",
    },
    {
      spots: ["h5"], type: "brand_inconsistency", weight: "bonus",
      explain: "A bank telephony system does not send through a hosting provider's Roundcube webmail.",
      proof: "User-Agent: Roundcube Webmail/1.6.9; first Received hop is an HTTP POST from 203.0.113.104.",
    },
  ],
  decoys: [
    { spot: "h3", explain: "SPF pass is genuine: the Swiss relay is allowed to send for alpenrand-immobilien.ch. It says nothing about whether the account was hijacked." },
    { spot: "s8", explain: "A normal Zurich number. Caller numbers in a notification prove nothing either way." },
    { spot: "s6", explain: "Copying our name and colours is free. The logo is neither proof of trust nor a tell on its own." },
  ],
  actions: {
    required: ["isolate_host", "block_hash", "purge_mailboxes", "block_url", "check_clicks"],
    wrong: ["release_message", "mark_spam"],
  },
  reference:
    "HTML smuggling delivering ISO and LNK loaders: Microsoft Threat Intelligence 'HTML smuggling surges' (Nov 2021); Qakbot and IcedID voicemail and ISO/LNK campaigns (Proofpoint, 2022).",
};
