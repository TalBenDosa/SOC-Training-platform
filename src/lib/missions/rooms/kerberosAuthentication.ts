/**
 * kerberos-authentication: the room's practical missions.
 *
 *  - krb-mx1 (SIGNATURE) "Read the Night's Tickets": a SecurityEvent export of 4768 and 4769 from
 *    two DCs; the learner decides, per account, which ticket signal it shows from its fields,
 *    finds the shared source and writes the hunt finding with the next action per account.
 *  - krb-mx2 "Which Exception Covers It?": before the RC4 verdict the learner matches the ticket
 *    to the RC4 exception register (near misses).
 */
import type { MissionTask } from "../types";

const MENTOR = "Astrid Okonjo";
const SIGNALS = ["Normal AES ticket", "Kerberoasting", "AS-REP roasting", "Overpass-the-hash", "Known RC4 exception"];

export const KRB_MX1: MissionTask = {
  type: "mission",
  id: "krb-mx1",
  heading: "Read the Night's Tickets",
  mentor: MENTOR,
  story: "6 April, 07:30 UTC. Astrid is following up the svc_reports finding with a hunt over the night's Kerberos events on both domain controllers. Meridian enforces AES for every standard account. Astrid exports the 4768 and 4769 rows that carry RC4, no pre-authentication, or an address outside the account's usual one, and asks you to read them account by account.",
  objective: "Name the ticket signal each account shows, find the shared source address and write the hunt finding.",
  artifacts: [
    {
      id: "export",
      title: "SecurityEvent export, 5 to 6 April (DC01, DC02; filtered rows; TimeGenerated UTC)",
      format: "mono",
      body: [
        "TimeGenerated        Computer             EventID TargetUserName      ServiceName  TicketEncryptionType PreAuthType IpAddress            Status",
        "2026-04-05 23:58:40  DC02.meridian.local  4768    h.lindqvist         krbtgt       0x12                 2           ::ffff:10.55.3.27    0x0",
        "2026-04-06 01:12:07  DC01.meridian.local  4768    d.ferreira          krbtgt       0x17                 2           ::ffff:10.55.8.31    0x0",
        "2026-04-06 01:12:09  DC01.meridian.local  4769    d.ferreira          FS-FIN01$    0x12                              ::ffff:10.55.8.31    0x0",
        "2026-04-06 01:40:33  DC02.meridian.local  4768    m.osei              krbtgt       0x17                 0           ::ffff:10.55.8.31    0x0",
        "2026-04-06 03:00:12  DC01.meridian.local  4769    svc_nasbackup       NAS02$       0x17                              ::ffff:10.55.2.44    0x0",
        "",
        "Usual sources (from 30 days of 4624): h.lindqvist 10.55.3.27 (laptop, VPN pool), d.ferreira 10.55.3.102, m.osei 10.55.3.88, svc_nasbackup 10.55.2.44.",
        "Account flags: m.osei has \"Do not require Kerberos preauthentication\" set since 2026-04-05 22:31 (changed by d.ferreira).",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "signals", xp: 30,
      prompt: "1. For each account, read the event ID, the cipher, PreAuthType and the address against its usual source.\n2. Pick the signal each account shows.\n3. Enter the address the suspicious rows share.",
      artifactIds: ["export"],
      fields: [
        {
          id: "ferreira", label: "d.ferreira", format: "choice", options: SIGNALS, accept: ["Overpass-the-hash"],
          coach: "A TGT (4768), not a service ticket, issued with RC4 to an AES account, with normal pre-authentication, from someone else's address.",
          traps: [{ value: "Kerberoasting", say: "Kerberoasting is many 4769 service tickets for different SPNs. This account asked for a TGT with RC4 and then one ordinary AES service ticket." }],
        },
        {
          id: "osei", label: "m.osei", format: "choice", options: SIGNALS, accept: ["AS-REP roasting"],
          coach: "PreAuthType 0 on a 4768, and look at who removed the requirement and when.",
          traps: [{ value: "Overpass-the-hash", say: "Overpass-the-hash still pre-authenticates, with the hash. PreAuthType 0 means no proof was asked for at all." }],
        },
        {
          id: "nas", label: "svc_nasbackup", format: "choice", options: SIGNALS, accept: ["Known RC4 exception"],
          coach: "One service ticket, its usual SPN, its usual address and hour.",
          traps: [{ value: "Kerberoasting", say: "One ticket for one SPN from its own address at its usual 03:00 is not a sweep." }],
        },
        {
          id: "src", label: "Address the suspicious rows share", format: "ip", accept: ["10.55.8.31"],
          coach: "Compare each address with the usual sources line.",
        },
      ],
      hint: "Event ID first: a TGT request and a service ticket request are different events. Then cipher, then PreAuthType, then whether the address is the account's own.",
      where: "EventID, TicketEncryptionType, PreAuthType and IpAddress, read against the usual sources and account flags lines.",
      worked: "h.lindqvist: AES TGT from his own laptop, normal. d.ferreira: RC4 TGT with PreAuthType 2 from 10.55.8.31, not his 10.55.3.102: an NTLM hash used to get a ticket, overpass-the-hash. m.osei: PreAuthType 0, a flag d.ferreira's account set at 22:31, request from the same 10.55.8.31: AS-REP roasting. svc_nasbackup: its daily RC4 ticket for NAS02, its own address.",
      debrief: "RC4 appears in three rows and means three different things. The fields that separate them are the event ID, PreAuthType and the source, and the shared address ties two accounts to one machine an attacker is working from.",
    },
    {
      kind: "report", id: "finding", xp: 35,
      prompt: "Write the hunt finding for the incident lead: what each suspicious account shows, the source to scope, and the next action per account.",
      slots: [
        {
          id: "what", label: "Finding", maxWords: 70, placeholder: "From 10.55.8.31: d.ferreira ... m.osei ...",
          checks: [
            { label: "The shared source", anyOf: ["10.55.8.31"] },
            { label: "d.ferreira and its signal", anyOf: ["overpass", "pass-the-hash", "pass the hash"] },
            { label: "m.osei and its signal", anyOf: ["AS-REP"] },
            { label: "Ties the preauth change to d.ferreira", anyOf: ["preauth", "pre-auth", "22:31"] },
          ],
        },
        {
          id: "next", label: "Next actions", maxWords: 70, placeholder: "Isolate ..., reset ..., restore preauth ...",
          checks: [
            { label: "Identifies and isolates the host behind the address", anyOf: ["isolat", "contain"] },
            { label: "Restores pre-authentication on m.osei", anyOf: ["preauth", "pre-auth", "Do not require"] },
            { label: "Resets d.ferreira's credentials", anyOf: ["reset", "rotate"] },
          ],
          forbidden: [{ pattern: "re:svc_nasbackup[^.]*(reset|disable|isolat)", say: "svc_nasbackup is its known exception, not part of this finding." }],
        },
      ],
      solution: {
        slots: {
          what: "Both suspicious rows come from 10.55.8.31. d.ferreira got an RC4 TGT with normal preauth from that address, consistent with overpass-the-hash, and his account turned off preauth on m.osei at 22:31, which was then AS-REP roasted from the same address.",
          next: "Find and isolate the host at 10.55.8.31, reset d.ferreira's password and revoke his sessions, restore preauth on m.osei and reset its password, and pull 4624 logons from that address.",
        },
      },
      hint: "Lead with the address that links the accounts. One action per account, and one for the machine.",
      where: "Your field answers and the export's flags line.",
      worked: "Finding: both from 10.55.8.31; d.ferreira's RC4 TGT with preauth is overpass-the-hash; m.osei had preauth removed by d.ferreira at 22:31 and was AS-REP roasted.\nNext: isolate the host at 10.55.8.31, reset d.ferreira and revoke sessions, restore preauth on m.osei and reset it.",
      debrief: "The finding reads as one story: a stolen hash became a ticket, that ticket's account weakened another account, and both came from one machine. That machine is now the scope, not just two accounts.",
    },
  ],
};

export const KRB_MX2: MissionTask = {
  type: "mission",
  id: "krb-mx2",
  heading: "Which Exception Covers It?",
  mentor: MENTOR,
  story: "3 April, 03:05 UTC. The rule for any RC4 ticket fires on a 4769 from DC01: svc_nasbackup, service NAS02$, TicketEncryptionType 0x17, from 10.55.2.44 at 03:00:12. Thirty days of history show one such ticket a day at that hour. Astrid: \"A pattern is not an approval. Which entry in the RC4 exception register covers this account and this service, if any?\"",
  objective: "Name the exception entry that covers this RC4 ticket, or none.",
  artifacts: [
    {
      id: "reg",
      title: "RC4 exception register, Identity team (extract)",
      format: "mono",
      body: [
        "Change     | Account         | Service (SPN)                 | Reason                                       | Expires     | State",
        "CHG-88147  | svc_nasbackup   | cifs/nas01.meridian.local     | NAS01 firmware supports RC4-HMAC only        | 2026-02-28  | Expired",
        "CHG-88213  | svc_nasbackup   | cifs/nas02.meridian.local     | NAS02 appliance firmware RC4-HMAC only       | 2026-09-30  | Approved",
        "CHG-88240  | svc_scanfeed    | HTTP/scan01.meridian.local    | Legacy scanner, RC4 until replacement        | 2026-06-30  | Approved",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Find the entries for the account in the ticket.\n2. Keep the one whose service, expiry and state cover a ticket on 3 April for NAS02.\n3. Enter its change number.",
      artifactIds: ["reg"],
      fields: [
        {
          id: "chg", label: "Exception that covers the ticket (change number, or none)", format: "text",
          accept: ["CHG-88213"],
          coach: "Account, service, expiry and state must all fit.",
          traps: [
            { value: "CHG-88147", say: "Right account, but that exception was for NAS01 and expired on 28 February." },
            { value: "CHG-88240", say: "That exception is for a different account and service." },
            { value: "none", say: "One entry covers this account, this service and this date." },
          ],
        },
      ],
      hint: "Two entries share the account. The service and the dates decide.",
      where: "Account, Service (SPN), Expires and State.",
      worked: "CHG-88213 covers svc_nasbackup for cifs/nas02 until 30 September and is approved. CHG-88147 was for NAS01 and has expired; CHG-88240 is a different account.",
      debrief: "An exception covers one account for one service until a date. Closing on the expired NAS01 entry would have cited a record that no longer approves anything.",
    },
  ],
};
