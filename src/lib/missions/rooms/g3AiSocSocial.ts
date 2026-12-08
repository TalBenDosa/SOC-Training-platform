/**
 * ai-attacks-soc-social (room review wave 2), signature: was the CEO on that call?
 * The learner checks a suspected deepfake Teams call against the meeting participant audit
 * records, the CEO's own sign-ins and the request email, then writes the payment hold and the
 * SOC ticket note. Graded by fields and a slot-checked report (no AI, no reward for length).
 */
import type { MissionTask } from "../types";

const EMAIL = [
  "Received: from mail.meridianfin-group.example (203.0.113.205) by mx1.meridianfin.example; Tue, 17 Nov 2026 13:41:09 +0000",
  "Authentication-Results: mx1.meridianfin.example; spf=pass smtp.mailfrom=meridianfin-group.example; dkim=pass header.d=meridianfin-group.example; dmarc=pass header.from=meridianfin-group.example",
  "From: \"Henrik Vass\" <h.vass@meridianfin-group.example>",
  "To: \"Malin Ekdahl\" <m.ekdahl@meridianfin.example>",
  "Subject: Confidential: Vilnius acquisition deposit, join me on Teams at 14:00",
  "Date: Tue, 17 Nov 2026 13:40:58 +0000",
  "",
  "Malin, the seller's lawyers need the deposit today. I'll explain on the call. Please keep this between us until it is signed.",
].join("\n");

const UAL = [
  "Purview audit search: Operation = MeetingParticipantDetail, MeetingDetailId = 7d1c40b2-1b3e-4f39-9c58-2b0e66f1a913 (times UTC)",
  "",
  "{\"CreationTime\":\"2026-11-17T14:46:22\",\"Operation\":\"MeetingParticipantDetail\",\"RecordType\":25,\"Workload\":\"MicrosoftTeams\",",
  " \"UserId\":\"m.ekdahl@meridianfin.example\",\"OrganizationId\":\"4b0f6a21-93c8-4f0e-b2a5-5d1e8c7a0f33\",\"ClientIP\":\"198.51.100.14\",",
  " \"Attendees\":[{\"UserObjectId\":\"c2a1e7d4-5b80-4d6f-a3c9-81e4f0b26d57\",\"DisplayName\":\"Malin Ekdahl\",\"OrganizationId\":\"4b0f6a21-93c8-4f0e-b2a5-5d1e8c7a0f33\",\"RecipientType\":\"User\",\"Role\":\"Attendee\"}],",
  " \"JoinTime\":\"2026-11-17T14:00:41Z\",\"LeaveTime\":\"2026-11-17T14:19:03Z\",\"DeviceInformation\":\"Windows; Teams desktop\"}",
  "",
  "{\"CreationTime\":\"2026-11-17T14:46:22\",\"Operation\":\"MeetingParticipantDetail\",\"RecordType\":25,\"Workload\":\"MicrosoftTeams\",",
  " \"UserId\":\"m.ekdahl@meridianfin.example\",\"OrganizationId\":\"4b0f6a21-93c8-4f0e-b2a5-5d1e8c7a0f33\",\"ClientIP\":\"203.0.113.207\",",
  " \"Attendees\":[{\"UserObjectId\":\"0e9d3f52-7a14-4c88-b1d0-6f2a9e5c4b18\",\"DisplayName\":\"Henrik Vass\",\"OrganizationId\":\"e81c5d07-2f6b-4a93-8d4e-0b7c19a2f6d5\",\"RecipientType\":\"User\",\"Role\":\"Organizer\"}],",
  " \"JoinTime\":\"2026-11-17T13:59:02Z\",\"LeaveTime\":\"2026-11-17T14:19:10Z\",\"DeviceInformation\":\"Windows; Teams web\"}",
  "",
  "{\"CreationTime\":\"2026-11-17T14:46:22\",\"Operation\":\"MeetingParticipantDetail\",\"RecordType\":25,\"Workload\":\"MicrosoftTeams\",",
  " \"UserId\":\"m.ekdahl@meridianfin.example\",\"OrganizationId\":\"4b0f6a21-93c8-4f0e-b2a5-5d1e8c7a0f33\",\"ClientIP\":\"203.0.113.207\",",
  " \"Attendees\":[{\"UserObjectId\":\"5a7b2c19-e4d0-4f61-9b83-c2d6a0f15e94\",\"DisplayName\":\"Annika Roos (Legal)\",\"OrganizationId\":\"e81c5d07-2f6b-4a93-8d4e-0b7c19a2f6d5\",\"RecipientType\":\"User\",\"Role\":\"Attendee\"}],",
  " \"JoinTime\":\"2026-11-17T13:59:40Z\",\"LeaveTime\":\"2026-11-17T14:19:08Z\",\"DeviceInformation\":\"Windows; Teams web\"}",
].join("\n");

const SIGNIN = [
  "Microsoft Entra sign-in logs, user h.vass@meridianfin.example, 17 Nov 2026 13:00 to 15:00 UTC",
  "",
  "CreatedDateTime        AppDisplayName       IPAddress       Location            ResultType  ConditionalAccessStatus",
  "2026-11-17T13:12:08Z   Microsoft Outlook    198.51.100.88   Singapore, SG       0           success",
  "2026-11-17T13:55:31Z   Microsoft Outlook    198.51.100.88   Singapore, SG       0           success",
  "2026-11-17T14:31:47Z   Microsoft Teams      198.51.100.88   Singapore, SG       0           success",
  "",
  "Travel calendar: Henrik Vass, Singapore, 16 to 19 Nov (port authority meetings).",
].join("\n");

const DIRECTORY = [
  "Meridian Fintech: identity facts for the case",
  "Our tenant (OrganizationId): 4b0f6a21-93c8-4f0e-b2a5-5d1e8c7a0f33",
  "Our mail domain: meridianfin.example (no other domain is ours)",
  "Henrik Vass, CEO: h.vass@meridianfin.example; mobile in the HR directory +65 5550 0142 while travelling (ext. EA: Signe Lund)",
  "Finance rule FIN-07: payments above 50,000 EUR need two approvers and a callback to a number from the HR directory.",
].join("\n");

export const AISOC_MX2: MissionTask = {
  type: "mission",
  id: "aisoc-mx2",
  heading: "Was the CEO on That Call?",
  story: "17 November, 14:25 UTC. Malin Ekdahl, finance controller at Meridian Fintech, calls the SOC: the CEO just asked her on a Teams video call to send a 480,000 EUR deposit today and keep it quiet. He looked and sounded right, but the request skips the two-approver rule. The payment is drafted, not sent. You have the request email, the meeting's participant audit records, the CEO's sign-ins and the directory.",
  objective: "Prove from the records who was on the call, then write the payment hold and the ticket note.",
  artifacts: [
    { id: "email", title: "The request email (headers)", format: "mono", body: EMAIL },
    { id: "ual", title: "Teams meeting participant audit records", format: "mono", body: UAL },
    { id: "signin", title: "The CEO's sign-ins, 13:00 to 15:00 UTC", format: "mono", body: SIGNIN },
    { id: "dir", title: "Directory and finance rule", format: "mono", body: DIRECTORY },
  ],
  steps: [
    {
      kind: "fields",
      id: "verify",
      prompt: [
        "1. In each participant record, read the attendee's DisplayName, OrganizationId and Role. Compare the OrganizationId with Meridian's tenant in the directory.",
        "2. Check whether h.vass@meridianfin.example signed in to Teams before or during the call, and from where.",
        "3. Compare the email's From domain with Meridian's mail domain.",
        "4. Type what you found.",
      ].join("\n"),
      artifactIds: ["ual", "signin", "email", "dir"],
      fields: [
        { id: "tenant", label: "OrganizationId of the \"Henrik Vass\" who organized the call", format: "text", accept: ["e81c5d07-2f6b-4a93-8d4e-0b7c19a2f6d5"],
          coach: "Each attendee carries the OrganizationId of the tenant that account belongs to. Find the row where DisplayName is Henrik Vass.",
          traps: [{ value: "4b0f6a21-93c8-4f0e-b2a5-5d1e8c7a0f33", say: "That is Meridian's own tenant: it is on Malin's row and on the record's top-level OrganizationId (the tenant the record was written in). Read the OrganizationId inside the Henrik Vass attendee entry." }] },
        { id: "joined", label: "Did the CEO's real account join the meeting?", format: "choice", options: ["Yes", "No"], accept: ["No"],
          coach: "The real account has an object in Meridian's tenant. Is there an attendee entry from that tenant named Henrik Vass, and when did his account first open Teams?" },
        { id: "ceoip", label: "Address the real CEO was signed in from", format: "ip", accept: ["198.51.100.88"],
          coach: "Read the CEO's own sign-in rows, not the meeting records.",
          traps: [{ value: "203.0.113.207", say: "203.0.113.207 is the ClientIP on the external attendees' records. The real CEO's sign-ins all come from 198.51.100.88 in Singapore." }] },
        { id: "domain", label: "The lookalike sender domain", format: "domain", accept: ["meridianfin-group.example"],
          coach: "SPF, DKIM and DMARC pass for the domain in From. Is that Meridian's domain?" },
      ],
      xp: 30,
      hint: "A face and a voice can be generated. A tenant id, a sign-in and a sender domain cannot be made to match by talking.",
      where: "The OrganizationId inside each Attendees entry; the CEO's sign-in times; the From header.",
      worked: "The \"Henrik Vass\" organizer and \"Annika Roos (Legal)\" are accounts in tenant e81c5d07-2f6b-4a93-8d4e-0b7c19a2f6d5, not Meridian's 4b0f6a21-... tenant, joining from 203.0.113.207. The real CEO's account did not join: it used only Outlook until 14:31, from 198.51.100.88 in Singapore, after the call ended. The email came from meridianfin-group.example, a lookalike that passes SPF, DKIM and DMARC for itself.",
      debrief: "Authentication passing means the lookalike domain is set up properly, not that it is yours. The meeting audit records name the tenant behind each participant, which is the hard evidence a convincing face cannot change. Cross-tenant participant records can take hours to appear, so the callback rule still comes first.",
    },
    {
      kind: "report",
      id: "hold",
      prompt: "Write two short notes. The checklist reads for facts, not length.",
      slots: [
        {
          id: "finance", label: "Hold note to Malin and the head of finance", maxWords: 70, placeholder: "What to do with the payment now, and how the request is to be verified.",
          checks: [
            { label: "the payment is held, not sent", anyOf: ["hold", "held", "do not send", "don't send", "do not pay", "stop", "pause", "not be sent", "cancel"] },
            { label: "verification by calling back on a number from the HR directory (not one from the call or the email)", anyOf: ["callback", "call back", "call him back", "directory", "known number", "independent"] },
          ],
          forbidden: [
            { pattern: "re:\\b(voice|face|video) (confirms|confirmed|proves|proved)\\b(?! nothing)", say: "How the caller looked or sounded proves nothing: that is exactly what a deepfake copies." },
          ],
        },
        {
          id: "ticket", label: "SOC ticket note: what was checked and what it showed", maxWords: 90, placeholder: "Tenant of the organizer, the CEO's own sign-ins, the sender domain, the verdict.",
          checks: [
            { label: "the organizer belonged to an external tenant (name the id or say external tenant)", anyOf: ["e81c5d07", "external tenant", "another tenant", "different tenant", "outside tenant", "not our tenant"] },
            { label: "the real CEO's account did not join (Singapore or his sign-ins show only Outlook during the call)", anyOf: ["did not join", "didn't join", "not join", "never joined", "singapore", "198.51.100.88", "only outlook"] },
            { label: "the lookalike sender domain", anyOf: ["meridianfin-group.example", "meridianfin-group"] },
            { label: "the verdict: an impersonation or deepfake fraud attempt", anyOf: ["impersonat", "deepfake", "fraud", "bec", "business email compromise"] },
          ],
        },
      ],
      hint: "First stop the money, then say how it will be verified; the ticket lists the three records and what each showed.",
      where: "Finance rule FIN-07 in the directory artifact; your answers to the step before.",
      worked: "- **Finance:** Do not send the 480,000 EUR deposit; keep it on hold. Henrik was not on the call. If the deal is real, verify it by calling Henrik back on +65 5550 0142 from the HR directory, never a number or link from the call or email, and follow FIN-07's two approvers.\n- **Ticket:** The meeting organizer \"Henrik Vass\" and \"Annika Roos (Legal)\" were accounts in external tenant e81c5d07-2f6b-4a93-8d4e-0b7c19a2f6d5, joining from 203.0.113.207. The real CEO's account did not join: Outlook only from 198.51.100.88, Singapore, until 14:31. The request came from lookalike domain meridianfin-group.example. Verdict: deepfake impersonation in a business email compromise attempt; block the domain and the tenant, warn finance.",
      debrief: "The hold note acts first and names the out-of-band channel; the ticket lists the records, so anyone can repeat the check. Neither relies on how the caller looked or sounded.",
      solution: { slots: {
        finance: "Hold the payment, do not send it. Verify by a callback to Henrik's number from the HR directory, never a number from the call.",
        ticket: "The organizer was an account in external tenant e81c5d07-2f6b-4a93-8d4e-0b7c19a2f6d5. The CEO's account did not join; he was in Singapore using Outlook. Sender domain meridianfin-group.example is a lookalike. Verdict: deepfake impersonation fraud attempt.",
      } },
      xp: 30,
    },
  ],
};
