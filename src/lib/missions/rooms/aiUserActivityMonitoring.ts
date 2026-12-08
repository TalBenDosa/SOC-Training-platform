/**
 * ai-user-activity-monitoring, wave 2 signature: answer the claims director from the audit search.
 * The learner pivots user, then conversation (ThreadId), then resource (AccessedResources), produces
 * the file list and the conversation count, and writes the two-part note: what the audit shows and
 * what it cannot show. Applies aiua-r3 (Pivoting from User to Session to Resource, and the Limits).
 */
import type { MissionTask } from "../types";

const EXPORT = [
  "# Microsoft Purview audit search export · Operation CopilotInteraction · UserIds r.osei, t.brandt · 2026-11-12 00:00 to 2026-11-13 23:59 UTC",
  "# One JSON object per line, fields trimmed to the ones the search was saved with.",
  '{"CreationTime":"2026-11-12T08:52:44","UserId":"r.osei@harbourline.example","ClientIP":"203.0.113.24","AppHost":"BizChat","ThreadId":"19:Qa4mT8vLx2Nc7RsWp1KdZy5HbG3jEf9U@thread.v2","AccessedResources":[{"Name":"Claim-HL-48213-notes.docx","Action":"Read","Status":"success"}]}',
  '{"CreationTime":"2026-11-12T10:26:19","UserId":"r.osei@harbourline.example","ClientIP":"203.0.113.24","AppHost":"BizChat","ThreadId":"19:Hb7kPq2WxLm9RtZc4NvYd6JsEa1uGf0T@thread.v2","AccessedResources":[{"Name":"Claim-HL-48213-medical.pdf","Action":"Read","Status":"success","SensitivityLabelId":"9d2c6f40-3a17-4b8e-a5c2-71e0b4d83f69"},{"Name":"Claim-HL-48213-notes.docx","Action":"Read","Status":"success"}]}',
  '{"CreationTime":"2026-11-12T10:31:02","UserId":"r.osei@harbourline.example","ClientIP":"203.0.113.24","AppHost":"BizChat","ThreadId":"19:Hb7kPq2WxLm9RtZc4NvYd6JsEa1uGf0T@thread.v2","AccessedResources":[{"Name":"Claim-HL-51007-liability.docx","Action":"Read","Status":"failure"}]}',
  '{"CreationTime":"2026-11-12T11:15:37","UserId":"t.brandt@harbourline.example","ClientIP":"203.0.113.24","AppHost":"BizChat","ThreadId":"19:Vx8dR2nKw5Tq1LmZc7PyHs4CjGb9Ea0F@thread.v2","AccessedResources":[{"Name":"Reserve-Model-Q4.xlsx","Action":"Read","Status":"success"}]}',
  '{"CreationTime":"2026-11-12T14:03:55","UserId":"r.osei@harbourline.example","ClientIP":"203.0.113.24","AppHost":"Word","ThreadId":"19:Lm3cT7vQp8Wn2RxKd5YsZa1HbJe6Gf9A@thread.v2","AccessedResources":[{"Name":"Template-Settlement-Letter.docx","Action":"Read","Status":"success"}]}',
  '{"CreationTime":"2026-11-12T15:40:11","UserId":"r.osei@harbourline.example","ClientIP":"198.51.100.73","AppHost":"Teams","ThreadId":"19:Pz6wN1cRt4Ym8LqXv2KdHs7BjFa3Ge5T@thread.v2","AccessedResources":[]}',
  '{"CreationTime":"2026-11-13T09:10:26","UserId":"r.osei@harbourline.example","ClientIP":"203.0.113.24","AppHost":"BizChat","ThreadId":"19:Wr2kJ9sMx6Tn3PqLc8VdYb1HzGa7Ef4N@thread.v2","AccessedResources":[{"Name":"Claim-HL-49920-repair-estimate.pdf","Action":"Read","Status":"success"}]}',
].join("\n");

const REQUEST = [
  "From: Morven Achterberg, Claims Director",
  "To: SOC",
  "Subject: Rhea Osei, Copilot, 12 November",
  "",
  "A claimant's solicitor says our handler used an AI tool on his client's file. Before I reply I need two things in writing, today:",
  "1. Which files Copilot read for Rhea Osei on 12 November, and in how many separate conversations.",
  "2. What exactly she asked it. If you cannot tell me that, tell me who can.",
].join("\n");

export const AIUA_DIRECTOR: MissionTask = {
  type: "mission",
  id: "aiua-mx1",
  heading: "Answer the Claims Director",
  mentor: "Dana Whitlock, SOC Lead, Harbourline Insurance",
  story: "The claims director's request has arrived (below), and Dana has already run the audit search for the two days around it. \"Same chain as the reading,\" she says. \"User, then conversation, then resource. Answer only what the records prove, and say plainly what they cannot.\"",
  objective: "Produce the file list and conversation count for Rhea Osei on 12 November, then write the note to the director.",
  artifacts: [
    { id: "request", title: "The director's request", format: "text", body: REQUEST },
    { id: "export", title: "Audit search export (CopilotInteraction)", format: "mono", body: EXPORT },
  ],
  steps: [
    {
      kind: "fields",
      id: "chain",
      xp: 30,
      prompt: "1. Keep only Rhea Osei's records, and only those with a CreationTime on 12 November (UTC).\n2. Group them by ThreadId: each group is one conversation.\n3. List every file Copilot read with Status success, and note the one read that failed.",
      artifactIds: ["request", "export"],
      fields: [
        {
          id: "files", label: "Every file Copilot read for her on 12 November", format: "set", item: "text",
          placeholder: "File names, separated by commas",
          accept: ["Claim-HL-48213-notes.docx", "Claim-HL-48213-medical.pdf", "Template-Settlement-Letter.docx"],
          coach: "Filter on UserId and on the date first, then read every AccessedResources entry whose Status is success. A file read in two conversations counts once.",
          traps: [
            { value: "Claim-HL-51007-liability.docx", item: true, say: "Read its Status: Copilot tried to reach that file and failed. A failed read is not a read." },
            { value: "Claim-HL-49920-repair-estimate.pdf", item: true, say: "Check the CreationTime of that record: it is the next day." },
            { value: "Reserve-Model-Q4.xlsx", item: true, say: "Check the UserId of that record: it belongs to another handler." },
          ],
        },
        {
          id: "threads", label: "How many separate conversations she had with Copilot that day", format: "int",
          accept: ["4"],
          coach: "A conversation is a ThreadId, not a record. Count the distinct ThreadId values among her 12 November records, including a conversation in which Copilot read nothing.",
          traps: [
            { value: "5", say: "That is the number of records. Two of them share one ThreadId: they are two turns of the same conversation." },
            { value: "3", say: "An empty AccessedResources list is still a conversation: Copilot answered without reading a file." },
          ],
        },
        {
          id: "failed", label: "The file Copilot tried to read that day and could not", format: "text",
          accept: ["Claim-HL-51007-liability.docx"],
          coach: "Look for an AccessedResources entry whose Status is not success.",
        },
      ],
      hint: "Filter first (UserId, then the date), then group by ThreadId, then read AccessedResources.",
      where: "UserId and CreationTime on each line, then ThreadId, then the Name and Status of each AccessedResources entry.",
      worked: "Rhea's 12 November records sit in four ThreadIds (Qa4m..., Hb7k... with two records, Lm3c..., Pz6w... with no files). Files read with success: **Claim-HL-48213-notes.docx** (in two conversations), **Claim-HL-48213-medical.pdf**, **Template-Settlement-Letter.docx**. **Claim-HL-51007-liability.docx** failed. The 13 November repair estimate and t.brandt's reserve model are out of scope.",
      debrief: "The pivot is user, then window, then ThreadId, then resource, and each step drops records: another user, another day, a failed read. Counting conversations by ThreadId rather than records matters when a director asks \"how many times\": two turns in one thread are one conversation.",
    },
    {
      kind: "report",
      id: "note",
      xp: 30,
      prompt: "Write the note to the director in two parts. Plain sentences; every claim from the records.",
      slots: [
        {
          id: "shows", label: "What the audit shows", maxWords: 70,
          placeholder: "Files read, conversations, the failed read",
          checks: [
            { label: "Names the medical file", anyOf: ["medical"] },
            { label: "Says Copilot read or accessed the files", anyOf: ["read", "accessed", "referenced", "opened"] },
            { label: "Gives the number of conversations", anyOf: ["re:\\b(4|four)\\b"] },
          ],
          forbidden: [
            { pattern: "re:\\b(she|rhea|osei|handler)\\s+(asked|typed|requested|searched)", say: "The audit record holds no prompt text. It shows what Copilot read, not what she asked." },
            { pattern: "re:\\bdownload", say: "Action Read is Copilot reading the file to answer, not a download to her device." },
          ],
        },
        {
          id: "limits", label: "What it cannot show, and who can get it", maxWords: 60,
          placeholder: "Her wording, and the route to it",
          checks: [
            { label: "Says the audit does not hold what she typed", anyOf: ["prompt", "wording", "what she typed", "what she asked", "text of"] },
            { label: "Names eDiscovery or the compliance team", anyOf: ["ediscovery", "e-discovery", "compliance"] },
            { label: "Says the text sits in her mailbox", anyOf: ["mailbox"] },
          ],
          forbidden: [
            { pattern: "re:\\bdecod", say: "Message Ids are identifiers. They do not decode into the words of the prompt." },
          ],
        },
      ],
      solution: {
        slots: {
          shows: "On 12 November Copilot read three files for Rhea Osei in four conversations: Claim-HL-48213-medical.pdf, Claim-HL-48213-notes.docx and Template-Settlement-Letter.docx. One attempt to read Claim-HL-51007-liability.docx failed.",
          limits: "The audit record does not hold her prompt, so it cannot show what she typed. The compliance team can search her mailbox with eDiscovery for the Copilot interactions and export the text.",
        },
      },
      hint: "Two parts: the facts the records prove, then the limit and the route around it.",
      where: "Your answers in step 1, and the reading's section on where the conversation text lives.",
      worked: "What the audit shows: on 12 November Copilot read Claim-HL-48213-medical.pdf, Claim-HL-48213-notes.docx and Template-Settlement-Letter.docx for Rhea Osei, in four conversations; one read of Claim-HL-51007-liability.docx failed.\nWhat it cannot show: the record holds no prompt text. The compliance team can run an eDiscovery search of her mailbox for the Copilot interactions and export what she typed.",
      debrief: "A requester outside security hears \"read\" as \"she looked at it\" and \"asked\" as a fact. Keeping the two parts apart (what the records prove, what they cannot) stops the note from turning a resource list into an accusation, and the second part gives the director the route to the wording instead of a guess.",
    },
  ],
};
