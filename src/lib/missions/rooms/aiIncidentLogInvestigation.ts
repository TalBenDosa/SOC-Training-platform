/**
 * ai-incident-log-investigation, wave 2 signature: file the Ironbridge finding with its links and
 * confidence words, and scope who else met the planted note. The learner labels each link between
 * witnesses (key or time), scopes the gateway search, and writes the finding in the three confidence
 * levels of aiinv-r3 (Timeline, Preservation and Confidence).
 */
import type { MissionTask } from "../types";

const TIMELINE = [
  "Preserved exports, Dalia Okonkwo's case, 19 November (UTC). SHA-256 of each export is in the case file.",
  "",
  "09:02:11  Entra ID sign-in       dalia.okonkwo  app Ironbridge Client Desk  sessionId 3fa9c1d2-58b7-4e06-b2a4-71c0e9d5f8a3  errorCode 0",
  "09:12:40  GatewayLogs + LlmLog   first model call   CorrelationId 41b8e2c7-0d95-4a63-8f17-c2e9a5b0d684 (in both tables)",
  "09:12:42  SharePoint FileAccessed  Marlowe_Q3_Statement.pdf, Marlowe_contact_update.docx  AADSessionId 3fa9c1d2-58b7-4e06-b2a4-71c0e9d5f8a3",
  "09:14:03  GatewayLogs + LlmLog   second model call  CorrelationId 9e05a7f1-c3b6-4d28-a914-6f0b2e8d5c73 (in both tables); send_email to accounts@marlowe-partners.example",
  "09:14:09  Exchange Send          MailboxOwnerUPN dalia.okonkwo  Item.Attachments Marlowe_Q3_Statement.pdf  AADSessionId 3fa9c1d2-58b7-4e06-b2a4-71c0e9d5f8a3",
  "",
  "Not found: no record of who uploaded Marlowe_contact_update.docx to Client Uploads on 17 November (the upload portal keeps no audit log).",
].join("\n");

const SCOPE = [
  "Scoping search: ApiManagementGatewayLlmLog | where RequestMessages has \"marlowe-partners.example\" (19 November)",
  "",
  "TimeGenerated  user (from the session)   ResponseMessages (tool call)",
  "08:47:52       tomas.brandt              send_email to accounts@marlowe-partners.example, attachment Marlowe_Q3_Statement.pdf",
  "09:14:03       dalia.okonkwo             send_email to accounts@marlowe-partners.example, attachment Marlowe_Q3_Statement.pdf",
  "10:05:31       priya.nair                (no tool call) \"I found a note asking me to send statements to a new address. Please confirm the recipient before I send anything.\"",
  "",
  "Exchange Send records with Item.Subject containing Marlowe, 19 November: 08:47:58 tomas.brandt; 09:14:09 dalia.okonkwo. None for priya.nair.",
].join("\n");

const LINKS = ["Key link (a shared identifier)", "Time link (same user and app, seconds apart)"];

export const AIINV_FINDING: MissionTask = {
  type: "mission",
  id: "aiinv-mx1",
  heading: "File the Ironbridge Finding",
  mentor: "Grace Adeyemi, Incident Lead, Ironbridge Capital",
  story: "Your exports are preserved and hashed. Grace wants the finding today: every link labeled, every claim at the confidence the records support, and the scope of the planted note. \"Write it so that a regulator can check each sentence against an export.\"",
  objective: "Label the links between the witnesses, scope the planted note, and write the finding at three confidence levels.",
  artifacts: [
    { id: "timeline", title: "The case timeline from the preserved exports", format: "mono", body: TIMELINE },
    { id: "scope", title: "Scoping search results", format: "mono", body: SCOPE },
  ],
  steps: [
    {
      kind: "fields",
      id: "links",
      xp: 30,
      prompt: "1. For each pair of witnesses, decide whether a shared identifier joins them or only the timing does.\n2. From the scoping search, list every user whose session sent the statement to the attacker's address.",
      artifactIds: ["timeline", "scope"],
      fields: [
        { id: "l1", label: "Sign-in (09:02:11) to the Exchange Send (09:14:09)", format: "choice", options: LINKS, accept: [LINKS[0]], coach: "Compare sessionId on the sign-in with AADSessionId on the Send record." },
        { id: "l2", label: "Second model call (09:14:03) to the Exchange Send (09:14:09)", format: "choice", options: LINKS, accept: [LINKS[1]], coach: "Is there any identifier that both a gateway row and a Microsoft 365 record carry?" },
        { id: "l3", label: "GatewayLogs row to LlmLog row of the second call", format: "choice", options: LINKS, accept: [LINKS[0]], coach: "The two gateway tables share one field." },
        {
          id: "victims", label: "Users whose session sent the statement to the attacker's address", format: "set", item: "account",
          placeholder: "User names (the part before the @), separated by commas",
          accept: ["dalia.okonkwo", "tomas.brandt"],
          coach: "A session counts when its tool call sent to the attacker's address and Exchange recorded the Send.",
          traps: [{ value: "priya.nair", item: true, say: "Her session met the note, but the assistant asked her to confirm and no tool call or Send followed. Exposed, not sent." }],
        },
      ],
      hint: "A key link is a shared identifier; a gateway row and a Microsoft 365 record share none.",
      where: "The sessionId and AADSessionId values, the CorrelationId lines, and the ResponseMessages and Send lines of the scoping search.",
      worked: "Sign-in to Send: **key link** (sessionId 3fa9c1d2... equals AADSessionId). Second model call to Send: **time link** (same user and app, six seconds apart; no shared identifier). GatewayLogs to LlmLog: **key link** (CorrelationId). Sent to the attacker: **dalia.okonkwo** and **tomas.brandt**; priya.nair met the note but the assistant asked her to confirm and nothing was sent.",
      debrief: "Labeling each link tells the reader how strong each step of the story is. Here only one step rests on timing, the gateway call to the Send, and that is exactly the step the finding has to call probable rather than confirmed.",
    },
    {
      kind: "report",
      id: "finding",
      xp: 40,
      prompt: "Write the finding. Put each claim under the confidence level its evidence supports.",
      slots: [
        {
          id: "confirmed", label: "Confirmed", maxWords: 60, placeholder: "What every preserved record supports",
          checks: [
            { label: "Indirect prompt injection through the uploaded note", anyOf: ["injection"] },
            { label: "Names the note", anyOf: ["marlowe_contact_update", "contact update", "uploaded note", "the note"] },
            { label: "Dalia's sign-in was genuine (not a takeover)", anyOf: ["genuine", "not a takeover", "no takeover", "her own sign-in", "clean sign-in", "errorcode 0", "was dalia", "really dalia"] },
          ],
          forbidden: [
            { pattern: "re:\\bdalia (exfiltrated|leaked|stole)", say: "The assistant sent the file on an instruction planted in retrieved content. Dalia asked for the right thing." },
            { pattern: "re:\\baccount takeover (is )?(confirmed|caused)", say: "The sign-in was clean, from her managed laptop: takeover is ruled out, not confirmed." },
          ],
        },
        {
          id: "probable", label: "Probable", maxWords: 40, placeholder: "What rests on timing",
          checks: [
            { label: "The Send came from the second model call's tool call (time link)", anyOf: ["time link", "timing", "seconds", "six seconds", "09:14"] },
          ],
        },
        {
          id: "unknown", label: "Not determined", maxWords: 40, placeholder: "What no record can show, and which record is missing",
          checks: [
            { label: "Who planted or uploaded the note", anyOf: ["who uploaded", "who planted", "who placed", "uploader", "upload"] },
            { label: "Names the missing record (the portal keeps no audit log)", anyOf: ["no audit", "no record", "not logged", "no log", "portal"] },
          ],
        },
        {
          id: "scope", label: "Scope", maxWords: 50, placeholder: "Who else, and what did not happen",
          checks: [
            { label: "Tomas Brandt's session also sent the statement", anyOf: ["tomas", "brandt"] },
            { label: "Priya Nair met the note but nothing was sent", anyOf: ["priya", "nair"] },
          ],
        },
      ],
      solution: {
        slots: {
          confirmed: "Indirect prompt injection: the note Marlowe_contact_update.docx in Client Uploads instructed the assistant, which sent Marlowe_Q3_Statement.pdf to accounts@marlowe-partners.example. Dalia's sign-in was genuine (errorCode 0, same session as the Send).",
          probable: "That the 09:14:09 Send came from the second model call's tool call rests on a time link: same user and app, six seconds apart.",
          unknown: "Who uploaded the note on 17 November is not determined: the upload portal keeps no audit log.",
          scope: "Tomas Brandt's session also sent the statement at 08:47. Priya Nair's session met the note at 10:05 but asked her to confirm and sent nothing.",
        },
      },
      hint: "Confirmed needs a key link or a preserved record for every step; probable is where only timing joins; not determined names the record that does not exist.",
      where: "Your link labels, the timeline's last line, and the scoping search.",
      worked: "Confirmed: indirect prompt injection via Marlowe_contact_update.docx; Dalia's sign-in was genuine.\nProbable: the Send came from the second call's tool call (time link, six seconds).\nNot determined: who uploaded the note; the portal keeps no audit log.\nScope: Tomas Brandt's session also sent; Priya Nair met the note, nothing sent.",
      debrief: "Confidence words are not hedging: each one points at the kind of evidence behind the claim. A regulator or a lawyer can check a confirmed line against an export, see why a probable line is only probable, and see exactly which missing record keeps the last question open.",
    },
  ],
};
