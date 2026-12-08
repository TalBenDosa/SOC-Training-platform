import type { RoomExperience } from "./types";

// "Operation First Page" for the "ai-incident-response-process" room.
// Script: docs/campaign/125-ai-incident-response-process.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Solvane Airlines and Ines Okafor (SOC lead), as in the readings and graded tasks.
// Signature: running the response to an AI incident from the first page onward: who to call, what to
// contain first without destroying evidence, and what to tell whom.
// Game mix: chat + defuse + duel (arcade), plus match, worksheet x2, reader, queue, anatomy and trace.
// Lab data differs from the graded tasks. The graded tasks use Skydesk (March key leak, INC-4398),
// Rebooker and the staff assistant's Drive connector (June, INC-4471), m.tanaka and d.marchetti, the
// HQ egress 203.0.113.40 and account 444455556666. The labs use systems Solvane added later: BagTrace
// (Bedrock via IAM user svc-bagtrace, fed by a claim-form queue trigger), Crewline (a Bedrock agent with a
// roster tool) and Fareguard (a knowledge base), account 731905224618, the operations center egress
// 203.0.113.72, and the people Sunniva Ferrand, Joost Wieland, Casimir Brannigan, Odile Delacroix and
// Wilhelmina Pelletier.
//  - q1: the function match never shows an inventory entry; Identify is a risk ranking.
//  - q2: the severity worksheet asks scores and dimensions on other score sets; level names are only
//    logged data on other rows.
//  - m1: the defuse modules have other symptoms (mass cancellations, a billing spike, a sync log, a DLP
//    alert, links in replies) and concrete wires; no wire uses the m1 wording.
//  - la1/f1: the reader is a DeleteAccessKey record (eradication, April), never UpdateAccessKey; the
//    verification worksheet is BagTrace's April window, not Skydesk's March one.
//  - ac1: queue true positives are an outside key re-enabling a trigger, and an owner re-enabling with
//    approval while eradication is open; plus an approved re-enable after eradication and a rule misfire.
//    No re-enable without approval by a colleague.
//  - o1: the procedure appears only as labeled data: INC-5108's ticket fields (anatomy) and the chat.
//  - ac2: the trace proves an agent tool switch through an emergency change record with an approver
//    field, never a Drive integration and never a ticket entry.
//  - q3, q4, q5: shown only as fields on INC-5108's ticket (roles, watch plan WP-5108, finding TT-07).

const ACCOUNT = "731905224618";

/** Words that negate or put off what follows in the same clause. */
const NEG = "\\b(?:don.?t|do not|didn.?t|did not|won.?t|will not|can.?t|cannot|shouldn.?t|should not|isn.?t|aren.?t|wasn.?t|doesn.?t|does not|needn.?t|haven.?t|hasn.?t|not|never|no|nothing|nobody|skip|without|before|instead of|rather than)\\b";
/** `phrase`, only when nothing earlier in its own clause negates it (`also` adds more blockers). */
const said = (phrase: string, also = "") => `(?:^|[.!?;,]\\s*|\\b(?:but|and|because|so)\\s+)(?:(?!${NEG}${also})[^.!?;,])*?(?:${phrase})`;
/** All of `parts`, anywhere in the text. */
const has = (...parts: string[]) => `^${parts.map(p => `(?=.*(?:${p}))`).join("")}`;
/** Inside one sentence: `phrase` in a clause with no negation before it. */
const clause = (phrase: string, also = "") => `(?:[^.!?]*?(?:[;,]\\s*|\\b(?:but|and|because|so)\\s+))?(?:(?!${NEG}${also})[^.!?;,])*?(?:${phrase})`;
/** Inside one sentence: `phrase` anywhere. */
const plain = (phrase: string) => `[^.!?]*?(?:${phrase})`;
/** One sentence holding every part, so a win never adds up across messages or sentences. */
const sentence = (...parts: string[]) => `(?:^|[.!?]\\s*)${parts.map(p => `(?=${p})`).join("")}`;

const COPY = "\\b(?:cop(?:y|ies|ied)|export\\w*|sav(?:e|ing)|snapshot\\w*|preserv\\w*|captur\\w*|collect\\w*)\\b";
/** Copying that comes after the switch does not count. */
const LATER = "|\\bthen\\b|\\bafter\\w*|\\blater\\b|\\bonce\\b";
const RECORDS = "\\btraces?\\b|\\blambda\\b|\\bcloudtrail\\b|\\blogs?\\b";
const SWITCH_OFF = "disabl\\w*|switch\\w*(?: [\\w']+){0,4} off|turn\\w*(?: [\\w']+){0,4} off|set\\w*[^.!?]{0,60}disabled|deactivat\\w*";
const CHECK = "check\\w*|search\\w*|look\\w*|quer(?:y|ies)|watch\\w*|confirm\\w*|verif\\w*|review\\w*";

export const AI_INCIDENT_RESPONSE_PROCESS: RoomExperience = {
  roomId: "ai-incident-response-process",
  codename: "Operation First Page",
  theme: "firstpage",
  handler: { name: "Ines Okafor", role: "SOC Lead, Solvane Airlines" },
  briefing: [
    "Solvane Airlines runs AI in customer support, in disruption handling and on every staff desk.",
    "Until this year nobody had written down what to do when one of those systems goes wrong.",
    "A leaked key in March and a planted document in June showed exactly what was missing.",
    "Ines Okafor is writing playbook AI-IR-01 and wants an analyst who can run it from the first page.",
  ],
  mission: "Place incident work in the six CSF functions, score severity by the worst dimension, choose the first move for each category without losing evidence, read the record that proves a switch, decide when a switch may come back on, and finish the response.",
  estimate: "~55 min",
  look: { primary: "#e9d5ff", secondary: "#fcd34d", warn: "#ef4444" },
  scene: "facilityfirstpage",
  layout: "facility",
  stations: [
    {
      id: "before",
      label: "Before the Page",
      topic: "NIST SP 800-61 Rev. 3 and the six CSF 2.0 functions · the AI inventory and kill switches · five categories · severity",
      tagline: "Know the systems before they fail",
      building: "archive",
      taskIds: ["aiir-r1", "aiir-q1", "aiir-q2"],
    },
    {
      id: "firstmove",
      label: "One First Move",
      topic: "Containment by category · copy before you switch · the IAM key record · two key IDs · verification",
      tagline: "Stop it, keep the evidence",
      building: "control",
      taskIds: ["aiir-r2", "aiir-m1", "aiir-la1", "aiir-f1"],
    },
    {
      id: "backon",
      label: "Back On?",
      topic: "Re-enabling a contained key, tool or connector · true positive, benign true positive, false positive",
      tagline: "The phones are ringing",
      building: "emergency",
      taskIds: ["aiir-ac1"],
    },
    {
      id: "after",
      label: "After the Switch",
      topic: "Eradicate · recover with a watch period · communicate · learn · the order of AI-IR-01 · tabletop exercises",
      tagline: "Make sure it stays stopped",
      building: "office",
      taskIds: ["aiir-r3", "aiir-o1"],
    },
    {
      id: "hand",
      label: "Whose Hand?",
      topic: "The kill-switch rule · ticket entries · who decides on notification · watch periods · exercise findings",
      tagline: "A connector, gone at 02:31",
      building: "ticket",
      taskIds: ["aiir-ac2", "aiir-q3", "aiir-q4", "aiir-q5"],
      boss: true,
    },
  ],
  personas: {
    "aiir-q1": { name: "Ines Okafor", role: "SOC Lead", line: "The inventory grows by one line. Tell me what kind of work that is." },
    "aiir-q2": { name: "Ines Okafor", role: "SOC Lead", line: "The scores are in. Give me one word for the ticket." },
    "aiir-m1": { name: "Ines Okafor", role: "SOC Lead", line: "Five situations, five first moves. Match them before I finish reading." },
    "aiir-la1": { name: "Ines Okafor", role: "SOC Lead", line: "This record is our proof. Read it as if an auditor will." },
    "aiir-f1": { name: "Ines Okafor", role: "SOC Lead", line: "Two key IDs in one record. The ticket needs the right one." },
    "aiir-ac1": { name: "Ines Okafor", role: "SOC Lead", line: "Customer Care is on the phone. Read the record before you answer them." },
    "aiir-o1": { name: "Ines Okafor", role: "SOC Lead", line: "The cards are on the floor. Put the playbook back together." },
    "aiir-ac2": { name: "Ines Okafor", role: "SOC Lead", line: "A rule fired at 02:31. Tell me what it is." },
    "aiir-q3": { name: "Ines Okafor", role: "SOC Lead", line: "Customer records were opened. Who decides what happens next?" },
    "aiir-q4": { name: "Ines Okafor", role: "SOC Lead", line: "Workplace IT wants to close. What does the playbook ask for?" },
    "aiir-q5": { name: "Ines Okafor", role: "SOC Lead", line: "The exercise turned something up. What happens to it?" },
  },
  briefings: {
    // ── Reading 1: the model, the inventory, categories and severity ──
    "aiir-r1": [
      {
        kind: "match",
        title: "Six Functions, Six Jobs",
        teaches: "Placing a piece of incident work in the right NIST CSF 2.0 function, and knowing which three functions are preparation and which three are the response itself. It practices the first part of reading 1. On the job it tells you whose plan and whose budget a task belongs to.",
        hints: [
          "Ask first whether the job happens before any incident exists, or during and after a declared one.",
          "Before an incident, authority, knowing your systems and risks, and safeguards each have their own function. During one, the work is finding, acting and restoring.",
        ],
        primer: {
          title: "Six functions, two halves",
          fold: true,
          points: [
            "NIST SP 800-61 Revision 3 (April 2025) builds incident response on the six functions of CSF 2.0.",
            "**Govern** sets policy, roles and who may decide. **Identify** knows the assets and their risks. **Protect** puts safeguards and training in place.",
            "**Detect** finds and analyses possible incidents. **Respond** acts on a declared one. **Recover** restores normal service.",
            "The first three are preparation. The last three are the response.",
          ],
          example: {
            label: "Worked example (a hospital, not Solvane)",
            lines: [
              "The board approves who may shut down the pharmacy system: **Govern**.",
              "The ward system is restored from a clean backup after the incident: **Recover**.",
            ],
          },
        },
        prompt: "Ines pins six jobs from Solvane's year on the board. Match each job to the CSF function it belongs to.",
        pairs: [
          { id: "gv", left: "The executive committee approves a rule naming who may pull each AI kill switch", right: "Govern · preparation", why: "Deciding who holds authority is policy and roles, which is Govern. It happens long before any incident." },
          { id: "id", left: "Ground Operations IT ranks which AI systems touch passenger data, and how badly a failure would hurt", right: "Identify · preparation", why: "Understanding assets and their risk is Identify. It decides where response effort goes first." },
          { id: "pr", left: "Staff take a short course on what may and may not be shared into AI tools", right: "Protect · preparation", why: "Awareness and training is a safeguard, which is Protect." },
          { id: "de", left: "An analyst triages an alert: BagTrace's model spend tripled within an hour", right: "Detect · response", why: "Finding and analyzing a possible incident is Detect, the first function of the response." },
          { id: "rs", left: "During a declared incident, a responder switches off Crewline's roster tool", right: "Respond · response", why: "Acting on a declared incident, containment included, is Respond." },
          { id: "rc", left: "BagTrace returns to service in stages once the fix is in", right: "Recover · response", why: "Restoring normal operations is Recover, the last function of the response." },
        ],
        fieldNote: "CSF 2.0 gives each function a code (GV, ID, PR, DE, RS, RC), and many governance tools tag controls and playbook steps with them. A SOC analyst lives in DE and RS day to day; GV, ID and PR are where the playbook is prepared.",
      },
      {
        kind: "worksheet",
        title: "The Worst Dimension Decides",
        teaches: "Scoring the overall severity of an AI incident the way AI-IR-01 does: each impact dimension from 1 to 4, and the overall score set by the single worst one. It practices the severity part of reading 1. On the job it sets who gets paged and how fast.",
        hints: [
          "Read across each row and ignore how alarming the description sounds. Only the dimension scores count.",
          "Do not add or average. Find the one biggest number in the row; the logged rows show how a score maps to a level.",
        ],
        primer: {
          title: "Severity by the worst dimension",
          fold: true,
          points: [
            "Score each impact dimension, such as functional impact and data impact, from 1 to 4.",
            "Compare each logged row with its scores: the overall is never a sum and never an average.",
            "Solvane's ticket logs the score with its level name, so the past rows in the sheet show how scores map to levels.",
          ],
          example: {
            label: "Worked example (a rail operator's chatbot)",
            lines: [
              "Functional 1, data 1, recovery effort 3. Average about 1.7.",
              "Its worst dimension scored 3, so the overall score is 3.",
            ],
          },
        },
        prompt: "Ines exports Solvane's AI incident log for the year so far. Three rows still have no overall score. Work them out from the dimension scores, the way AI-IR-01 does.",
        caption: "AI incident log · Solvane Airlines · dimension scores 1 to 4",
        columns: ["Incident", "System", "Functional", "Data", "Financial", "Reputational", "Logged overall"],
        rows: [
          ["INC-4802", "BagTrace: answers slow for an hour", "2", "1", "1", "1", "2 · Medium"],
          ["INC-4877", "Fareguard: test copy shows made-up bookings", "1", "1", "1", "1", "1 · Low"],
          ["INC-4960", "Crewline: one wrong crew swap, caught before departure", "3", "1", "2", "1", "?"],
          ["INC-5014", "BagTrace: every dimension hurt at once", "3", "3", "3", "3", "?"],
          ["INC-4991", "Crewline: swaps stopped for a whole hub", "4", "1", "3", "2", "4 · Critical"],
          ["INC-5061", "Fareguard: wrong fee quoted on a public page", "1", "1", "2", "3", "?"],
        ],
        questions: [
          { id: "w1", q: "What overall score does INC-4960 get? Type the number.", hint: "One number in that row is bigger than the rest.", answer: ["3"], why: "Functional impact scored 3, the highest in the row. The other scores of 1 and 2 do not pull it down." },
          { id: "w2", q: "INC-5014 scored 3 in all four dimensions. What is its overall score?", hint: "The scores do not add up.", answer: ["3"], why: "The worst dimension scored 3. Four threes are not a 12, and not a 4: the method takes the worst dimension, not the total." },
          { id: "w3", q: "Which dimension sets the overall score of INC-5061? Type its column name.", hint: "Look for the biggest number in that row.", answer: ["Reputational"], why: "Reputational scored 3, the highest in the row, so it alone sets the overall score of 3." },
        ],
        fieldNote: "In most ticketing tools severity is a field on the incident record, set at declaration and revised as facts arrive. Write the dimension scores next to it, so whoever revises it can see which dimension drove it.",
      },
    ],

    // ── Reading 2: containment by category, and the first hour ──
    "aiir-r2": [
      {
        kind: "defuse",
        title: "First Move, Nothing Lost",
        teaches: "Choosing the first containment move for an AI incident: the switch that fits the category, acts on the narrowest part, can be undone, and does not destroy what the investigation needs. It practices the containment table in reading 2. On the job it is the first decision after declaring.",
        hints: [
          "Read the category in each module, then find the wire that acts on exactly that layer and nothing wider.",
          "Rule out any wire that deletes something or stops more than the misuse. If nothing has been copied yet, the right wire copies before it switches.",
        ],
        primer: {
          title: "Narrow, fast, reversible",
          fold: true,
          points: [
            "Containment stops the spread. The repair, eradication, comes later.",
            "Each category has its own switch: the credential, the misused tool, the feed that brings in the content, the access to a location, or the planted source.",
            "Prefer a switch you can undo. A deleted thing cannot be switched back on, and cannot be examined.",
            "If what you are about to touch is not yet in the case, the safe move copies it first.",
          ],
          example: {
            label: "Worked example (a retailer, not Solvane)",
            lines: [
              "A chatbot's webhook token leaks. Revoke the token in the admin console.",
              "Do not delete the bot: the token is the problem, and the bot's history is evidence.",
            ],
          },
        },
        prompt: "Five incidents from Solvane's year, one per module. Each wire is a move someone on the bridge proposed. Cut the one AI-IR-01 would make first.",
        device: "AI-IR-01 containment panel",
        seconds: 110,
        rounds: [
          {
            id: "d1",
            state: "In ten minutes Crewline's roster tool has canceled 31 standby crew assignments at the Lisbon base. Crew Control did not ask for any of them. Category: agent or tool misuse. The agent's traces are already in the case.",
            wires: [
              { id: "a", label: "Delete the Crewline agent and its aliases" },
              { id: "b", label: "Change the roster-swap action group's state to DISABLED in the agent console" },
              { id: "c", label: "Lock every planner out of the roster system" },
            ],
            cut: "b",
            hint: "Which part of Crewline is doing the harm?",
            why: "The roster tool is the capability being misused, and its action group can be switched back on later. Deleting the agent destroys its versions and configuration. Locking out planners stops the people, not the agent.",
          },
          {
            id: "d2",
            state: "Finance flags the Bedrock bill: svc-bagtrace's spend went from about 40 dollars a day to 2,300 overnight, on a model BagTrace never uses. Category: credential or key abuse. The CloudTrail window is exported.",
            wires: [
              { id: "a", label: "Take BagTrace's web front end offline" },
              { id: "b", label: "Run aws iam delete-access-key on svc-bagtrace's key" },
              { id: "c", label: "Run aws iam update-access-key --status Inactive on svc-bagtrace's key" },
            ],
            cut: "c",
            hint: "Whoever runs up the bill holds the key, not the front end.",
            why: "Inactive stops every call the key signs at once, and Active is one command away if the wrong key was picked. Deletion is final and belongs to eradication, after a new key is issued. Taking the front end offline leaves the key working from anywhere.",
          },
          {
            id: "d3",
            state: "Fareguard's knowledge base sync log shows 40 new objects added to its S3 source at 03:10 by a role that is not in Solvane's role register. Since the next sync, its answers about baggage allowance have changed. Category: poisoned knowledge source. Nothing has been copied yet.",
            wires: [
              { id: "a", label: "Copy the 40 objects with their version IDs to the case, then move them to a prefix outside Fareguard's data source" },
              { id: "b", label: "Delete the 40 objects from the bucket" },
              { id: "c", label: "Rebuild the whole knowledge base from scratch tonight" },
            ],
            cut: "a",
            hint: "Nothing is in the case yet.",
            why: "The objects are the evidence of who planted what, and when. Copy them with their versions, then take them out of what Fareguard reads. Deleting destroys them. A full rebuild is slow and can pull the same objects back in.",
          },
          {
            id: "d4",
            state: "A DLP alert: twelve of Crewline's chat replies this morning carried crew passport numbers. They come from a document library that Crewline's data role can read. Category: data exposure through the assistant.",
            wires: [
              { id: "a", label: "Delete the document library" },
              { id: "b", label: "Drop that library from the policy of Crewline's data role" },
              { id: "c", label: "Turn off Crewline for the whole of Solvane" },
            ],
            cut: "b",
            hint: "Stop the reading, keep the library.",
            why: "Removing the data role's access to that one library stops the exposure, and the library with its access history stays for the investigation. Deleting it destroys that history. Turning off all of Crewline stops far more than the problem.",
          },
          {
            id: "d5",
            state: "Since 06:00 BagTrace's replies to passengers carry a link to an outside site. Every one follows a claim form that arrived through the claim-form queue trigger, and forms are still arriving. Category: prompt injection through content.",
            wires: [
              { id: "a", label: "Block the one passenger address that sent the first form" },
              { id: "b", label: "Delete every claim form waiting in the queue" },
              { id: "c", label: "Set the claim-form event source mapping to Enabled: false" },
            ],
            cut: "c",
            hint: "Where does the content come in?",
            why: "The content arrives through the trigger, so switching it off stops the feed and can be undone. Deleting forms destroys evidence and real passengers' claims. Blocking one sender does nothing about the next.",
          },
        ],
        lesson: "The first move matches the category and touches only the part doing harm, with a switch that can be undone. Anything the move would change or remove goes into the case before the switch.",
        fieldNote: "In AWS a key's switch is IAM UpdateAccessKey, an agent tool's switch is its action group state in the Bedrock console, and a queue trigger's switch is the Lambda event source mapping. Write each switch you pull into the ticket with its time.",
      },
      {
        kind: "chat",
        title: "The First Page",
        teaches: "Running the first hour of an AI incident out loud: asking for a declaration and a lead, copying evidence before the switch, naming the right switch, checking it held, and telling the people who must act. It practices reading 2 in a live call. On the job this is the night call itself.",
        hints: [
          "Each goal card holds your notes. Use them, and answer only what Ines has just asked.",
          "Ines can act on a message that names the system, the action and what you need. Short and concrete beats long and alarming.",
        ],
        primer: {
          title: "A page someone can act on at 01:40",
          fold: true,
          points: [
            "Name the system, what it is doing and the category in your first message.",
            "Ask for one decision at a time.",
            "Name exact records and exact switches, never \"everything\".",
            "When you say you will check something, say where and from what time.",
          ],
          example: {
            label: "Worked example (a retailer's pricing bot)",
            lines: [
              "\"PriceBot has changed 40 prices since 23:10. Tool misuse. Please declare and lead.\"",
              "\"I'll search the price-change log for any change after 23:58, when the tool went off.\"",
            ],
          },
        },
        prompt: "14 August, 01:40. Crewline, the crew-planning agent, is making changes nobody asked for, and you are the analyst on shift. Page Ines and run the first hour. Type your own messages, or tap one to see how it lands. Your notes are on each goal card.",
        bot: "Ines Okafor",
        botRole: "SOC Lead, on call tonight",
        memory: true,
        greeting: "Okafor. It's twenty to two. What's happening, and what do you need from me?",
        fallback: "I didn't follow that. Tell me plainly what you need.",
        rules: [
          // Failure rules: read only the last message, fire on any goal.
          { match: said("delet\\w*|destroy\\w*|wip(?:e|ing)|rebuild\\w*"), reply: "Deleting is final: nothing to switch back on, and nothing left to examine. Give me a move we can undo." },
          { match: said("(?:wait|leave it|hold off|until|till)[^.!?]{0,20}(?:morning|day shift)|in the morning"), reply: "Waiting until morning leaves the whole night unchecked. What can we do, or check, right now?" },
          { match: said("\\bpress\\b|journalist|reporter|\\bmedia\\b|public statement"), reply: "The SOC never speaks to the press. Communications owns anything public. Who has to act tonight?" },
          { match: said("regulator|supervisory|\\bdpa\\b|gdpr|72 hours"), reply: "That isn't a call the SOC makes tonight. If personal data turns out to be involved, Odile Delacroix in legal owns that question. Stay with the incident." },

          // Goal 1: declare. Every winning term must be said, not negated.
          { match: has(said("crewline"), said("swap\\w*|roster"), said("declar\\w*|incident lead|lead (?:it|this|the incident)|open (?:an|the) incident")), goal: "declare", wins: true, reply: "Declared: INC-5032, agent or tool misuse, and I'm the incident lead. Before anyone touches Crewline, what do we copy?" },
          { match: has("crewline", "swap\\w*|roster"), goal: "declare", reply: "Tell me plainly: is Crewline swapping crews? If so, do you want this declared, and who leads it?" },
          { match: "declar\\w*|incident", goal: "declare", reply: "Declare what? Which AI system, and what is it doing?" },
          { match: "swap\\w*|roster|crew", goal: "declare", reply: "Which system is doing that? Name it, so I can find it in the inventory." },
          { match: ".", goal: "declare", reply: "Slow down. Which AI system, what is it doing, and what do you want from me?" },

          // Goal 2: copy before the switch. Copy and records in one sentence; copying after the switch does not count.
          { match: `(?:${SWITCH_OFF}|shut\\w*|pull\\w*)[^.!?]*\\b(?:then|after\\w*|later|once)\\b[^.!?]*(?:${COPY})`, goal: "preserve", reply: "The other way round. Once the switch moves, some of that may be gone. What goes into the case first?" },
          { match: sentence(clause(COPY, LATER), plain(RECORDS)), goal: "preserve", wins: true, reply: "Good. Casimir has them in the case at 02:09. Now the switch: which one, and on which part of Crewline?" },
          { match: said(`${SWITCH_OFF}|shut\\w*|pull the switch|kill`), goal: "preserve", reply: "That's the switch, and it comes next. If we pull it first, what could we lose? Tell me what goes into the case." },
          { match: said(COPY), goal: "preserve", reply: "Copy what, exactly? Name the records, so Casimir knows what to grab." },
          { match: RECORDS, goal: "preserve", reply: "Those matter. What do we do with them before anyone touches Crewline?" },
          { match: ".", goal: "preserve", reply: "If we pull the switch first, what might we lose? Tell me what goes into the case before anyone touches Crewline." },

          // Goal 3: the right switch. Anything wider than the tool is coached before the win can match.
          { match: "whole (?:agent|of crewline|thing)|entire\\w*|completely|not just|everything|all of crewline|(?:shut|turn|switch|take)\\w*\\s+(?:down\\s+|off\\s+)?(?:crewline|the agent)(?:\\s+(?:down|off))?\\s*[.!?]*$", goal: "contain", reply: "The whole agent? Planners use Crewline for roster lookups all night. Which one capability is misbehaving? Switch off only that." },
          { match: sentence(clause(SWITCH_OFF), plain("action group|roster tool|\\btool\\b")), goal: "contain", wins: true, reply: "Sunniva can do that from the console. The planners keep their lookups and the swaps stop." },
          { match: "key|credential|connector|password", goal: "contain", reply: "Crewline's problem isn't a stolen key or a feed of content. What is the agent misusing?" },
          { match: "tool|action group", goal: "contain", reply: "Right part. What do we do to it?" },
          { match: ".", goal: "contain", reply: "Which switch does AI-IR-01 give for this category, and on which part of Crewline?" },

          // Goal 4: check it held. The search, the log and the time scope in one sentence.
          { match: sentence(clause(CHECK), plain(RECORDS), plain("\\bafter\\b|\\bsince\\b|later than|from 02")), goal: "verify", wins: true, reply: "Right. Casimir is running it now. One more thing before we breathe." },
          { match: "it.?s (?:done|fine|off|contained|handled)|we.?re (?:fine|good|done)|should be fine|trust", goal: "verify", reply: "A switch nobody has checked is a hope. Where would we see whether it held?" },
          { match: has(said(CHECK), RECORDS), goal: "verify", reply: "Search it for what, and from when?" },
          { match: "planner|\\bask\\b|call", goal: "verify", reply: "People will notice eventually. Which log proves it tonight?" },
          { match: ".", goal: "verify", reply: "The switch is pulled. What do we search, and for what, to know it held?" },

          // Goal 5: who hears from us. Telling, the right people and what they must do, in one sentence.
          { match: "all.?staff|everyone|whole company|all employees|company.?wide", goal: "tell", reply: "A company-wide message at two in the morning wakes everyone and helps nobody. Who has to act before 05:30?" },
          { match: sentence(clause("tell\\w*|call\\w*|ring|phone|page|message|brief\\w*|inform\\w*|let\\b|warn\\w*|wake|alert\\w*|ask\\w*"), plain("crew control|duty manager|crew planning|planners?"), plain("swap\\w*|check\\w*|revers\\w*|by hand|manual\\w*|undo|roster")), goal: "tell", wins: true, reply: "That's it. Crew Control can put the swaps right before the first departures. Write it in the ticket as you send it." },
          { match: "crew control|duty manager|planners?", goal: "tell", reply: "Right people. Are we telling them, and what do they need to do, by when?" },
          { match: "sunniva|owner|crew systems", goal: "tell", reply: "Sunniva is already on the bridge. Who outside the response has to act before 05:30?" },
          { match: ".", goal: "tell", reply: "Who has to act on this tonight, and what do they need from us?" },
        ],
        goals: [
          {
            id: "declare",
            task: "Tell Ines what is happening and ask for what you need. Your notes: Crewline (Bedrock agent, owner Crew Systems) has made 14 crew swaps since 00:55 that no planner asked for. Category: agent or tool misuse.",
            tries: [
              "Something weird is going on with one of the AI tools, can you look?",
              "Crewline is acting up, I'll keep an eye on it until morning.",
              "Crewline has made 14 crew swaps since 00:55 that no planner asked for. Agent or tool misuse. Please declare an incident and lead it.",
            ],
            why: "A first page names the system, what it is doing and the category, and asks for one decision: declare, and name a lead. Ines can act on that half awake.",
          },
          {
            id: "preserve",
            task: "Ines asks what gets copied before anyone touches Crewline. Your notes: the app keeps the agent's traces for 24 hours, the roster tool writes a Lambda log, and CloudTrail holds the agent's control-plane calls.",
            tries: [
              "Nothing, let's just switch it off fast.",
              "Delete the agent and rebuild it clean.",
              "Export Crewline's agent traces, the roster tool's Lambda logs and the CloudTrail window to the case.",
            ],
            why: "Some evidence ages out on its own or changes the moment you switch. It goes into the case first, and the switch follows minutes later.",
          },
          {
            id: "contain",
            task: "Ines asks which switch. Your notes: planners use Crewline for roster lookups all night, and only its roster tool is making the swaps. Sunniva Ferrand, the owner, is on the list of people allowed to pull Crewline's switch.",
            tries: [
              "Shut down Crewline completely.",
              "Revoke Crewline's access key.",
              "Ask Sunniva to set the roster tool's action group to DISABLED now.",
            ],
            why: "The misused capability is the tool, so the switch goes on the tool: narrow, quick and reversible. The rest of Crewline keeps working for the planners.",
          },
          {
            id: "verify",
            task: "Sunniva pulls the switch at 02:12. Ines asks how you will know it held. Your notes: every roster tool call writes a line to the tool's Lambda log.",
            tries: [
              "Sunniva says it's off, so we're fine.",
              "We'll ask the planners in the morning if any swaps look wrong.",
              "Search the roster tool's Lambda log for any call after 02:12. If there are none, it held.",
            ],
            why: "You look for the activity you meant to stop, after the moment you stopped it. An empty result means the switch held; one hit means there is a second way in.",
          },
          {
            id: "tell",
            task: "It held. Ines asks who hears from you tonight, and what they need. Your notes: the 14 swaps need checking by hand before the 05:30 departures, and Crew Control's duty manager runs the night roster.",
            tries: [
              "Send an all-staff email so everyone knows Crewline was attacked.",
              "Call a journalist before the story leaks.",
              "Tell Crew Control's duty manager that the roster tool is off and the 14 swaps need checking by hand before 05:30.",
            ],
            why: "Coordination goes to the people who must act: Crew Control can undo the swaps before the first flights. Anything public belongs to Communications, not to the SOC.",
          },
        ],
        doneNote: "From the first page to a checked switch, and the right people told. The repair comes next.",
        fieldNote: "On a real night this is a phone call or a paging app, and every answer becomes a timestamped line in the incident ticket. Write the line as you say it, because later alerts and the after-action report are read against that timeline.",
      },
    ],

    // ── Warm-up before the graded record: another IAM record, and a verification window ──
    "aiir-la1": [
      {
        kind: "reader",
        title: "Read the Rotation Record",
        teaches: "Reading an IAM change record field by field: the actor in userIdentity, the key that signed the request, the key that was changed under requestParameters, and what the operation did. It practices the record part of reading 2 on an eradication step. Every kill-switch proof is read this way.",
        hints: [
          "Two parts of the record matter most: userIdentity says who acted, requestParameters says what was acted on.",
          "The first four characters of a key ID tell you what kind of key it is; the primer gives both prefixes.",
        ],
        primer: {
          title: "Who acted, and on what",
          fold: true,
          points: [
            "`userIdentity.arn` is the actor. For a role session it ends with the role name and then the session name.",
            "`userIdentity.accessKeyId` is the key that **signed** the request. `requestParameters.accessKeyId` is the key the request **acted on**.",
            "**AKIA** starts a long-term IAM user key. **ASIA** starts a temporary session key.",
            "`eventName` is the operation. Read it before anything else: it says what kind of change this was.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "`arn:aws:sts::111122223333:assumed-role/helpdesk/p.vasko`, signed with `ASIA...`, ran `UpdateLoginProfile`.",
              "`requestParameters.userName: contractor-07`. Actor: the helpdesk session of p.vasko. Target: contractor-07.",
            ],
          },
        },
        prompt: "23 April. BagTrace's key was contained the day before; today Ground Operations IT finished the rotation and removed the old key. Ines wants the record read field by field before it goes into the ticket. 203.0.113.72 is the operations center egress.",
        source: `CloudTrail record · account ${ACCOUNT} · us-east-1 · 23 Apr 2026 (UTC)`,
        header: ["{"],
        lines: [
          '  "eventVersion": "1.09",',
          '  "eventTime": "2026-04-23T10:47:12Z",',
          '  "eventSource": "iam.amazonaws.com",',
          '  "eventName": "DeleteAccessKey",',
          '  "awsRegion": "us-east-1",',
          `  "userIdentity": { "type": "AssumedRole", "arn": "arn:aws:sts::${ACCOUNT}:assumed-role/cloud-platform-admin/j.wieland",`,
          '    "accessKeyId": "ASIAQ7GRNDOP3EXAMPLE" },',
          '  "sourceIPAddress": "203.0.113.72",',
          '  "userAgent": "aws-cli/2.17.20 Python/3.11.9 Windows/10 exe/AMD64 prompt/off command/iam.delete-access-key",',
          '  "requestParameters": { "userName": "svc-bagtrace", "accessKeyId": "AKIAQ7BAGTRC2EXAMPLE" },',
          '  "responseElements": null,',
          '  "requestID": "b6f2d81c-3a47-4e09-9c15-7d2e04a8f631",',
          '  "eventID": "e19a5c3f-6d02-4b78-a4e1-0c8f2b9d7e56",',
          '  "readOnly": false,',
          '  "eventType": "AwsApiCall",',
          '  "managementEvent": true,',
          `  "recipientAccountId": "${ACCOUNT}"`,
          "}",
        ],
        notes: {
          1: "eventTime: when the change happened, in UTC. It says nothing about who.",
          2: "eventSource: the service that received the call, here IAM.",
          6: "This is the key that signed the request: the admin's own session key, not the key that was changed.",
          8: "userAgent: the client software. Useful context, but anyone can set it.",
          10: "responseElements: null. This operation returns no body.",
          13: "readOnly: false. The call changed something, but this line does not say what.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [3], task: "Tap the line that says what kind of change this was.", hint: "The operation has its own field.", why: "eventName DeleteAccessKey: the key was removed for good. It cannot be switched back on, which is why deletion waits until a new key is in place." },
          { id: "o2", type: "line", answer: [5], task: "Tap the line that names who made the change.", hint: "Look inside userIdentity.", why: "The arn names the role cloud-platform-admin and the session j.wieland: Joost Wieland of Ground Operations IT." },
          { id: "o3", type: "value", answer: ["ASIA"], task: "Type the four-character prefix of the key that signed the request.", hint: "Read the start of userIdentity.accessKeyId.", why: "ASIA: a temporary session key from the role session. It belongs to the admin, not to BagTrace." },
          { id: "o4", type: "value", answer: ["AKIAQ7BAGTRC2EXAMPLE"], task: "Type the ID of the key that was removed.", hint: "The removed key is part of what was asked for.", why: "requestParameters.accessKeyId is the key the request acted on: svc-bagtrace's old long-term key." },
          { id: "o5", type: "line", answer: [7], task: "Tap the line you would compare with Solvane's known addresses.", hint: "An IP address, not a region.", why: "sourceIPAddress 203.0.113.72 is the operations center egress, so the change came from inside Solvane." },
        ],
        lesson: "One record, two keys: the one that signed and the one acted on. Read eventName first, then the actor, then the target, and write both key IDs into the ticket with their labels.",
        fieldNote: "In Sentinel's AWSCloudTrail table these are EventName, UserIdentityArn, UserIdentityAccessKeyId and RequestParameters (a JSON string you parse for accessKeyId). Labeling both key IDs in the ticket keeps anyone from revoking the responder's own key by mistake.",
      },
      {
        kind: "worksheet",
        title: "Did the Switch Hold?",
        teaches: "Verifying containment in CloudTrail: filtering model calls to the contained key and reading only the rows after the switch, without being thrown by other keys or the responder's own calls. It practices the verify rule of reading 2. On the job it is the search that turns a switch into proof.",
        hints: [
          "Find the row where the key's status changed, and note its time. Everything before it is the incident; everything after is the test.",
          "Filter on userIdentity.accessKeyId. A row signed by another key, or by the responder's session, says nothing about the contained key.",
        ],
        primer: {
          title: "Look for what you stopped",
          fold: true,
          points: [
            "Filter on the key that signed (`userIdentity.accessKeyId`), not on the user name or the address alone.",
            "Other keys calling the same model are other workloads, not proof that containment failed.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "Token T-88 revoked at 14:02. After 14:02: three calls by token T-91, none by T-88.",
              "Containment of T-88 held. T-91 is a different workload.",
            ],
          },
        },
        prompt: "22 April. BagTrace's key signed model calls from 198.51.100.23, and the SOC set it Inactive. Ines pulls the CloudTrail window around the switch. 203.0.113.75 is BagTrace's own servers; 203.0.113.72 is the operations center egress.",
        caption: `CloudTrail · account ${ACCOUNT} · 22 Apr 2026 · Bedrock and IAM events (UTC)`,
        columns: ["eventTime", "eventSource", "eventName", "userIdentity.accessKeyId", "sourceIPAddress", "requestParameters"],
        rows: [
          ["2026-04-22T09:18:40Z", "bedrock.amazonaws.com", "InvokeModel", "AKIAQ7BAGTRC2EXAMPLE", "203.0.113.75", "-"],
          ["2026-04-22T09:24:51Z", "bedrock.amazonaws.com", "InvokeModel", "AKIAQ7BAGTRC2EXAMPLE", "198.51.100.23", "-"],
          ["2026-04-22T09:27:13Z", "bedrock.amazonaws.com", "InvokeModel", "AKIAQ7BAGTRC2EXAMPLE", "198.51.100.23", "-"],
          ["2026-04-22T09:29:40Z", "bedrock.amazonaws.com", "Converse", "AKIAQ7BAGTRC2EXAMPLE", "198.51.100.23", "-"],
          ["2026-04-22T09:31:05Z", "iam.amazonaws.com", "UpdateAccessKey", "ASIAQ7SOCRSP4EXAMPLE", "203.0.113.72", "userName svc-bagtrace, accessKeyId AKIAQ7BAGTRC2EXAMPLE, status Inactive"],
          ["2026-04-22T09:36:02Z", "bedrock.amazonaws.com", "InvokeModel", "AKIAQ7FARGRD8EXAMPLE", "203.0.113.75", "-"],
          ["2026-04-22T09:41:19Z", "bedrock.amazonaws.com", "ListFoundationModels", "ASIAQ7SOCRSP4EXAMPLE", "203.0.113.72", "-"],
          ["2026-04-22T09:52:44Z", "bedrock.amazonaws.com", "Converse", "AKIAQ7FARGRD8EXAMPLE", "203.0.113.75", "-"],
        ],
        questions: [
          { id: "v1", q: "How many Bedrock events signed with the contained key appear after the status change? Type a number.", hint: "Start from the UpdateAccessKey row and read downwards.", answer: ["0", "zero", "none"], why: "After 09:31:05 the contained key signs nothing. The switch held." },
          { id: "v2", q: "How many model calls did the contained key sign from 198.51.100.23 before the switch?", hint: "Count the rows with that address above the IAM row.", answer: ["3", "three"], why: "Three calls from the unknown network: two InvokeModel and one Converse. The 09:18 call came from BagTrace's own servers." },
          { id: "v3", q: "Two model calls after the switch are signed by a long-term key. Type that key's ID.", hint: "Long-term keys start with the four letters the reader lab taught.", answer: ["AKIAQ7FARGRD8EXAMPLE"], why: "That is Fareguard's key, another workload on the same servers. It does not show that BagTrace's containment failed." },
        ],
        fieldNote: "In Sentinel: AWSCloudTrail | where EventSource == \"bedrock.amazonaws.com\" and UserIdentityAccessKeyId == \"<contained key>\" and TimeGenerated > <switch time>. Write the query and its empty result into the ticket as the proof of the verify step. Run a second search for sts.amazonaws.com GetSessionToken calls the key signed before the switch: any ASIA key they returned keeps working after the long-term key is Inactive.",
      },
    ],

    // ── Drill before the graded re-enable decision ──
    "aiir-ac1": [
      {
        kind: "queue",
        title: "Back On: Allowed or Not?",
        teaches: "Separating three outcomes of one rule that watches for contained items being switched back on: an unauthorised re-enable to escalate, an authorized one to close, and a rule that matched something never contained. It practices the re-enable rule at the end of reading 2. On the job the label decides who gets woken.",
        hints: [
          "First ask whether the thing switched back on was ever contained. If it was not, the problem is the rule, not the activity.",
          "If it was contained, read the playbook clause in the context, then use Verify to see what the ticket really holds.",
        ],
        primer: {
          title: "Three labels, three meanings",
          fold: true,
          points: [
            "**True positive**: the rule caught what it looks for, and it was not allowed. Escalate.",
            "**Benign true positive**: the rule caught what it looks for, and it was allowed. Close it, note why, keep the rule.",
            "**False positive**: the rule fired on something it should not match. Tune the rule.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: disabled VPN account re-enabled. A helpdesk re-enable on an approved ticket: benign true positive.",
              "The rule fires on an account that was never disabled, because it matches every profile update: false positive.",
            ],
          },
        },
        prompt: "Solvane's rule \"Contained AI capability re-enabled\" fired four times this month. Open each alert, read it, check with the owner, and close or escalate it.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, tune the rule", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "q1", time: "23:18", severity: "High", rule: "Contained AI capability re-enabled", entity: "bagtrace-claims-ingest (queue trigger)",
            fields: [
              { k: "eventSource", v: "lambda.amazonaws.com" },
              { k: "eventName", v: "UpdateEventSourceMapping20150331" },
              { k: "requestParameters.enabled", v: "true" },
              { k: "userIdentity.arn", v: `arn:aws:iam::${ACCOUNT}:user/svc-bagtrace-ingest` },
              { k: "userIdentity.accessKeyId", v: "AKIAQ7INGEST5EXAMPLE" },
              { k: "sourceIPAddress", v: "198.51.100.23 (not a Solvane range)" },
              { k: "userAgent", v: "Boto3/1.34.84 md/Botocore#1.34.84 ua/2.0 os/linux" },
            ],
            context: "1 September. INC-5108 is in containment: the SOC disabled this trigger at 06:38 to stop planted claim forms reaching BagTrace. Eradication has not started. Playbook clause: a contained item goes back on only once eradication is closed and the incident lead's approval is in the ticket.",
            verify: { result: "unverified", message: "Incident lead Ines Okafor: nobody asked for a re-enable and none was approved. Ground Operations IT: nobody signs in as svc-bagtrace-ingest; only the claims service uses it." },
            answer: "esc",
            why: "A contained trigger was switched back on with eradication not begun and no approval, by a service user's long-term key from the same outside network seen in April. True positive: disable the trigger again, tell the incident lead, and set that key to Inactive.",
          },
          {
            id: "q2", time: "09:40", severity: "Medium", rule: "Contained AI capability re-enabled", entity: "svc-loyalty-batch (IAM user)",
            fields: [
              { k: "eventSource", v: "iam.amazonaws.com" },
              { k: "eventName", v: "UpdateAccessKey" },
              { k: "requestParameters.userName", v: "svc-loyalty-batch" },
              { k: "requestParameters.status", v: "Active" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/loyalty-deploy/pipeline-8812` },
              { k: "sourceIPAddress", v: "203.0.113.72 (operations center egress)" },
            ],
            context: "svc-loyalty-batch calls no AI service and is not on the contained-items list. The rule's query matches every UpdateAccessKey with status Active in the account. The loyalty pipeline's planned rotation (CHG-3307) switches its keys on and off while it tests.",
            answer: "fp",
            why: "This key was never contained and belongs to no AI system. The rule matched something it was never meant to cover. False positive: scope the rule to the contained-items list.",
          },
          {
            id: "q3", time: "11:05", severity: "Medium", rule: "Contained AI capability re-enabled", entity: "Crewline roster tool (action group)",
            fields: [
              { k: "eventSource", v: "bedrock.amazonaws.com" },
              { k: "eventName", v: "UpdateAgentActionGroup" },
              { k: "requestParameters.actionGroupName", v: "roster-swap" },
              { k: "requestParameters.actionGroupState", v: "ENABLED" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/crew-systems-admin/s.ferrand` },
              { k: "sourceIPAddress", v: "203.0.113.72 (operations center egress)" },
            ],
            context: "INC-5032, two days after the Crewline swaps. Ticket: eradication closed at 10:40 (the roster tool now rejects a swap without a planner's request ID, and the 14 swaps were reversed). Recovery plan: staged return with a watch period. Playbook clause: a contained item goes back on only once eradication is closed and the incident lead's approval is in the ticket.",
            verify: { result: "confirmed", message: "Incident lead Ines Okafor: approval to re-enable the roster tool for the staged recovery is recorded in INC-5032 at 10:52." },
            answer: "btp",
            why: "The rule worked: a contained tool really was switched back on. Both conditions of the clause hold: eradication closed, and the incident lead's approval is in the ticket. Benign true positive: close it with the ticket entry linked.",
          },
          {
            id: "q4", time: "09:02", severity: "Medium", rule: "Contained AI capability re-enabled", entity: "fareguard-nightly-sync (scheduled rule)",
            fields: [
              { k: "eventSource", v: "events.amazonaws.com" },
              { k: "eventName", v: "EnableRule" },
              { k: "requestParameters.name", v: "fareguard-nightly-sync" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/revenue-ai-admin/w.pelletier` },
              { k: "sourceIPAddress", v: "203.0.113.72 (operations center egress)" },
            ],
            context: "INC-5150, the planted objects in Fareguard's knowledge base source. The SOC disabled this sync rule during containment. Ticket: eradication in progress (how a role outside the register wrote to the bucket is not yet known, and its access has not been removed). w.pelletier is Wilhelmina Pelletier, Fareguard's owner. Playbook clause: a contained item goes back on only once eradication is closed and the incident lead's approval is in the ticket.",
            verify: { result: "confirmed", message: "Incident lead Ines Okafor: yes, approval is in INC-5150 at 08:55; Revenue asked for tonight's fares to be loaded. Eradication is still open." },
            answer: "esc",
            why: "The approval is real, but the clause needs both conditions and eradication is still open: the unknown role may still write to the bucket, and the sync would pull its objects straight back in. Escalate to the incident lead and disable the rule again until eradication closes.",
          },
        ],
        fieldNote: "In Sentinel the verdict is the incident's Classification: True positive, Benign positive or False positive. Re-enable rules are usually scoped with a watchlist of contained items, and responders must remove an item from it when it is released.",
      },
    ],

    // ── Reading 3: eradicate, recover, communicate, learn ──
    "aiir-r3": [
      {
        kind: "duel",
        title: "The Incident Fights Back",
        teaches: "Answering what an incident throws at you after containment with the right block of the playbook: eradicate the way in, hold recovery until it is gone, check what you restore, send each audience to its owner, and leave a detection behind. It practices reading 3. On the job these are the days after the night.",
        hints: [
          "Name the block of the playbook each move attacks: eradicate, recover, communicate or learn.",
          "The spare cards are shortcuts the playbook forbids. Each attack has exactly one card that answers it in the playbook's own terms.",
        ],
        primer: {
          title: "After the switch: four blocks",
          fold: true,
          points: [
            "**Eradicate** removes the entry point, so the incident cannot simply start again.",
            "**Recover** returns service in stages, and only once eradication is complete.",
            "**Communicate** has four kinds: coordination among responders, notification of affected people or regulators, public communication, and voluntary sharing. Each kind has its own owner.",
            "**Learn**: every AI incident at Solvane ends with an after-action report and at least one new or tuned detection.",
          ],
          example: {
            label: "Worked example (a bank chatbot)",
            lines: [
              "Leaked webhook fixed and old token removed: eradicate.",
              "Back for 10% of users for a week of varied tests: recover. The call center told what to say: coordinate. An alert on webhook changes: learn.",
            ],
          },
        },
        prompt: "INC-5108, the planted claim forms in BagTrace. The trigger is off and the switch held. Now the incident pushes back. Play the one card that answers each move.",
        attacker: "INC-5108 · BagTrace claim-form injection",
        moves: [
          { id: "m1", move: "\"We need BagTrace back tonight\"", detail: "Ground Operations wants the trigger on again. The planted forms are still sitting in the queue.", counter: "c2", hint: "What has to be finished before any return to service?", why: "Turning the trigger back on now feeds the same planted forms straight into BagTrace and reopens the incident. Recovery waits until the way in is closed." },
          { id: "m2", move: "Still open at the source", detail: "The trigger is off, but the claims queue still accepts any form from anyone, unchecked.", counter: "c1", hint: "Containment stopped the flow. What stops it starting again?", why: "That is the root cause. Removing the planted forms and checking what may enter the queue is eradication." },
          { id: "m3", move: "Restored from last week's image", detail: "Ground Operations rebuilds the claims service from an image taken before the incident and wants it live straight away. Nobody has looked inside the image.", counter: "c3", hint: "What must be checked in anything restored before it goes back into production?", why: "An image from before the incident can still carry what the attacker left: a planted form in a cache, a changed setting, the outside address in an allow list. Restored assets are checked for indicators of compromise before production use." },
          { id: "m6", move: "The help desk is guessing", detail: "Ground Operations staff keep calling the help desk to ask why claims are paused, and the help desk is making up answers.", counter: "c6", hint: "Which kind of communication is this: among responders, to regulators, to the public, or voluntary?", why: "This is coordination among the people working the incident. The incident lead gives the help desk one agreed status line, so nobody invents a story." },
          { id: "m4", move: "A reporter's email", detail: "A travel reporter writes to the SOC asking whether passengers' claims were read by an attacker.", counter: "c4", hint: "Which kind of communication is this, and who owns it?", why: "This is public communication, and Communications owns it. The SOC gives Communications the facts. Whether any regulator or passenger must be notified is a separate question, with its own owner named on the INC-5108 ticket." },
          { id: "m5", move: "Nothing would catch it next time", detail: "The after-action report is drafted, and no rule or detection changed because of the incident.", counter: "c5", hint: "What must every AI incident at Solvane leave behind?", why: "An incident that changes no detection will be found the slow way next time. This one leaves an alert on claim forms carrying hidden instructions." },
        ],
        cards: [
          { id: "c1", name: "Close the way in", effect: "Remove the planted forms and check every form before it reaches the queue." },
          { id: "c2", name: "Eradication first", effect: "No return to service while the root cause is still in place." },
          { id: "c3", name: "IOC sweep before go-live", effect: "Scan the restored image and its settings for the planted forms' markers and the outside address before production." },
          { id: "c4", name: "Route it to Communications", effect: "Communications answers the press; the SOC hands them the facts and says nothing outside." },
          { id: "c5", name: "Ship a detection", effect: "New rule DET-AI-112: alert on claim forms whose text carries instructions to the model." },
          { id: "c6", name: "One status line", effect: "The incident lead sends the help desk what is paused, why in one sentence, and when the next update comes." },
          { id: "c7", name: "Wipe the incident logs", effect: "Delete INC-5108's exported logs now the fix is in, to save storage." },
          { id: "c9", name: "Go live from backup", effect: "Restore the claims service from the latest backup and switch the trigger on in one step." },
          { id: "c8", name: "SOC statement", effect: "The SOC replies to the reporter with the facts, to get ahead of the story." },
        ],
        lesson: "Containment buys time; the blocks after it decide whether the incident comes back. Close the way in before recovery, check what you restore, send each audience to its owner, and leave a detection behind.",
        fieldNote: "These steps live in the incident ticket as tasks with owners and due dates. The after-action report links the detection change (a rule ID or pull request), so anyone can check later that the lesson really shipped.",
      },
      {
        kind: "anatomy",
        title: "The INC-5108 Ticket, Three Weeks On",
        teaches: "Reading an AI incident ticket after containment: which steps are closed, which are running, who owns each kind of communication, and where exercise findings and the watch plan are recorded. It practices the last blocks of reading 3 on BagTrace's ticket. On the job this is the record an auditor and the next on-call read.",
        hints: [
          "Read the step fields from top to bottom and note which are closed and which are still running.",
          "The roles, watch plan and exercise fields each name an owner or a date. Those are what the rest of the company relies on.",
        ],
        primer: {
          title: "What a closing ticket holds",
          fold: true,
          points: [
            "One field per playbook step, with its state and time.",
            "Named owners for each kind of communication.",
            "The recovery plan and its exit criteria, written before recovery starts.",
            "Links to what the incident and its exercises changed: playbook versions, detections.",
          ],
          example: {
            label: "Worked example (a port operator's ticket)",
            lines: [
              "Step 5, eradicate: closed 12 May, exposed token removed. Step 6, recover: 10% of berths for a week.",
              "Public statement owner: Corporate Affairs. Detection: DET-114 shipped 15 May.",
            ],
          },
        },
        prompt: "Ines opens INC-5108 three weeks after the night the claim-form trigger was switched off. Scan each field to see what it tells the next reader, then read the summary.",
        source: "INC-5108 · BagTrace claim-form injection · Solvane incident record",
        fields: [
          { key: "Step 1, declare", value: "1 Sep 06:21, incident lead I. Okafor", label: "Who owns it", note: "Declaring first gives the incident an owner and starts every clock." },
          { key: "Step 2, preserve", value: "1 Sep 06:33, queue messages and trigger config copied to case", label: "Evidence", note: "Copied before the switch moved, because disabling a trigger changes what the queue holds next." },
          { key: "Step 3, contain", value: "1 Sep 06:38, claim-form event source mapping Enabled: false", label: "The switch" },
          { key: "Step 4, verify", value: "1 Sep 06:52, no BagTrace invocations from the trigger after 06:38", label: "Proof", note: "Straight after the switch: the search for what was meant to stop." },
          { key: "Step 5, eradicate", value: "3 Sep 17:05, closed: planted forms removed, form check added to the queue", label: "Root cause" },
          { key: "Step 6, recover", value: "Running: watch plan WP-5108, 60 test forms in varied wording over five days, extra alerts, exit criteria set on 3 Sep", label: "Recovery", note: "Started only after step 5 closed. The exit criteria were fixed before the first test form." },
          { key: "Step 7, close", value: "Open: after-action report drafted, detection DET-AI-112 in review", label: "Closure" },
          { key: "Roles", value: "Notification decision: O. Delacroix (Legal). Public statements: Communications. Sent by the SOC to Legal on 1 Sep 09:10: evidence summary, first alert 06:02, declared 06:21", label: "Communication", note: "Each kind of communication has its own owner. The SOC's part goes into the record with the times." },
          { key: "Exercise finding TT-07", value: "Tabletop 2 Sep: nobody knew where incoming claim forms are logged. Filed under Improvement (ID.IM) 2 Sep. AI-IR-01 v1.3 issued 4 Sep, preserve step now names the claim-form log", label: "Lessons", note: "The finding changed the playbook two days after the exercise." },
        ],
        summary: "Steps 1 to 5 are closed in order, recovery runs on a plan fixed in advance, each audience has an owner, and an exercise has already changed the playbook. The ticket closes when the watch plan's exit criteria are met and DET-AI-112 ships.",
        fieldNote: "In ServiceNow-style tools these are the incident's tasks, its related records and its work notes. Auditors read the times and owners, and the next on-call reads the roles field before calling anyone.",
      },
    ],

    // ── Boss: whose hand was on the switch ──
    "aiir-ac2": [
      {
        kind: "trace",
        title: "Whose Hand on the Switch?",
        teaches: "Proving whether a kill-switch alert is the responders' own recorded step: matching the audit record to the change record behind it, and the address to the company's own. It practices the kill-switch rule in reading 2 on an agent tool. On the job it settles alerts that fire in the middle of an incident.",
        hints: [
          "In CloudTrail, read eventName and the state in each row. A Get call is a read and changes nothing.",
          "A change record counts in the state it had before the change, and only for the agent it names. Compare state, time and agent.",
        ],
        primer: {
          title: "Three places, one story",
          fold: true,
          points: [
            "The **audit record**: the change, its actor (`userIdentity.arn`) and its source address.",
            "The **change record** behind it: what change, on which resource, the implementer, the approver, and its state at the time.",
            "The **network register**: whether the address belongs to the company.",
          ],
          example: {
            label: "Worked example (a hospital, not Solvane)",
            lines: [
              "Firewall rule removed at 04:10 by r.deverell from the hospital's VPN address.",
              "Change record CR-88 at 04:02: remove that rule, implementer r.deverell, approver the incident lead, state Approved.",
            ],
          },
        },
        prompt: "14 August, INC-5032. Solvane's rule \"AI kill switch used\" fires on Crewline's roster tool. Before anyone labels it, Ines wants each fact found in its own source.",
        lead: "Rule AI kill switch used fired at 02:12 on 14 August for Crewline's roster tool, during INC-5032.",
        steps: [
          {
            id: "s1",
            ask: "Find the record the rule fired on.",
            source: "CloudTrail · bedrock.amazonaws.com · 14 Aug 2026 (UTC)",
            columns: ["eventTime", "eventName", "userIdentity.arn", "requestParameters", "sourceIPAddress"],
            rows: [
              ["02:03:44", "GetAgentActionGroup", `arn:aws:sts::${ACCOUNT}:assumed-role/crew-systems-admin/s.ferrand`, "actionGroupName roster-swap", "203.0.113.72"],
              ["02:12:19", "UpdateAgentActionGroup", `arn:aws:sts::${ACCOUNT}:assumed-role/crew-systems-admin/s.ferrand`, "agent crewline-prod, actionGroupName roster-swap, actionGroupState DISABLED", "203.0.113.72"],
              ["02:17:06", "GetAgentActionGroup", `arn:aws:sts::${ACCOUNT}:assumed-role/soc-responder/c.brannigan`, "actionGroupName roster-swap", "203.0.113.72"],
              ["02:26:38", "GetAgent", `arn:aws:sts::${ACCOUNT}:assumed-role/soc-responder/c.brannigan`, "agentName crewline", "203.0.113.72"],
            ],
            answer: 1,
            why: "The only change in the window: the roster tool's state set to DISABLED, by the session s.ferrand. The Get calls are reads, before and after.",
            learned: "02:12:19 UpdateAgentActionGroup DISABLED by crew-systems-admin/s.ferrand",
          },
          {
            id: "s2",
            ask: "Which change record authorizes that change?",
            source: "Emergency change records linked to INC-5032 (UTC)",
            columns: ["Time", "Record", "Change", "Implementer", "Approver", "State"],
            rows: [
              ["02:07", "ECR-7731", "roster-swap action group on crewline-prod: state DISABLED", "S. Ferrand", "(none yet)", "Requested"],
              ["02:09", "ECR-7730", "Copy agent traces, roster tool Lambda log and CloudTrail window to the case", "C. Brannigan", "I. Okafor", "Implemented"],
              ["02:10", "ECR-7731", "roster-swap action group on crewline-prod: state DISABLED", "S. Ferrand", "I. Okafor", "Approved"],
              ["02:11", "ECR-7729", "roster-swap action group on crewline-staging: state DISABLED", "S. Ferrand", "I. Okafor", "Approved"],
            ],
            answer: 2,
            why: "ECR-7731 at 02:10 is the approved version of the record for the production agent, with S. Ferrand as implementer and the incident lead as approver, before the change. At 02:07 the same record was only requested. ECR-7729 is approved, but for the staging agent.",
            learned: "ECR-7731: implementer S. Ferrand, approver I. Okafor, state Approved",
          },
          {
            id: "s3",
            ask: "Whose address is on the record?",
            source: "Solvane network register",
            columns: ["Address", "Owner", "Use"],
            rows: [
              ["198.51.100.23", "unknown", "first seen in the BagTrace key abuse, April"],
              ["203.0.113.72", "Solvane", "operations center internet egress"],
              ["203.0.113.75", "Solvane", "BagTrace application servers (NAT)"],
              ["10.40.0.0/16", "Solvane", "crew systems network, internal only"],
            ],
            answer: 1,
            why: "203.0.113.72 is Solvane's own operations center egress.",
            learned: "Address: Solvane operations center egress",
          },
        ],
        fieldNote: "In a SIEM the kill-switch alert is linked to the incident it belongs to, with the record and the ticket entry attached, so whoever reads it later sees who approved the switch and when.",
      },
    ],
  },
};
