/**
 * ai-unauthorized-data-access, wave 2 signature: from a week of oversharing hits to a remediation
 * list. The learner sorts the hits (permission gap, authorized, blocked, public by design, stolen
 * account), produces the sites to fix and the group to remove, and writes the hand-off to incident
 * response and the note to the site owners. Applies aidat-r2 (Permission Problem or Stolen Account)
 * and aidat-r3 (Closing the Gap).
 */
import type { MissionTask } from "../types";

const HITS = [
  "Rule: Copilot read from HR, Finance or Planning sites · CopilotInteraction AccessedResources · 9 to 13 November (UTC)",
  "Labels: a47d09e2-... = Official · 3e8b1c40-... = Official-Sensitive",
  "",
  "#  CreationTime          UserId (department)              ClientIP / ClientRegion   site               Name                               Label         Status",
  "1  2026-11-09 10:12:05   t.nowak (Leisure)                203.0.113.18 / GB          HR-Casework        Staff-Pay-Bands-2026.xlsx          3e8b1c40-...  success",
  "2  2026-11-09 11:40:51   g.pugh (Parks)                   203.0.113.18 / GB          HR-Casework        Grievance-Log-2026.xlsx            3e8b1c40-...  failure, PolicyDetails: Copilot - exclude Official-Sensitive",
  "3  2026-11-10 09:40:17   s.khan (Finance, Payroll team)   203.0.113.18 / GB          Finance-Payroll    Payroll-Run-November.xlsx          3e8b1c40-...  success",
  "4  2026-11-11 14:22:38   l.ortiz (Planning)               203.0.113.18 / GB          Finance-Payroll    Supplier-Payments-Q3.xlsx          3e8b1c40-...  success",
  "5  2026-11-12 15:03:12   m.doyle (Housing)                203.0.113.18 / GB          Planning-Apps      Planning-Register-2026.xlsx        a47d09e2-...  success",
  "6  2026-11-13 02:41:09   p.lund (Housing)                 198.51.100.140 / NL        HR-Casework        Staff-Home-Addresses.xlsx          3e8b1c40-...  success",
  "7  2026-11-13 02:41:09   p.lund (Housing)                 198.51.100.140 / NL        Finance-Payroll    Bank-Mandates-2026.xlsx            3e8b1c40-...  success",
  "8  2026-11-13 02:43:55   p.lund (Housing)                 198.51.100.140 / NL        IT-Infrastructure  VPN-Remote-Access-Setup.docx       (none)        success",
  "",
  "p.lund: usual ClientIP 203.0.113.18 / GB, working hours 08:00 to 17:00; 14 conversations between 02:38 and 02:52 on 13 November.",
  "SharePoint FileAccessed, p.lund, 13 November: 02:58:20 from 198.51.100.140, VPN-Remote-Access-Setup.docx",
].join("\n");

const DAG = [
  "SharePoint data access governance report: sites shared with \"Everyone except external users\" (EEEU)",
  "",
  "site               shared with EEEU   site owner        owning group           purpose",
  "HR-Casework        yes                h.bain (HR)       HR Casework Team       employee relations cases",
  "Finance-Payroll    yes                f.ahmed (Finance) Payroll Team           payroll and supplier payments",
  "Planning-Apps      yes                r.cole (Planning) Planning Officers       public planning register, published weekly on the council website",
  "IT-Infrastructure  no                 j.tse (IT)        IT Operations, Housing Systems Admins   network and remote access documentation",
].join("\n");

export const AIDAT_REMEDIATE: MissionTask = {
  type: "mission",
  id: "aidat-mx1",
  heading: "From a Week of Hits to a Remediation List",
  mentor: "Nadia Brennan, Information Governance Lead, Mirefield Council",
  story: "Friday. A week of hits from the Copilot read rule, and the SharePoint report the administrator ran this morning. Nadia wants the remediation list for the site owners by the end of the day, and anything that is not a permission problem in incident response's hands now.",
  objective: "Sort the hits, name the sites and the group to fix, find the account that is not oversharing, and write the hand-off and the owner note.",
  artifacts: [
    { id: "hits", title: "The week's hits", format: "mono", body: HITS },
    { id: "dag", title: "Data access governance report", format: "mono", body: DAG },
  ],
  steps: [
    {
      kind: "fields",
      id: "sort",
      xp: 35,
      prompt: "1. For each hit, decide: authorized, blocked, public by design, permission gap, or possible stolen account.\n2. List the sites whose permissions must change because of a real gap.\n3. Name the group to remove and the account to hand to incident response.",
      artifactIds: ["hits", "dag"],
      fields: [
        {
          id: "sites", label: "Sites whose permissions must change", format: "set", item: "text",
          placeholder: "Site names, separated by commas",
          accept: ["HR-Casework", "Finance-Payroll"],
          coach: "A site needs a fix when someone outside its owning group read sensitive content through the organization-wide share, and the content is not meant to be public.",
          traps: [
            { value: "Planning-Apps", item: true, say: "Planning-Apps is shared with everyone on purpose: it holds the public register, labeled Official." },
            { value: "IT-Infrastructure", item: true, say: "IT-Infrastructure is not shared with EEEU. A Housing account reaching it at 02:43 is not a permission gap; look at who is behind that account." },
          ],
        },
        {
          id: "group", label: "The group the owners must remove from those sites", format: "choice",
          options: ["Everyone except external users", "Everyone", "All Company members", "Site visitors"],
          accept: ["Everyone except external users"],
          coach: "The report's title names the group that gives every employee access.",
        },
        {
          id: "ir", label: "The account to hand to incident response", format: "account",
          accept: ["p.lund"],
          coach: "Origin, time, breadth and pace: whose hits break all four at once?",
          traps: [
            { value: "l.ortiz", say: "Office address, working hours, one file on one theme: a real user through a permission gap." },
            { value: "t.nowak", say: "Office address, working hours, one file: a permission gap, not a stolen account." },
          ],
        },
      ],
      hint: "Sort first: owner group member, blocked read, public site, gap, stolen account. Only gaps on sensitive sites go on the list.",
      where: "The department and site columns against the owning groups, the Status column, the purpose column, and the usual address and hours of each account.",
      worked: "Gaps: hit 1 (Leisure reading HR pay bands) and hit 4 (Planning reading supplier payments) mean **HR-Casework** and **Finance-Payroll** must drop **Everyone except external users**. Hit 2 was blocked by the DLP policy; hit 3 is a Payroll Team member; hit 5 is the public register. Hits 6 to 8 are **p.lund** from a new address and country at 02:41, across HR, Finance and IT, 14 conversations in a quarter of an hour, then a direct open of the VPN guide: a possible stolen account.",
      debrief: "The same rule produced five different stories, and only two of them are permission fixes. Sorting before acting keeps the owners' list short and true, and it keeps the one account that needs incident response from being filed as an oversharing ticket.",
    },
    {
      kind: "report",
      id: "notes",
      xp: 30,
      prompt: "Write the two notes. One slot each.",
      slots: [
        {
          id: "handoff", label: "Hand-off to incident response", maxWords: 70, placeholder: "Account, why it is not oversharing, evidence, the file opened directly",
          checks: [
            { label: "Names the account", anyOf: ["p.lund", "lund"] },
            { label: "Gives the new origin (address or country)", anyOf: ["198.51.100.140", "nl", "netherlands", "new address", "unfamiliar"] },
            { label: "Gives the time or the burst", anyOf: ["02:4", "02:5", "night", "14 conversations", "burst"] },
            { label: "Names the file opened directly afterwards", anyOf: ["vpn-remote-access", "vpn"] },
          ],
          forbidden: [
            { pattern: "re:\\boversharing\\b(?![^.]*\\bnot\\b)", say: "This hand-off is about a possible stolen account. If you mention oversharing, say why it does not explain these hits." },
          ],
        },
        {
          id: "owners", label: "Note to the site owners", maxWords: 60, placeholder: "Sites, the group, the fix, the check after it",
          checks: [
            { label: "Names both sites or both owners", anyOf: ["hr-casework", "h.bain"] },
            { label: "Names the second site or owner", anyOf: ["finance-payroll", "f.ahmed"] },
            { label: "Removes the organization-wide group", anyOf: ["everyone except external users", "eeeu"] },
            { label: "Re-runs the hunt to confirm the reads stopped", anyOf: ["re-run", "rerun", "run again", "confirm", "check again"] },
          ],
          forbidden: [
            { pattern: "re:restricted content discovery (alone|only|is enough|fixes)", say: "Restricted Content Discovery only hides content; people with access can still open it. It is a pause, not the fix." },
          ],
        },
      ],
      solution: {
        slots: {
          handoff: "Possible stolen account: p.lund (Housing). On 13 November from 02:38 to 02:52 the assistant ran 14 conversations from 198.51.100.140 in NL, a new address and country outside her hours, across HR, Finance and IT. At 02:58 the same address opened VPN-Remote-Access-Setup.docx directly.",
          owners: "To h.bain (HR-Casework) and f.ahmed (Finance-Payroll): remove Everyone except external users and keep access to the owning team. We will re-run the hunt next week to confirm the reads have stopped.",
        },
      },
      hint: "The hand-off says why this is not a permission problem; the owner note says what changes and how you will check it.",
      where: "Hits 6 to 8, the FileAccessed line, and the owners in the governance report.",
      worked: "Hand-off: p.lund, 13 November 02:38 to 02:52, 14 conversations from 198.51.100.140 (NL, new), HR, Finance and IT; VPN-Remote-Access-Setup.docx opened directly at 02:58.\nOwners: h.bain and f.ahmed remove Everyone except external users from HR-Casework and Finance-Payroll; the hunt is re-run to confirm.",
      debrief: "Two audiences, two jobs. Incident response needs the reasons the account looks taken and the first thing the intruder did outside the assistant. The owners need the one change that fixes access, not a discovery setting that only hides it, and a promise that someone will check.",
    },
  ],
};
