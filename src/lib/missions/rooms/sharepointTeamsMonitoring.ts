/**
 * Room "sharepoint-teams-monitoring": a sharing audit on the Finance site.
 *
 *   spt-mx1  who could open the pay bands file and who did: Anyone links created this month, the
 *            outside use of the link, the guest added to the team, what the guest opened, and the
 *            link to revoke first                                                     (fields)
 *
 * Rows are Microsoft Sentinel OfficeActivity (Unified Audit Log) columns. A KQL version over a
 * mission dataset needs a registry entry in src/lib/missions/datasets/index.ts (shared file).
 * Answers are server-side.
 */
import type { MissionTask } from "../types";

const SITE = "https://wrenhall.sharepoint.com/sites/Finance";
const GUEST = "k.amari_brightpath-advisory.example#EXT#@wrenhall.example";

const ROWS = [
  "OfficeActivity, 2026-05-01 to 2026-05-20, OfficeWorkload in (SharePoint, MicrosoftTeams)",
  "TimeGenerated     OfficeWorkload  Operation                 UserId                          Site_Url / TeamName                 SourceFileName              ClientIP        TargetUserOrGroupName",
  `05-02 08:14:22  SharePoint  AnonymousLinkCreated      j.marsh@wrenhall.example       ${SITE}  Holiday Rota 2026.xlsx       10.30.4.21      -`,
  `05-06 16:40:09  SharePoint  CompanyLinkCreated        p.ngata@wrenhall.example       ${SITE}  Budget Template.xlsx         10.30.4.40      -`,
  `05-12 17:52:31  SharePoint  AnonymousLinkCreated      j.marsh@wrenhall.example       ${SITE}  Pay Bands 2026.xlsx          10.30.4.21      -`,
  `05-12 17:53:05  SharePoint  AnonymousLinkUsed         anonymous                       ${SITE}  Pay Bands 2026.xlsx          10.30.4.21      -`,
  `05-13 07:09:48  SharePoint  AnonymousLinkUsed         anonymous                       ${SITE}  Pay Bands 2026.xlsx          203.0.113.157   -`,
  `05-13 07:11:02  SharePoint  AnonymousLinkUsed         anonymous                       ${SITE}  Pay Bands 2026.xlsx          203.0.113.157   -`,
  `05-14 09:30:17  SharePoint  SharingInvitationCreated  j.marsh@wrenhall.example       ${SITE}  Board Pack Q1.pptx           10.30.4.21      k.amari@brightpath-advisory.example`,
  `05-14 09:31:40  MicrosoftTeams  MemberAdded          j.marsh@wrenhall.example       Finance Leadership                  -                            10.30.4.21      ${GUEST}`,
  `05-15 11:02:55  SharePoint  FileAccessed              ${GUEST}  ${SITE}  Board Pack Q1.pptx           198.51.100.12   -`,
  `05-15 11:04:12  SharePoint  FileAccessed              ${GUEST}  ${SITE}  Pay Bands 2026.xlsx          198.51.100.12   -`,
  `05-15 11:06:40  SharePoint  FileAccessed              ${GUEST}  ${SITE}  Restructure Options.docx     198.51.100.12   -`,
  `05-18 14:22:07  SharePoint  AnonymousLinkCreated      r.boateng@wrenhall.example     https://wrenhall.sharepoint.com/sites/Marketing  Brochure Draft.pdf  10.30.6.11  -`,
].join("\n");

const REVOKE = [
  "The Anyone link on Pay Bands 2026.xlsx",
  "The Anyone link on Holiday Rota 2026.xlsx",
  "The company-wide link on Budget Template.xlsx",
  "The guest's membership of Finance Leadership",
];

export const SPT_MX1: MissionTask = {
  type: "mission",
  id: "spt-mx1",
  heading: "Sharing Audit: Who Can Open the Pay Bands File?",
  mentor: "Annika Bergström, Collaboration Security Lead",
  story: "HR at Wrenhall Architects heard that next year's pay bands were discussed outside the company. Annika exports three weeks of SharePoint and Teams audit rows for the Finance site. \"Two questions, always: who could open it, and who did. Links first, then people.\"",
  objective: "List the Anyone links on the Finance site, find the outside use, the guest and what the guest opened, and pick what to revoke first.",
  artifacts: [{ id: "ual", title: "OfficeActivity export (Unified Audit Log)", format: "mono", body: ROWS }],
  steps: [
    {
      kind: "fields", id: "audit", xp: 50,
      prompt: "1. Find every Anyone link created on the Finance site this month.\n2. Find where the pay bands link was used from outside the company.\n3. Find the guest added to the Team.\n4. List the files that guest opened.\n5. Choose what to revoke first.",
      artifactIds: ["ual"],
      fields: [
        {
          id: "links", label: "Files on the Finance site with an Anyone link (comma separated)", format: "set", item: "text",
          accept: ["Pay Bands 2026.xlsx", "Holiday Rota 2026.xlsx"],
          coach: "AnonymousLinkCreated is the Anyone link. Check Site_Url too.",
          traps: [
            { value: "Budget Template.xlsx", item: true, say: "CompanyLinkCreated is a link for people in the organization only: not an Anyone link." },
            { value: "Brochure Draft.pdf", item: true, say: "That Anyone link is on the Marketing site." },
          ],
        },
        {
          id: "ip", label: "Outside address that used the pay bands link", format: "ip", accept: ["203.0.113.157"],
          coach: "AnonymousLinkUsed rows for Pay Bands 2026.xlsx, from an address that is not Wrenhall's.",
          traps: [{ value: "10.30.4.21", say: "That is j.marsh testing the link from the office network, 34 seconds after creating it." }],
        },
        {
          id: "guest", label: "Guest added to the Team (as the invitation names them)", format: "email", accept: ["k.amari@brightpath-advisory.example"],
          coach: "The #EXT# account in MemberAdded is the guest's address with @ replaced by _, inside your tenant.",
        },
        {
          id: "opened", label: "Files the guest opened (comma separated)", format: "set", item: "text",
          accept: ["Board Pack Q1.pptx", "Pay Bands 2026.xlsx", "Restructure Options.docx"],
          coach: "FileAccessed rows whose UserId is the #EXT# account.",
        },
        {
          id: "revoke", label: "Revoke first", format: "choice", options: REVOKE, accept: [REVOKE[0]],
          coach: "Which access needs no account at all and has already been used from outside?",
          traps: [{ value: REVOKE[3], say: "The guest is a named account you can review with the business owner. The Anyone link works for whoever has the URL, and it has already been used from outside." }],
        },
      ],
      hint: "Links first (who could open), then FileAccessed and AnonymousLinkUsed (who did).",
      where: "Operation AnonymousLinkCreated with the Finance Site_Url; AnonymousLinkUsed with an outside ClientIP; MemberAdded's TargetUserOrGroupName; FileAccessed by the #EXT# account.",
      worked: "Anyone links on Finance: **Pay Bands 2026.xlsx** and **Holiday Rota 2026.xlsx** (Budget Template is a company link; the brochure is on Marketing). The pay bands link was used twice from **203.0.113.157** on 05-13. j.marsh invited **k.amari@brightpath-advisory.example** and added the guest to Finance Leadership; the guest opened **Board Pack Q1.pptx, Pay Bands 2026.xlsx and Restructure Options.docx**, the last one never shared directly but reachable through the team. **Revoke the pay bands Anyone link first**, then review the guest with the Finance owner.",
      debrief: "An Anyone link records its use as 'anonymous', so the ClientIP is all you have; a guest leaves a name. Team membership quietly widens a guest's reach to everything the team's site holds, which is how a file that was never shared with them got opened.",
    },
  ],
};
