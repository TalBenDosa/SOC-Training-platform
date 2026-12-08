/**
 * ad-change-evidence (IR track): the room's practical mission.
 *
 *  - iradc-mx1 (SIGNATURE) "One Object, Three DCs": the learner merges the borrowed admin account's
 *    history from two DCs' logs, replication metadata and the Deleted Objects entry into one timeline
 *    keyed on the object, not its name, and writes the timeline rows for the case.
 */
import type { MissionTask } from "../types";

const MENTOR = "Corin Ottery";

export const IRADC_MX1: MissionTask = {
  type: "mission",
  id: "iradc-mx1",
  heading: "One Object, Three DCs",
  mentor: MENTOR,
  story: "25 November, 11:00 UTC. The account that edited the Workstation Baseline GPO no longer exists, it was renamed once before that, and its records sit on two different DCs. Corin hands you four extracts: \"One object, one timeline. Key it on what never changes, put every row on its DC, and tell me who did what and for how long it lived.\"",
  objective: "Merge the account's records from two DCs, the replication metadata and Deleted Objects into one timeline keyed on the object, then write the timeline rows.",
  artifacts: [
    {
      id: "dc03",
      title: "TWB-DC03 Security export, account events, 24 to 25 November (TimeCreated UTC)",
      format: "mono",
      body: [
        "2026-11-24T23:09:12.104Z EventID=4720 Computer=TWB-DC03.tollandwater.example EventRecordID=3318611 TargetUserName=twb.patch01 TargetSid=S-1-5-21-2687246235-1825977655-3919906029-6114 SubjectUserName=svc_wqsync SubjectLogonId=0x91c4e27",
        "2026-11-24T23:12:47.588Z EventID=4781 Computer=TWB-DC03.tollandwater.example EventRecordID=3318690 OldTargetUserName=twb.patch01 NewTargetUserName=adm.twbpatch TargetSid=S-1-5-21-2687246235-1825977655-3919906029-6114 SubjectUserName=svc_wqsync SubjectLogonId=0x91c4e27",
        "2026-11-24T23:16:30.441Z EventID=4728 Computer=TWB-DC03.tollandwater.example EventRecordID=3318842 MemberName=CN=adm.twbpatch,OU=IT Admins,DC=tollandwater,DC=example MemberSid=S-1-5-21-2687246235-1825977655-3919906029-6114 TargetUserName=Domain Admins SubjectUserName=svc_wqsync SubjectLogonId=0x91c4e27",
        "2026-11-25T00:20:14.771Z EventID=4726 Computer=TWB-DC03.tollandwater.example EventRecordID=3321907 TargetUserName=adm.twbpatch TargetSid=S-1-5-21-2687246235-1825977655-3919906029-6114 SubjectUserName=svc_wqsync SubjectLogonId=0x93a0d51",
      ].join("\n"),
    },
    {
      id: "dc02",
      title: "SIEM, TWB-DC02 (TimeCreated UTC)",
      format: "mono",
      body: "2026-11-24T23:41:07.226Z EventID=5136 Computer=TWB-DC02.tollandwater.example EventRecordID=9174406 SubjectUserName=adm.twbpatch SubjectUserSid=S-1-5-21-2687246235-1825977655-3919906029-6114 ObjectDN=CN={75DE4CB3-3CA5-4C6B-A3F2-74E1A53146AB},CN=Policies,CN=System,DC=tollandwater,DC=example AttributeLDAPDisplayName=versionNumber AttributeValue=196637 OperationType=%%14674",
    },
    {
      id: "meta",
      title: "TWB-DC01: Get-ADReplicationAttributeMetadata -ShowAllLinkedValues on CN=Domain Admins (member values, extract; times UTC)",
      format: "mono",
      body: [
        "AttributeName                                : member",
        "AttributeValue                               : CN=adm.twbpatch\\0ADEL:21ad1952-8e14-47b3-9a0d-b30c25008213,CN=Deleted Objects,DC=tollandwater,DC=example",
        "FirstOriginatingCreateTime                   : 2026-11-24 23:16:30",
        "LastOriginatingDeleteTime                    : 2026-11-25 00:20:14",
        "Version                                      : 2",
        "LastOriginatingChangeDirectoryServerIdentity : CN=NTDS Settings,CN=TWB-DC03,CN=Servers,CN=Eastbrook,CN=Sites,CN=Configuration,DC=tollandwater,DC=example",
      ].join("\n"),
    },
    {
      id: "del",
      title: "Get-ADObject -IncludeDeletedObjects -Filter 'isDeleted -eq $true' -Properties * (extract)",
      format: "mono",
      body: [
        "DistinguishedName : CN=adm.twbpatch\\0ADEL:21ad1952-8e14-47b3-9a0d-b30c25008213,CN=Deleted Objects,DC=tollandwater,DC=example",
        "ObjectGUID        : 21ad1952-8e14-47b3-9a0d-b30c25008213",
        "objectSid         : S-1-5-21-2687246235-1825977655-3919906029-6114",
        "sAMAccountName    : adm.twbpatch",
        "lastKnownParent   : OU=IT Admins,DC=tollandwater,DC=example",
        "whenCreated       : 11/24/2026 23:09:12",
        "whenChanged       : 11/25/2026 00:20:14",
        "memberOf          : {CN=Domain Admins,CN=Users,DC=tollandwater,DC=example}",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "merge", xp: 40,
      prompt: "1. Tie every row to the same object by its SID or GUID, not by its name.\n2. Note on which DC each audit record was written.\n3. Answer from the merged rows.",
      artifactIds: ["dc03", "dc02", "meta", "del"],
      fields: [
        {
          id: "born", label: "The name the account was created under", format: "text",
          accept: ["twb.patch01"],
          coach: "A search for the current name misses the creation. Follow the SID back to the 4720, and read the 4781.",
        },
        {
          id: "life", label: "How many whole minutes did the account exist?", format: "int", tolerance: 1,
          accept: ["71"],
          coach: "From the 4720 (or whenCreated) to the 4726 (or whenChanged on the deleted object).",
        },
        {
          id: "dcs", label: "Which DCs hold the audit records of changes to this account?", format: "choice",
          options: ["Only the DC the SIEM never collected", "Two DCs: the one the SIEM never collected and one head office DC", "All three DCs, because changes replicate", "Only the DC that holds the metadata"],
          accept: ["Two DCs: the one the SIEM never collected and one head office DC"],
          coach: "An audit record lives only on the DC that made the originating write. Metadata on a DC is not an audit record.",
          traps: [
            { value: "All three DCs, because changes replicate", say: "Data replicates; audit records do not. A DC that only applied a replicated update has no record of who made it." },
            { value: "Only the DC the SIEM never collected", say: "The GPO edit by this account was an originating write on a head office DC, and its audit record is there." },
          ],
        },
        {
          id: "actor", label: "The account that created, renamed, promoted and deleted it", format: "account",
          accept: ["svc_wqsync", "TOLLANDWB\\svc_wqsync"],
          coach: "Read SubjectUserName on the account events.",
        },
      ],
      hint: "Names change and DCs differ; the SID and the GUID do not. Start from the deleted object and walk outward.",
      where: "Deleted object: ObjectGUID, objectSid, whenCreated, whenChanged. DC03 rows: TargetSid, the 4781's old and new names, SubjectUserName. DC02 row: SubjectUserSid. Metadata: create and delete times and the originating DC.",
      worked: "SID ...-6114 and GUID 21ad1952-8e14-47b3-9a0d-b30c25008213 tie every row. Created as twb.patch01 at 23:09:12 on TWB-DC03 by svc_wqsync, renamed to adm.twbpatch at 23:12:47, added to Domain Admins at 23:16:30 (DC03; metadata agrees, originating DC TWB-DC03), used to edit the Workstation Baseline GPO at 23:41:07 on TWB-DC02, deleted at 00:20:14 on DC03 by svc_wqsync. Lifetime 71 minutes. Audit records: TWB-DC03 and TWB-DC02.",
      debrief: "A search for adm.twbpatch in the SIEM would have found one row, on TWB-DC02. Keying on the SID found the creation under another name, the promotion and the deletion on the DC the SIEM never collected, and the metadata confirmed the times without depending on any log.",
    },
    {
      kind: "report", id: "rows", xp: 30,
      prompt: "Write the object's timeline for the case file: one row per change, each with UTC time, DC, actor and change. Then one line on what must be preserved.",
      slots: [
        {
          id: "timeline", label: "Timeline of objectGUID 21ad1952-8e14-47b3-9a0d-b30c25008213", maxWords: 110, placeholder: "23:09:12 TWB-DC03 svc_wqsync created twb.patch01 (4720) ...",
          checks: [
            { label: "Creation at 23:09", anyOf: ["23:09"] },
            { label: "Rename at 23:12", anyOf: ["23:12"] },
            { label: "Domain Admins at 23:16", anyOf: ["23:16"] },
            { label: "GPO edit at 23:41", anyOf: ["23:41"] },
            { label: "Deletion at 00:20", anyOf: ["00:20"] },
            { label: "Names TWB-DC02 for the GPO edit", anyOf: ["TWB-DC02", "DC02"] },
          ],
        },
        {
          id: "preserve", label: "What to preserve now", maxWords: 40, placeholder: "Which object, where, why now",
          checks: [
            { label: "Preserves the deleted object", anyOf: ["Deleted Objects", "deleted object", "Recycle Bin", "21ad1952"] },
            { label: "Preserves TWB-DC03's log", anyOf: ["TWB-DC03", "DC03"] },
          ],
        },
      ],
      solution: {
        slots: {
          timeline: "23:09:12 TWB-DC03 svc_wqsync created twb.patch01 (4720). 23:12:47 TWB-DC03 svc_wqsync renamed it adm.twbpatch (4781). 23:16:30 TWB-DC03 svc_wqsync added it to Domain Admins (4728; metadata agrees). 23:41:07 TWB-DC02 adm.twbpatch edited the Workstation Baseline GPO (5136). 00:20:14 TWB-DC03 svc_wqsync deleted it (4726).",
          preserve: "Keep the deleted object in Deleted Objects (do not restore or purge it) and export TWB-DC03's Security log again before it rolls over.",
        },
      },
      hint: "One line per row, in time order. The checklist looks for each time and the DC of the GPO edit.",
      where: "Your merged rows from the previous step.",
      worked: "23:09:12 DC03 svc_wqsync 4720 twb.patch01 created; 23:12:47 DC03 4781 renamed adm.twbpatch; 23:16:30 DC03 4728 Domain Admins; 23:41:07 DC02 adm.twbpatch 5136 GPO versionNumber; 00:20:14 DC03 svc_wqsync 4726 deleted. Preserve the deleted object and TWB-DC03's log.",
      debrief: "A per-object timeline with its DC on every row lets the next reader go straight to the record. The deleted object still carries its group membership for 180 days and is evidence in its own right.",
    },
  ],
};
