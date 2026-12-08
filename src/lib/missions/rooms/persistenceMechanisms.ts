/**
 * persistence-mechanisms: the room's practical missions.
 *
 *  - persist-mx2 "Which Deployment Wrote It?": before the verdict on the VPN Run key write the
 *    learner matches the write to the deployment calendar (near misses) and names the record.
 *  - persist-mx1 (SIGNATURE) "Sweep the Host for Spare Keys": an autorunsc sweep of the host from
 *    the task-creation event; the learner picks every entry planted in the intrusion window and
 *    writes the eviction plan in the order the last reading teaches.
 */
import type { MissionTask } from "../types";

const MENTOR = "Ines Carvalho";

export const PERSIST_MX2: MissionTask = {
  type: "mission",
  id: "persist-mx2",
  heading: "Which Deployment Wrote It?",
  mentor: MENTOR,
  story: "12 April, 09:02 UTC. The rule for HKLM Run key writes fires on WKS-OPS09: MeridianVPNClient.exe, running as SYSTEM, set Run\\MeridianVPNTray to C:\\Program Files\\Meridian VPN Client\\vpntray.exe at 09:00:44. Ines wants the record behind it before anyone calls it: \"Which deployment covers this host, this product and this hour?\"",
  objective: "Name the deployment record that covers the Run key write on WKS-OPS09, or none.",
  artifacts: [
    {
      id: "deploy",
      title: "Configuration Manager deployments, 12 April (extract; times UTC)",
      format: "mono",
      body: [
        "Deployment | Software                    | Version | Collection                 | Available   | Status",
        "DPL-4498   | Meridian VPN Client         | 11.2    | OPS-Pilot (WKS-OPS01..04)  | 11 Apr 18:00 | Succeeded",
        "DPL-4502   | Meridian VPN Client         | 11.2    | OPS-Wave2 (WKS-OPS05..12)  | 12 Apr 08:30 | In progress",
        "DPL-4507   | Meridian VPN Client         | 11.3    | FIN-All                    | 19 Apr 08:30 | Scheduled",
        "DPL-4503   | 7-Zip                       | 24.08   | OPS-Wave2 (WKS-OPS05..12)  | 12 Apr 12:00 | Scheduled",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Find the deployments of the product that wrote the value.\n2. Keep the one whose collection includes WKS-OPS09 and whose time and status fit a write at 09:00:44.\n3. Enter its ID.",
      artifactIds: ["deploy"],
      fields: [
        {
          id: "dpl", label: "Deployment that covers the write (ID, or none)", format: "text",
          accept: ["DPL-4502"],
          coach: "Product, collection, time and status must all fit the host and the minute.",
          traps: [
            { value: "DPL-4498", say: "Same product and version, but the pilot collection is WKS-OPS01 to 04. WKS-OPS09 is not in it." },
            { value: "DPL-4507", say: "That one targets the finance collection and is not available until 19 April." },
            { value: "DPL-4503", say: "Right collection, wrong product, and it opens at 12:00, three hours after the write." },
            { value: "none", say: "One deployment fits the product, the host range and the hour. Read the collection column again." },
          ],
        },
      ],
      hint: "Four rows, one product appears three times. The collection and the time decide.",
      where: "The Software, Collection, Available and Status columns.",
      worked: "Three rows deploy the VPN client. The pilot covers WKS-OPS01 to 04, the 11.3 rollout is for finance on 19 April, and the wave 2 deployment covers WKS-OPS05 to 12 from 08:30 on 12 April and is in progress at 09:00. The 7-Zip row is a different product.",
      debrief: "A record covers an alert only when host, product and time all fit. Same product is not enough: the pilot row would have let a write on the wrong host close as approved.",
    },
  ],
};

export const PERSIST_MX1: MissionTask = {
  type: "mission",
  id: "persist-mx1",
  heading: "Sweep the Host for Spare Keys",
  mentor: MENTOR,
  story: "WKS-FIN22 is isolated after the SYSTEM task from c.iversen's elevated session at 02:14 on 11 April. The earlier elevation alert on this host fired at 01:52. Before anyone deletes one task and resets one password, Ines runs a full Autoruns sweep with Microsoft entries hidden and hands you the output: \"Find every spare key, not just the one we already know. Then give me the eviction plan.\"",
  objective: "Pick every autostart entry planted in the intrusion window and write the eviction plan in the right order.",
  artifacts: [
    {
      id: "autoruns",
      title: "autorunsc64.exe -accepteula -a * -c -m -s -t on WKS-FIN22 (columns trimmed; Time is the entry's last write, UTC)",
      format: "mono",
      body: [
        "Time,Entry Location,Entry,Enabled,Category,Signer,Image Path,Launch String",
        "2025-11-03 10:12,HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run,MeridianVPNTray,enabled,Logon,(Verified) Meridian Networks Ltd,c:\\program files\\meridian vpn client\\vpntray.exe,\"C:\\Program Files\\Meridian VPN Client\\vpntray.exe\"",
        "2026-03-18 08:40,HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run,Zoom,enabled,Logon,(Verified) Zoom Communications Inc.,c:\\users\\c.iversen\\appdata\\roaming\\zoom\\bin\\zoom.exe,\"C:\\Users\\c.iversen\\AppData\\Roaming\\Zoom\\bin\\Zoom.exe\" --background",
        "2026-04-11 02:14,Task Scheduler,\\WindowsUpdateHelper,enabled,Tasks,(Not verified),c:\\users\\public\\svchelper.exe,C:\\Users\\Public\\svchelper.exe",
        "2025-09-02 14:05,Task Scheduler,\\Meridian\\InventoryScan,enabled,Tasks,(Not verified),c:\\program files\\meridian it\\inventory\\invscan.exe,\"C:\\Program Files\\Meridian IT\\Inventory\\invscan.exe\" /quiet",
        "2026-02-10 09:31,Task Scheduler,\\GoogleUpdateTaskMachineUA,enabled,Tasks,(Verified) Google LLC,c:\\program files (x86)\\google\\update\\googleupdate.exe,\"C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe\" /ua /installsource scheduler",
        "2026-04-11 02:17,HKLM\\System\\CurrentControlSet\\Services,WinHostHelper,enabled,Services,(Not verified),c:\\programdata\\microsoft\\crypto\\winhosthlp.exe,\"C:\\ProgramData\\Microsoft\\Crypto\\winhosthlp.exe\" -k netsvcs",
        "2026-01-21 16:48,HKLM\\System\\CurrentControlSet\\Services,VeeamEndpointBackupSvc,enabled,Services,(Verified) Veeam Software Group GmbH,c:\\program files\\veeam\\endpoint backup\\veeam.endpoint.service.exe,\"C:\\Program Files\\Veeam\\Endpoint Backup\\Veeam.EndPoint.Service.exe\"",
        "2026-04-11 02:21,WMI Database Entries,PerfCounterSync,enabled,WMI,(Not verified),c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe,powershell.exe -nop -w hidden -c \"iex (gc C:\\ProgramData\\pcs.dat -Raw)\"",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "keys", xp: 30,
      prompt: "1. Read each entry's Time against the intrusion window, which opens with the elevation alert.\n2. Check the signer and where the image lives.\n3. List every entry that was planted in the window. 4. Name the category the usual four-place check would have missed.",
      artifactIds: ["autoruns"],
      fields: [
        {
          id: "planted", label: "Entries planted in the intrusion window (Entry names)", format: "set",
          item: "account", accept: ["WindowsUpdateHelper", "WinHostHelper", "PerfCounterSync"],
          coach: "Three entries were written between 02:14 and 02:21 on 11 April, each unsigned and each in a place an installer would not use.",
          traps: [
            { value: "InventoryScan", item: true, say: "Unsigned, yes, but written in September 2025 and installed under Program Files. It predates the intrusion by seven months: note it for IT, do not evict it." },
            { value: "MeridianVPNTray", item: true, say: "Signed by the vendor, installed in Program Files, and written in November 2025." },
          ],
        },
        {
          id: "missed", label: "Category of the planted entry that Run keys, Startup, Tasks and Services checks would all miss", format: "choice",
          options: ["Logon", "Tasks", "Services", "WMI"],
          accept: ["WMI"],
          coach: "Which of the planted entries lives outside all four usual places?",
          traps: [{ value: "Services", say: "Services is one of the four places a basic check covers. The third entry lives somewhere else." }],
        },
      ],
      hint: "Time first, then signer and path. An unsigned entry that predates the intrusion is a finding for IT, not an eviction.",
      where: "The Time, Entry, Category, Signer and Image Path columns.",
      worked: "Three entries fall in the window, all unsigned: the task \\WindowsUpdateHelper at 02:14 (the one from the task-creation event), the service WinHostHelper at 02:17 running from C:\\ProgramData\\Microsoft\\Crypto, and the WMI entry PerfCounterSync at 02:21 running hidden PowerShell. InventoryScan is unsigned but from September 2025 under Program Files. The WMI entry is the one a four-place check misses.",
      debrief: "Deleting only the task you already knew about would have left two ways back in, one of them in WMI where a quick check never looks. A sweep keyed to the intrusion window, not to what is unsigned, is what finds them without evicting the IT inventory tool.",
    },
    {
      kind: "report", id: "plan", xp: 35,
      prompt: "Write the eviction plan for Ines as three short steps, in the order the last reading teaches.",
      slots: [
        {
          id: "contain", label: "1. Contain", maxWords: 35, placeholder: "Keep WKS-FIN22 isolated ...",
          checks: [
            { label: "The host", anyOf: ["WKS-FIN22"] },
            { label: "Keeps it isolated or contained", anyOf: ["isolat", "contain"] },
          ],
        },
        {
          id: "remove", label: "2. Remove every planted entry", maxWords: 70, placeholder: "Delete the task ..., stop and delete the service ..., remove the WMI ...",
          checks: [
            { label: "The scheduled task", anyOf: ["WindowsUpdateHelper"] },
            { label: "The service", anyOf: ["WinHostHelper"] },
            { label: "The WMI entry", anyOf: ["PerfCounterSync"] },
            { label: "Removes the WMI filter, consumer and binding", anyOf: ["binding", "consumer", "filter"] },
            { label: "Re-runs the sweep to prove it", anyOf: ["autoruns", "re-run", "rerun", "sweep again", "re-sweep"] },
          ],
        },
        {
          id: "creds", label: "3. Then credentials", maxWords: 40, placeholder: "Only after removal ...",
          checks: [
            { label: "The account", anyOf: ["c.iversen"] },
            { label: "Resets after removal, not before", anyOf: ["after", "only once", "then"] },
          ],
          forbidden: [{ pattern: "re:\\breset\\b[^.]*\\bfirst\\b", say: "Credentials come last: the planted entries do not use the password and would survive a reset." }],
        },
      ],
      solution: {
        slots: {
          contain: "Keep WKS-FIN22 isolated while we hunt so the entries cannot call out.",
          remove: "Delete the task WindowsUpdateHelper, stop and delete the service WinHostHelper, and remove the WMI filter, consumer and binding behind PerfCounterSync, then collect the binaries and re-run the autoruns sweep to prove nothing is left.",
          creds: "Only after removal, reset c.iversen's password and revoke her sessions, then find how her session was elevated.",
        },
      },
      hint: "Contain, remove all of them and prove it, then change the lock.",
      where: "Your three entries and the last reading's correct order.",
      worked: "1. Keep WKS-FIN22 isolated.\n2. Delete the task WindowsUpdateHelper, delete the service WinHostHelper, remove the WMI filter, consumer and binding for PerfCounterSync, collect the binaries, re-run the sweep.\n3. Only then reset c.iversen's credentials and revoke sessions.",
      debrief: "Resetting first would have changed the lock while three spare keys still worked, none of which needs her password. A WMI subscription is three objects, so removing only the consumer can leave a filter and binding behind for the next sweep to catch.",
    },
  ],
};
