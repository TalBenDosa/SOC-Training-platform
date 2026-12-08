/**
 * windows-privilege-escalation: the room's practical missions.
 *
 *  - privesc-mx1 (SIGNATURE) "Audit the Services Before Someone Else Does": service inventory,
 *    icacls and accesschk output from one server; the learner finds the service that is really
 *    hijackable, the exact plant path and the service with a weak permission, then writes the
 *    hardening ticket with its hunt check.
 *  - privesc-mx2 "Which Rollout Covers It?": before the verdict on the installer elevation the
 *    learner matches it to the deployment calendar (near misses).
 */
import type { MissionTask } from "../types";

const MENTOR = "Priya Natarajan";

export const PRIVESC_MX1: MissionTask = {
  type: "mission",
  id: "privesc-mx1",
  heading: "Audit the Services Before Someone Else Does",
  mentor: MENTOR,
  story: "After the unquoted path finding on MeridianSyncSvc, Priya wants the same check on SRV-APP07, a print and licensing server that standard users can log on to through Remote Desktop. He has pulled the service list, the folder permissions and the service permissions. \"Tell me which service a standard user could turn into SYSTEM today, exactly how, and what the fix ticket says.\"",
  objective: "Find the hijackable unquoted path, the exact plant path and the service with a weak permission, then write the hardening ticket.",
  artifacts: [
    {
      id: "svc",
      title: "SRV-APP07: Get-CimInstance Win32_Service, non-Microsoft services",
      format: "mono",
      body: [
        "PS> Get-CimInstance Win32_Service | Where-Object PathName -notlike '*\\Windows\\*' | Format-Table Name,StartMode,StartName,PathName -AutoSize",
        "",
        "Name               StartMode StartName   PathName",
        "----               --------- ---------   --------",
        "MeridianPrintAgent Auto      LocalSystem C:\\Program Files\\Meridian Print\\Print Agent\\printagent.exe",
        "RapidBackupSvc     Auto      LocalSystem C:\\Program Files\\RapidBackup\\rbsvc.exe -service",
        "ContosoLicSvc      Auto      LocalSystem \"C:\\Apps\\LicenseServer\\licsvc.exe\"",
        "VeeamDeploySvc     Auto      LocalSystem \"C:\\Program Files\\Veeam\\Endpoint Backup\\Veeam.Deployment.Service.exe\"",
      ].join("\n"),
    },
    {
      id: "acl",
      title: "SRV-APP07: icacls on the folders Windows would try",
      format: "mono",
      body: [
        "PS> icacls \"C:\\\"",
        "C:\\ NT AUTHORITY\\SYSTEM:(OI)(CI)(F)",
        "   BUILTIN\\Administrators:(OI)(CI)(F)",
        "   BUILTIN\\Users:(OI)(CI)(RX)",
        "   NT AUTHORITY\\Authenticated Users:(AD)",
        "",
        "PS> icacls \"C:\\Program Files\"",
        "C:\\Program Files NT SERVICE\\TrustedInstaller:(F)",
        "   NT AUTHORITY\\SYSTEM:(OI)(CI)(F)",
        "   BUILTIN\\Administrators:(OI)(CI)(F)",
        "   BUILTIN\\Users:(OI)(CI)(RX)",
        "",
        "PS> icacls \"C:\\Program Files\\Meridian Print\"",
        "C:\\Program Files\\Meridian Print NT AUTHORITY\\SYSTEM:(OI)(CI)(F)",
        "   BUILTIN\\Administrators:(OI)(CI)(F)",
        "   BUILTIN\\Users:(OI)(CI)(M)",
      ].join("\n"),
    },
    {
      id: "perm",
      title: "SRV-APP07: accesschk64.exe -accepteula -ucqv on two services",
      format: "mono",
      body: [
        "ContosoLicSvc",
        "  Medium Mandatory Level (Default) [No-Write-Up]",
        "  RW NT AUTHORITY\\SYSTEM",
        "        SERVICE_ALL_ACCESS",
        "  RW BUILTIN\\Administrators",
        "        SERVICE_ALL_ACCESS",
        "  RW NT AUTHORITY\\Authenticated Users",
        "        SERVICE_QUERY_STATUS",
        "        SERVICE_QUERY_CONFIG",
        "        SERVICE_CHANGE_CONFIG",
        "        SERVICE_START",
        "        SERVICE_STOP",
        "",
        "VeeamDeploySvc",
        "  Medium Mandatory Level (Default) [No-Write-Up]",
        "  RW NT AUTHORITY\\SYSTEM",
        "        SERVICE_ALL_ACCESS",
        "  RW BUILTIN\\Administrators",
        "        SERVICE_ALL_ACCESS",
        "  R  NT AUTHORITY\\INTERACTIVE",
        "        SERVICE_QUERY_STATUS",
        "        SERVICE_QUERY_CONFIG",
        "        SERVICE_INTERROGATE",
        "        SERVICE_ENUMERATE_DEPENDENTS",
        "        SERVICE_USER_DEFINED_CONTROL",
        "        READ_CONTROL",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "audit", xp: 35,
      prompt: "1. Find the unquoted paths with a space before the binary name.\n2. For each, list the paths Windows tries first and check with icacls whether a standard user can write a file there.\n3. Read accesschk for a group of ordinary users that can change a service's configuration.",
      artifactIds: ["svc", "acl", "perm"],
      fields: [
        {
          id: "svc", label: "Unquoted service a standard user can hijack today", format: "text",
          accept: ["MeridianPrintAgent"],
          coach: "Unquoted with spaces is the start, not the finding. One of the folders Windows tries must be writable.",
          traps: [{ value: "RapidBackupSvc", say: "Unquoted, but the first space is in the arguments, not the folder path: Windows would try C:\\Program.exe and C:\\Program Files\\RapidBackup\\rbsvc.exe, and Users cannot write a file to C:\\ or Program Files." }],
        },
        {
          id: "plant", label: "Full path an attacker would plant", format: "text",
          accept: ["C:\\Program Files\\Meridian Print\\Print.exe"],
          coach: "Split the path at each space and add .exe. Which candidate sits in the folder where Users have (M)?",
          traps: [
            { value: "C:\\Program Files\\Meridian.exe", say: "Windows does try it, but Users have only (RX) on C:\\Program Files, so a standard user cannot write it." },
            { value: "C:\\Program.exe", say: "Authenticated Users have (AD) on C:\\, which creates folders, not files." },
          ],
        },
        {
          id: "weak", label: "Service whose configuration ordinary users can change", format: "text",
          accept: ["ContosoLicSvc"],
          coach: "Which entry gives a broad group SERVICE_CHANGE_CONFIG?",
          traps: [{ value: "VeeamDeploySvc", say: "INTERACTIVE can only read and query that service. Changing the binary path needs SERVICE_CHANGE_CONFIG." }],
        },
      ],
      hint: "Quoted paths are safe from parsing. For the others, the question is never whether Windows tries a path but whether a standard user can write there.",
      where: "PathName for the candidates, icacls for (M), (W) or (F) held by Users, accesschk for SERVICE_CHANGE_CONFIG.",
      worked: "MeridianPrintAgent is unquoted; Windows tries C:\\Program.exe, C:\\Program Files\\Meridian.exe, then C:\\Program Files\\Meridian Print\\Print.exe. Only the last folder gives Users (M). RapidBackupSvc's only space after Program Files is before its argument. ContosoLicSvc is quoted, but Authenticated Users hold SERVICE_CHANGE_CONFIG, so anyone can point it at their own binary.",
      debrief: "Two different paths to SYSTEM on one server, and neither needs an exploit. A scanner that flags every unquoted path would also have flagged RapidBackupSvc, which no standard user can use: the folder permissions are what turn a finding into a risk.",
    },
    {
      kind: "report", id: "ticket", xp: 35,
      prompt: "Write the hardening ticket for the server team: the fix for each finding, and the hunt check that tells us whether either was already used.",
      slots: [
        {
          id: "fix", label: "Fixes", maxWords: 70, placeholder: "MeridianPrintAgent: quote the ImagePath ... remove Users modify ... ContosoLicSvc: ...",
          checks: [
            { label: "Quotes the MeridianPrintAgent path", anyOf: ["quote"] },
            { label: "Removes the Users write right on the Meridian Print folder", anyOf: ["Meridian Print"] },
            { label: "ContosoLicSvc", anyOf: ["ContosoLicSvc"] },
            { label: "Removes the change right", anyOf: ["SERVICE_CHANGE_CONFIG", "change config", "sdset"] },
          ],
        },
        {
          id: "hunt", label: "Hunt check", maxWords: 60, placeholder: "Look for Print.exe ..., service configuration changes ...",
          checks: [
            { label: "Looks for the planted file", anyOf: ["Print.exe"] },
            { label: "Looks for service changes or installs", anyOf: ["7045", "4697", "ImagePath", "sc config"] },
          ],
        },
      ],
      solution: {
        slots: {
          fix: "MeridianPrintAgent: quote the ImagePath and remove BUILTIN\\Users modify from C:\\Program Files\\Meridian Print. ContosoLicSvc: reset the service security descriptor with sc sdset so Authenticated Users lose SERVICE_CHANGE_CONFIG, SERVICE_START and SERVICE_STOP.",
          hunt: "Check whether C:\\Program Files\\Meridian Print\\Print.exe exists or ever existed, and search System 7045 and Security 4697 plus registry changes to the ImagePath of both services on SRV-APP07.",
        },
      },
      hint: "One fix per finding, named by service. Then ask what an attacker who already used each one would have left behind.",
      where: "Your three answers and the fifth reading on unquoted paths and weak service permissions.",
      worked: "Fixes: quote the MeridianPrintAgent ImagePath and take Users modify off C:\\Program Files\\Meridian Print; remove SERVICE_CHANGE_CONFIG (and start/stop) for Authenticated Users on ContosoLicSvc with sc sdset.\nHunt: look for C:\\Program Files\\Meridian Print\\Print.exe and for service changes: 7045, 4697 and ImagePath writes on both services.",
      debrief: "A hardening ticket that only fixes the setting closes the door for the future. The hunt check answers the question the incident lead will ask first: did anyone already walk through it?",
    },
  ],
};

export const PRIVESC_MX2: MissionTask = {
  type: "mission",
  id: "privesc-mx2",
  heading: "Which Rollout Covers It?",
  mentor: MENTOR,
  story: "9 April, 10:06 UTC. The integrity-jump rule fired on WKS-FIN08: MeridianExpenseInstaller.exe from r.chukwu's Downloads folder started at High integrity at 10:05:02, with consent.exe in her session four seconds earlier. Priya: \"The prompt was accepted. Now find the record that says she was asked to run it, if there is one.\"",
  objective: "Name the deployment record that covers this installer on this host today, or none.",
  artifacts: [
    {
      id: "cal",
      title: "IT deployment records, week of 6 April (extract; times UTC)",
      format: "mono",
      body: [
        "Record   | Software                     | Method                                   | Audience            | Date / window      | State",
        "DPL-4466 | Meridian Expense Client 3.1  | Pushed by Configuration Manager, silent  | Finance devices     | 8 Apr 22:00-02:00  | Completed",
        "DPL-4471 | Meridian Expense Client 3.1  | Self-service: download from portal, run, approve UAC | Finance laptops not reached by DPL-4466 | 9 Apr 08:00-17:00 | In progress",
        "DPL-4474 | Meridian Expense Client 3.1  | Self-service: download from portal       | HR staff            | 14 Apr 08:00-17:00 | Scheduled",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Note how the installer ran: from the user's Downloads, with a UAC prompt she approved.\n2. Find the record whose method, audience and window fit that.\n3. Enter its ID.",
      artifactIds: ["cal"],
      fields: [
        {
          id: "dpl", label: "Record that covers the elevation (ID, or none)", format: "text",
          accept: ["DPL-4471"],
          coach: "Same software in all three. Method, audience and date decide.",
          traps: [
            { value: "DPL-4466", say: "A silent push runs as SYSTEM from the deployment agent, with no UAC prompt and no Downloads folder. It also ended at 02:00." },
            { value: "DPL-4474", say: "That one is for HR staff and opens on 14 April." },
            { value: "none", say: "One record describes exactly this method, for finance laptops, today." },
          ],
        },
      ],
      hint: "Ask how the record says the software reaches the machine, and compare that with how this process started.",
      where: "Method, Audience and Date / window.",
      worked: "DPL-4471 asks finance laptops missed by the overnight push to download the installer from the portal and approve the UAC prompt, from 08:00 to 17:00 on 9 April. That is the Downloads path, the consent.exe and the 10:05 time. The push would leave no prompt, and the HR rollout is next week.",
      debrief: "Matching the method is what makes a record cover an event. A silent push and a user-run install leave different traces, so citing the push record would have closed this alert on a record that describes something else.",
    },
  ],
};
