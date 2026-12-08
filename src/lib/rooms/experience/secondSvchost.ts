import type { RoomExperience } from "./types";

// "Operation Second Svchost" for the "second-svchost" room: a memory-forensics case on the
// analysis workstation (src/lib/machine) with Volatility 3 (`vol`, tools/vol.ts), over a WinPmem
// image of QuantumBank's Treasury workstation WKS-QB-048 (image "second-svchost",
// src/lib/missions/machines/secondSvchost.ts). Station task ids must match the room's task order.
//
// TASK ORDER: r1 (case letter), r2 (Volatility and the process list), q1 | m1 (the second svchost) |
// m2 (the missing parent, first execution) | r3 (malfind, netscan, filescan, registry), q2 (netscan
// states), m3 (the injected region and the false positive) | m4 (beacon, loader, Run value) |
// m5 (ATT&CK, the finding: boss). The readings sit right before the missions that use them.
//
// Signature: the bench itself. Every lab is field work on Volatility output from ANOTHER host
// (Lindqvist Shipping's LS-WS-0331 and its image), never the case's PIDs, addresses or files:
// a hash check before analysis (a reader on the acquisition record), a process list with one impostor, a service-to-PID table, a
// malfind listing with three kinds of region, and a netscan table with a ten-minute beacon.
// Missions are the graded practice. Scene: a hall of its own (facilitysecondsvchost). No films.

const OTHER = "LS-WS-0331";

export const SECOND_SVCHOST: RoomExperience = {
  roomId: "second-svchost",
  codename: "Operation Second Svchost",
  theme: "secondsvchost",
  handler: { name: "Saskia Oberholzer", role: "Head of Incident Response, QuantumBank" },
  briefing: [
    "QuantumBank, Zurich. A private bank, a Treasury floor, and a foreign-exchange desk that moves money before three o'clock.",
    "The firewall sees one Treasury workstation talk to a stranger every few minutes. The EDR sees nothing with a strange name.",
    "IT Security captured the workstation's memory before isolating it. The image is on your analysis bench, with Volatility 3.",
    "Find the process that only borrows a trusted name, prove what it carries, and follow it back to where it came from.",
  ],
  mission: "On your analysis workstation: verify the image, find the svchost.exe that breaks the service-host rules, rebuild its parent chain with psscan, prove the reflectively loaded DLL with malfind and dlllist, clear the false positive, tie it to the beacon in netscan, find the loader and its Run value, and write the finding.",
  estimate: "~95 min",
  look: { primary: "#67e8f9", secondary: "#a5b4fc", warn: "#ff5c7a" },
  scene: "facilitysecondsvchost",
  layout: "facility",
  stations: [
    {
      id: "image",
      label: "The Image",
      topic: "The case letter · the acquisition record · Volatility 3's command line · pslist, psscan and pstree · the svchost.exe rules · cmdline, getsids, svcscan, dlllist, handles",
      tagline: "Read the letter, learn the bench",
      building: "reception",
      taskIds: ["second-svchost-r1", "second-svchost-r2", "second-svchost-q1"],
    },
    {
      id: "lie",
      label: "The Second Svchost",
      topic: "Parent PID · session · token · command line · the Service Control Manager",
      tagline: "Which one is lying?",
      building: "lab",
      taskIds: ["second-svchost-m1"],
    },
    {
      id: "parent",
      label: "The Missing Parent",
      topic: "psscan and exited processes · the parent chain · the document · the first execution",
      tagline: "Who started it, and when?",
      building: "archive",
      taskIds: ["second-svchost-m2"],
    },
    {
      id: "carries",
      label: "Code With No File",
      topic: "VADs and malfind · MZ headers and shellcode · dlllist · JIT false positives · netscan states",
      tagline: "What is inside it?",
      building: "vault",
      taskIds: ["second-svchost-r3", "second-svchost-q2", "second-svchost-m3"],
    },
    {
      id: "wire",
      label: "The Wire and the Way Back",
      topic: "netscan and the beacon · filescan · hivelist and printkey · the Run value",
      tagline: "Who does it call, and how does it come back?",
      building: "control",
      taskIds: ["second-svchost-m4"],
    },
    {
      id: "finding",
      label: "The Finding",
      topic: "ATT&CK mapping · the written finding",
      tagline: "Is Treasury safe?",
      building: "ticket",
      taskIds: ["second-svchost-m5"],
      boss: true,
    },
  ],
  briefings: {
    "second-svchost-r1": [
      {
        kind: "reader",
        title: "Check the Image Before You Trust It",
        hints: ["Find the SHA-256 written on the acquisition record, then compare it character by character with the two sha256sum output lines.", "For the time, read the windows.info output at the bottom. For the tool, read the record's Tool line, not what you would have used."],
        teaches: "Checking a memory image against its acquisition record before any plugin runs: host, window, tool, size and SHA-256. It practices the case letter's evidence handling and the reading's windows.info check. On the job an image whose hash does not match is not the evidence, however useful it looks.",
        primer: {
          title: "Four checks before analysis",
          points: [
            "**Hash:** sha256sum of the file must equal the SHA-256 on the acquisition record. A copy with a different hash is a different file.",
            "**Size:** a raw image covers the physical address space, which is usually a little larger than the installed RAM (device and reserved ranges are padded). Match the size to the record, not to the RAM figure.",
            "**Time:** windows.info's SystemTime must fall inside the recorded capture window.",
            "**Host:** the record names the host; the image's own data must agree.",
          ],
          example: {
            label: "An image from a museum kiosk",
            lines: [
              "Record: SHA-256 begins 7c2e..., captured 10:02 to 10:06 UTC. sha256sum: 7c2e..., same value.",
              "windows.info SystemTime 10:02:20+00:00: inside the window. The image can be used.",
            ],
          },
        },
        prompt: `Before any plugin runs, an image has to be the file that was captured. A colleague left two memory images from Lindqvist Shipping's ${OTHER} on the bench with their acquisition record, and hashed both. Read the record and the hashes.`,
        source: "acquisition.txt, then sha256sum *.raw · /cases/ls-2026-0930",
        lines: [
          "Lindqvist Shipping - IT Security - memory acquisition",
          "Host:      LS-WS-0331 (Finance, Gothenburg)",
          "Collected: 2026-09-30 13:44:10 UTC to 13:51:37 UTC by r.nyberg",
          "Tool:      DumpIt 3.0 from evidence USB stick LS-IR-02, raw format",
          "File:      LS-WS-0331.raw, 17179869184 bytes",
          "SHA-256:   4f1c0b7e9a2d63f58e01c4b7a9d2e6f3c8b15a7d904e2c6f1b3a8d5e7c9f0a21",
          "$ sha256sum *.raw",
          "4f1c0b7e9a2d63f58e01c4b7a9d2e6f3c8b15a7d904e2c6f1b3a8d5e7c9f0a21  LS-WS-0331.raw",
          "9a7e3d1c5b2f80e46d1a7c3b9e5f2d8a0c6b4e1f7a3d9c2b5e8f1a4d7c0b3e69  LS-WS-0331-copy.raw",
          "$ vol -q -f LS-WS-0331.raw windows.info | grep -e Major -e SystemTime",
          "Major/Minor	15.19041",
          "SystemTime	2026-09-30 13:44:31+00:00",
        ],
        notes: {
          0: "The record's title: who captured the memory.",
          1: "The host the memory came from.",
          2: "The capture window, in UTC, and the operator.",
          3: "The tool and the evidence drive it ran from.",
          4: "The file name and its exact size.",
          5: "The hash recorded at capture time: the reference every copy is checked against.",
          6: "The command that hashes both images on the bench.",
          8: "The copy has the same size as the original, but a different hash: its content differs somewhere.",
          9: "Volatility's first plugin on a new image: does it recognize the kernel?",
          10: "15.19041 is the Windows 10 2004 to 22H2 kernel line.",
        },
        objectives: [
          { id: "match", type: "line", task: "Tap the hash line of the image that matches the acquisition record.", hint: "Compare each sha256sum line with the SHA-256 in the record.", answer: [7], why: "Only the original's SHA-256 equals the record's. Same size is not the same content: nothing found in the copy would survive a challenge. Analyze the file whose hash matches, and ask how the copy was made." },
          { id: "systime", type: "value", task: "Type the time inside the image (SystemTime, hh:mm:ss).", hint: "windows.info prints it.", answer: ["13:44:31"], why: "SystemTime is the clock when the kernel's shared data page was read, 21 seconds after the record says collection started. It is the 'now' every CreateTime in the image is measured against, and a second check on the record." },
          { id: "tool", type: "value", task: "Type the acquisition tool's name as the record gives it.", hint: "The Tool line.", answer: ["DumpIt"], why: "The tool matters: it will appear in the image itself (its process and driver), and its known behavior explains artifacts you would otherwise chase." },
        ],
        lesson: "Verify before you analyze: the hash you compute must equal the hash recorded at capture. Then let windows.info confirm the kernel and give you SystemTime, the moment every other table is measured against.",
        fieldNote: "On a real case the acquisition record travels with the image (the tool, the operator, the times and the hash), and the first line of your notes is the hash you computed and whether it matched.",
      },
    ],
    "second-svchost-r2": [
      {
        kind: "reader",
        title: "One Impostor in the Process List",
        hints: ["Find services.exe and note its PID. Every genuine svchost.exe should name that PID as its parent.", "A parent missing from the list is normal for processes started by smss.exe, which exits after it starts them."],
        teaches: "Reading a windows.pslist against the normal Windows process tree: who starts whom, and which missing parents are normal. It practices the reading's process tree rules and the svchost.exe checks. On the job this is the first pass over every memory image.",
        primer: {
          title: "Normal parents, and normal absences",
          points: [
            "smss.exe starts csrss.exe, wininit.exe and winlogon.exe, then exits, so their PPID points to a PID no longer in the list. That is normal.",
            "services.exe and lsass.exe come from wininit.exe. Every genuine svchost.exe comes from services.exe.",
            "Session 0 holds services; session 1 and up hold logged-on users.",
            "An svchost.exe whose PPID is not services.exe, or that sits in a user session, needs a second look.",
          ],
          example: {
            label: "Two rows from a hotel PC",
            lines: [
              "PID 702 svchost.exe, PPID 650 (services.exe), session 0: normal.",
              "PID 6610 svchost.exe, PPID 4410 (explorer.exe), session 1: an impostor to investigate.",
            ],
          },
        },
        prompt: `A trimmed windows.pslist from ${OTHER}. Read it the way you would read the case image: who started whom, and which absences are normal.`,
        source: `vol -f LS-WS-0331.raw windows.pslist (trimmed) · ${OTHER}`,
        header: ["PID     PPID    ImageFileName     SessionId   CreateTime (UTC)"],
        lines: [
          "4       0       System            N/A         2026-09-29 06:58:40",
          "88      4       Registry          N/A         2026-09-29 06:58:35",
          "356     4       smss.exe          N/A         2026-09-29 06:58:40",
          "468     460     csrss.exe         0           2026-09-29 06:58:44",
          "540     460     wininit.exe       0           2026-09-29 06:58:44",
          "548     532     csrss.exe         1           2026-09-29 06:58:44",
          "612     532     winlogon.exe      1           2026-09-29 06:58:44",
          "676     540     services.exe      0           2026-09-29 06:58:45",
          "696     540     lsass.exe         0           2026-09-29 06:58:45",
          "812     676     svchost.exe       0           2026-09-29 06:58:46",
          "1288    676     svchost.exe       0           2026-09-29 06:58:47",
          "3412    3364    explorer.exe      1           2026-09-29 07:41:09",
          "4020    676     svchost.exe       1           2026-09-29 07:41:12",
          "5176    3412    svchost.exe       1           2026-09-30 08:02:55",
          "7708    676     svchost.exe       0           2026-09-30 11:30:02",
        ],
        notes: {
          0: "System is the kernel itself: PPID 0, no session.",
          1: "Registry is a kernel-created process holding the hives; it is created a moment before System's own timestamp, which is normal.",
          2: "smss.exe, the Session Manager, is started by System.",
          3: "csrss.exe for session 0. Its parent 460 was a temporary copy of smss.exe that exits after starting it: an absent parent is normal here.",
          4: "wininit.exe, also started by the temporary smss copy 460 that has exited. Normal.",
          5: "csrss.exe for session 1, started by another temporary smss copy (532). Normal.",
          6: "winlogon.exe for session 1, from the same temporary smss copy. Normal.",
          7: "services.exe, started by wininit.exe (540): the parent of every genuine service host.",
          8: "lsass.exe, started by wininit.exe (540), exactly one copy. Normal.",
          9: "A svchost.exe whose parent is services.exe (676), in session 0.",
          10: "A svchost.exe whose parent is services.exe (676), in session 0.",
          11: "explorer.exe: its parent userinit.exe (3364) exits after starting it, so an absent parent is normal.",
          12: "A svchost.exe in session 1, but its parent is services.exe: the pattern of a per-user service host (UnistackSvcGroup). Confirm with svcscan.",
          14: "A new svchost.exe the next morning, but its parent is services.exe and it is in session 0: a service started on demand. New is not suspicious by itself.",
        },
        objectives: [
          { id: "impostor", type: "line", task: "Tap the svchost.exe that no genuine service host could be.", hint: "Every genuine svchost.exe has the same parent.", answer: [13], why: "Its PPID is 3412, explorer.exe: something in the user's desktop session started it. services.exe (676) starts every genuine svchost, so this one fails the first rule before any other test." },
          { id: "scm", type: "value", task: "Type the PID of the Service Control Manager on this host.", hint: "Find services.exe.", answer: ["676"], why: "services.exe is PID 676 here, started by wininit.exe. Every svchost PPID is compared with this number." },
          { id: "count", type: "count", task: "How many svchost.exe processes are in this list?", hint: "Count the svchost.exe rows.", answer: 5, match: "svchost\\.exe", why: "Five. A real Windows 10 box has dozens; the count itself proves nothing. Each one is tested against the rules." },
          { id: "normal", type: "line", task: "Tap a process whose parent is missing from the list for a normal reason.", hint: "Some Windows processes outlive the process that started them by design.", answer: [3, 4, 5, 6, 11], why: "csrss.exe, wininit.exe and winlogon.exe are started by temporary smss.exe copies that exit, and explorer.exe by userinit.exe, which exits. A missing parent is a lead only when the process should have a living one, like a svchost." },
        ],
        lesson: "Read a process list by parent first: services.exe's PID, then every svchost's PPID. Know the processes whose parents vanish by design (csrss, wininit, winlogon, explorer) so that you do not chase them, and so that a svchost with the wrong parent stands out.",
        fieldNote: "On a live system the same question is answered by an EDR process tree; in memory, pslist and pstree answer it, and psscan answers it again for processes that have already exited.",
      },
      {
        kind: "worksheet",
        title: "Which Services Live in Which svchost",
        hints: ["For each PID, compare the -s service name in the cmdline column with the services svcscan lists for that PID.", "Then read the getsids column: system services run under the well-known service SIDs, while per-user services run as the signed-in user."],
        teaches: "Joining windows.cmdline, windows.svcscan and windows.getsids by PID to test whether an svchost.exe really hosts the service it names. It practices the reading's svchost rules. On the job a -s service name with no matching service record is a strong sign of a disguised process.",
        primer: {
          title: "Three plugins, one PID",
          points: [
            "**cmdline:** a genuine svchost.exe carries -k with its group, and often -s with the one service it hosts.",
            "**svcscan:** the Service Control Manager's own records, each with the PID it runs in.",
            "**getsids:** the token's user. System services run as S-1-5-18 (Local System), S-1-5-19 (Local Service) or S-1-5-20 (Network Service).",
            "All three must agree for the same PID.",
          ],
          example: {
            label: "One PID on a school server",
            lines: [
              "cmdline: -k netsvcs -p -s Schedule. svcscan: Schedule runs in this PID. getsids: S-1-5-18.",
              "All three agree: a genuine Task Scheduler host.",
            ],
          },
        },
        prompt: `The same host, ${OTHER}: windows.cmdline for its svchost.exe processes beside what windows.svcscan and windows.getsids say about each PID.`,
        caption: "cmdline · svcscan (services with this PID) · getsids (first SID)",
        columns: ["PID", "cmdline (after svchost.exe)", "svcscan: services with this PID", "getsids: token user"],
        rows: [
          ["812", "-k DcomLaunch -p", "BrokerInfrastructure, DcomLaunch, PlugPlay, Power, SystemEventsBroker", "S-1-5-18 Local System"],
          ["1288", "-k NetworkService -p -s Dnscache", "Dnscache", "S-1-5-20 NT Authority"],
          ["4020", "-k UnistackSvcGroup -s CDPUserSvc", "CDPUserSvc_51ab3", "S-1-5-21-...-1311 a.lund"],
          ["5176", "-k LocalService -p -s EventSystem", "(none)", "S-1-5-21-...-1311 a.lund"],
          ["7708", "-k netsvcs -p -s BITS", "BITS", "S-1-5-18 Local System"],
        ],
        questions: [
          { id: "noscm", q: "Which PID claims a service that the Service Control Manager does not run in it?", hint: "Compare the -s name with the svcscan column.", answer: ["5176"], why: "Its command line names EventSystem, but no service record carries PID 5176: the name is borrowed. The real EventSystem runs elsewhere (it would show its own PID in svcscan)." },
          { id: "user", q: "One more PID runs as the user a.lund. Which, and is that normal? (PID)", hint: "Look for a per-user service.", answer: ["4020"], why: "4020 hosts CDPUserSvc_51ab3, a per-user service: UnistackSvcGroup hosts run as the logged-on user in their session, and svcscan lists them with their PID. Same user as the impostor, completely different verdict." },
          { id: "dns", q: "Which account does the DNS Client's host run as? (SID)", hint: "Read Dnscache's row across.", answer: ["S-1-5-20"], why: "NETWORK SERVICE (S-1-5-20). Service hosts run as SYSTEM, LOCAL SERVICE or NETWORK SERVICE; a domain user's SID on a netsvcs or LocalService host is one more failed rule." },
        ],
        fieldNote: "svcscan reads the Service Control Manager's own records out of services.exe, which is why it is the arbiter: a svchost that is not in it was not started as a service.",
      },
    ],
    "second-svchost-r3": [
      {
        kind: "reader",
        title: "Three Kinds of Executable Memory",
        hints: ["Read the first hexdump line of each hit: a file header at the start of a region means a whole executable sits in private memory.", "Then read the first instructions. Code that reads the gs register is locating its own process structures; a short register-and-jump stub in a .NET process is compiler output."],
        teaches: "Reading malfind hits byte by byte to tell injected code from known false positives. It practices the reading's VAD and malfind sections: protection, tag, first bytes and disassembly. On the job a malfind hit is a lead, and the first bytes usually decide it.",
        primer: {
          title: "What the first bytes tell you",
          points: [
            "**4d 5a (MZ):** a whole PE file sits in private memory, typical of reflective loading.",
            "**Shellcode starts** such as reading gs:[0x60] (the process environment block on 64-bit Windows) walk loaded modules to find functions.",
            "**Short trampolines** (mov a register, jmp) inside .NET or JIT processes are normal compiler output.",
            "PAGE_EXECUTE_READWRITE with tag VadS and no mapped file is what malfind looks for.",
          ],
          example: {
            label: "A hit in a browser process",
            lines: [
              "msedge.exe region, PAGE_EXECUTE_READWRITE, first instruction a jmp to another address.",
              "A JIT engine writes code like this: note it and move on unless other evidence points here.",
            ],
          },
        },
        prompt: `windows.malfind on ${OTHER}, trimmed to the row line, the first hexdump line and the first instructions of each hit. Decide what each region is.`,
        source: `vol -f LS-WS-0331.raw windows.malfind (trimmed) · ${OTHER}`,
        header: ["PID   Process        Start VPN       End VPN         Tag   Protection              Notes"],
        lines: [
          "2964  Lindqvist.Plan  0x7ffb21a40000  0x7ffb21a4ffff  VadS  PAGE_EXECUTE_READWRITE  N/A",
          "49 ba 18 6c 0b 22 fb 7f  I..l.\"..",
          "0x7ffb21a40000:  movabs  r10, 0x7ffb220b6c18",
          "0x7ffb21a4000a:  movabs  rax, 0x7ffb81e29140",
          "0x7ffb21a40014:  jmp     rax",
          "5176  svchost.exe     0x1b7c4df0000   0x1b7c4df0fff   VadS  PAGE_EXECUTE_READWRITE  N/A",
          "65 48 8b 04 25 60 00 00  eH..%`..",
          "0x1b7c4df0000:  mov     rax, qword ptr gs:[0x60]",
          "0x1b7c4df0009:  mov     rcx, qword ptr [rax + 0x18]",
          "5176  svchost.exe     0x1b7c4e30000   0x1b7c4e5afff   VadS  PAGE_EXECUTE_READWRITE  MZ header",
          "4d 5a 90 00 03 00 00 00  MZ......",
          "0x1b7c4e30000:  pop     r10",
          "0x1b7c4e30002:  nop",
        ],
        notes: {
          0: "Region of PID 2964, a .NET planning application (its dlllist shows clr.dll and clrjit.dll).",
          1: "The bytes 49 ba are the opcode of movabs into r10, followed by the 8-byte address it loads (malfind prints eight bytes a line).",
          2: "movabs r10, <address>: loads the address of a .NET method descriptor, the first half of a call stub.",
          3: "movabs rax, <address>: the target the stub jumps to.",
          4: "jmp rax: the end of a JIT call stub.",
          6: "The bytes 65 48 8b 04 25 60 00 00, and the 00 that starts the next line, encode a read from gs:[0x60].",
          8: "Reads the Ldr field of the PEB (offset 0x18): the next step of walking the module list.",
          10: "4d 5a is 'MZ': the DOS header that starts every Windows executable.",
          11: "The DOS header's bytes read as code: 'pop r10' is just 4d 5a disassembled, not a real instruction stream.",
          12: "0x90 of the header, disassembled as nop.",
        },
        objectives: [
          { id: "pe", type: "line", task: "Tap the row of the region that holds a whole executable image.", hint: "Look at the Notes column.", answer: [9], why: "Notes says MZ header and the hexdump starts 4d 5a: a PE image in private, writable, executable memory in a svchost.exe. Next step: dlllist on 5176, to show no module covers 0x1b7c4e30000." },
          { id: "peb", type: "line", task: "Tap the instruction that tells you the code is finding its own way around the process.", hint: "On 64-bit Windows, gs:[0x60] is the address of the PEB.", answer: [7], why: "Reading gs:[0x60] loads the PEB; from there code with no imports walks the loader list to find kernel32.dll and its functions. Position-independent code that does this is shellcode, here the bootstrap beside the injected PE." },
          { id: "jit", type: "value", task: "Type the Start VPN of the region that is a known false positive.", hint: "movabs, movabs, jmp rax in a process that loads the .NET runtime.", answer: ["0x7ffb21a40000"], why: "JIT call stubs in a .NET application. Clear it with its dlllist (clr.dll, clrjit.dll), its path and its parent, and record it." },
          { id: "hits", type: "count", task: "How many regions did malfind report?", hint: "Count the rows with a Protection value.", answer: 3, match: "PAGE_EXECUTE_READWRITE", why: "Three regions in two processes: one false positive in 2964 and two regions in 5176 (a stub and the PE it mapped). Injection often leaves exactly that pair." },
        ],
        lesson: "A malfind hit is a question, not an answer. The bytes decide it: MZ means a PE someone copied in, a gs:[0x60] read means shellcode, movabs/jmp stubs and ordinary prologues in a process with the .NET runtime mean JIT. Then check dlllist, and the process itself.",
        fieldNote: "Responders run malfind early on every image, save the output, and keep a list of cleared false positives per software build, so the same JIT regions are not re-investigated on the next case.",
      },
      {
        kind: "worksheet",
        title: "A Beacon in netscan",
        hints: ["Take the Created times for the rows of one PID to the same address and subtract consecutive ones.", "For the states, recall TCP's closing sequence: which side has closed, and which state remains after the owning process has gone."],
        teaches: "Separating a scheduled beacon from a real conversation in windows.netscan rows. It practices the reading's netscan section: Created times, State, PID and Owner. On the job a fixed interval to one address from one process is the classic sign of command and control.",
        primer: {
          title: "Read the Created column as a rhythm",
          points: [
            "Subtract consecutive Created times for one PID and one ForeignAddr. A steady interval is a schedule.",
            "CLOSED rows are earlier connections still in memory; ESTABLISHED is the one open at capture.",
            "A row with Owner and PID '-' (TIME_WAIT) has no process left to blame.",
            "Then decide: a schedule to one outside address from a process that should not talk out.",
          ],
          example: {
            label: "Rows from a print server",
            lines: [
              "PID 3320 to 203.0.113.9:443 at 08:00:04, 08:05:02, 08:10:03: every 5 minutes.",
              "The process is a spooler that never talks to the internet: a beacon.",
            ],
          },
        },
        prompt: `Every netscan row for PID 5176 and two of its neighbors on ${OTHER}. Work out what is a conversation and what is a schedule.`,
        caption: "vol -f LS-WS-0331.raw windows.netscan (rows for PIDs 5176, 1288 and 7708)",
        columns: ["LocalPort", "ForeignAddr", "ForeignPort", "State", "PID", "Owner", "Created (UTC)"],
        rows: [
          ["5353", "*", "0", "", "1288", "svchost.exe", "2026-09-29 06:59:02"],
          ["53004", "198.51.100.140", "443", "CLOSED", "5176", "svchost.exe", "2026-09-30 13:03:02"],
          ["53061", "198.51.100.140", "443", "CLOSED", "5176", "svchost.exe", "2026-09-30 13:13:05"],
          ["53122", "198.51.100.140", "443", "CLOSED", "5176", "svchost.exe", "2026-09-30 13:23:03"],
          ["53187", "198.51.100.140", "443", "ESTABLISHED", "5176", "svchost.exe", "2026-09-30 13:33:06"],
          ["53190", "192.0.2.60", "443", "CLOSE_WAIT", "7708", "svchost.exe", "2026-09-30 13:34:40"],
          ["53201", "192.0.2.61", "443", "TIME_WAIT", "-", "-", "-"],
        ],
        questions: [
          { id: "interval", q: "In minutes, how often does PID 5176 open a new connection?", hint: "Subtract consecutive Created times.", answer: ["10"], why: "13:03:02, 13:13:05, 13:23:03, 13:33:06: a new connection every 10 minutes give or take a few seconds of jitter, each from a new local port to the same address. That rhythm is a beacon." },
          { id: "cwait", q: "Which state says the far end hung up and the local process has not closed its side?", hint: "One of 7708's rows.", answer: ["CLOSE_WAIT"], why: "CLOSE_WAIT: the BITS host (7708) still holds a socket the server already closed. Untidy, not hostile." },
          { id: "noowner", q: "Which row has no owner, and why? (state)", hint: "PID and Owner show '-'.", answer: ["TIME_WAIT"], why: "TIME_WAIT is held by the kernel after this end closed; the socket no longer belongs to a process, so netscan cannot name one." },
        ],
        fieldNote: "The same rhythm shows on the perimeter: firewall or proxy logs for the address give the whole history, while the memory image gives you the PID that no network log can.",
      },
    ],
  },
};
