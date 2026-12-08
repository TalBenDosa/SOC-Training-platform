/**
 * Room "second-svchost": a memory-forensics case on the analysis workstation
 * (src/lib/machine), over a WinPmem image of QuantumBank's Treasury workstation
 * WKS-QB-048 (image "second-svchost", src/lib/missions/machines/secondSvchost.ts),
 * read with Volatility 3 (`vol`, src/lib/machine/tools/vol.ts).
 *
 *   m1  the second svchost: which one, and four proofs          (fields, fields)
 *   m2  where it came from: the chain and the first execution     (fields, fields)
 *   m3  what it carries: malfind, and the false positive          (fields, fields)
 *   m4  the wire and the way back: netscan, filescan, Run key     (fields, fields)
 *   m5  ATT&CK and the finding                                    (fields, report)
 *
 * Every answer below was read off the image with `vol`; secondSvchost.case.test.ts
 * runs those commands and checks they still agree.
 */
import type { MissionTask } from "../types";

const MENTOR = "Saskia Oberholzer, Head of Incident Response, QuantumBank";
const MACHINE = "second-svchost";

const PER_USER = "That svchost runs in session 1 as c.baumann, and that is normal for it: it hosts a per-user service (its command line says -k UnistackSvcGroup, its parent is services.exe, and svcscan lists the service, with a _4c1f2 suffix, under this PID).";

// ─── M1. The second svchost ──────────────────────────────────────────────────

export const SECOND_SVCHOST_M1: MissionTask = {
  type: "mission",
  id: "second-svchost-m1",
  heading: "The Second Svchost: Find the One That Lies",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Saskia has the image mounted on your workstation. \"The firewall sees this desk talk TLS to a host nobody knows, every few minutes, and Falcon shows nothing with a strange name. That usually means the code is wearing a name we trust. A Windows 10 box runs forty-odd svchost.exe processes: one of them is not like the others. Find it, and give me the evidence a skeptical manager would accept.\"",
  objective: "Name the svchost.exe that breaks the rules, by its PID and its parent's PID, then prove it four independent ways.",
  steps: [
    {
      kind: "fields", id: "which", xp: 35,
      prompt: "Which **svchost.exe** is not a genuine service host? Give its **PID**, its **parent PID**, and say what that parent PID tells you.",
      fields: [
        {
          id: "pid", label: "PID of the false svchost.exe", format: "int", accept: ["6904"], tolerance: 0,
          coach: "Every genuine service host is a child of services.exe. List the svchost.exe rows and read the PPID column: one of them names a parent that is not services.exe's PID.",
          traps: [
            { value: "9872", say: "9872 is the highest svchost PID and the newest, which makes it look odd, but its parent is services.exe (720), it runs in session 0 as SYSTEM and svcscan shows it hosting wuauserv: Windows Update started on demand at 09:58. A high PID is not evidence." },
            { value: "4604", say: PER_USER },
            { value: "4652", say: PER_USER },
            { value: "720", say: "720 is services.exe itself, the parent of every genuine svchost." },
          ],
        },
        {
          id: "ppid", label: "Its parent PID", format: "int", accept: ["5732"], tolerance: 0,
          coach: "Read the PPID column on the row of the svchost you found (pslist or pstree).",
          traps: [
            { value: "720", say: "720 is services.exe, the parent of the genuine service hosts. The one you are after names a different parent." },
            { value: "7368", say: "7368 (WINWORD.EXE) comes one generation further up. The svchost's own PPID points at a process between them." },
          ],
        },
        {
          id: "meaning", label: "What the parent PID tells you", format: "choice",
          options: [
            "It is services.exe, as for every service host",
            "No process with that PID is in pslist: whatever started it is gone, and it was not services.exe",
            "It is the System process, which starts the core services",
            "It is explorer.exe, so the user started it from the desktop",
          ],
          accept: ["No process with that PID is in pslist: whatever started it is gone, and it was not services.exe"],
          coach: "Look the PPID up in pslist. Then look at where pstree draws this svchost: under services.exe, or on its own?",
          traps: [
            { value: "It is services.exe, as for every service host", say: "services.exe is PID 720 on this image. This svchost names another parent." },
            { value: "It is the System process, which starts the core services", say: "System (PID 4) starts smss.exe and the kernel's own threads. Services are started by services.exe." },
            { value: "It is explorer.exe, so the user started it from the desktop", say: "explorer.exe is PID 4316 here, not the PPID on this row." },
          ],
        },
      ],
      hint: "A genuine svchost.exe has exactly one possible parent. Find its PID in pslist, then look for the svchost row whose PPID differs.",
      where: "`vol -f mem.raw windows.pslist | grep -i -e services.exe -e svchost` lists them with their PPIDs. `vol -f mem.raw windows.pstree` shows the same thing as a tree: a svchost drawn at the root, not under services.exe, is the one.",
      try: ["sha256sum mem.raw", "vol -f mem.raw windows.pslist | head -25", "vol -f mem.raw windows.pslist | grep -c svchost"],
      worked: "```\n$ vol -q -f mem.raw windows.pslist | grep -e services.exe -e svchost | awk '$2 != 720'\n720\t584\tservices.exe\t...\t0\tFalse\t2026-11-18 07:02:17.000000 UTC\n6904\t5732\tsvchost.exe\t...\t1\tFalse\t2026-11-18 09:14:39.000000 UTC\n```\nPID **6904**, parent **5732**. No process 5732 is in pslist, so pstree has nowhere to hang 6904 and draws it as a root of its own, far from services.exe (720), the parent of every other svchost. 9872 is new and high but a child of 720: Windows Update.",
      debrief: "The parent is the cheapest test and the hardest one to fake without extra work: services.exe starts every service host, so a svchost.exe with any other parent was started by something else. (Attackers can spoof a parent with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS; when they do, the other tests in the next step still catch the process.)",
    },
    {
      kind: "fields", id: "proofs", xp: 40,
      prompt: "Now prove it four more ways. For PID 6904 give: its **session**, the **account** its token belongs to, the **service name** its command line claims to host, and **how many svcscan rows** carry its PID.",
      fields: [
        {
          id: "session", label: "SessionId", format: "int", accept: ["1"], tolerance: 0,
          coach: "The SessionId column of pslist. Services run in session 0.",
          traps: [{ value: "0", say: "0 is the session of the genuine service hosts. Read 6904's own row." }],
        },
        {
          id: "account", label: "Account of its token (getsids)", format: "account", accept: ["c.baumann", "QUANTUMBANK\\c.baumann"],
          coach: "windows.getsids --pid 6904: the first SID is the token's user.",
          traps: [
            { value: "SYSTEM", say: "SYSTEM (S-1-5-18) is what a netsvcs host runs as. 6904's first SID is a domain user's." },
            { value: "Local System", say: "Local System (S-1-5-18) is what a netsvcs host runs as. 6904's first SID is a domain user's." },
            { value: "adm.l.brunner", say: "adm.l.brunner is the IT Security account behind the elevated prompt that ran the capture (cmd.exe 10248)." },
          ],
        },
        {
          id: "service", label: "Service name after -s in its command line", format: "text", accept: ["UsoSyncSvc"],
          coach: "windows.cmdline --pid 6904. Then look that name up in svcscan.",
          traps: [{ value: "UsoSvc", say: "UsoSvc is the real Update Orchestrator Service, hosted by PID 2904. 6904's command line names something that only looks like it." }],
        },
        {
          id: "rows", label: "svcscan rows with PID 6904", format: "int", accept: ["0"], tolerance: 0,
          coach: "Search svcscan's PID column for 6904. A real service host shows up there for every service it runs.",
          traps: [{ value: "1", say: "Count again: grep svcscan for the PID as a whole field. The names in its command line are not in the service database either." }],
        },
      ],
      hint: "Each plugin answers one question: pslist (session), getsids (whose token), cmdline (what it claims), svcscan (what the Service Control Manager actually started).",
      where: "`vol -f mem.raw windows.cmdline --pid <svchost PID>`, `vol -f mem.raw windows.getsids --pid <svchost PID>`, then `vol -f mem.raw windows.svcscan | grep -i -e UsoS -e <svchost PID>`. Compare a genuine one side by side: `vol -f mem.raw windows.cmdline --pid 2904 <svchost PID>`.",
      try: ["vol -f mem.raw windows.cmdline | grep -i svchost", "vol -f mem.raw windows.getsids --pid 1204", "vol -f mem.raw windows.svcscan | head -12"],
      worked: "```\n$ vol -q -f mem.raw windows.cmdline --pid 2904 6904\n2904\tsvchost.exe\tC:\\WINDOWS\\system32\\svchost.exe -k netsvcs -p -s UsoSvc\n6904\tsvchost.exe\tC:\\Windows\\System32\\svchost.exe -k netsvcs -s UsoSyncSvc\n$ vol -q -f mem.raw windows.getsids --pid 6904 | head -1\n6904\tsvchost.exe\tS-1-5-21-2286371090-3964129427-1863420817-2417\tc.baumann\n$ vol -q -f mem.raw windows.svcscan | grep -c -w 6904\n0\n```\nSession **1**, token of **c.baumann** (Medium Mandatory Level), claims **UsoSyncSvc**, and **0** svcscan rows. A netsvcs host runs in session 0 as SYSTEM, is started with `-p`, and every service it runs is in svcscan with its PID. The path is the real System32 binary: the file on disk is genuine, the process is not doing a service's job.",
      debrief: "Five independent tests, five failures: parent, session, user, command line, Service Control Manager. Any one of them can have an innocent explanation (the per-user svchosts are in session 1 as the user, for example), which is why you show several. The image path did NOT fail: the attacker started the real C:\\Windows\\System32\\svchost.exe and put their code inside it. That is process injection, and it is the next thing to prove.",
    },
  ],
};

// ─── M2. Where it came from ──────────────────────────────────────────────────

export const SECOND_SVCHOST_M2: MissionTask = {
  type: "mission",
  id: "second-svchost-m2",
  heading: "Where It Came From: The Missing Parent",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"A parent PID that points at nothing is a door, not a dead end,\" Saskia says. \"pslist only walks the processes that are still linked. Something started 6904 and then left. Find it, follow the chain up to whatever the user touched, and give me a time: when did their code first run on this desk?\"",
  objective: "Rebuild the parent chain of PID 6904 back to what the user touched, name the document, and time the first execution.",
  steps: [
    {
      kind: "fields", id: "chain", xp: 40,
      prompt: "Rebuild the chain upwards from 6904: the **parent's name**, the **grandparent's PID**, the program **above that**, and the **file** the grandparent opened.",
      fields: [
        {
          id: "parent", label: "Process 5732 (name)", format: "text", accept: ["rundll32.exe", "re:^rundll32(\\.exe)?$"],
          coach: "pslist cannot see it. psscan scans memory for process objects whether or not they are still linked, exited ones included.",
          traps: [{ value: "svchost.exe", say: "Look up 5732 itself, not 6904." }],
        },
        {
          id: "grandparent", label: "PID of 5732's parent", format: "int", accept: ["7368"], tolerance: 0,
          coach: "Read the PPID on 5732's psscan row.",
          traps: [{ value: "6024", say: "6024 is one more step up. Read 5732's own PPID." }],
        },
        {
          id: "above", label: "The program that started the grandparent", format: "text", accept: ["OUTLOOK.EXE", "re:^outlook(\\.exe)?$"],
          coach: "Follow the PPID once more, in pslist or pstree.",
          traps: [{ value: "explorer.exe", say: "explorer.exe is one level higher still: it started Outlook at 07:06." }],
        },
        {
          id: "doc", label: "The file the grandparent opened (name)", format: "text", accept: ["Q4 FX Hedging Limits.docm", "re:^\"?q4 fx hedging limits\\.docm\"?$"],
          coach: "A process's command line names the file it was asked to open. windows.cmdline on the grandparent's PID.",
          traps: [{ value: "Normal.dotm", say: "Normal.dotm is Word's own template, opened every time Word starts. The command line names the document." }],
        },
      ],
      hint: "psscan finds process objects by scanning memory, so it sees processes that have exited. Then walk the PPIDs upwards, and read the grandparent's command line.",
      where: "`vol -f mem.raw windows.psscan | grep -w <its parent PID>`, then `vol -f mem.raw windows.pstree --pid <grandparent PID>` for the chain, and `vol -f mem.raw windows.cmdline --pid <grandparent PID>` for the file.",
      try: ["vol -f mem.raw windows.psscan | head -20", "vol -f mem.raw windows.psscan | grep -i exe | wc -l", "vol -f mem.raw windows.pstree | grep -i -e outlook -e winword"],
      worked: "```\n$ vol -q -f mem.raw windows.psscan | grep -w 5732\n5732\t7368\trundll32.exe\t...\t0\t-\t1\tFalse\t2026-11-18 09:14:37.000000 UTC\t2026-11-18 09:14:41.000000 UTC\tDisabled\n$ vol -q -f mem.raw windows.cmdline --pid 7368\n7368\tWINWORD.EXE\t\"C:\\Program Files\\Microsoft Office\\Root\\Office16\\WINWORD.EXE\" /n \"C:\\Users\\c.baumann\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ\\Q4 FX Hedging Limits.docm\" /o \"\"\n```\n5732 is **rundll32.exe**, child of **7368** (WINWORD.EXE), child of 6024 (**OUTLOOK.EXE**), child of explorer.exe. Word opened **Q4 FX Hedging Limits.docm** from Content.Outlook: the folder where Outlook puts an attachment the user double-clicks. A .docm is a Word document that can carry macros, and dlllist on 7368 shows VBE7.DLL, the VBA engine, loaded.",
      debrief: "explorer.exe > OUTLOOK.EXE > WINWORD.EXE > rundll32.exe > svchost.exe is the whole story of a macro attachment in one line: Word should never start rundll32, and rundll32 should never start svchost. Note what pslist could not show you: the link between Word and the svchost exists only as an exited process found by psscan. Without psscan, the chain stops at 'parent unknown'.",
    },
    {
      kind: "fields", id: "first", xp: 35,
      prompt: "When did the **first process the attacker controlled** start (UTC), and how long did that loader process live, in seconds?",
      fields: [
        {
          id: "time", label: "First attacker process started (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: ["2026-11-18 09:14:37"], tolerance: 0,
          coach: "The first process that is the attacker's, not the user's: the one Word started. Its CreateTime.",
          traps: [
            { value: "09:13", say: "09:13:52 is when the user opened the document in Word, the user's own program. The macro ran inside Word some time after that, but memory keeps no timestamp for it: the first time you can prove is the CreateTime of the process the macro started." },
            { value: "2026-11-18 09:13:52", say: "09:13:52 is when the user opened the document in Word, the user's own program. The macro ran inside Word some time after that, but memory keeps no timestamp for it: the first time you can prove is the CreateTime of the process the macro started." },
            { value: "10:39", say: "10:39:04 is the beacon session that was open when the image was taken. The code had been running for a day by then." },
            { value: "2026-11-19 10:38:44", say: "10:38:44 on the 19th is WinPmem starting: the capture, not the attack." },
          ],
        },
        {
          id: "life", label: "Loader lifetime (seconds)", format: "int", accept: ["4"], tolerance: 0,
          coach: "psscan shows both CreateTime and ExitTime for the exited process.",
          traps: [{ value: "2", say: "2 seconds is the gap between the loader starting and the svchost starting. The loader lived until its ExitTime." }],
        },
      ],
      hint: "The first execution is the start of the first process the attacker controls. An exited process keeps its CreateTime and ExitTime in the object psscan finds.",
      where: "`vol -f mem.raw windows.psscan | grep -w -e <each PID of the chain>` puts the three times side by side.",
      try: ["vol -f mem.raw windows.psscan | grep -i rundll32", "vol -f mem.raw windows.pslist --pid <svchost PID> <grandparent PID>"],
      worked: "rundll32.exe (5732) was created at **2026-11-18 09:14:37 UTC** and exited at 09:14:41: **4 seconds**. In those four seconds it started svchost.exe 6904 (09:14:39), put its code inside it, and left. The document was opened at 09:13:52, 45 seconds earlier: the user reading the lure and clicking Enable Content.",
      debrief: "A short-lived loader is the classic pattern: start a trusted process, inject, exit, so that the only thing still running is something with a trusted name. Its exit is what made pslist blind to it. Keep the 09:14:37 anchor: every other log source (the firewall, Falcon's telemetry, the mail gateway's delivery time) gets lined up against it.",
    },
  ],
};

// ─── M3. What it carries ─────────────────────────────────────────────────────

export const SECOND_SVCHOST_M3: MissionTask = {
  type: "mission",
  id: "second-svchost-m3",
  heading: "What It Carries: Code With No File Behind It",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The binary is the real svchost, so the code must be in its memory,\" Saskia says. \"malfind will show you where. It will also show you something else, as it does on every Treasury desk: decide which hit is the attack and which is the false positive, and tell me why, because the next analyst will ask.\"",
  objective: "Locate the region in PID 6904 that holds the reflectively loaded DLL, show that no loaded module explains it, and clear malfind's other hit.",
  steps: [
    {
      kind: "fields", id: "region", xp: 40,
      prompt: "In PID 6904, which region holds the **reflectively loaded DLL**? Give its **start address**, its **protection**, and what **dlllist** says about that address.",
      fields: [
        {
          id: "base", label: "Start VPN of the region with the PE image", format: "text", placeholder: "0x...", accept: ["0x21f4a6b0000", "re:^(0x)?0*21f4a6b0000$"],
          coach: "malfind --pid 6904 lists two regions. A DLL image starts with its DOS header: the bytes 4d 5a ('MZ'), which the Notes column calls out.",
          traps: [
            { value: "0x21f4a650000", say: "0x21f4a650000 is the 4 KB stub: position-independent code that reads gs:[0x60] (the PEB) and walks the loaded-module list. It is the loader's bootstrap, not the DLL image." },
            { value: "0x7ffc8a5b0000", say: "That region belongs to the other process malfind flags, not to 6904." },
          ],
        },
        {
          id: "protection", label: "Protection", format: "choice",
          options: ["PAGE_EXECUTE_READWRITE", "PAGE_EXECUTE_READ", "PAGE_READWRITE", "PAGE_EXECUTE_WRITECOPY"],
          accept: ["PAGE_EXECUTE_READWRITE"],
          coach: "Read the Protection column on the region's row.",
          traps: [
            { value: "PAGE_EXECUTE_WRITECOPY", say: "EXECUTE_WRITECOPY is how a DLL mapped from a file normally starts. This region is private memory (VadS, PrivateMemory 1)." },
            { value: "PAGE_EXECUTE_READ", say: "Read the column again: malfind only reports regions whose VAD protection allows both writing and executing." },
          ],
        },
        {
          id: "dlllist", label: "What dlllist shows at that address", format: "choice",
          options: [
            "Nothing: no module in the process's loader list covers that address",
            "svchost.exe itself, loaded at that base",
            "WINHTTP.dll, which explains the network traffic",
            "A DLL from C:\\Users\\c.baumann\\AppData",
          ],
          accept: ["Nothing: no module in the process's loader list covers that address"],
          coach: "Compare the region's start address with the Base and Size of every module in dlllist --pid 6904.",
          traps: [
            { value: "svchost.exe itself, loaded at that base", say: "svchost.exe is mapped from its file at 0x7ff6..., far from this region." },
            { value: "WINHTTP.dll, which explains the network traffic", say: "WINHTTP.dll is a real module mapped from System32 at 0x7ffd...; the injected PE uses it, it does not live in it." },
          ],
        },
      ],
      hint: "malfind prints, for each suspicious region, its addresses, protection and a hexdump of its first 64 bytes. A PE image begins with 'MZ'. Then check whether any loaded module covers that address.",
      where: "`vol -f mem.raw windows.malfind --pid <svchost PID>` for the regions, then `vol -f mem.raw windows.dlllist --pid <svchost PID>` for the modules (every one is at 0x7ff6... or 0x7ffd...).",
      try: ["vol -f mem.raw windows.malfind | grep -E '^[0-9]+'", "vol -f mem.raw windows.malfind --pid <svchost PID> | head -12"],
      worked: "```\n6904\tsvchost.exe\t0x21f4a6b0000\t0x21f4a6ecfff\tVadS\tPAGE_EXECUTE_READWRITE\t61\t1\tDisabled\tMZ header\t\n4d 5a 90 00 03 00 00 00\tMZ......\n04 00 00 00 ff ff 00 00\t........\nb8 00 00 00 00 00 00 00\t........\n40 00 00 00 00 00 00 00\t@.......\n...\n00 00 00 00 f8 00 00 00\t........\t\n0x21f4a6b0000:\tpop\tr10\n```\nStart **0x21f4a6b0000**, **PAGE_EXECUTE_READWRITE**, private (VadS), 61 committed pages, beginning with a DOS header whose e_lfanew (0xf8 at offset 0x3c) points at a PE header. **No module in dlllist** covers it: a complete DLL image that Windows' loader never loaded. The other region, 0x21f4a650000, is a one-page stub that reads the PEB at gs:[0x60] and walks the module list to find the APIs it needs: the bootstrap that mapped the DLL.",
      debrief: "Reflective loading means the DLL maps itself: the bootstrap copies its sections into memory it allocated, resolves imports by walking the PEB, and calls its entry point. Nothing goes through LoadLibrary, so nothing appears in the PEB loader lists that dlllist reads, and there is no file behind the memory. That gap between 'code here' and 'no module here' is the proof.",
    },
    {
      kind: "fields", id: "noise", xp: 35,
      prompt: "malfind flags one more process. Which **PID**, which loaded **module** explains its hits, and what is your **verdict**?",
      fields: [
        {
          id: "pid", label: "The other flagged PID", format: "int", accept: ["3104"], tolerance: 0,
          coach: "Run malfind without --pid and read the PID column of every hit.",
        },
        {
          id: "module", label: "Module that explains it", format: "text", accept: ["clrjit.dll", "re:^clrjit(\\.dll)?$", "clr.dll"],
          coach: "dlllist --pid on that process: which runtime compiles code at run time into memory it allocated?",
          traps: [{ value: "mscoree.dll", say: "mscoree.dll only starts the .NET runtime. The module that writes machine code into private executable memory is the JIT compiler." }],
        },
        {
          id: "verdict", label: "Verdict on those hits", format: "choice",
          options: [
            "Known false positive: .NET JIT code and call stubs in a vendor updater service, no PE header, the runtime's own modules loaded",
            "A second injected process: it must be contained too",
            "Undecidable from memory: it needs a full disk image first",
            "Malicious, because any PAGE_EXECUTE_READWRITE private region is injection",
          ],
          accept: ["Known false positive: .NET JIT code and call stubs in a vendor updater service, no PE header, the runtime's own modules loaded"],
          coach: "Read what the regions contain (the disassembly), who the process is (path, parent, svcscan) and what it loads.",
          traps: [
            { value: "Malicious, because any PAGE_EXECUTE_READWRITE private region is injection", say: "That rule would flag every .NET program, every browser and most security products. malfind finds candidates; the content and the process decide." },
            { value: "A second injected process: it must be contained too", say: "Its regions hold ordinary compiled code (a push rbp / sub rsp prologue) and movabs/jmp call stubs, it loads the runtime's own modules, runs from Program Files as the MDLinkUpdate service under services.exe, and has no MZ header anywhere." },
          ],
        },
      ],
      hint: "Just-in-time compilers write machine code at run time into memory they allocate themselves, often writable and executable. Check which runtime the process loads and what the bytes look like.",
      where: "`vol -f mem.raw windows.malfind | grep -E '^[0-9]+'` lists every flagged PID. For the one that is not your svchost: `vol -f mem.raw windows.dlllist --pid <that PID>` for the runtime it loads, and `vol -f mem.raw windows.svcscan | grep <that PID>` for who it is.",
      try: ["vol -f mem.raw windows.malfind", "vol -f mem.raw windows.pslist --pid <that PID>"],
      worked: "PID **3104**, MDLinkUpdater.exe, the market-data vendor's update service (svcscan: MDLinkUpdate, started by services.exe from C:\\Program Files\\Meridian Data\\MDLink). dlllist shows **clr.dll** and **clrjit.dll**: it is a .NET program. Its two regions hold movabs r10 / movabs rax / jmp rax call stubs and a compiled method with a normal prologue, no MZ. **Known false positive.**",
      debrief: "malfind asks one question: is there private, writable and executable memory with something in it? JIT compilers (.NET, Java, JavaScript engines), some security products and packed or protected programs all say yes. The triage that follows is always the same: what do the bytes look like, does the process have a reason to generate code, and does the rest of the process (path, parent, user, services) fit. Record the false positive in the case so the next analyst does not chase it.",
    },
  ],
};

// ─── M4. The wire and the way back ───────────────────────────────────────────

export const SECOND_SVCHOST_M4: MissionTask = {
  type: "mission",
  id: "second-svchost-m4",
  heading: "The Wire and the Way Back",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Now tie it to the firewall alert and find what brings it back after a reboot,\" Saskia says. \"Networking wants an address and a port to block, the desktop team wants the file to delete, and I want to know how it survives a restart. All three are in this image.\"",
  objective: "Name the command-and-control endpoint and its owner, the beacon interval, the loader file on disk and the persistence.",
  steps: [
    {
      kind: "fields", id: "c2", xp: 40,
      prompt: "From **netscan**: the remote **IP** and **port** the false svchost talks to, its **owning PID**, and roughly how often it **reconnects** (minutes).",
      fields: [
        {
          id: "ip", label: "Remote IP", format: "ip", accept: ["203.0.113.84"],
          coach: "Filter netscan on the PID you found in the first mission.",
          traps: [
            { value: "192.0.2.200", say: "192.0.2.200 is where PID 9872, Windows Update (wuauserv), talks. A svchost on 443 is normal when svcscan says what it is." },
            { value: "198.51.100.50", say: "198.51.100.50 is the Windows Push Notifications user service (PID 4652), a per-user svchost doing its job." },
            { value: "198.51.100.214", say: "198.51.100.214 is the MDLink updater's vendor endpoint (PID 3104), in CLOSE_WAIT." },
          ],
        },
        {
          id: "port", label: "Remote port", format: "int", accept: ["443"], tolerance: 0,
          traps: [{ value: "50147", say: "50147 is the local (ephemeral) port on the workstation. The remote port is the service it connects to." }],
          coach: "ForeignPort, not LocalPort.",
        },
        {
          id: "pid", label: "Owning PID", format: "int", accept: ["6904"], tolerance: 0,
          coach: "The PID column on those rows.",
        },
        {
          id: "interval", label: "Reconnects about every (minutes)", format: "int", accept: ["5"], tolerance: 1,
          coach: "netscan keeps closed endpoints it can still find in memory. Read the Created times of every row to that address and subtract.",
        },
      ],
      hint: "netscan lists every TCP/UDP endpoint it finds, including CLOSED ones whose memory has not been reused yet, each with the owning PID and its creation time.",
      where: "`vol -f mem.raw windows.netscan | grep -w <svchost PID>` (or grep the IP). Sort the rows by the Created column to see the rhythm.",
      try: ["vol -f mem.raw windows.netscan | grep ESTABLISHED", "vol -f mem.raw windows.netscan | grep -c LISTENING"],
      worked: "```\n$ vol -q -f mem.raw windows.netscan | grep -w 6904 | sort -k10,11\n...\t50104\t203.0.113.84\t443\tCLOSED\t6904\tsvchost.exe\t2026-11-19 10:18:58.000000 UTC\n...\t50113\t203.0.113.84\t443\tCLOSED\t6904\tsvchost.exe\t2026-11-19 10:23:57.000000 UTC\n...\t50126\t203.0.113.84\t443\tCLOSED\t6904\tsvchost.exe\t2026-11-19 10:29:00.000000 UTC\n...\t50138\t203.0.113.84\t443\tCLOSED\t6904\tsvchost.exe\t2026-11-19 10:34:01.000000 UTC\n...\t50147\t203.0.113.84\t443\tESTABLISHED\t6904\tsvchost.exe\t2026-11-19 10:39:04.000000 UTC\n```\n**203.0.113.84:443**, owned by **6904**, a new connection about every **5 minutes** (4:59 to 5:03 apart: a beacon with a little jitter). That matches the firewall's 'regular outbound TLS'.",
      debrief: "A beacon is a schedule, so the rhythm is the evidence: one connection every five minutes, each to the same address, each from the same PID, each from a new ephemeral port. The CLOSED rows only exist because netscan scans memory instead of asking the live TCP table; on a live host, netstat would have shown one connection and no history.",
    },
    {
      kind: "fields", id: "persist", xp: 40,
      prompt: "The loader is gone from memory but not from disk. Give the **full path of the loader file**, the **name of the value** that relaunches it at logon, and **where** that value lives.",
      fields: [
        {
          id: "loader", label: "Loader file (full path)", format: "text", placeholder: "C:\\...",
          accept: ["C:\\Users\\c.baumann\\AppData\\Local\\Microsoft\\DeviceSync\\dsynchost.dll", "re:^(c:)?\\\\users\\\\c\\.baumann\\\\appdata\\\\local\\\\microsoft\\\\devicesync\\\\dsynchost\\.dll$"],
          coach: "filescan lists every file object still in memory. Look for a DLL under the user's profile that no legitimate program explains, then confirm it in the persistence.",
          traps: [
            { value: "C:\\Users\\c.baumann\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\T4K8W2QZ\\Q4 FX Hedging Limits.docm", say: "That is the lure document: it wrote and started the loader, but it is not the loader." },
            { value: "C:\\Users\\c.baumann\\AppData\\Local\\Microsoft\\OneDrive\\25.201.1012.0002\\FileSyncShell64.dll", say: "FileSyncShell64.dll is OneDrive's Explorer extension, loaded by explorer.exe from OneDrive's versioned folder." },
            { value: "C:\\Windows\\System32\\rundll32.exe", say: "rundll32.exe is the Windows program the loader was run WITH. The loader is the DLL it was given." },
          ],
        },
        {
          id: "value", label: "Name of the value that relaunches it", format: "text", accept: ["DeviceSyncHost"],
          coach: "printkey on the user's Run key. Look for the value that starts rundll32 with the file you found.",
          traps: [
            { value: "OneDrive", say: "OneDrive's Run value starts OneDrive.exe /background, as on every desk." },
            { value: "SecurityHealth", say: "SecurityHealth is in HKLM's Run key and starts the Windows Security tray icon." },
          ],
        },
        {
          id: "where", label: "Where it lives", format: "choice",
          options: [
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run, in c.baumann's ntuser.dat",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run, for every user",
            "A new service in the Service Control Manager",
            "A scheduled task",
          ],
          accept: ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run, in c.baumann's ntuser.dat"],
          coach: "printkey prints the hive each row comes from, at the start of the Key column.",
          traps: [
            { value: "A new service in the Service Control Manager", say: "svcscan has no service you cannot explain, and the code runs as c.baumann at Medium integrity: it could not have created a service without administrator rights." },
            { value: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run, for every user", say: "HKLM's Run key holds SecurityHealth and the Realtek service only, unchanged since September." },
          ],
        },
      ],
      hint: "filescan is the list of files Windows had open or cached; grep it for the user's profile. The registry hives are in memory too: printkey reads a key in every hive that has it.",
      where: "`vol -f mem.raw windows.filescan | grep -i 'users\\\\<account>' | grep -i '\\.dll'`, then `vol -f mem.raw windows.registry.printkey --key 'Software\\Microsoft\\Windows\\CurrentVersion\\Run'`. (In the SOFTWARE hive the same key is 'Microsoft\\Windows\\CurrentVersion\\Run': a hive's paths start below its root.)",
      try: ["vol -f mem.raw windows.registry.hivelist", "vol -f mem.raw windows.filescan | grep -ic '<account>'", "vol -f mem.raw windows.handles --pid <svchost PID> | grep -e File -e Key"],
      worked: "```\n$ vol -q -f mem.raw windows.filescan | grep -i devicesync\n0x16c67d480\t\\Users\\c.baumann\\AppData\\Local\\Microsoft\\DeviceSync\\dsynchost.dll\t218624\n$ vol -q -f mem.raw windows.registry.printkey --key 'Software\\Microsoft\\Windows\\CurrentVersion\\Run' | grep DeviceSync\n2026-11-18 09:14:55.000000 UTC\t0xb20c4cd8e000\tREG_SZ\t\\??\\C:\\Users\\c.baumann\\ntuser.dat\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\tDeviceSyncHost\t\"C:\\Windows\\System32\\rundll32.exe \"C:\\Users\\c.baumann\\AppData\\Local\\Microsoft\\DeviceSync\\dsynchost.dll\",InitSync\"\tFalse\n```\n(printkey wraps registry data in double quotes; a hive that has no such key prints a `?\\Software\\...` row with `-` in the other cells.)\nLoader **C:\\Users\\c.baumann\\AppData\\Local\\Microsoft\\DeviceSync\\dsynchost.dll** (Windows has no DeviceSync folder there: the name is chosen to look like a Microsoft component). Value **DeviceSyncHost** in **c.baumann's HKCU Run key**, written at 09:14:55, 18 seconds after the loader first ran. The svchost even holds open handles to that Run key and to the DeviceSync folder (its current directory): `windows.handles --pid 6904`.",
      debrief: "Every artifact agrees: the Run value starts rundll32 on the file filescan found, the svchost's handles point at the same folder and the same Run key, and the key's last write lands seconds after the loader ran. A user-level implant chooses HKCU Run because it needs no administrator rights; svcscan finding nothing new is consistent with that, not a reason to stop looking.",
    },
  ],
};

// ─── M5. ATT&CK and the finding ──────────────────────────────────────────────

export const SECOND_SVCHOST_M5: MissionTask = {
  type: "mission",
  id: "second-svchost-m5",
  heading: "The Finding: Mapped, Proven, Actionable",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Treasury's head wants to know if payments are safe, the CISO wants it mapped, and the desktop team wants instructions,\" Saskia says. \"Map each behavior to its own technique, then write the finding so that every sentence points at a plugin output.\"",
  objective: "Map the case to MITRE ATT&CK v19 and write the finding.",
  steps: [
    {
      kind: "fields", id: "attack", xp: 35,
      prompt: "Map each behavior to its ATT&CK ID (Txxxx or Txxxx.xxx).",
      fields: [
        {
          id: "phish", label: "The macro document delivered by mail", format: "text", placeholder: "Txxxx.xxx", accept: ["T1566.001"],
          coach: "Phishing has sub-techniques for an attachment, a link and a service.",
          traps: [{ value: "T1566.002", say: "T1566.002 is a link. This arrived as an attachment." }, { value: "T1204.002", say: "T1204.002 (User Execution: Malicious File) is the user opening it, a separate step. The delivery is Phishing." }],
        },
        {
          id: "rundll32", label: "The loader run through rundll32.exe", format: "text", placeholder: "Txxxx.xxx", accept: ["T1218.011"],
          coach: "System Binary Proxy Execution has a sub-technique for rundll32.",
          traps: [{ value: "T1218", say: "T1218 is the parent. Name the rundll32 sub-technique." }],
        },
        {
          id: "inject", label: "The DLL written into svchost.exe", format: "text", placeholder: "Txxxx.xxx", accept: ["T1055.001"],
          coach: "Process Injection, and its sub-technique for a DLL written into another process.",
          traps: [{ value: "T1055", say: "T1055 is the parent. Name the DLL injection sub-technique." }, { value: "T1055.012", say: "T1055.012 is Process Hollowing: unmapping the real image and replacing it. Here the real svchost.exe image is still mapped (dlllist) and an extra DLL sits beside it in private memory." }],
        },
        {
          id: "masq", label: "The loader's name and folder, chosen to look like Windows", format: "text", placeholder: "Txxxx.xxx", accept: ["T1036.005"],
          coach: "Masquerading has a sub-technique for matching a legitimate name or location.",
          traps: [{ value: "T1036.004", say: "T1036.004 is a task or service made to look legitimate. Nothing here created a task or a service; the file and folder names are the disguise." }],
        },
        {
          id: "persist", label: "The Run value", format: "text", placeholder: "Txxxx.xxx", accept: ["T1547.001"],
          coach: "Boot or Logon Autostart Execution has a sub-technique for Run keys and the Startup folder.",
          traps: [{ value: "T1543.003", say: "T1543.003 is a Windows service. The persistence is a Run value." }],
        },
        {
          id: "c2", label: "The beacon over HTTPS", format: "text", placeholder: "Txxxx.xxx", accept: ["T1071.001"],
          coach: "Application Layer Protocol has a sub-technique for web protocols.",
          traps: [{ value: "T1071", say: "T1071 is the parent. Name the web-protocols sub-technique." }],
        },
      ],
      hint: "One behavior, one ID: delivery, proxy execution, injection, disguise, persistence, command and control.",
      where: "Phishing: Spearphishing Attachment. System Binary Proxy Execution: Rundll32. Process Injection: Dynamic-link Library Injection. Masquerading: Match Legitimate Resource Name or Location. Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder. Application Layer Protocol: Web Protocols.",
      worked: "Attachment **T1566.001**; rundll32 **T1218.011**; DLL injection into svchost **T1055.001** (reflective injection is one of the forms MITRE lists there); the DeviceSync name and folder **T1036.005**; the Run value **T1547.001**; HTTPS beacon **T1071.001**. Opening the attachment is T1204.002 (User Execution: Malicious File).",
      debrief: "Each ID points at its own control and its own detection: macro policy and mail filtering for T1566.001, rundll32 with a user-profile DLL for T1218.011, a svchost.exe whose parent is not services.exe for T1055, Run-key monitoring for T1547.001, and beacon analytics on the firewall for T1071.001.",
    },
    {
      kind: "report", id: "finding", xp: 45,
      prompt: "Write the finding, one slot at a time. Every claim should point at something a plugin printed.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 60, placeholder: "Verdict, the host and user, what is running",
          checks: [
            { label: "States the verdict (true positive)", anyOf: ["true positive"] },
            { label: "Names the injected process (svchost.exe, PID 6904)", anyOf: ["6904"] },
            { label: "Names the user (c.baumann)", anyOf: ["c.baumann", "baumann"] },
          ],
          forbidden: [
            { pattern: "re:(?<!not a )\\bfalse positive\\b(?![^.]{0,60}(3104|mdlink|updater|jit))", say: "Only the MDLink updater's malfind hits are a false positive. The svchost is not." },
            { pattern: "re:\\b9872\\b[^.]{0,40}\\b(malicious|injected|compromised|c2)\\b", say: "9872 is Windows Update (wuauserv): services.exe parent, session 0, SYSTEM, in svcscan." },
          ],
        },
        {
          id: "how", label: "How it got there", maxWords: 60, placeholder: "The chain, the document, the first execution",
          checks: [
            { label: "Names the document or the macro", anyOf: ["docm", "macro", "Q4 FX Hedging"] },
            { label: "Names rundll32 or the loader", anyOf: ["rundll32", "dsynchost", "loader"] },
            { label: "Gives the first execution time", anyOf: ["09:14"] },
          ],
        },
        {
          id: "evidence", label: "Evidence", maxWords: 70, placeholder: "Which plugin proves which part",
          checks: [
            { label: "Cites the parent/session/user tests (pslist, pstree, getsids, cmdline or svcscan)", anyOf: ["pslist", "pstree", "getsids", "cmdline", "svcscan"] },
            { label: "Cites psscan for the exited loader", anyOf: ["psscan"] },
            { label: "Cites malfind (and the MZ region)", anyOf: ["malfind"] },
            { label: "Cites netscan and the C2 address", anyOf: ["203.0.113.84"] },
          ],
        },
        {
          id: "persistence", label: "Persistence and files", maxWords: 50, placeholder: "What brings it back, and where it is on disk",
          checks: [
            { label: "Names the Run value or key", anyOf: ["DeviceSyncHost", "\\Run", "Run key", "Run value"] },
            { label: "Names the loader file", anyOf: ["dsynchost.dll", "DeviceSync"] },
          ],
        },
        {
          id: "actions", label: "Recommended actions", maxWords: 70, placeholder: "Contain, clean, look wider",
          checks: [
            { label: "Keeps the host isolated / contains it", anyOf: ["isolat", "contain", "network quarantine"] },
            { label: "Blocks the C2 address", anyOf: ["block"] },
            { label: "Removes the Run value and the loader, or reimages", anyOf: ["remove", "delete", "reimage", "rebuild"] },
            { label: "Looks for the same document or indicators elsewhere (other mailboxes, other hosts)", anyOf: ["other host", "other mailbox", "mailboxes", "hunt", "sweep", "fleet", "other workstation", "recipients"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "True positive: on WKS-QB-048, svchost.exe PID 6904 runs injected code as c.baumann and beacons out.",
          how: "c.baumann opened the macro document Q4 FX Hedging Limits.docm from Outlook; Word started rundll32 on the loader dsynchost.dll at 09:14:37 UTC, which started svchost and injected a DLL.",
          evidence: "pslist, pstree and svcscan: parent 5732, not services.exe, session 1, no service; getsids: c.baumann; psscan: rundll32 5732 exited after 4 s; malfind: MZ in RWX at 0x21f4a6b0000 not in dlllist; netscan: 203.0.113.84:443 every 5 min.",
          persistence: "HKCU Run value DeviceSyncHost starts rundll32 on C:\\Users\\c.baumann\\AppData\\Local\\Microsoft\\DeviceSync\\dsynchost.dll.",
          actions: "Keep the host isolated, block 203.0.113.84, reimage after removing the Run value and loader, reset c.baumann's credentials, and hunt the other mailboxes and hosts for the document and the indicators.",
        },
      },
      hint: "One slot, one job. The checklist looks for the facts and the plugin that shows each one.",
      where: "Everything is in your earlier answers: the PID and user, the chain and the time, the region, the endpoint, the Run value and the file.",
      worked: "What: True positive: svchost.exe 6904 on WKS-QB-048 runs injected code as c.baumann.\nHow: A macro document from Outlook started rundll32 on dsynchost.dll at 09:14:37 UTC, which injected a DLL into a new svchost.\nEvidence: pslist/pstree/svcscan (parent 5732, session 1, no service), getsids (c.baumann), psscan (rundll32 exited), malfind (MZ, RWX, 0x21f4a6b0000, not in dlllist), netscan (203.0.113.84:443 every 5 min).\nPersistence: HKCU Run DeviceSyncHost, loader in AppData\\Local\\Microsoft\\DeviceSync.\nActions: Keep isolated, block the address, remove and reimage, reset credentials, hunt the other mailboxes and hosts.",
      debrief: "Treasury's real question is whether payments are safe. The memory answers part of it: the code ran as a standard user, with no administrator rights and no service, and talked to one address. What it did with five minutes of access each time (screenshots, keystrokes, files, the payment portal) is beyond this image: that is why the finding asks for credentials to be reset and the firewall and proxy logs for 203.0.113.84 to be pulled for the whole period since 09:14 on the 18th.",
    },
  ],
};

export const SECOND_SVCHOST_MISSIONS = { m1: SECOND_SVCHOST_M1, m2: SECOND_SVCHOST_M2, m3: SECOND_SVCHOST_M3, m4: SECOND_SVCHOST_M4, m5: SECOND_SVCHOST_M5 };
