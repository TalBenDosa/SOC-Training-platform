/**
 * Learning Rooms -- Batch 80
 *
 * Rooms in this batch:
 *  1. second-svchost -- Second Svchost: Memory Forensics on a Treasury Workstation
 *
 * A case room on the analysis workstation (src/lib/machine): a terminal with
 * Volatility 3 (`vol`, src/lib/machine/tools/vol.ts) over a WinPmem image of
 * QuantumBank's Treasury workstation WKS-QB-048 (image "second-svchost",
 * src/lib/missions/machines/secondSvchost.ts). The learner finds the svchost.exe
 * that breaks the rules, rebuilds its parent chain from psscan, proves the
 * reflectively loaded DLL with malfind and dlllist, ties it to the beacon in
 * netscan, and finds the loader and its Run value; the server grades the facts
 * (missions in src/lib/missions/rooms/secondSvchost.ts).
 *
 * EXAMPLES RULE: the readings and labs use other hosts, other PIDs and other
 * addresses than the case image, so nothing read here hands over a graded answer.
 */
import { SECOND_SVCHOST_M1, SECOND_SVCHOST_M2, SECOND_SVCHOST_M3, SECOND_SVCHOST_M4, SECOND_SVCHOST_M5 } from "@/lib/missions/rooms/secondSvchost";

export const roomsBatch80 = [
  {
    id: "second-svchost",
    title: "Second Svchost: Memory Forensics on a Treasury Workstation",
    description: "Work a real memory case on your own analysis workstation with Volatility 3: find the svchost.exe that breaks every rule, follow its missing parent back to what the user opened, prove the reflectively loaded DLL with malfind and dlllist, clear malfind's false positive, tie the process to a beacon in netscan, and find the loader and the Run value that bring it back.",
    difficulty: "advanced" as const,
    category: "Forensics",
    estimatedMinutes: 95,
    xp: 445,
    icon: "🧠",
    prerequisites: ["digital-forensics-basics", "memory-disk-forensics"],
    tasks: [
      {
        type: "reading" as const,
        id: "second-svchost-r1",
        heading: "The Case Letter",
        content: `**What this room is.** A Windows memory investigation worked the way an incident responder really works one: on an analysis workstation, over a copy of a memory image, with Volatility 3 on the command line. The goal is to come out able to take a raw memory capture of a suspected workstation and prove, plugin by plugin, which process is hostile, how it got there, what it carries, who it talks to and how it survives a reboot.

**From:** Saskia Oberholzer, Head of Incident Response, QuantumBank Corp.
**To:** you
**Case:** IR-2026-1119-03, WKS-QB-048

Good afternoon. I need your eyes on a memory image before Treasury's three o'clock cut-off.

**The host.** WKS-QB-048 is a Treasury desk on the fourth floor in Zurich: Windows 10 Enterprise 22H2, 16 GB of memory, used by Clara Baumann (QUANTUMBANK\\c.baumann), who runs the bank's foreign-exchange hedging book. It has Outlook, Excel, Edge and the MDLink market-data terminal, and CrowdStrike Falcon as its EDR (endpoint detection and response) sensor. Treasury users are not local administrators.

**What we know.**
- Yesterday the SIEM (security information and event management system) raised a low-severity alert from the perimeter firewall: this workstation opens a TLS (Transport Layer Security, the encryption under HTTPS) session to an external host that nobody here recognizes, at a steady rhythm of a few minutes, since about nine o'clock on Wednesday 18 November. The destination's certificate was issued a week ago.
- Falcon raised nothing. A process list from the console looks like every other Treasury desk: dozens of svchost.exe, Office, Edge, the terminal. Nothing has a strange name.
- This morning Luca Brunner from IT Security went to the desk. Clara unlocked her screen; Luca opened an elevated prompt with his administrator account and captured memory with WinPmem from an evidence USB stick, at 10:38 UTC. Falcon isolated the host from the network at 10:44, after the capture. The machine is still running, isolated.

**What I need from you, in this order.**
1. Which process is doing this, and the evidence that it is not what its name says.
2. Where it came from: what started it, back to something a human did, and when the attacker's code first ran.
3. What it carries in memory, and whether anything else malfind shows is a real problem.
4. Who it talks to, how often, where its loader sits on disk and what restarts it after a reboot.
5. A finding Treasury's head and the CISO (chief information security officer) can act on, mapped to MITRE ATT&CK.

**The evidence** is mounted read-only at /cases/second-svchost on your workstation:
- mem.raw: the raw memory image, about 18 GB (the physical address space, device holes included).
- acquisition.txt: Luca's acquisition record: tool, command, times, operator, size and hashes.

Check the hash before you start: it is the only proof that the file you analyze is the file Luca captured.

**Time.** Everything in the image and the record is UTC. Zurich is UTC+1 in November, so Clara's 10:13 is 09:13 here. Answer in UTC.

**Rules of the house.** Work on the copy. Volatility only reads; scratch files go to /tmp. Do not connect to any address you find: the workstation is isolated for a reason, and an analysis box that contacts the attacker's server tells them we are looking. The capture itself is in the image (Luca's cmd.exe, conhost.exe and winpmem): note it, do not report it.

Thank you. Start with the process list.`,
      },
      {
        type: "reading" as const,
        id: "second-svchost-r2",
        heading: "Your Tools: Volatility 3 and the Process List",
        content: `**What this reading covers.** How Volatility 3 reads a Windows memory image, how to run it and read its output, and the process plugins (pslist, psscan, pstree, cmdline, getsids, svcscan, dlllist and handles) together with the rules that make a normal Windows process tree, the svchost.exe rules above all.
After it you will be able to list a memory image's processes three different ways, explain why the lists differ, and test any svchost.exe against what a genuine one must look like. Examples use other hosts and PIDs than the case.

### What a memory image holds

A memory image is a copy of physical RAM (random-access memory) at one moment. Everything the operating system knows about what is running is in it: kernel structures that list processes, each process's own memory, open files, sockets, registry hives, loaded code. Disk forensics shows what was stored; memory forensics shows what was running, including code that was never written to disk. Think of disk as the filing cabinet and memory as the desk at the moment the lights went off: papers half written, phones off the hook.

Volatility 3 (the open-source framework most responders use) does not run anything from the image. It finds the kernel, loads a **symbol table** for that exact kernel build (the layout of every structure, taken from Microsoft's public debugging symbols, the PDB file, and converted to JSON), builds a **translation layer** that turns the process's virtual addresses into offsets in the file, and then each **plugin** walks one set of structures and prints a table.

### The command line

\`\`\`
vol -f memory.raw windows.pslist
vol -f memory.raw windows.pslist --pid 4420 5108
vol -q -f memory.raw -r csv windows.netscan > /tmp/net.csv
\`\`\`

- **Global options come before the plugin name**: \`-f\` the image, \`-q\` quiet (no progress line), \`-r\` the renderer (quick by default; also pretty, csv, json, jsonl, none), \`-o\` an output folder for plugins that write files.
- **Plugin options come after it**: \`--pid\` (one or more process IDs) on pslist, psscan, pstree, cmdline, dlllist, getsids, handles and malfind; \`--key\` and \`--offset\` on registry.printkey.
- **The plugin name is matched as a substring** of the full names (\`windows.pslist.PsList\`). \`windows.pslist\` is unique; \`pslist\` alone matches the Windows, Linux and macOS versions, and vol stops with "matches multiple plugins".
- **The output**: the first line is \`Volatility 3 Framework 2.7.0\`. Then a progress line (\`Progress:  100.00  PDB scanning finished\`), which goes to stderr, so it never ends up in a pipe or a file (with \`-r csv\`, \`json\` or \`jsonl\` the banner goes to stderr too, so a saved file holds only the table). Then the table: tab-separated, a header row, a blank line, one row per item. Cells that cannot apply print \`N/A\`; cells Volatility could not read print \`-\`.
- **Work it like text.** \`vol ... | grep -i svchost\`, \`| awk -F'\\t' '$2 != 724'\`, \`| sort -k 9\`, \`> /tmp/pslist.txt\`. The first run on a new image is the slow one (the symbol lookup); save the big tables to /tmp and grep the copies.

**windows.info** comes first: it confirms Volatility recognized the image. \`Major/Minor 15.19041\` is Windows 10 2004 to 22H2 (they share a kernel line), \`Is64Bit True\`, and **SystemTime** is the clock at the moment of capture, the "now" of every other table.

### Three ways to list processes

Windows keeps every running process in an **EPROCESS** structure, and links them into a circular list (ActiveProcessLinks) that Task Manager, tasklist and the debugger walk.

| Plugin | How it finds processes | Sees | Misses |
|---|---|---|---|
| windows.pslist | Walks ActiveProcessLinks from the kernel's list head | What the system itself sees, in creation order | Processes that have exited and been removed; processes a rootkit unlinked (DKOM, direct kernel object manipulation) |
| windows.psscan | Scans the whole image for the pool tag of EPROCESS allocations (Proc) | Exited processes whose memory is not reused yet (with an ExitTime), unlinked ones, leftovers from earlier | Nothing pslist sees, but can show stale or partly overwritten objects |
| windows.pstree | pslist's processes arranged under their parent PID | Who started whom, with three extra columns: Audit (the on-disk path), Cmd and Path | Same as pslist; a process whose parent is not in the list is drawn as a root |

The columns: PID, PPID (parent process ID), ImageFileName (cut to 14 characters: \`SearchProtocol\`, \`MDLinkUpdater.\`), Offset(V) (where the EPROCESS is), Threads, Handles (\`-\` on Windows 10, whose handle table no longer keeps a count: use windows.handles), SessionId, Wow64 (a 32-bit process on 64-bit Windows), CreateTime and ExitTime.

So: **in psscan but not in pslist** means exited or hidden; an ExitTime and 0 threads means exited. A process **at the root of pstree** whose parent is missing is either normal (see the table below: several Windows processes outlive their parents by design) or a lead.

### What a normal Windows tree looks like

| Process | Normal parent | Session | Notes |
|---|---|---|---|
| System (PID 4) | none (0) | none | The kernel. Registry and MemCompression are its children. |
| smss.exe | System | none | Session Manager: one master copy; it starts a child copy per session that exits. |
| csrss.exe | an smss child that has exited | 0 and 1 | One per session; a parent PID that is not in the list is normal here. |
| wininit.exe | an smss child that has exited | 0 | Starts services.exe and lsass.exe. |
| winlogon.exe | an smss child that has exited | 1 | Starts userinit.exe and dwm.exe. |
| services.exe | wininit.exe | 0 | The Service Control Manager. Exactly one. |
| lsass.exe | wininit.exe | 0 | Exactly one. Any other parent, or a second copy, is an incident. |
| svchost.exe | services.exe | 0 (see below) | Many. The rules are below. |
| userinit.exe | winlogon.exe | 1 | Starts explorer.exe and exits. |
| explorer.exe | userinit.exe (exited) | 1 | One per logged-on user; an absent parent is normal. |
| RuntimeBroker.exe, WmiPrvSE.exe, dllhost.exe, SearchApp.exe | svchost.exe -k DcomLaunch | 0 or 1 | COM servers are started by the DCOM launcher. |

### The svchost.exe rules

svchost.exe is the Service Host: a generic program whose only job is to load a service DLL and run it. Think of it as a hotel room the Service Control Manager rents out: services.exe is the front desk, every room is booked under a service's name, and the register (the service database) says which service is in which room. A process that calls itself svchost.exe but is not in the register is a guest who climbed in through a window.

A genuine svchost.exe:
1. **Runs** \`C:\\Windows\\System32\\svchost.exe\` (SysWOW64 only for the rare 32-bit one). pstree's Audit column shows the file it was started from as a device path (\`\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe\`).
2. **Has services.exe as its parent.** Always.
3. **Has a command line** \`C:\\WINDOWS\\system32\\svchost.exe -k <group> -p [-s <ServiceName>]\`. \`-k\` names the service group from the registry (netsvcs, LocalService, NetworkService, DcomLaunch, ...). \`-p\` turns on the process mitigation policies (Windows 10 1703 and later set it on almost every group). \`-s\` names one service: on machines with more than 3.5 GB of memory Windows gives most services a process of their own, so most lines end in \`-s <ServiceName>\`.
4. **Runs in session 0 as a service account**: SYSTEM (S-1-5-18), LOCAL SERVICE (S-1-5-19) or NETWORK SERVICE (S-1-5-20). The one exception: per-user services (CDPUserSvc, WpnUserService, OneSyncSvc and others, whose names get a suffix like \`_3e8a1\`) run in a svchost with \`-k UnistackSvcGroup\` as the logged-on user, in that user's session. Their parent is still services.exe and they are still in the service database.
5. **Appears in svcscan**: every service it hosts has a row with its PID.
6. **Loads the service's DLL**: dlllist shows the ServiceDll from svcscan's Dll column (\`schedsvc.dll\` for Schedule, \`dnsrslvr.dll\` for Dnscache).

Test the parent first, because it is the cheapest; then the others, because each can have an innocent exception and a finding is stronger with several. A high PID, a recent CreateTime or a network connection proves nothing on its own: services start on demand all day (Windows Update, BITS, the push-notification service).

### cmdline, getsids, svcscan, dlllist and handles

**windows.cmdline** prints each process's command line from its PEB (process environment block, the user-mode structure that holds the command line, the current directory and the module lists). A process that has exited prints \`Required memory at 0x20 is not valid (process exited?)\`.

**windows.getsids** prints the SIDs (security identifiers) in each process's token: first the user, then its groups, then the integrity level.

| SID | Means |
|---|---|
| S-1-5-18, S-1-5-19, S-1-5-20 | SYSTEM, LOCAL SERVICE, NETWORK SERVICE (Volatility names them Local System, NT Authority and NT Authority) |
| S-1-5-21-<domain>-<RID> | A domain or local account; Volatility names it from the profile list (\`k.meyer\`) |
| S-1-5-32-544 | The local Administrators group (in the token = an administrator token) |
| S-1-16-8192, -12288, -16384 | Medium, High and System integrity |

**windows.svcscan** reads the Service Control Manager's own records out of services.exe: Order, PID (N/A when stopped), Start (AUTO, DEMAND, DISABLED, BOOT, SYSTEM), State, Type (SHARE_PROCESS for svchost services, per-user ones included, because 2.7 does not name the user-service bits; OWN_PROCESS for their own exe; KERNEL_DRIVER), Name, Display, Binary (what is running), Binary (Registry) (the ImagePath value) and Dll (the ServiceDll). \`grep -w <PID>\` tells you which services a PID hosts.

**windows.dlllist --pid N** prints the modules in the PEB's loader list: Base, Size, Name, Path and LoadTime. It lists what Windows' loader loaded. Code that arrived any other way is not in it, which is exactly why the next reading compares it with malfind.

**windows.handles --pid N** prints the process's open handles: Type (File, Key, Mutant, Event, Section, Thread, Process, Token, ...), GrantedAccess and Name. Registry keys appear as \`MACHINE\\SOFTWARE\\...\` or \`USER\\<SID>\\SOFTWARE\\...\` in capitals. The first File handle to a folder is usually the process's current directory: a service host's is \`\\Device\\HarddiskVolume3\\Windows\\System32\`.

### Before you start: the image itself

\`sha256sum memory.raw\` must equal the hash in the acquisition record. A mismatch means the copy is not the capture and nothing you find will stand up. The acquisition tool appears in the image too (its process, its driver, often the elevated prompt that started it): that is expected, and it gives you a second clock to check SystemTime against.

### Why this matters in an investigation

- **The question it answers:** which process in this image is not what it claims to be?
- **Where it shows in evidence:** windows.pslist, psscan and pstree for parents and sessions; cmdline for -k and -s; svcscan for the PID each service really runs in; getsids for the token's user.
- **What you do next:** join the plugins on the PID, then run malfind and netscan on whatever does not fit.
- **Classic pitfall:** flagging normal absences. csrss.exe, wininit.exe, winlogon.exe and explorer.exe show parents that have already exited, and that is how Windows starts.`,
        image: {
          src: "/lesson-images/memory-forensics/svchost-rules-tree.svg",
          alt: "A Windows process tree drawn as two branches. On the left, the normal branch: wininit.exe starts services.exe, which starts several svchost.exe processes, each labeled with its command line (-k group -p -s Service), session 0, a service account and the service svcscan lists for its PID. On the right, an injected svchost.exe sits at the root of the tree because its parent PID points at a process pslist no longer shows; a dashed line leads to that parent, recovered with psscan as an exited process, and the six rules (path, parent, command line, session and user, svcscan, service DLL) are checked off for the genuine host and failed for the injected one except the path.",
          caption: "The six svchost.exe rules, checked on a genuine service host and on a process that only borrows the name. The path is the one test an injected svchost passes.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On another image, svchost.exe PID 5520 has PPID 3016, and no process 3016 appears in windows.pslist. What do you run next to find out what 3016 was?",
          options: [
            "vol -f mem.raw windows.pslist --pid 3016",
            "vol -f mem.raw windows.psscan, then look for PID 3016",
            "vol -f mem.raw windows.pstree, because it lists exited processes",
            "vol -f mem.raw windows.cmdline --pid 3016",
          ],
          answer: 1,
          explanation: "psscan scans memory for process objects, so it finds a process that has exited (with its ExitTime) or been unlinked. pslist walks the active list, which no longer holds 3016, so filtering it returns nothing. pstree is built from the same active list as pslist. cmdline reads the PEB of processes in the active list, and an exited process has no readable PEB.",
        },
      },
      {
        type: "question" as const,
        id: "second-svchost-q1",
        question: "On another workstation, windows.pslist shows 42 processes and windows.psscan shows 47. Which explanation fits a difference like this best, before you suspect a rootkit?",
        options: [
          "psscan counts each thread of a multi-threaded process as a separate process object, so busy programs appear several times",
          "The extra five exited before the capture, still carry an ExitTime and 0 threads, and psscan found their memory",
          "pslist walks only the processes of the logged-on user's session and skips everything running in session 0",
          "psscan also reports the kernel's loaded drivers as processes, because drivers are allocated from the same pool",
        ],
        answer: 1,
        explanation: "psscan scans memory for EPROCESS allocations by their pool tag, so it also finds processes that have exited and been unlinked, as long as the memory has not been reused; they show an ExitTime and no threads. A rootkit that unlinks a running process (DKOM) would also show up only in psscan, but with no ExitTime and live threads. psscan finds one object per process regardless of its threads. pslist walks every linked process in every session. Drivers are not processes and neither plugin lists them.",
        xp: 30,
      },
      SECOND_SVCHOST_M1,
      SECOND_SVCHOST_M2,
      {
        type: "reading" as const,
        id: "second-svchost-r3",
        heading: "Your Tools: Injected Code, the Network and What Stays Behind",
        content: `**What this reading covers.** How Volatility finds code that was injected into a process (windows.malfind, and the memory structures it reads), how to tell an injection from the well-known false positives, and the plugins that find the rest of an implant: netscan for its connections, filescan for its files and the registry plugins for its persistence.
After it you will be able to read a malfind hit byte by byte, decide whether it is an attack, and connect a process to a network endpoint, a file on disk and a registry autostart.

### VADs: how a process's memory is described

The kernel describes every range of a process's virtual memory with a VAD (virtual address descriptor). Each one records the range (Start VPN and End VPN, the first and last address), how it was created and the protection it was created with.

| Tag | Means |
|---|---|
| VadS | Private memory (VirtualAlloc): heaps, stacks, buffers. No file behind it. |
| Vad, VadF, VadI | Mapped memory (a section): a mapped file, an executable image, shared memory. |

| Protection | Value | Normal for |
|---|---|---|
| PAGE_READWRITE | 0x04 | data |
| PAGE_EXECUTE_READ | 0x20 | code that was written once and locked |
| PAGE_EXECUTE_READWRITE | 0x40 | almost nothing: code that can be rewritten while it runs |
| PAGE_EXECUTE_WRITECOPY | 0x80 | a DLL or EXE mapped from its file (copy-on-write) |

Legitimate code nearly always comes from a file: the loader maps an image section, the pages start as EXECUTE_WRITECOPY, and the module appears in the PEB's loader list (dlllist). Injected code usually does not.

### What windows.malfind does

For every process, malfind walks the VAD tree and reports a region when:
1. its VAD protection contains both **EXECUTE** and **WRITE**, and
2. it is **private** memory (VadS), or it is mapped but its protection is not the normal EXECUTE_WRITECOPY, and
3. its pages are **not all empty** (a region of zeros is skipped).

For each hit it prints PID, Process, Start VPN, End VPN, Tag, Protection, CommitCharge (pages actually backed), PrivateMemory, Notes (\`MZ header\` when the region starts with the bytes 4D 5A, \`Function prologue\` for 55 48 or 55 89; in 2.7 a note is not cleared for the same process's later regions, so read the bytes yourself), a hexdump of the first 64 bytes (eight bytes a line, then the printable characters), and Capstone's disassembly of those same bytes.

\`\`\`
4420  rundll32.exe  0x1c2e8a10000  0x1c2e8a2efff  VadS  PAGE_EXECUTE_READWRITE  31  1  Disabled  MZ header
4d 5a 90 00 03 00 00 00  MZ......
04 00 00 00 ff ff 00 00  ........
b8 00 00 00 00 00 00 00  ........
40 00 00 00 00 00 00 00  @.......
0x1c2e8a10000:  pop  r10
0x1c2e8a10002:  nop
0x1c2e8a10003:  add  byte ptr [rbx], al
\`\`\`

**How to read the bytes.** \`4d 5a\` is "MZ", the start of every Windows executable (the DOS header). The 4 bytes at offset 0x3C (e_lfanew) point at the "PE\\0\\0" header. A whole PE image in private RWX (read-write-execute) memory is a DLL or EXE that somebody copied in by hand. The disassembly of an MZ header is nonsense on purpose (\`pop r10\`, \`nop\`, \`add byte ptr [rbx], al\` are just the header bytes read as instructions) and Capstone stops at the first bytes that are not a valid instruction. When the region does not start with MZ, the disassembly is the useful part: shellcode (small, position-independent machine code) gives itself away by what it does first. Reading \`gs:[0x60]\` on 64-bit Windows (\`fs:[0x30]\` on 32-bit) loads the address of the PEB, and walking from it to the loader list is how code with no imports finds kernel32.dll and its functions.

**Then compare with dlllist.** If a module in \`windows.dlllist --pid\` covers the region's address, the code came through the loader. If none does, nothing Windows loaded explains it.

### What malfind misses, and what it flags wrongly

It reads the protection the VAD was **created** with. A region allocated RWX and later changed to RX still shows EXECUTE_READWRITE (good for you). A region allocated RW, written, then changed to RX is never flagged (bad for you: careful attackers do this). Headers can be wiped (no MZ), pages can be paged out (empty hexdump), and some techniques use mapped sections, not private memory. A clean malfind is not proof of a clean process.

Many legitimate programs make private executable memory on purpose:

| Source | What the region looks like | How to clear it |
|---|---|---|
| .NET programs (the JIT, just-in-time compiler) | Compiled methods with ordinary prologues (\`push rbp\`, \`sub rsp, 0x30\`), call stubs (\`movabs r10, ...\`; \`movabs rax, ...\`; \`jmp rax\`), no MZ | dlllist shows clr.dll and clrjit.dll (or coreclr.dll) |
| Browsers and other JavaScript engines | JIT code, often many regions in renderer processes | Process is msedge.exe or chrome.exe with \`--type=renderer\` |
| Java | JIT code | jvm.dll loaded |
| Security products | Hook trampolines in many processes | The product's DLL in each flagged process |
| Packed or protected programs | Unpacking stubs, sometimes a PE | Path, signature on disk and the vendor's known behavior |

So triage every hit with four questions: what do the bytes look like (PE, shellcode, JIT)? Does this process have a reason to generate code (which runtime does dlllist show)? Does the process itself fit (path, parent, user, svcscan)? And is the address covered by a module? Record cleared false positives in the case, so the next analyst does not chase them.

### Injection, named

| Technique | Memory picture | ATT&CK |
|---|---|---|
| Classic DLL injection | A DLL loaded through LoadLibrary by a thread someone else started: it IS in dlllist, from an odd path | T1055.001 |
| Reflective DLL injection | A whole PE in private RWX memory, a small bootstrap beside it, no module in dlllist | T1055.001 (reflective loading itself: T1620) |
| Process hollowing | The process's own image section unmapped and replaced: the PEB path and the mapped file disagree | T1055.012 |
| Shellcode injection | Small RWX region of position-independent code, no MZ | T1055 |

Injection usually comes with masquerading: choosing a process name, file name or folder that looks like Windows (T1036.005, Match Legitimate Resource Name or Location).

### The rest of a macro intrusion

| Step | ATT&CK |
|---|---|
| A malicious document arrives as a mail attachment | T1566.001 Phishing: Spearphishing Attachment |
| The user opens it | T1204.002 User Execution: Malicious File |
| A loader runs through rundll32.exe | T1218.011 System Binary Proxy Execution: Rundll32 |
| The implant talks to its server over HTTP or HTTPS | T1071.001 Application Layer Protocol: Web Protocols |

### windows.netscan

netscan scans memory for the kernel's TCP and UDP endpoint objects, so, like psscan, it finds endpoints that are already closed if their memory has not been reused. Columns: Offset, Proto (TCPv4, TCPv6, UDPv4, UDPv6), LocalAddr, LocalPort, ForeignAddr, ForeignPort, State, PID, Owner, Created.

| State | Means |
|---|---|
| LISTENING | A server socket waiting for connections (ForeignAddr 0.0.0.0 or ::) |
| SYN_SENT | This host asked to connect and has no answer yet |
| ESTABLISHED | A live connection |
| CLOSE_WAIT | The far end closed; this process has not closed its side yet (often a program that forgot to) |
| FIN_WAIT1, FIN_WAIT2 | This end closed first and is waiting for the other side |
| TIME_WAIT | Closed by this end; the kernel holds the port for a few minutes. The owner is usually gone (PID and Owner show \`-\`) |
| CLOSED | A freed endpoint netscan still found in memory, often with its owner and creation time intact |
| (empty) | UDP: no connection, so no state; ForeignAddr \`*\` |

A **beacon** shows up as several rows from the same PID to the same address and port, each from a new ephemeral local port, with Created times at a steady interval (plus a little jitter). Subtract the times to get the interval.

### windows.filescan

filescan scans memory for FILE_OBJECT structures: files and folders the system opened recently or still caches. Columns: Offset, Name, Size. Paths have no drive letter (\`\\Users\\k.meyer\\AppData\\...\`), and a file on another volume (the acquisition USB stick) appears with its own path. A name here means "this was opened since boot", not "this is malicious". It is how you find a file on disk that no running process lists any more: grep it for the user's profile and for extensions (\`.dll\`, \`.exe\`, \`.ps1\`, \`.docm\`).

### The registry in memory

\`windows.registry.hivelist\` lists the loaded hives with their offsets: SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, and one ntuser.dat and UsrClass.dat per logged-on user. \`windows.registry.printkey --key <path>\` prints a key's values (and sub-keys) from every hive that has it, with the key's **Last Write Time**: the last time any value under it changed. Paths are relative to the hive's root:

\`\`\`
vol -f mem.raw windows.registry.printkey --key "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
vol -f mem.raw windows.registry.printkey --key "Microsoft\\Windows\\CurrentVersion\\Run"
\`\`\`

The first finds HKCU's Run key in each user's ntuser.dat (and the empty one in DEFAULT). The second finds HKLM's, because the SOFTWARE hive's root already is HKLM\\SOFTWARE. A hive that lacks the key still prints one row, \`?\\<key>\` with \`-\` in the other cells, and each value's data is printed in double quotes. Run values start their command line at every logon of that user (HKCU) or of every user (HKLM), and need no administrator rights in HKCU, which is why user-level implants use them (T1547.001). A Last Write Time seconds after the implant first ran ties the value to it.

### Why this matters in an investigation

- **The question it answers:** is there code running with no file behind it, who is it talking to, and how does it come back after a reboot?
- **Where it shows in evidence:** malfind rows (Protection, Tag, first bytes), netscan rows (ForeignAddr, State, PID, Owner, Created), filescan, and Run keys read with windows.registry.printkey.
- **What you do next:** dump the region and hash it, measure the connection interval, and pivot on the address and the autostart value across the fleet.
- **Classic pitfall:** calling every malfind hit malware. JIT engines such as .NET and browsers make executable private memory too.`,
        image: {
          src: "/lesson-images/memory-forensics/malfind-triage.svg",
          alt: "A decision diagram for a malfind hit. A memory region enters at the top and passes three gates: does its VAD protection include both execute and write, is it private memory or an unusually protected mapping, and is it non-empty. Regions that pass reach a triage bench with four checks: the bytes (an MZ header, shellcode reading gs:[0x60], or JIT stubs), the runtime dlllist shows (clrjit.dll, a browser renderer, jvm.dll), whether the process itself fits its rules, and whether any module in dlllist covers the address. Two outcomes leave the bench: a known false positive recorded in the case, and injected code to prove and contain.",
          caption: "What malfind tests, and the four questions that turn a hit into a verdict.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "malfind flags a private PAGE_EXECUTE_READWRITE region in a process whose dlllist includes clr.dll and clrjit.dll. The bytes disassemble to movabs r10, movabs rax, jmp rax, repeated. What is the most likely explanation?",
          options: [
            "Reflective DLL injection, because the region is private and writable and executable",
            ".NET JIT call stubs, a known false positive to clear with the process's path, parent and user",
            "Process hollowing, because the region is not in dlllist",
            "A paged-out region that malfind could not read",
          ],
          answer: 1,
          explanation: "The .NET runtime writes call stubs and compiled methods into private executable memory, and movabs/movabs/jmp is the shape of its precode stubs; clrjit.dll in dlllist says the process compiles code at run time. It still needs the process checks before you clear it. Reflective injection would put a PE (an MZ header) in the region. Hollowing replaces the process's own image, which this region is not. A paged-out region would show an empty or zero hexdump, not readable instructions.",
        },
      },
      {
        type: "matching" as const,
        id: "second-svchost-q2",
        heading: "Read the netscan State Column",
        instructions: "Match each netscan State with what it means for the connection.",
        pairs: [
          { id: "listen", left: "LISTENING", right: "A server socket waiting for incoming connections, with ForeignAddr 0.0.0.0 or ::" },
          { id: "syn", left: "SYN_SENT", right: "This host asked to connect and the far end has not answered yet" },
          { id: "est", left: "ESTABLISHED", right: "A live connection carrying traffic right now" },
          { id: "cwait", left: "CLOSE_WAIT", right: "The far end closed, and the local process has not closed its own side" },
          { id: "twait", left: "TIME_WAIT", right: "Closed by this end and held by the kernel for a while, usually with no owner left" },
          { id: "closed", left: "CLOSED", right: "A freed endpoint netscan still found in memory, often with its owner and creation time" },
        ],
        explanation: "LISTENING sockets wait for others to connect to them, so they have no foreign address. SYN_SENT is the first step of a handshake with no reply yet. ESTABLISHED is the only state that is a live conversation. CLOSE_WAIT means the remote side hung up and the local program still holds its end. TIME_WAIT is the side that closed first keeping the port reserved; its owning process may be long gone, so netscan prints '-'. CLOSED rows exist only because netscan scans memory: the endpoint was freed but not yet overwritten, which is how earlier beacon connections survive into an image.",
        xp: 30,
      },
      SECOND_SVCHOST_M3,
      SECOND_SVCHOST_M4,
      SECOND_SVCHOST_M5,
    ],
  },
];
