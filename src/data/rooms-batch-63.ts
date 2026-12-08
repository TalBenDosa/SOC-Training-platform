/**
 * Learning Rooms -- Batch 63
 *
 * Closes a syllabus gap: static and dynamic malware analysis were taught, but disassembly and
 * debugging appeared only as tool names. This room teaches an analyst to read a sample from the
 * inside: x86-64 and the Windows x64 calling convention, imports and dynamic API resolution,
 * Ghidra and IDA navigation, an x64dbg workflow including unpacking and anti-debug, the code
 * patterns behind decryption, injection, persistence and beacons, and detections from code.
 *
 * Rooms in this batch:
 *  1. malware-code-reading-debugging
 *
 * ETHICS AND SAFETY: this is analysis of samples in a lab, to defend. Every listing is AUTHORED
 * FOR THIS COURSE: short, fictional, non-functional fragments of a made-up sample (LS-17,
 * "onesync.exe") whose instruction encodings were checked by hand against the Intel SDM
 * opcode tables (REX.W, ModRM, SIB, rel8 and RIP-relative displacements). No working malware
 * code is shown and nothing here can be assembled into a tool. Endpoints are .example domains.
 *
 * Fictional organisation: Halden Marine Insurance.
 *
 * TECHNIQUES (ATT&CK v19, all present in src/lib/mitre/attack.ts):
 *   T1055 Process Injection (Stealth, Privilege Escalation), T1055.001, T1055.002
 *   T1106 Native API (Execution)
 *   T1027.007 Obfuscated Files or Information: Dynamic API Resolution (Stealth)
 *   T1140 Deobfuscate/Decode Files or Information (Stealth)
 *   T1622 Debugger Evasion (Stealth, Discovery)
 *   T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder
 *   T1071.001 Application Layer Protocol: Web Protocols
 *
 * SOURCES consulted (never shown to learners): Microsoft Learn x64 calling convention, x64
 * software conventions (volatile and nonvolatile registers, stack allocation and alignment),
 * PE format (import directory, IAT, export directory), VirtualAlloc, VirtualAllocEx,
 * VirtualProtect, WriteProcessMemory, CreateRemoteThread, OpenProcess, IsDebuggerPresent,
 * CheckRemoteDebuggerPresent, NtQueryInformationProcess, memory protection and process access
 * rights constants, CreateFileW, InternetOpenUrlA, RegSetValueExW; Intel 64 and IA-32 SDM
 * Volume 2 (instruction encodings); Ghidra and IDA documentation (default labels, keys,
 * references, decompiler); x64dbg documentation (commands bp, bphws, shortcuts, Memory Map,
 * Scylla) and the ScyllaHide project; Sysmon event schema (Events 8, 10, 13); YARA
 * documentation (hex wildcards, nibble wildcards, jumps, the pe module); Sigma rule
 * categories (create_remote_thread, process_access, registry_set); MITRE ATT&CK pages for the
 * techniques above.
 *
 * LOG RULES: graded logs are Sysmon Events 8 and 13 in the winlog.* layout of rooms-batch-49.ts,
 * using field names registered for the sysmon vendor in scripts/log-field-registry.json.
 * No field states a verdict.
 */

const F = "```";

export const roomsBatch63 = [
  {
    id: "malware-code-reading-debugging",
    title: "Reading Malware from the Inside: Disassembly and Debugging for Analysts",
    description: "Read a Windows sample the way a reverse engineer does, for defense: x86-64 registers, the stack and the x64 calling convention, imports and dynamic API resolution, finding your way in Ghidra and IDA, an x64dbg workflow with API breakpoints, unpacking and anti-debug, the code shapes of decryption loops, injection, persistence and beacons, and turning what you read into YARA, Sigma and IOCs.",
    difficulty: "advanced",
    category: "Threat Detection",
    estimatedMinutes: 120,
    xp: 285,
    icon: "🔬",
    prerequisites: ["malware-analysis-fundamentals", "sigma-yara-rule-authoring"],
    tasks: [
      // ── Reading 1: registers, stack, calling convention ──
      {
        type: "reading",
        id: "mcr-r1",
        heading: "x86-64 for Analysts: Registers, the Stack and the Calling Convention",
        content: `x86-64 is the instruction set almost every Windows sample is compiled for, and the calling convention is the rule that says where each argument of a function call is placed.
By the end of this reading you will be able to read the registers in a listing or a debugger, follow the stack, and name every argument of a Windows API call from the instructions just before it.

A word on purpose before anything else: everything in this room is about **reading** code that has already reached you, in a lab, so that you can explain it and detect it. It is not about writing malware, and the listings are short fictional fragments written for the course.

### Registers: sixteen named boxes
A register is a small, very fast storage slot inside the CPU. Think of them as the sixteen boxes on a worker's bench: whatever the worker is handling right now sits in one of them.
| Register | Usual job in compiled Windows code |
|---|---|
| RAX | Return value of a function; scratch |
| RCX, RDX, R8, R9 | First, second, third and fourth integer or pointer argument |
| RBX, RSI, RDI, R12 to R15 | Values a function wants to keep across calls (nonvolatile) |
| RBP | Sometimes a frame pointer, often just another saved register |
| RSP | Stack pointer: the address of the top of the stack |
| RIP | Instruction pointer: the address of the next instruction |
| R10, R11 | Scratch (volatile) |

Each 64-bit register has smaller views: EAX is the low 32 bits of RAX, AX the low 16, AL the low 8; R8D, R8W and R8B for the numbered ones. **Writing a 32-bit view clears the upper half**, so xor ecx, ecx sets the whole of RCX to zero. Compilers use the 32-bit form because it is shorter.

Flags in RFLAGS record the result of the last comparison or arithmetic: **ZF** (zero), **CF** (carry, used for unsigned comparisons), **SF** (sign) and **OF** (overflow, for signed comparisons). Conditional jumps read them.

### The stack
The stack is a region of memory that grows **downward**, toward lower addresses. push subtracts 8 from RSP and stores a value there; pop reads it and adds 8. call pushes the return address (the instruction after the call) and jumps; ret pops it and jumps back. So when a breakpoint stops on the **first instruction** of a function, [rsp] holds the address the function will return to.

### The Windows x64 calling convention
Windows x64 code uses one convention for almost everything:
- The first four integer or pointer arguments go in **RCX, RDX, R8, R9**, in that order. Floating-point arguments use XMM0 to XMM3 instead.
- The caller always reserves **32 bytes (0x20) of shadow space**, also called home space, just above the return address, even if the function takes fewer than four arguments. The callee may store RCX to R9 there.
- Arguments five and up go on the stack **above** the shadow space: at the moment of the call instruction, the fifth is at **[rsp+0x20]**, the sixth at [rsp+0x28], and so on. Once inside the function the return address has been pushed, so the same fifth argument is at **[rsp+0x28]**.
- RSP is 16-byte aligned at the call. That is why prologues allocate odd-looking sizes such as sub rsp, 0x38: 0x20 shadow space plus locals plus 8 to restore alignment.
- The return value comes back in RAX. RAX, RCX, RDX, R8 to R11 are **volatile**: after a call their old values are gone. RBX, RBP, RDI, RSI, R12 to R15 are **nonvolatile**: a function that uses them saves and restores them.

For contrast: 32-bit Windows code pushes arguments on the stack right to left (stdcall or cdecl), and Linux x64 uses RDI, RSI, RDX, RCX, R8, R9. If a listing passes arguments with push, you are reading a 32-bit sample.

### Reading an API call backwards from the call
Start at the call, look up the API's parameter list, then walk back and match each register.

${F}asm
; Make a decrypted buffer executable: VirtualProtect(lpAddress, dwSize, flNewProtect, lpflOldProtect)
140002210  48 8b cb              mov   rcx, rbx                  ; 1 lpAddress: the buffer
140002213  8b d6                 mov   edx, esi                  ; 2 dwSize
140002215  41 b8 20 00 00 00     mov   r8d, 0x20                 ; 3 flNewProtect = PAGE_EXECUTE_READ
14000221b  4c 8d 4c 24 30        lea   r9, [rsp+0x30]            ; 4 lpflOldProtect: a local variable
140002220  ff 15 02 de 00 00     call  qword ptr [rip+0xde02]    ; VirtualProtect
${F}

The constants are worth memorizing, because they turn numbers into intent:
| Value | Name | Seen in |
|---|---|---|
| 0x1000 / 0x2000 / 0x3000 | MEM_COMMIT / MEM_RESERVE / both | flAllocationType of VirtualAlloc and VirtualAllocEx |
| 0x04 | PAGE_READWRITE | Data: writable, not executable |
| 0x20 | PAGE_EXECUTE_READ | Code: executable, not writable |
| 0x40 | PAGE_EXECUTE_READWRITE | Writable and executable at once: rare in normal programs, common in loaders and injected code |
| 0x1FFFFF | PROCESS_ALL_ACCESS | dwDesiredAccess of OpenProcess |
| 0x40000000 / 0x80000000 | GENERIC_WRITE / GENERIC_READ | dwDesiredAccess of CreateFileW |`,
        image: {
          src: "/lesson-images/reversing/x64-stack-frame-shadow-space.svg",
          alt: "A stack diagram at the moment of a call instruction with seven arguments. RCX, RDX, R8 and R9 hold arguments one to four; on the stack, from RSP upwards, the 32-byte shadow space, then argument five at rsp plus 0x20, argument six at rsp plus 0x28 and argument seven at rsp plus 0x30. A second column shows the same stack after the call has pushed the return address, with every offset shifted by eight.",
          caption: "Four arguments in registers, 32 bytes of shadow space, the rest above it. Inside the callee everything moves up by 8.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "Why does the instruction xor ecx, ecx leave the whole of RCX equal to zero?",
          options: [
            "Writing a 32-bit register clears the upper 32 bits of the 64-bit register",
            "XOR always operates on the full 64 bits, whatever register name is written",
            "ECX and RCX are separate registers, and the CPU copies one into the other",
            "The calling convention zeroes RCX before every instruction that uses ECX",
          ],
          answer: 0,
          explanation: "On x86-64, a write to a 32-bit register zero-extends into the full 64-bit register, so xor ecx, ecx is the short way to set RCX to 0. The operand size really is 32 bits here, ECX is the low half of RCX rather than a separate register, and the calling convention does not touch registers between instructions.",
        },
      },
      {
        type: "question",
        id: "mcr-q1",
        question: "Halden's sample calls CreateFileW, which takes seven arguments. Its fifth argument is dwCreationDisposition. In Windows x64 code, where is that value at the moment the call instruction executes?",
        options: [
          "At [rsp+0x20], on the stack just above the 32-byte shadow space the caller reserved",
          "In R10, because the convention puts the fifth argument in the next volatile register",
          "At [rsp], because the caller pushes arguments right to left before calling the function",
          "In RAX, because the convention passes the last-but-two argument in the return register",
        ],
        answer: 0,
        explanation: "The first four integer arguments go in RCX, RDX, R8 and R9; the caller reserves 0x20 bytes of shadow space, and the fifth argument sits right above it at [rsp+0x20] at the call. R10 is a scratch register, not an argument register. Pushing right to left is the 32-bit convention, and [rsp] at the call is the bottom of the shadow space. RAX carries the return value.",
        xp: 10,
      },
      {
        type: "flag",
        id: "mcr-f1",
        prompt: "Mateo opened the LS-17 sample (onesync.exe) in a disassembler. This is the first thing its main routine does:\n\n140001a40  48 83 ec 38              sub   rsp, 0x38\n140001a44  33 c9                    xor   ecx, ecx\n140001a46  ba 00 64 00 00           mov   edx, 0x6400\n140001a4b  41 b8 00 30 00 00        mov   r8d, 0x3000\n140001a51  41 b9 40 00 00 00        mov   r9d, 0x40\n140001a57  ff 15 a3 25 01 00        call  qword ptr [rip+0x125a3]    ; VirtualAlloc\n140001a5d  48 85 c0                 test  rax, rax\n140001a60  74 3e                    je    0x140001aa0\n\nVirtualAlloc takes (lpAddress, dwSize, flAllocationType, flProtect). Which memory protection does the sample ask for? Enter the constant's name.",
        answer: "PAGE_EXECUTE_READWRITE",
        hint: "flProtect is the fourth argument, so read R9.",
        event: null,
        xp: 15,
      },

      // ── Reading 2: instructions, imports, dynamic resolution ──
      {
        type: "reading",
        id: "mcr-r2",
        heading: "Instructions That Matter, Imports and Resolving APIs at Run Time",
        content: `This reading covers the few dozen instructions that make up most of what you will read, and the two ways a sample reaches Windows APIs: through its import table, or by finding them itself at run time.
By the end you will be able to read a short listing line by line, recognize an API call through the import address table, and spot code that hides its APIs with GetProcAddress or name hashing.

### The instructions you will see all day
| Instruction | Meaning | What it usually tells you |
|---|---|---|
| mov dst, src | Copy | Setting up arguments, saving results |
| lea dst, [addr] | Compute an address, without reading memory | Pointers to strings and buffers: lea rdx, [rip+0x13c2f] usually loads a string's address |
| movzx eax, byte ptr [...] | Read a byte and zero-extend it | Byte-by-byte processing: decoders, parsers |
| add, sub, inc, dec, imul | Arithmetic | Counters, sizes, offsets; sub rsp, n in a prologue |
| xor a, a | Zero a register | Not encryption: just the shortest way to write 0 |
| xor a, b (different) | Bitwise exclusive or | Inside a loop over bytes: decryption |
| and, or, not, shl, shr, rol, ror | Bit operations | Masks, flags, hash functions (ror 13 is a classic name hash) |
| cmp a, b / test a, b | Compare (as sub) / AND without storing | Sets flags for the next jump |
| je/jz, jne/jnz | Jump if equal (zero) / not equal | After test eax, eax: "if the call failed" or "if it returned true" |
| jg, jl, jge, jle | Signed comparisons | Counts that can be negative |
| ja, jb, jae, jbe | Unsigned comparisons | Lengths and addresses: jb back to the top of a loop is a counted loop |
| call / ret | Enter / leave a function | |
| push / pop | Save / restore on the stack | Prologues and epilogues |
| int3 (byte 0xCC) | Breakpoint trap | Padding between functions; debuggers write it for software breakpoints |
| nop | Do nothing | Alignment padding |

Two habits make listings readable. First, **read jumps as if statements**: test eax, eax followed by je skip means "if (eax == 0) goto skip". Second, **a backward jump is a loop**: the jump target is the top, the cmp just before it is the condition.

### Imports and the IAT
A normal program declares the APIs it needs. The PE file's **import directory** lists each DLL and, for each, the names it wants (the Import Name Table). When Windows loads the program, the loader looks up each name and writes the real address into the **Import Address Table** (IAT), one 8-byte slot per API. Code then calls through the slot:

${F}asm
140001011  ff 15 f1 f0 00 00     call  qword ptr [rip+0xf0f1]   ; Ghidra: ->KERNEL32.DLL::GetModuleHandleA
                                                                 ; IDA:    call cs:__imp_GetModuleHandleA
${F}

The import list is therefore a quick summary of what a sample can do, and every PE tool shows it. VirtualAllocEx, WriteProcessMemory and CreateRemoteThread together already tell a story.

### Hiding imports: GetProcAddress
Authors know analysts read the import list, so they ask Windows for API addresses at run time instead. The pattern: get a module handle (LoadLibraryA or GetModuleHandleA), then GetProcAddress(module, "Name"), then store the returned pointer in a global and call through it later.

${F}asm
1400016a0  48 8d 15 e1 35 01 00  lea   rdx, [rip+0x135e1]       ; 2 lpProcName: s_VirtualProtectEx_140014c88 (often decrypted first)
1400016a7  48 8b c8              mov   rcx, rax                 ; 1 hModule from GetModuleHandleA
1400016aa  ff 15 60 ea 00 00     call  qword ptr [rip+0xea60]   ; GetProcAddress
1400016b0  48 89 05 59 44 01 00  mov   qword ptr [rip+0x14459], rax   ; store in a global: DAT_140015b10
...
1400019c4  ff 15 46 41 01 00     call  qword ptr [rip+0x14146]  ; a call through DAT_140015b10: no API name shown
${F}

The tells: an import list with LoadLibraryA, GetModuleHandleA and GetProcAddress but suspiciously few others; API names in the strings (or encrypted blobs where strings should be); and later calls through global variables rather than through the IAT. In the disassembler, rename the global (here DAT_140015b10 becomes p_VirtualProtectEx) and every call through it becomes readable.

### Hiding names too: API hashing
Better-hidden samples carry no API names at all, not even encrypted. They walk Windows' own data structures to find modules and their exported functions:
1. Read the PEB (Process Environment Block): on x64 its address is at gs:[0x60] (on 32-bit, fs:[0x30]).
2. Follow PEB.Ldr (offset 0x18 on x64) to the list of loaded modules.
3. For each module, parse its PE export directory, compute a **hash of each exported name**, and compare it with a constant stored in the code.

The tells in a listing: mov rax, qword ptr gs:[0x60], then a loop that reads bytes of a name and mixes them with ror, rol, xor, imul or add, then cmp eax, 0x<constant> and a jump. The constants are the hashes. You do not have to reverse the hash by hand: compute it for every export of the common DLLs and look the constant up. Public databases and disassembler plugins do exactly that (OALabs' HashDB, FLARE's shellcode hash scripts). In ATT&CK this is **T1027.007** Dynamic API Resolution; calling ntdll's Nt functions directly, below the documented Win32 APIs, is **T1106** Native API.`,
        image: {
          src: "/lesson-images/reversing/iat-vs-dynamic-resolution.svg",
          alt: "Two paths from code to a Windows API. Top path: the call goes through an IAT slot that the Windows loader filled from the import directory, so the disassembler shows the API name. Bottom path: the code calls GetProcAddress with a name, or walks the PEB and the export table comparing name hashes, stores the address in a global variable, and calls through it, so the disassembler shows only DAT_ and a number.",
          caption: "Declared imports are easy to read. Run-time resolution is the author's way of hiding them, and it leaves its own tells.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "A listing shows mov rax, qword ptr gs:[0x60], then a loop with ror and add over the bytes of a name, then cmp eax, 0x6E2BCA17. What is the code doing?",
          options: [
            "Resolving an API by hash: walking loaded modules from the PEB and comparing hashed export names",
            "Decrypting a configuration block with a rotating XOR key read from the thread environment",
            "Checking the PEB's BeingDebugged byte to decide whether a debugger is attached",
            "Calling an API through its import address table slot, which the loader filled at start-up",
          ],
          answer: 0,
          explanation: "gs:[0x60] is the PEB on x64; a ror and add loop over name bytes followed by a compare with a constant is a name hash being matched, the shape of API hashing. A config decryption loop writes bytes back rather than comparing a hash. A BeingDebugged check reads one byte at offset 2 with no loop. An IAT call is a single call through a slot, with no PEB walk.",
        },
      },
      {
        type: "matching",
        id: "mcr-m1",
        heading: "Read Each Line",
        instructions: "Each line comes from the LS-17 listing. Match it to what it means in context.",
        pairs: [
          { id: "p1", left: "xor r8d, r8d", right: "Set the third argument to zero" },
          { id: "p2", left: "test eax, eax  then  je 0x1400023c0", right: "Skip ahead if the previous call returned zero" },
          { id: "p3", left: "lea rdx, [rip+0x14f33]", right: "Load the address of a string or buffer into the second argument" },
          { id: "p4", left: "call qword ptr [rip+0xe1b2]   ; ->KERNEL32.DLL::CreateMutexA", right: "Call an API through its import address table slot" },
          { id: "p5", left: "cmp rdx, r8  then  jb 0x140001c8f", right: "Loop back while the counter is below the length" },
          { id: "p6", left: "mov qword ptr [rip+0x14a4f], rax  after GetProcAddress", right: "Save a resolved API pointer in a global for later calls" },
        ],
        explanation: "Writing r8d clears all of R8, the third-argument register. test followed by je jumps when the result was zero, which after a call means the call returned 0 (often failure). lea computes an address without reading memory, here into RDX, the second argument. A call through [rip+disp] with an import name is an IAT call. cmp and an unsigned jb back to an earlier address is a counted loop. Storing RAX in a global right after GetProcAddress is how run-time-resolved APIs are kept.",
        xp: 20,
      },

      // ── Reading 3: Ghidra and IDA ──
      {
        type: "reading",
        id: "mcr-r3",
        heading: "Ghidra and IDA: Finding Your Way Around a Binary",
        content: `Ghidra and IDA are disassemblers: they turn a binary's machine code into a listing of instructions, group it into functions, and decompile those functions into C-like code.
By the end you will be able to load a sample, go from an interesting string or import to the code that uses it, follow cross-references, rename and comment as you learn, and read decompiler output without trusting it blindly.

### The two tools
**Ghidra** is free and open source (released by the NSA) and includes a decompiler for x86-64 and many other architectures. **IDA** is the long-standing commercial tool; IDA Free covers x86-64 Windows binaries with a cloud decompiler, and the paid editions add the Hex-Rays decompilers locally. The ideas are the same; only the keys and names differ.

### First load
Create a project (Ghidra) or open the file (IDA), accept the detected format (PE, x86-64), and let **auto-analysis** run. It finds functions, names imports, marks strings and builds cross-references. Then look at four views before reading any code:
| View | Ghidra | IDA |
|---|---|---|
| Imports | Symbol Tree, Imports folder | Imports window |
| Strings | Window > Defined Strings (or Search > For Strings) | Shift+F12 |
| Functions | Symbol Tree, Functions; Function Call Trees | Functions window |
| Entry point | entry in the Symbol Tree, then follow to main or WinMain | start, then follow to WinMain |

### Default names tell you what something is
| Ghidra | IDA | Meaning |
|---|---|---|
| FUN_140001c80 | sub_140001C80 | A function at that address |
| LAB_140001c8f | loc_140001C8F | A jump target inside a function |
| DAT_140015a80 | qword_140015A80, unk_... | Global data |
| s_ntdll.dll_140014c40 | aNtdllDll | A string |
| PTR_..., ->KERNEL32.DLL::VirtualAlloc | __imp_VirtualAlloc | A pointer, an IAT slot |

### Strings to code: the analyst's main road
Most investigations start with something readable and walk to the code that uses it:
1. In the strings view, find something meaningful: a URL path, a registry key, a mutex name, a user agent, a format string like %s?id=%08X.
2. Show its **cross-references** (xrefs): Ghidra, right-click > References > Show References to (Ctrl+Shift+F), or the XREF annotations beside the data; IDA, press X. Each xref is a place that reads or writes it, marked as READ, WRITE or as a pointer.
3. Jump to the function that uses it and read the **decompiler** next to the listing (Ghidra: Window > Decompile; IDA: F5).
4. **Rename** as soon as you understand something: Ghidra L, IDA N. FUN_140002400 becomes beacon_loop, DAT_140015a80 becomes p_VirtualProtectEx. Set types (Ghidra Ctrl+L, IDA Y) so that the decompiler shows real parameter names. Add comments (Ghidra ;, IDA : or ; for a repeatable one).
5. Walk outwards: xrefs **to** this function show who calls it, and the calls **from** it show what it uses.

The same road works from an import: xrefs to the IAT slot of CreateRemoteThread lead straight to the injection routine.

### Reading decompiler output without being fooled
The decompiler is a guess built from the listing. It is excellent at structure (loops, if statements, calls) and weak at types. Expect:
- **Wrong or missing types**: undefined8, a pointer shown as a number, a struct shown as offsets (*(longlong *)(param_1 + 0x18)).
- **Calls through pointers** shown as (*DAT_140015a80)(...): a run-time-resolved API. Find the WRITE xref to that DAT_ to see which API was stored there.
- **Inlined library code**: memcpy and string functions may appear as loops.
- **Compiler boilerplate** that is not the author's logic: __security_init_cookie, __security_check_cookie (stack cookies), the C runtime start-up. Learn to skip it.

When the decompiler and the listing disagree, the listing wins: it is what the CPU runs.

### Triage order for a whole sample
Imports, then strings, then the entry path to main, then the functions that the interesting strings and imports point at. You rarely need to read more than a fifth of a sample to explain what it does.`,
        diagram: "flowchart LR\n  S[Strings view: mutex, URL path, Run key] --> X[Cross-references to the string]\n  I[Imports: CreateRemoteThread, InternetOpenUrlA] --> X\n  X --> Fn[Function that uses it]\n  Fn --> D[Decompiler next to the listing]\n  D --> R[Rename, retype, comment]\n  R --> U[Xrefs to the function: who calls it]\n  U --> Fn",
        diagramCaption: "The analyst's road through a binary: from something readable to the code that uses it",
        image: {
          src: "/lesson-images/reversing/string-to-code-xref.svg",
          alt: "Four panes from a disassembler, linked by arrows: the strings list with a Run registry key highlighted, its cross-reference list showing one function, the listing of that function with the reference line marked, and the decompiler view where the function and a global have been renamed by the analyst.",
          caption: "From one readable string to a renamed, commented function in four moves.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "In Ghidra you find the string Software\\Microsoft\\Windows\\CurrentVersion\\Run. What is the fastest way to the code that sets the Run value?",
          options: [
            "Show the references to that string and jump to the function that reads it",
            "Scroll the listing from the entry point until a registry call appears",
            "Run the decompiler on every function and search its output for Run",
            "Rename the string first, because Ghidra hides xrefs on unnamed data",
          ],
          answer: 0,
          explanation: "Cross-references to the string lead directly to the function that uses it, usually the persistence routine. Scrolling from the entry point or decompiling everything is slow. Ghidra shows xrefs whether or not you have renamed anything.",
        },
      },
      {
        type: "ordering",
        id: "mcr-o1",
        heading: "From a Mutex Name to a Named Function",
        instructions: "Mateo wants to know what LS-17 does right after it creates its mutex. Put his Ghidra steps in order.",
        items: [
          { id: "s1", text: "Let auto-analysis finish, then check the imports for CreateMutexA" },
          { id: "s2", text: "Open Defined Strings and find the mutex name Global\\ls17-a9f3" },
          { id: "s3", text: "Show the references to the string and jump to the function that reads it" },
          { id: "s4", text: "Read that function in the decompiler next to the listing" },
          { id: "s5", text: "Rename the function and its globals as their roles become clear, and add comments" },
          { id: "s6", text: "Show the references to the renamed function to see who calls it and what runs next" },
        ],
        correct_order: ["s1", "s2", "s3", "s4", "s5", "s6"],
        explanation: "Analysis must finish before views and xrefs are complete, and the imports confirm what to look for. The string is the readable handle; its xrefs lead to the code. Reading comes before renaming, because names should record understanding, not guesses. Once named, xrefs to the function show the callers and the order of execution around it.",
        xp: 20,
      },
      {
        type: "question",
        id: "mcr-q2",
        question: "Ghidra's decompiler shows this line inside LS-17's loader:\n\nuVar2 = (*DAT_14000e0b8)(hProcess, 0, 0x6400, 0x3000, 0x40);\n\nThe import list has no VirtualAllocEx. What is DAT_14000e0b8, and how do you confirm it?",
        options: [
          "A function pointer filled at run time; find the WRITE reference to DAT_14000e0b8 and see which GetProcAddress or hash result is stored there",
          "A piece of encrypted configuration data; run a XOR brute force over the 8 bytes at that address to recover the hidden text",
          "A decompiler error caused by missing symbols; reload the binary with a PDB file from the vendor and the call will disappear",
          "A local variable on the stack; open the function's stack frame view and read the value that the caller placed there",
        ],
        answer: 0,
        explanation: "A call through a global, with arguments matching VirtualAllocEx's signature and no matching import, is a run-time-resolved API. The WRITE xref to the global shows the code that stored the pointer, usually right after GetProcAddress or a hash-resolution routine, which names it. The data is not encrypted text; DAT_ means global data, not a stack local; and a malware sample does not come with a vendor PDB.",
        xp: 15,
      },

      // ── Reading 4: x64dbg ──
      {
        type: "reading",
        id: "mcr-r4",
        heading: "x64dbg: Breakpoints on APIs, Stepping and Dumping the Unpacked Payload",
        content: `x64dbg is a free, open-source debugger for Windows that runs a program one instruction or one API call at a time while you watch its registers and memory.
By the end you will be able to set breakpoints on the APIs that matter, step through code, read arguments at a breakpoint, follow a buffer in the dump, dump an unpacked payload, and get past the common anti-debug checks.

### Ground rules
A debugger **runs the sample**. Use it only inside the analysis VM: snapshot taken, network removed or pointed at a fake internet (INetSim or FakeNet-NG), no shared folders mounted writable. Revert after every session. Use x32dbg for 32-bit samples and x64dbg for 64-bit; the same package ships both.

### The CPU view and the keys
The CPU tab shows the disassembly with RIP highlighted, the registers and flags on the right, the stack below them, and the dump (raw memory) at the bottom. Other tabs: Breakpoints, Memory Map, Call Stack, Log.
| Key | Action |
|---|---|
| F2 | Toggle a software breakpoint on the selected line |
| F7 | Step into (enter calls) |
| F8 | Step over (run a call as one step) |
| F9 | Run until the next breakpoint or exception |
| Ctrl+F9 | Execute till return: run to the end of the current function |
| Alt+F9 | Run to user code: leave a DLL and stop back in the sample |

In the command bar, **bp VirtualAlloc** (or bp kernel32.VirtualAlloc) sets a breakpoint on the API's first instruction, wherever the sample calls it from, even through a pointer it resolved itself. **bphws address, w** sets a hardware breakpoint that stops when that address is written (x for execute, r for read or write).

### Which APIs to break on
| Breakpoint | What you read when it hits |
|---|---|
| VirtualAlloc, VirtualAllocEx, NtAllocateVirtualMemory | Size and protection of new memory; after Ctrl+F9, RAX is the new address |
| VirtualProtect | A region becoming executable (0x20 or 0x40): the code is about to run |
| WriteProcessMemory | RCX target process handle, RDX address in the target, R8 the buffer being written, R9 its size |
| CreateRemoteThread, NtCreateThreadEx, ResumeThread | The moment code starts in another process |
| CreateProcessW with CREATE_SUSPENDED (0x4) | The start of process hollowing |
| InternetOpenA, InternetOpenUrlA, WinHttpConnect | User agent, URL or host |
| RegSetValueExW, CreateServiceW | Persistence names and paths |
| IsDebuggerPresent, CheckRemoteDebuggerPresent | The sample checking for you |

**Reading arguments at an API breakpoint**: the breakpoint stops on the API's first instruction, so the return address has just been pushed. The first four arguments are in RCX, RDX, R8, R9, and the fifth is at **[rsp+0x28]**, not [rsp+0x20]. Right-click a register holding a pointer and choose **Follow in Dump** to see the string or buffer it points at.

### The unpacking workflow
A packed sample carries its real payload compressed or encrypted and writes it into new memory at run time. A reliable way to catch it:
1. bp VirtualAlloc, then F9. When it hits, note the size in RDX and the protection in R9.
2. Ctrl+F9 to return: **RAX is the new buffer's address**. Follow it in the dump; it is empty.
3. Set a hardware breakpoint on write at that address, or simply bp VirtualProtect, and F9 again.
4. Watch the dump: when the buffer starts with **4D 5A** ("MZ") the unpacked PE is in memory; if it is raw code, the protection change to executable is your signal.
5. In the **Memory Map**, find the region, right-click and **Dump Memory to File**. If the payload replaced the main module's image instead, dump with **Scylla** (Plugins menu) and let it rebuild the import table.
6. Open the dump in Ghidra or IDA: you are now reading the real code.

### Anti-debug checks and how to get past them
Samples look for a debugger and behave differently, or quit, when they find one (ATT&CK **T1622** Debugger Evasion). The common checks:
| Check | How it looks | How to get past it |
|---|---|---|
| IsDebuggerPresent | call, then test eax, eax and a jump | Set RAX to 0 after the call returns, or hide the debugger |
| PEB.BeingDebugged | mov rax, gs:[0x60] then movzx eax, byte ptr [rax+0x2] | Clear that byte (ScyllaHide does it for you) |
| NtGlobalFlag | A read of PEB offset 0xBC (x64), testing 0x70 | ScyllaHide; or attach after start-up instead of launching under the debugger |
| CheckRemoteDebuggerPresent, NtQueryInformationProcess | ProcessDebugPort (7), ProcessDebugObjectHandle (0x1E), ProcessDebugFlags (0x1F) | ScyllaHide hooks; or fix the output buffer after the call |
| Timing | rdtsc, GetTickCount or QueryPerformanceCounter before and after a block, then a compare | Do not single-step the block: break after it and run (F9) through it |
| Breakpoint scanning | The code reads its own bytes looking for 0xCC | Use hardware breakpoints, which change no bytes |

The **ScyllaHide** plugin covers most of the table at once. Every bypass is a deliberate change to the sample's view of the world: write each one in your notes, because it is also an indicator of what the sample checks.`,
        diagram: "flowchart TD\n  A[bp VirtualAlloc, F9] --> B[Hit: read RDX size and R9 protection]\n  B --> C[Ctrl+F9: RAX = new buffer]\n  C --> D[Follow RAX in dump]\n  D --> E[Hardware bp on write, or bp VirtualProtect, F9]\n  E --> F{Buffer starts with 4D 5A?}\n  F -- yes --> G[Memory Map: Dump Memory to File]\n  F -- no, raw code --> H[Wait for protection to become executable, then dump]\n  G --> I[Open the dump in Ghidra or IDA]\n  H --> I",
        diagramCaption: "Catching an unpacked payload with two breakpoints",
        image: {
          src: "/lesson-images/reversing/x64dbg-unpack-flow.svg",
          alt: "A debugger window sketched in three stages. First, stopped on VirtualAlloc with the size in RDX and the protection in R9. Second, after returning, RAX holds the new buffer address and the dump below it is empty. Third, after the next breakpoint the same dump begins with 4D 5A, the MZ header, and an arrow leads to the Memory Map entry being dumped to a file.",
          caption: "The buffer is empty when it is made and holds a PE when it is about to run: dump it in between.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "x64dbg stops on the first instruction of an API that takes six arguments. Where is the fifth argument?",
          options: [
            "At [rsp+0x28], because the return address pushed by the call sits at [rsp]",
            "At [rsp+0x20], exactly where the caller put it before the call",
            "In R10, which Windows uses as the fifth argument register",
            "In RAX, because the debugger copies stack arguments there",
          ],
          answer: 0,
          explanation: "At the call the fifth argument is at [rsp+0x20]; the call then pushes 8 bytes of return address, so at the API's first instruction it is at [rsp+0x28]. R10 is scratch, and debuggers do not move arguments into RAX.",
        },
      },
      {
        type: "flag",
        id: "mcr-f2",
        prompt: "Mateo runs LS-17 in the analysis VM with FakeNet-NG answering every request, and x64dbg stops on his breakpoint:\n\nBreakpoint at wininet.InternetOpenUrlA\nRAX : 0000000000000001\nRCX : 0000000000CC0004\nRDX : 000000000014F6B0\nR8  : 0000000000000000\nR9  : 0000000000000000\nRSP : 000000000014F5F8\nRIP : 00007FFB3A41C2D0\n\nDump (after Follow in Dump on one register):\n000000000014F6B0  68 74 74 70 73 3A 2F 2F 63 64 6E 2D 73 79 6E 63  https://cdn-sync\n000000000014F6C0  2D 63 68 65 63 6B 2E 65 78 61 6D 70 6C 65 2F 76  -check.example/v\n000000000014F6D0  32 2F 70 6F 6C 6C 3F 69 64 3D 37 41 33 46 00 00  2/poll?id=7A3F..\n\nInternetOpenUrlA takes (hInternet, lpszUrl, lpszHeaders, dwHeadersLength, dwFlags, dwContext). Which host is the sample about to contact? Enter the host name only.",
        answer: "cdn-sync-check.example",
        hint: "lpszUrl is the second argument. Which register is that, and does the dump start at its value?",
        event: null,
        xp: 15,
      },
      {
        type: "question",
        id: "mcr-q3",
        question: "LS-17 quits at once under the debugger. Stepping shows:\n\ncall  qword ptr [rip+0xd3e2]    ; IsDebuggerPresent\ntest  eax, eax\njne   0x140001f90                ; leads to ExitProcess\n\nWhat is the cleanest way to keep analyzing, and what should you record?",
        options: [
          "Step over the call, set RAX to 0 (or enable ScyllaHide) so jne is not taken, and note the check as a T1622 behavior of the sample",
          "Patch the call into a jump straight to ExitProcess, so the sample exits the same way on every run and you can compare runs",
          "Run the sample outside the VM on a normal workstation, where no debugger is attached and the check will pass by itself",
          "Delete every breakpoint and press F9, because IsDebuggerPresent only detects software breakpoints and not the debugger",
        ],
        answer: 0,
        explanation: "IsDebuggerPresent returns non-zero under a debugger, and test eax, eax followed by jne takes the exit path. Forcing the return to 0, or hiding the debugger with ScyllaHide, keeps the sample on its normal path; recording the check matters because anti-debug is itself a behavior (Debugger Evasion) and a hunting lead. Forcing the exit defeats the purpose, running outside the lab is unsafe, and IsDebuggerPresent reads the PEB's BeingDebugged flag, so removing breakpoints changes nothing.",
        xp: 15,
      },

      // ── Reading 5: patterns ──
      {
        type: "reading",
        id: "mcr-r5",
        heading: "Recognizing Patterns: Decryption Loops, Injection, Persistence and Beacons",
        content: `Most of a sample's behavior is built from a handful of code shapes that look the same from one family to the next.
By the end you will be able to recognize a string or config decryption loop, an injection sequence, persistence calls and a beacon loop with jitter, and say which telemetry each one leaves.

### Decryption loops
Authors encrypt strings and configuration so that the strings view stays empty. The simplest and most common form is XOR with a single byte or a short key:

${F}asm
; decrypt(buffer in RCX, length in R8)
14000302d  33 d2                 xor   edx, edx                  ; i = 0
14000302f  0f b6 04 11           movzx eax, byte ptr [rcx+rdx]   ; read byte i
140003033  34 21                 xor   al, 0x21                  ; key
140003035  88 04 11              mov   byte ptr [rcx+rdx], al    ; write it back
140003038  48 ff c2              inc   rdx                       ; i++
14000303b  4c 39 c2              cmp   rdx, r8                   ; i < length ?
14000303e  72 ef                 jb    0x14000302f               ; loop
${F}

The shape: a counter, a byte read, an xor, a byte written back to the same place, a compare with a length and a backward jump. A **multi-byte key** shows up as an index into a second buffer, often i % keylen (an and with keylen - 1, or a div). **RC4** is recognizable from a loop that runs exactly 256 times to fill a table with 0 to 255, then a second loop that swaps table entries. XOR is its own inverse, so the same routine decrypts and encrypts. To recover the plaintext, either run the routine under the debugger and read the buffer afterwards, or apply the key yourself (CyberChef XOR, or a three-line script) to the bytes in the file.

### Process injection
Injection runs code inside another, trusted process (ATT&CK **T1055**). The classic remote-thread version is four calls, always in this order:
| Step | Call | Arguments that give it away |
|---|---|---|
| 1 | OpenProcess | dwDesiredAccess 0x1FFFFF (PROCESS_ALL_ACCESS) or a mix including PROCESS_VM_WRITE and PROCESS_CREATE_THREAD; a target PID found with CreateToolhelp32Snapshot and Process32Next |
| 2 | VirtualAllocEx | The target's handle in RCX, 0x3000 in R9, protection 0x40 at [rsp+0x20] |
| 3 | WriteProcessMemory | Handle, the address from step 2, the local buffer, its size |
| 4 | CreateRemoteThread | Handle, start address = the address from step 2 |

Variants keep the same skeleton: NtCreateThreadEx instead of CreateRemoteThread; QueueUserAPC to an existing thread; and **process hollowing** (T1055.012), which starts a legitimate program with CreateProcessW and CREATE_SUSPENDED (0x4), unmaps or overwrites its image, writes the payload, points the suspended thread at it with SetThreadContext and calls ResumeThread. Writing a DLL path and starting LoadLibraryW remotely is DLL injection (T1055.001); writing a whole PE is T1055.002.

What it leaves: **Sysmon Event 8** (CreateRemoteThread) with SourceImage, TargetImage and a StartAddress that belongs to no loaded module (Sysmon infers StartModule from the loaded-module list and StartFunction only on an exact export match, so for injected code both are empty, written as -); **Sysmon Event 10** (ProcessAccess) with GrantedAccess 0x1FFFFF; and in EDR, a thread starting in private, executable memory not backed by a file.

Not every Event 8 is injection. Windows itself creates remote threads: when you press Ctrl+C in a console program, csrss.exe starts a thread in that process at KERNELBASE.dll!CtrlRoutine, the console control handler. The fields tell them apart: a named function inside a loaded system DLL, not memory that no module owns.

### Persistence calls
| Mechanism | Calls | Arguments to read |
|---|---|---|
| Run key (T1547.001) | RegCreateKeyExW or RegOpenKeyExW, then RegSetValueExW | hKey 0x80000001 (HKEY_CURRENT_USER) or 0x80000002 (HKEY_LOCAL_MACHINE), the sub-key Software\\Microsoft\\Windows\\CurrentVersion\\Run, the value name and the data (the path) |
| Service | OpenSCManagerW, CreateServiceW | Service name, binary path, start type 2 (automatic) |
| Scheduled task | The Task Scheduler COM interfaces (ITaskService), or schtasks.exe started with CreateProcessW | Task name and action |
| Startup folder | SHGetKnownFolderPath with the Startup folder ID, then CopyFileW or CreateFileW | The copied file's name |
Almost always the sample first copies itself to a user-writable folder (CopyFileW from GetModuleFileNameW's result into %APPDATA%), and the persistence entry points at the copy.

### Beacons: the C2 loop
A beacon is the loop that checks in with the operator's server (T1071.001 for HTTP and HTTPS). Its shape: build a URL or request (wsprintfA with a format string such as %s?id=%08X), send it with WinINet (InternetOpenA, then InternetOpenUrlA or InternetConnectA plus HttpOpenRequestA and HttpSendRequestA) or WinHTTP (WinHttpOpen, WinHttpConnect, WinHttpOpenRequest, WinHttpSendRequest), read the reply, act on it, then **sleep** and go round again. The sleep usually has **jitter**, a random part, so that the timing is not perfectly regular:

${F}asm
1400025e4  ff 15 16 9a 00 00     call  qword ptr [rip+0x9a16]   ; rand
1400025ea  b9 98 3a 00 00        mov   ecx, 0x3a98               ; 15000
1400025ef  99                    cdq
1400025f0  f7 f9                 idiv  ecx                       ; edx = rand() % 15000
1400025f2  8d 8a 60 ea 00 00     lea   ecx, [rdx+0xea60]         ; + 60000
1400025f8  ff 15 0a 9a 00 00     call  qword ptr [rip+0x9a0a]   ; Sleep(60000 + rand() % 15000)
${F}

Reading the numbers gives you the beacon interval for network hunting: here every 60 to 75 seconds. The user agent passed to InternetOpenA, the URL format and the interval are three of the best indicators a sample will give you.`,
        diagram: "sequenceDiagram\n  participant L as onesync.exe\n  participant K as Windows\n  participant T as explorer.exe\n  L->>K: OpenProcess(0x1FFFFF, pid of explorer)\n  K-->>L: hProcess\n  L->>K: VirtualAllocEx(hProcess, 0, size, 0x3000, 0x40)\n  K-->>L: remote address\n  L->>K: WriteProcessMemory(hProcess, remote, buffer, size)\n  L->>K: CreateRemoteThread(hProcess, start = remote)\n  K->>T: new thread starts in unbacked memory\n  Note over K: Sysmon 10 then Sysmon 8",
        diagramCaption: "The remote-thread injection sequence and the events it leaves",
        image: {
          src: "/lesson-images/reversing/process-injection-api-sequence.svg",
          alt: "Four numbered blocks in a row: OpenProcess, VirtualAllocEx, WriteProcessMemory and CreateRemoteThread, each showing the arguments that give it away. Under them, the telemetry each step leaves: Sysmon Event 10 with GrantedAccess 0x1FFFFF, a private executable region in the target, and Sysmon Event 8 with a StartAddress that belongs to no module.",
          caption: "Four calls, always in this order, and the evidence trail they leave.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "A function calls rand, takes the remainder by 0x3a98 and adds 0xea60 before calling Sleep, inside a loop that also calls InternetOpenUrlA. What does it tell a hunter?",
          options: [
            "A beacon checking in every 60 to 75 seconds, so look for connections at that irregular interval",
            "A decryption loop whose key changes every 60 to 75 bytes of the configuration",
            "An anti-debug timing check that exits if a block takes longer than 75 seconds",
            "A persistence routine that rewrites its Run key once a minute to survive removal",
          ],
          answer: 0,
          explanation: "0xea60 is 60000 and 0x3a98 is 15000, so Sleep waits 60000 plus up to 14999 ms, between 60 and 75 seconds, in a loop that makes a web request: a beacon with jitter. There is no byte decryption, no compare of elapsed time, and no registry call here.",
        },
      },
      {
        type: "flag",
        id: "mcr-f3",
        prompt: "LS-17 keeps a 7-byte campaign tag in its config and passes it to its single-byte XOR routine, whose xor instruction reads xor al, 0x5a:\n\n32 3b 28 38 35 28 6d\n\nDecrypt it by hand (for example 0x32 XOR 0x5a = 0x68, the letter h). What is the plaintext string?",
        answer: "harbor7",
        hint: "XOR each byte with 0x5a, then read the results as ASCII. CyberChef's From Hex then XOR (key 5a, hex) does the same.",
        event: null,
        xp: 15,
      },
      {
        type: "log_analysis",
        id: "mcr-la1",
        heading: "Investigate: A Thread Starts Inside Explorer",
        context: "Sysmon on HM-LT-0518, a Halden Marine underwriter's laptop used by a.brennan. Mateo's static analysis of LS-17 (onesync.exe) showed the OpenProcess, VirtualAllocEx, WriteProcessMemory and CreateRemoteThread sequence. This record arrived from the same laptop.",
        event: {
          id: "evt-mcr-la1-001",
          ts: "2026-11-21T08:47:15.000Z",
          source: "sysmon",
          vendor: "Microsoft Sysmon",
          event_type: "create_remote_thread",
          severity: "high",
          mitre_technique: "T1055",
          mitre_tactic: "Stealth",
          hostname: "HM-LT-0518.haldenmarine.local",
          user_title: "Underwriter",
          process: {
            name: "onesync.exe",
            pid: 6604,
            path: "C:\\Users\\a.brennan\\AppData\\Roaming\\OneSync\\onesync.exe",
            user: "HALDEN\\a.brennan",
            target: { name: "explorer.exe", pid: 4180 },
          },
          description: "Remote thread creation on HM-LT-0518.",
          raw: {
            "event.code": "8",
            "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
            "winlog.provider_name": "Microsoft-Windows-Sysmon",
            "winlog.computer_name": "HM-LT-0518.haldenmarine.local",
            "winlog.event_id": "8",
            "winlog.event_data.RuleName": "-",
            "winlog.event_data.UtcTime": "2026-11-21 08:47:15.602",
            "winlog.event_data.SourceProcessGuid": "{5b2e8c31-7a40-4f13-a9d6-0e4c7b21f358}",
            "winlog.event_data.SourceProcessId": "6604",
            "winlog.event_data.SourceImage": "C:\\Users\\a.brennan\\AppData\\Roaming\\OneSync\\onesync.exe",
            "winlog.event_data.TargetProcessGuid": "{5b2e8c31-1d09-4f13-8b74-c3a90e5d1f62}",
            "winlog.event_data.TargetProcessId": "4180",
            "winlog.event_data.TargetImage": "C:\\Windows\\explorer.exe",
            "winlog.event_data.NewThreadId": "9932",
            "winlog.event_data.StartAddress": "0x00000000033A0000",
            "winlog.event_data.StartModule": "-",
            "winlog.event_data.StartFunction": "-",
            "winlog.event_data.SourceUser": "HALDEN\\a.brennan",
            "winlog.event_data.TargetUser": "HALDEN\\a.brennan",
          },
        },
        questions: [
          {
            question: "What does StartModule \"-\" together with StartAddress 0x00000000033A0000 tell you?",
            options: [
              "The new thread starts in memory that belongs to no loaded module: allocated memory, as VirtualAllocEx would create",
              "The thread starts at explorer.exe's own entry point, so Explorer simply restarted one of its normal worker threads",
              "Sysmon failed to read the target, so the record is incomplete and should be closed as a logging error",
              "The thread starts in kernel memory, which means a driver created it rather than any user-mode process",
            ],
            answer: 0,
            explanation: "Sysmon resolves a thread's start address to the module that contains it; - means no module contains it, so it is private allocated memory, the signature of injected code written with VirtualAllocEx and WriteProcessMemory. An entry point of explorer.exe would name the module. The record is complete, and 0x33A0000 is a user-mode address.",
            xp: 10,
          },
          {
            question: "Which record should you expect just before this one from the same source process?",
            options: [
              "Sysmon Event 10 (ProcessAccess) from onesync.exe to explorer.exe, with broad GrantedAccess such as 0x1FFFFF",
              "Sysmon Event 1 showing explorer.exe being started again by onesync.exe as a brand new process",
              "Sysmon Event 3 showing explorer.exe connecting to the command-and-control server before injection",
              "Security Event 4624 showing a.brennan logging on again to give onesync.exe its access token",
            ],
            answer: 0,
            explanation: "OpenProcess on another process produces a ProcessAccess event, and the access mask must include the rights to allocate, write and create a thread, often PROCESS_ALL_ACCESS. Remote-thread injection uses an existing explorer.exe, it does not start a new one (that would be hollowing). Network activity from explorer.exe, if any, comes after the injected code runs. No new logon is needed.",
            xp: 10,
          },
          {
            question: "What is the best next step for evidence?",
            options: [
              "Acquire explorer.exe's memory (or the whole host's) before rebooting, and scan the region at 0x33A0000 for the payload",
              "Kill explorer.exe at once and restart it, because a fresh copy of the process removes the injected thread",
              "Upload onesync.exe from the laptop to a public sandbox, because that is enough to describe what ran inside Explorer",
              "Reimage the laptop first and review Sysmon afterwards, because memory evidence is never useful for injection",
            ],
            answer: 0,
            explanation: "The injected code lives only in explorer.exe's memory; a memory capture keeps it for analysis and YARA scanning, and the start address tells you where to look. Restarting Explorer or reimaging destroys exactly that evidence. A public sandbox may run a different path and also publishes the sample.",
            xp: 10,
          },
        ],
      },
      {
        type: "analyst_choice",
        id: "mcr-ac1",
        heading: "Triage: csrss.exe Starts a Thread in PowerShell",
        scenario: "After the LS-17 case, Halden added a broad \"Possible process injection\" alert that fires on every Sysmon Event 8. On an IT administrator's workstation it fires on the record below, seconds after the admin pressed Ctrl+C to stop a long-running script.",
        event: {
          id: "evt-mcr-ac1-001",
          ts: "2026-11-21T14:03:52.000Z",
          source: "sysmon",
          vendor: "Microsoft Sysmon",
          event_type: "create_remote_thread",
          severity: "medium",
          mitre_technique: "T1055",
          mitre_tactic: "Stealth",
          hostname: "HM-WS-IT03.haldenmarine.local",
          user_title: "IT Administrator",
          process: {
            name: "csrss.exe",
            pid: 712,
            path: "C:\\Windows\\System32\\csrss.exe",
            user: "NT AUTHORITY\\SYSTEM",
            target: { name: "powershell.exe", pid: 11240 },
          },
          description: "Remote thread creation on an IT workstation.",
          raw: {
            "event.code": "8",
            "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
            "winlog.provider_name": "Microsoft-Windows-Sysmon",
            "winlog.computer_name": "HM-WS-IT03.haldenmarine.local",
            "winlog.event_id": "8",
            "winlog.event_data.RuleName": "-",
            "winlog.event_data.UtcTime": "2026-11-21 14:03:52.117",
            "winlog.event_data.SourceProcessGuid": "{9e41d7a2-0c55-4b8e-91f3-6a2d8e07c4b1}",
            "winlog.event_data.SourceProcessId": "712",
            "winlog.event_data.SourceImage": "C:\\Windows\\System32\\csrss.exe",
            "winlog.event_data.TargetProcessGuid": "{9e41d7a2-58d3-4b8e-a2c7-1f90b3e6d725}",
            "winlog.event_data.TargetProcessId": "11240",
            "winlog.event_data.TargetImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "winlog.event_data.NewThreadId": "13876",
            "winlog.event_data.StartAddress": "0x00007FFC81D3E4A0",
            "winlog.event_data.StartModule": "C:\\Windows\\system32\\KERNELBASE.dll",
            "winlog.event_data.StartFunction": "CtrlRoutine",
            "winlog.event_data.SourceUser": "NT AUTHORITY\\SYSTEM",
            "winlog.event_data.TargetUser": "HALDEN\\it.okonkwo",
          },
        },
        correct_verdict: "false_positive",
        explanation: "This is how Windows delivers Ctrl+C to a console program: the Client/Server Runtime process (csrss.exe) creates a thread in the console process that starts at KERNELBASE!CtrlRoutine, the console control handler. The start address is inside a loaded, signed system DLL at a named export, not in unbacked memory, the source is the genuine csrss.exe in System32, and the timing matches the admin pressing Ctrl+C. No injection took place: a rule built to catch injection matched normal OS behavior, so close it as a false positive and tune the rule to exclude csrss.exe threads that start at KERNELBASE!CtrlRoutine. It is not a benign true positive, which would mean an injection really happened and was authorized.",
        fp_trap: "Why it looks bad: a SYSTEM process creating a thread inside an administrator's PowerShell is exactly what injection looks like on a dashboard. The fields that decide it are StartModule and StartFunction: injected code starts in memory no module owns, while this thread starts at a named function of KERNELBASE.dll.",
        xp: 20,
      },
      {
        type: "analyst_choice",
        id: "mcr-ac2",
        heading: "Triage: A New Run Value on HM-LT-0518",
        scenario: "A registry rule fires on a.brennan's laptop, HM-LT-0518, the same morning as the remote thread. You have already read LS-17's persistence routine in the disassembler. Decide.",
        event: {
          id: "evt-mcr-ac2-001",
          ts: "2026-11-21T08:46:58.000Z",
          source: "sysmon",
          vendor: "Microsoft Sysmon",
          event_type: "registry_set",
          severity: "high",
          mitre_technique: "T1547.001",
          mitre_tactic: "Persistence",
          hostname: "HM-LT-0518.haldenmarine.local",
          user_title: "Underwriter",
          process: {
            name: "onesync.exe",
            pid: 6604,
            path: "C:\\Users\\a.brennan\\AppData\\Roaming\\OneSync\\onesync.exe",
            user: "HALDEN\\a.brennan",
          },
          description: "Registry value set on HM-LT-0518.",
          raw: {
            "event.code": "13",
            "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
            "winlog.provider_name": "Microsoft-Windows-Sysmon",
            "winlog.computer_name": "HM-LT-0518.haldenmarine.local",
            "winlog.event_id": "13",
            "winlog.event_data.RuleName": "-",
            "winlog.event_data.EventType": "SetValue",
            "winlog.event_data.UtcTime": "2026-11-21 08:46:58.338",
            "winlog.event_data.ProcessGuid": "{5b2e8c31-7a40-4f13-a9d6-0e4c7b21f358}",
            "winlog.event_data.ProcessId": "6604",
            "winlog.event_data.Image": "C:\\Users\\a.brennan\\AppData\\Roaming\\OneSync\\onesync.exe",
            "winlog.event_data.TargetObject": "HKU\\S-1-5-21-3920571846-2218730454-1170496322-1187\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OneSync",
            "winlog.event_data.Details": "\"C:\\Users\\a.brennan\\AppData\\Roaming\\OneSync\\onesync.exe\" -bg",
            "winlog.event_data.User": "HALDEN\\a.brennan",
          },
        },
        correct_verdict: "true_positive",
        explanation: "The value name OneSync is the string LS-17's persistence routine passes to RegSetValueExW, the writer is onesync.exe from the user's AppData\\Roaming (not an installer and not Program Files), and it points the user's Run key at that same copy: the self-copy plus Run-key persistence pattern from the reading. The same process GUID performs the injection into explorer.exe seventeen seconds later. Remove the value only after you have collected the evidence, isolate the host, and hunt the fleet for the value name and the path.",
        xp: 20,
      },

      // ── Reading 6: detections ──
      {
        type: "reading",
        id: "mcr-r6",
        heading: "From Code to Detections: YARA on Bytes, Sigma on Behavior, IOCs",
        content: `Detections from code analysis are the rules and indicators that turn what you read in a sample into alerts for its siblings.
By the end you will be able to write a YARA hex string that survives a rebuild, choose the right PE checks, write a Sigma rule for the behavior you found, and extract a clean IOC list from a decrypted configuration.

### YARA on code bytes
Text strings change easily; the **instructions** a family uses for its core routines change much less. A hex string is written in braces, and YARA gives you four tools to make it survive the next build:
| Syntax | Meaning | Use it for |
|---|---|---|
| ?? | Any byte | Immediate values that change: keys, sizes, displacements |
| ?A / A? | A nibble wildcard: any high or low half | Register fields in a ModRM byte, so inc rdx and inc rcx both match (48 FF C?; it also accepts dec, C8 to CF, which is rarely a problem) |
| [2-6] | A jump: any 2 to 6 bytes | Instructions the compiler may insert or reorder between your anchors |
| Alternatives in parentheses | One of several byte sequences | Two encodings of the same idea (see below) |

Alternatives are written with a vertical bar: ( 34 | 80 F1 ) matches either xor al, imm8 (34) or xor cl, imm8 (80 F1), so one rule covers both register choices.

Start from the bytes of a routine, then wildcard everything the author or the compiler controls per build: **keys, lengths, RIP-relative displacements, call targets, jump offsets**. Keep the opcodes and the structure. (A short backward jb inside a fixed loop body can stay exact, as in the example below.)

${F}yara
import "pe"

rule LS17_Config_Decrypt
{
    meta:
        description = "LS-17 single-byte XOR config routine, key and offsets wildcarded"
        author = "Halden SOC"
    strings:
        // lea rcx,[rip+?] ; mov r8d,? ; xor edx,edx ; movzx eax,byte[rcx+rdx] ; xor al,? ; mov [rcx+rdx],al ; inc rdx ; cmp rdx,r8 ; jb back
        $dec = { 48 8D 0D ?? ?? ?? ?? 41 B8 ?? 00 00 00 33 D2 0F B6 04 11 34 ?? 88 04 11 48 FF C2 4C 39 C2 72 EF }
    condition:
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and
        filesize < 2MB and
        $dec
}
${F}

- **uint16(0) == 0x5A4D** checks the first two bytes are "MZ" (read little-endian), so the rule only fires on PE files. **uint32(uint32(0x3C)) == 0x00004550** follows the pointer at offset 0x3C to the "PE\\0\\0" signature.
- The **pe module** adds structured checks: pe.imports("kernel32.dll", "WriteProcessMemory") is true when that API is imported; pe.imphash() gives the import-hash for clustering builds of one family. Imports alone are weak (many tools import those APIs), so combine them with code bytes.
- Run the rule against the unpacked dump **and** the packed file: a code-byte rule usually matches only unpacked code, which is why it belongs in memory scanning and on dumps, while the packer layer needs its own rule.
- Test against a clean corpus (Windows system files, your standard software) before deploying.

### Sigma on behavior
Code tells you what the sample will do on every host; Sigma turns that into a rule over the logs every host already produces.
${F}yaml
title: Process Accesses Explorer With All Access From a User Folder
status: experimental
logsource:
    product: windows
    category: process_access
detection:
    selection:
        TargetImage|endswith: '\\explorer.exe'
        GrantedAccess: '0x1FFFFF'
        SourceImage|contains:
            - '\\AppData\\'
            - '\\Temp\\'
            - '\\Users\\Public\\'
    condition: selection
falsepositives:
    - Some installers and accessibility tools; baseline by SourceImage
level: high
${F}
Useful categories for what this room has taught: **create_remote_thread** (Sysmon Event 8: SourceImage, TargetImage, StartModule, StartFunction), **process_access** (Event 10: GrantedAccess, CallTrace), **registry_set** (Event 13: TargetObject, Details), **process_creation** for hollowing targets started suspended by unusual parents. A filter block plus condition: selection and not filter removes the known-good cases you found during triage.

### IOCs from a decrypted configuration
Once the config routine has run (in the debugger) or been reimplemented (in a script), the plaintext gives the most durable indicators a sample has:
| From the config or code | Example from LS-17 | Hunt it in |
|---|---|---|
| C2 URL and path format | hxxps://cdn-sync-check[.]example/v2/poll?id= | Proxy, DNS |
| User agent | The string passed to InternetOpenA | Proxy |
| Beacon interval and jitter | 60 to 75 seconds | Network flow timing |
| Mutex | Global\\ls17-a9f3 | EDR handle and mutex data, memory scans |
| Persistence | Run value OneSync, path under AppData\\Roaming\\OneSync | Sysmon 13, registry sweeps |
| Campaign tag | harbor7, decrypted from the config | Beacon parameters, threat-intel sharing |
| Keys | XOR key 0x5a, RC4 keys | YARA xor modifier, config extractors |

Write the report so that each indicator says where it came from (static string, decrypted config, debugger observation) and how long it is likely to last. Hashes of the packed file change with every build; code-byte rules, mutex names and URL formats last much longer.`,
        diagram: "flowchart LR\n  C[Code read in the disassembler] --> Y[YARA on code bytes: wildcard keys, sizes, offsets]\n  C --> S[Sigma on behavior: Event 8, 10, 13]\n  D[Config decrypted in the debugger] --> I[IOCs: URL format, UA, mutex, Run value, interval]\n  Y --> M[Memory scans and dumps]\n  S --> E[SIEM and EDR]\n  I --> P[Proxy, DNS, registry sweeps]",
        diagramCaption: "What you read in code becomes three kinds of detection",
        image: {
          src: "/lesson-images/reversing/yara-wildcards-bytes.svg",
          alt: "The bytes of the LS-17 decryption loop from two builds, aligned one above the other, with the bytes that differ (the key, the length and the RIP-relative displacement) highlighted and replaced by question marks in the YARA hex string below, while the opcode bytes that stay the same are kept.",
          caption: "Keep the opcodes, wildcard what the builder changes.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "In a YARA hex string, why write 48 FF C? rather than 48 FF C2 for an inc instruction?",
          options: [
            "The low nibble of that byte selects the register, so the wildcard matches inc on any of several registers",
            "C? tells YARA to match the byte case-insensitively, since hex strings are case-sensitive by default",
            "The question mark marks the end of the hex string, so the condition can follow on the same line",
            "Nibble wildcards make the rule faster than exact bytes, because YARA can skip that byte entirely",
          ],
          answer: 0,
          explanation: "In 48 FF C2 the last byte is the ModRM byte, and its low three bits pick the register (C2 is RDX, C1 RCX, C0 RAX), so C? survives a compiler choosing a different register. Hex strings have no case to ignore, ? does not end a string, and wildcards make matching slower, not faster.",
        },
      },
      {
        type: "query_fill",
        id: "mcr-qf1",
        heading: "Write the YARA Rule for the LS-17 Injector",
        language: "yara",
        context: "The LS-17 injection routine sets up VirtualAllocEx like this in both builds Mateo has: mov r9d, 0x3000 (41 B9 00 30 00 00), mov dword ptr [rsp+0x20], 0x40 (C7 44 24 20 40 00 00 00), mov r8d, <size> (41 B8 then four size bytes; the two low bytes differ between builds), xor edx, edx (33 D2). The unpacked payload imports only a few APIs and resolves the rest with GetProcAddress-style lookups, so WriteProcessMemory and VirtualAllocEx never appear in its import table. Complete the rule: the check that the file starts with MZ, the token for a byte that may be anything, and the import the payload relies on to resolve the other APIs at run time.",
        template: "import \"pe\"\n\nrule LS17_Injector\n{\n    strings:\n        $alloc = { 41 B9 00 30 00 00 C7 44 24 20 40 00 00 00 41 B8 {{wc}} ?? 00 00 33 D2 }\n    condition:\n        {{magic}} and\n        pe.imports(\"kernel32.dll\", \"{{api}}\") and\n        $alloc\n}",
        blanks: [
          { id: "magic", answers: ["uint16(0) == 0x5A4D", "uint16(0)==0x5A4D", "uint16(0) == 0x5a4d", "uint16(0)==0x5a4d", "uint16(0) ==0x5A4D", "uint16(0)== 0x5A4D", "uint16(0) ==0x5a4d", "uint16(0)== 0x5a4d", "uint16(0) == 23117", "uint16(0)==23117", "uint16(0) ==23117", "uint16(0)== 23117"], placeholder: "MZ check at offset 0" },
          { id: "wc", answers: ["??"], placeholder: "any byte" },
          { id: "api", answers: ["GetProcAddress"], placeholder: "API the payload uses to resolve the others at run time" },
        ],
        explanation: "uint16(0) == 0x5A4D reads the first two bytes little-endian: \"MZ\". ?? matches any byte, so the size's low bytes may change between builds while 41 B8 and the 00 00 high bytes stay. GetProcAddress is imported because everything else is resolved through it; WriteProcessMemory, the API that copies the payload into the target, never appears in the import table, so a pe.imports check on it would make the rule miss this payload. A uint32(0) check would read four bytes and never equal 0x5A4D.",
        xp: 25,
      },
      {
        type: "query_fill",
        id: "mcr-qf2",
        heading: "Write the Sigma Rule for the Injection Thread",
        language: "sigma",
        context: "Turn the remote thread you investigated on HM-LT-0518 into a rule: a remote thread created in explorer.exe by any program outside C:\\Windows\\System32\\, which removes csrss.exe and other system components like the one in your false-positive triage. Fill in the Sysmon Event 8 log category, the modifier that matches the end of the target path, and the condition that applies the filter.",
        template: "title: Remote Thread Into Explorer From a Non-System Binary\nlogsource:\n    product: windows\n    category: {{cat}}\ndetection:\n    selection:\n        TargetImage|{{mod}}: '\\explorer.exe'\n    filter_system:\n        SourceImage|startswith: 'C:\\Windows\\System32\\'\n    condition: {{cond}}\nlevel: high",
        blanks: [
          { id: "cat", answers: ["create_remote_thread"], placeholder: "log category for Sysmon Event 8" },
          { id: "mod", answers: ["endswith"], placeholder: "modifier" },
          { id: "cond", answers: ["selection and not filter_system", "not filter_system and selection"], placeholder: "condition" },
        ],
        explanation: "Sysmon Event 8 maps to the create_remote_thread category. endswith matches explorer.exe in its real folder without spelling the whole path. The condition keeps the selection and removes anything the filter matches: selection and not filter_system. selection alone would still alert on csrss.exe, and selection and filter_system would alert only on system binaries, the opposite of the intent.",
        xp: 25,
      },
      {
        type: "written_report",
        id: "mcr-wr1",
        heading: "Write the Code-Analysis Summary for LS-17",
        context: "Facts from Mateo's analysis of onesync.exe (LS-17) from HM-LT-0518. Main allocates 0x6400 bytes with PAGE_EXECUTE_READWRITE and unpacks a payload into it (dumped from x64dbg when it began with MZ). The payload resolves APIs with GetProcAddress, checks IsDebuggerPresent and exits under a debugger, decrypts its config with single-byte XOR key 0x5a, copies itself to AppData\\Roaming\\OneSync\\onesync.exe and sets the HKCU Run value OneSync, then injects into explorer.exe with OpenProcess (0x1FFFFF), VirtualAllocEx, WriteProcessMemory and CreateRemoteThread. The injected code beacons with InternetOpenUrlA to https://cdn-sync-check.example/v2/poll?id=<id> every 60 to 75 seconds. Sysmon on HM-LT-0518 shows the Run value at 08:46:58 UTC and the remote thread in explorer.exe at 08:47:15 UTC with StartModule -.",
        prompt: "Write the summary for the incident ticket and the detection team: what the sample does in order, the evidence from code, debugger and telemetry, the indicators (defanged), the detections you propose (YARA, Sigma, network), and the containment steps. Keep to what was observed; say what is still unknown.",
        rubricHints: [
          "Describe the stages in the order the code runs: unpack, anti-debug, config, persistence, injection, beacon",
          "Tie each claim to its evidence: listing, debugger observation, or Sysmon event",
          "List indicators defanged, with where each came from",
          "Propose a detection per layer and the containment and memory-capture steps",
        ],
        referenceIocs: ["onesync.exe", "HM-LT-0518", "explorer.exe", "OneSync", "cdn-sync-check.example", "0x5a"],
        minWords: 150,
        explanation: "A strong summary reads like this: \"LS-17 (onesync.exe) on HM-LT-0518 is a packed loader. Code: main allocates 0x6400 bytes RWX (VirtualAlloc, 0x40) and unpacks a PE, which we dumped in x64dbg at the MZ header. The payload resolves its APIs with GetProcAddress, exits if IsDebuggerPresent is true (T1622; bypassed in the lab), XOR-decrypts its config with key 0x5a, copies itself to %APPDATA%\\OneSync\\onesync.exe and writes HKCU\\...\\Run\\OneSync (Sysmon 13 at 08:46:58), then injects into explorer.exe: OpenProcess 0x1FFFFF, VirtualAllocEx RWX, WriteProcessMemory, CreateRemoteThread (Sysmon 8 at 08:47:15, StartModule -). The injected code beacons to hxxps://cdn-sync-check[.]example/v2/poll?id= every 60 to 75 s. IOCs: the domain and URL format, Run value OneSync, the AppData path, XOR key 0x5a. Detections: YARA on the wildcarded decrypt and VirtualAllocEx setup bytes for memory and dump scanning; Sigma on create_remote_thread into explorer.exe from non-system paths and on registry_set of Run values pointing into AppData; proxy alerting on the domain and on a 60 to 75 s beacon pattern. Containment: capture explorer.exe memory, isolate the host, remove the Run value, block the domain and sweep the fleet for the value and path. Unknown: what the C2 sends back, and how the file arrived.\"",
        xp: 40,
      },
    ],
  },
];
