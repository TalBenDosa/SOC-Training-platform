/**
 * networking-fundamentals signature (variety audit P1): From Socket to Process.
 * The learner pivots from the FortiGate session already read in net-fund-la1 to the
 * host's own socket table (netstat -ano) and process list (tasklist /v), as IT
 * captured them on CORP-WS-0047, and names who owns the connection to port 4444.
 * Replaces net-fund-q1 (private range recall) and net-fund-f1 (re-read the port).
 */
import type { MissionTask } from "../types";

const FGT = 'date=2025-11-14 time=02:47:33 devname="FGT-CORP-EDGE" devid="FG100FTK21004417" eventtime=1763088453000000000 tz="+0000" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.5.12.47 srcport=51234 srcintf="port2" srcintfrole="lan" dstip=203.0.113.34 dstport=4444 dstintf="port1" dstintfrole="wan" sessionid=31877412 proto=6 action="close" policyid=1 policyname="DEFAULT-ALLOW-OUTBOUND" user="jsmith" service="tcp/4444" trandisp="snat" transip=198.51.100.216 transport=51234 duration=347 sentbyte=2048 rcvdbyte=8192 sentpkt=14 rcvdpkt=12';

const NETSTAT = [
  "C:\\> netstat -ano      (run by IT on CORP-WS-0047, 2025-11-14 02:58 UTC)",
  "",
  "Active Connections",
  "",
  "  Proto  Local Address          Foreign Address        State           PID",
  "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1012",
  "  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4",
  "  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1188",
  "  TCP    10.5.12.47:139         0.0.0.0:0              LISTENING       4",
  "  TCP    10.5.12.47:51188       10.5.0.20:8080         ESTABLISHED     6044",
  "  TCP    10.5.12.47:51290       10.5.0.10:445          ESTABLISHED     4",
  "  TCP    10.5.12.47:51297       198.51.100.20:443      TIME_WAIT       0",
  "  TCP    10.5.12.47:51302       203.0.113.34:4444      ESTABLISHED     7316",
  "  TCP    10.5.12.47:51305       10.5.0.20:8080         ESTABLISHED     6044",
  "  UDP    0.0.0.0:5353           *:*                                    2264",
  "  UDP    10.5.12.47:137         *:*                                    4",
].join("\n");

const TASKLIST = [
  "C:\\> tasklist /v      (same capture, trimmed to the PIDs above)",
  "",
  "Image Name                     PID Session Name        Session#    Mem Usage Status          User Name",
  "========================= ======== ================ =========== ============ =============== =====================",
  "System                           4 Services                   0        152 K Unknown         N/A",
  "svchost.exe                   1012 Services                   0     14,820 K Unknown         NT AUTHORITY\\NETWORK SERVICE",
  "svchost.exe                   1188 Services                   0     11,316 K Unknown         NT AUTHORITY\\NETWORK SERVICE",
  "svchost.exe                   2264 Services                   0      6,904 K Unknown         NT AUTHORITY\\NETWORK SERVICE",
  "explorer.exe                  4120 Console                    1     98,412 K Running         CORP\\jsmith",
  "chrome.exe                    6044 Console                    1    212,880 K Running         CORP\\jsmith",
  "msupdate.exe                  7316 Console                    1      9,208 K Unknown         CORP\\jsmith",
].join("\n");

export const NET_FUND_SOCKET: MissionTask = {
  type: "mission",
  id: "net-fund-m1",
  heading: "From Socket to Process: Who Owns the Connection to Port 4444?",
  mentor: "Ravi, Network Operations",
  story: "The firewall told you a workstation talked to 203.0.113.34 on port 4444. The firewall cannot tell you which program did it. IT ran two commands on CORP-WS-0047 eleven minutes after the session was logged and pasted the output into the ticket. Your job is the first pivot every analyst makes: from a network record to the host, and from the socket to the process.",
  objective: "Say what the firewall record proves, then name the local port, PID and program that hold the connection to port 4444 now.",
  artifacts: [
    { id: "fgt", title: "FortiGate forward traffic log (key=value)", format: "mono", body: FGT },
    { id: "netstat", title: "netstat -ano on CORP-WS-0047", format: "mono", body: NETSTAT },
    { id: "tasklist", title: "tasklist /v on CORP-WS-0047", format: "mono", body: TASKLIST },
  ],
  steps: [
    {
      kind: "fields", id: "session", xp: 15,
      prompt: "**Read the firewall record first.**\n1. Find the address the outside server saw for this host.\n2. Read `action` and `duration`: is that logged session still open?",
      artifactIds: ["fgt"],
      fields: [
        {
          id: "public", label: "Address the server at 203.0.113.34 saw as the source", format: "ip",
          accept: ["198.51.100.216"],
          coach: "trandisp=\"snat\" means the firewall rewrote the source on the way out. Which field holds the rewritten address?",
          traps: [{ value: "10.5.12.47", say: "10.5.12.47 is the workstation's private (RFC 1918) address. It never leaves the network: the firewall swapped it before the packet reached the internet." }],
        },
        {
          id: "open", label: "Is the logged session (srcport 51234) still open?", format: "choice",
          options: ["Yes: the handshake completed, so it is still connected", "No: the firewall logged it when it closed", "Cannot tell from a firewall log"],
          accept: ["No: the firewall logged it when it closed"],
          coach: "FortiGate writes a forward traffic log when the session ends. Read `action` and `duration` together.",
        },
      ],
      hint: "Two fields of the record answer this: the NAT pair (trandisp, transip) and the session end (action, duration).",
      where: "Read trandisp and transip together for the NAT pair, then action and duration for how the session ended.",
      worked: "The server saw **198.51.100.216**, the company's public address after source NAT. The session is **closed**: action=\"close\" after 347 seconds, logged when it ended.",
      debrief: "A private source in a log points to a host inside; the public address after NAT is what the outside world saw, and what you would find in an external report. And a FortiGate traffic log is written at session end, so it records what happened, not what is happening now. To know what is happening now, you go to the host.",
    },
    {
      kind: "fields", id: "process", xp: 25,
      prompt: "**Now pivot to the host.**\n1. In the netstat output, find the line whose Foreign Address is the same server and port.\n2. Read its local port, its State and its PID.\n3. Look that PID up in the tasklist output.",
      artifactIds: ["netstat", "tasklist"],
      fields: [
        {
          id: "lport", label: "Local port of the connection to 203.0.113.34:4444 now", format: "int", accept: ["51302"],
          coach: "Match on the Foreign Address column, not the local one.",
          traps: [{ value: "51234", say: "51234 was the source port of the session the firewall logged, and that session is closed. The host opened a new one since." }],
        },
        {
          id: "pid", label: "PID that owns it", format: "int", accept: ["7316"],
          coach: "The PID column is the last one on the same netstat line.",
          traps: [
            { value: "4", say: "PID 4 is the System process: it owns SMB (445, 139). Read the line whose Foreign Address ends in :4444." },
            { value: "6044", say: "PID 6044 is the browser talking to the proxy on 8080. Read the line whose Foreign Address ends in :4444." },
          ],
        },
        { id: "image", label: "Program (image name) behind that PID", format: "text", accept: ["msupdate.exe", "msupdate"], coach: "Find the PID in the tasklist PID column and read the Image Name on that row." },
        {
          id: "state", label: "State of that connection", format: "choice", options: ["LISTENING", "ESTABLISHED", "TIME_WAIT", "SYN_SENT"], accept: ["ESTABLISHED"],
          coach: "Read the State column on the same netstat line.",
        },
      ],
      hint: "netstat ties a socket to a PID; tasklist ties a PID to a program and a user.",
      where: "In netstat, find the row whose foreign address is the one in the alert and read its local port, state and PID. Then find that PID in tasklist and read the image name and the user.",
      worked: "Local port **51302**, **ESTABLISHED**, owned by PID **7316**, which is **msupdate.exe** running as CORP\\jsmith. The program reconnected to the same server after the first session closed.",
      debrief: "This is the pivot from network to host: socket, then PID, then program and user. A fresh ESTABLISHED session to the same address and port means the program came back on its own, which is how a reverse shell or a beacon behaves. The program name, its PID and the user go into the ticket, and they are what the endpoint team isolates and collects next.",
    },
  ],
};
