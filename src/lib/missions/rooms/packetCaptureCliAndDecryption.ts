/**
 * packet-capture-cli-and-decryption, signature exercise (room review wave 2):
 * "Decrypt the Sandbox Session and Read What It Sent".
 * The learner matches a sandbox capture's ClientHellos to the key log by client random, works
 * out which session cannot be decrypted and why, reads the decrypted HTTP requests from the
 * malware's session, and judges a second capture that only comes with an RSA server key.
 * Replaces pcd-o1 (key-log steps ordered from the reading) and pcd-q4 (RSA key against ECDHE as
 * a pick).
 *
 * Engine note (GAP-PCAPDECRYPT): the workstation pcap tool cannot decrypt TLS with a key log
 * yet, so this interim version shows the tshark output a responder would get (with and without
 * -o tls.keylog_file) as evidence. When the gap closes, the same step can run on the capture.
 *
 * Sources: Wireshark User's Guide and wiki "TLS" (SSLKEYLOGFILE / NSS key log format: the
 * second field is the ClientHello client random; tls.keylog_file preference; RSA keys only for
 * RSA key exchange); IETF draft-ietf-tls-keylogfile; Microsoft Learn (SChannel does not write
 * a key log); MITRE ATT&CK T1071.001.
 */
import type { MissionTask } from "../types";

const R_WIN = "20ed8cf2560c6fe1529113bf591a2c1c77673b493ea6b1ea7fb82cbb56aa6da8";
const R_DL = "723dc29ccec710017d5f5205f56fd95c23a94485796b5c641359c3c9aa86d89c";
const R_C2 = "98d87df186006aecd130af9be4c9461e22bd7caafa76f7fe96029f7601b7b242";

export const PCD_DECRYPT: MissionTask = {
  type: "mission",
  id: "pcd-m2",
  heading: "Decrypt the Sandbox Session and Read What It Sent",
  mentor: "Ines Duarte",
  story: "Corvane's malware analyst detonated the suspicious installer in a sandbox with SSLKEYLOGFILE set and a capture running, as the reading describes. She sends three tshark outputs and the key log. In the same mail the web team asks whether the portal.corvane.example capture from last week can be opened with the server's private key. Ines wants both answers. \"Show me which sessions open, what the malware said, and tell the web team yes or no, with the reason.\"",
  objective: "Tie each TLS session to the key log, read the malware's decrypted requests, and judge whether the portal capture can be decrypted with its server key.",
  artifacts: [
    {
      id: "pcd-m2-hello", title: "tshark -r sbx-0319.pcapng -Y \"tls.handshake.type == 1\" -T fields -e tcp.stream -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.random", format: "mono",
      body: [
        `0\t198.51.100.61\tsettings-win.data.microsoft.com\t${R_WIN}`,
        `1\t203.0.113.58\tdl.setup-hub.example\t${R_DL}`,
        `2\t203.0.113.212\tapi.nimbus-sync.example\t${R_C2}`,
      ].join("\n"),
    },
    {
      id: "pcd-m2-keys", title: "keys.log written by the sandbox (SSLKEYLOGFILE, TLS 1.3 labels)", format: "mono",
      body: [
        `CLIENT_HANDSHAKE_TRAFFIC_SECRET ${R_DL} 64b4446728e89d3cb29418ee1a238d187480ae6f140031e7e9f42c0cfe858fb74449a2a50cd65476b428140ebea1c0e0`,
        `SERVER_HANDSHAKE_TRAFFIC_SECRET ${R_DL} 427172390cb4ac9b15317c9956064ffc650026d904dd9514a73b74fa35860557d4124e844380f0fcbdb232239cdca6f2`,
        `CLIENT_TRAFFIC_SECRET_0 ${R_DL} 3f0913c96b31ad7dca4a40225e79186c70b36c784414fda29950311e47cc67a2369f71da25914b2c27a944bb9b6d7d0b`,
        `SERVER_TRAFFIC_SECRET_0 ${R_DL} 7893820cddf76dce4c85f93b1217912e74e54020f25d8e92df4dbe89cf888fa2b370cdc424fb6ad456ed7eee7fe0bccb`,
        `CLIENT_HANDSHAKE_TRAFFIC_SECRET ${R_C2} f91bbc38770730572e68623d54b4672c2e22421dbac50f4743b9afdc5d239aeb5eb520b82c3f1a46371899110b3b44e0`,
        `SERVER_HANDSHAKE_TRAFFIC_SECRET ${R_C2} c8f5c1bdf5682cdcb04f88320e626f278c8cb1742e67073957d826448613af55bada4af568e1cf10a1a72b44d0823f8e`,
        `CLIENT_TRAFFIC_SECRET_0 ${R_C2} c81de2b1528ca5ed6ce7c23ac917f6a3a7da0375f2199a366b042038e85413fbbb680920cfa375a0904ae41348d95481`,
        `SERVER_TRAFFIC_SECRET_0 ${R_C2} 117a16e3473071eefa2e932369097b529454a0645b534fe79eeb734d0792b412aa7ed4cb967b24c3183112cc0997f8ae`,
      ].join("\n"),
    },
    {
      id: "pcd-m2-http", title: "tshark -r sbx-0319.pcapng -o tls.keylog_file:keys.log -Y \"http.request || http2.headers.method\" -T fields -e tcp.stream -e http.request.method -e http.host -e http.request.uri -e http.user_agent -e http.content_length", format: "mono",
      body: [
        "1\tGET\tdl.setup-hub.example\t/packages/7z2409-x64.msi\tMicrosoft-Delivery-Optimization/10.1\t",
        "2\tPOST\tapi.nimbus-sync.example\t/v2/checkin?id=SBX-W10-07\tMozilla/5.0 (Windows NT 10.0; Win64; x64) NimbusSync/3.1\t1184",
        "2\tGET\tapi.nimbus-sync.example\t/v2/tasks?id=SBX-W10-07\tMozilla/5.0 (Windows NT 10.0; Win64; x64) NimbusSync/3.1\t",
        "",
        "$ tshark -r sbx-0319.pcapng -o tls.keylog_file:keys.log -q -z follow,http,ascii,2 | head -12",
        "POST /v2/checkin?id=SBX-W10-07 HTTP/1.1",
        "Host: api.nimbus-sync.example",
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) NimbusSync/3.1",
        "Content-Type: application/json",
        "Content-Length: 1184",
        "",
        "{\"host\":\"SBX-W10-07\",\"user\":\"analyst\",\"domain\":\"WORKGROUP\",\"os\":\"10.0.19045\",\"av\":[\"Windows Defender\"],\"procs\":[\"explorer.exe\",\"procmon64.exe\",\"Wireshark.exe\"],\"ip\":\"10.66.0.15\"}",
      ].join("\n"),
    },
    {
      id: "pcd-m2-portal", title: "Last week's portal capture: tshark -r portal-0312.pcapng -Y \"tls.handshake.type == 2\" -T fields -e tls.handshake.version -e tls.handshake.ciphersuite", format: "mono",
      body: [
        "0x0303\t0xc02f",
        "",
        "Wireshark name for 0xc02f: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "Available: the private key of the portal.corvane.example certificate. No key log, no session keys from the load balancer.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 30,
      prompt: "1. In the ClientHello list, note each session's stream number, server name and client random.\n2. In keys.log, the second field of every line is a client random. Find which sessions have lines.\n3. Name the malware's server name, and the session that will not decrypt with this key log, and say why.",
      artifactIds: ["pcd-m2-hello", "pcd-m2-keys"],
      fields: [
        { id: "c2", label: "Server name of the malware's session", format: "domain", placeholder: "server name", accept: ["api.nimbus-sync.example"], coach: "Of the sessions the key log can open, which one is not the installer's download?" },
        { id: "nokey", label: "Stream number that the key log cannot decrypt", format: "int", placeholder: "stream", accept: ["0"], coach: "Look for the client random that appears in no line of keys.log." },
        {
          id: "why", label: "Why is that session missing from the key log?", format: "choice",
          options: [
            "It was made by a Windows component that uses SChannel, which does not write a key log",
            "The capture started after its ClientHello",
            "Its server uses RSA key exchange, which key logs cannot cover",
            "Key logs only record the first two sessions",
          ],
          accept: ["It was made by a Windows component that uses SChannel, which does not write a key log"],
          coach: "Its ClientHello is in the capture, so the capture was running. Which TLS stack does a Windows settings service use, and does it honor SSLKEYLOGFILE?",
        },
      ],
      hint: "Two client randoms appear four times each in keys.log. One appears nowhere.",
      where: "tls.handshake.random in the ClientHello output against the second column of keys.log.",
      worked: "Streams 1 and 2 have lines in keys.log (client randoms 723dc29c... and 98d87df1...). Stream 0, settings-win.data.microsoft.com, has none: it is Windows' own telemetry over SChannel, which does not write a key log. The malware's server is api.nimbus-sync.example (stream 2); stream 1 is the installer's ordinary download.",
      debrief: "A key log is matched to sessions by the client random, the second field of each line; tshark does the same matching silently. A session with no line is not decryptable with that file, however complete the capture. Knowing which stacks write key logs (NSS, many OpenSSL and BoringSSL programs, Python) and which do not (SChannel) tells you in advance what a sandbox capture can show.",
    },
    {
      kind: "fields", id: "read", xp: 30,
      prompt: "1. In the decrypted output, keep only the malware's stream.\n2. Read the first request: method, path and User-Agent.\n3. Read its body and say what it reports.\n4. Answer the web team about the portal capture.",
      artifactIds: ["pcd-m2-http", "pcd-m2-portal"],
      fields: [
        { id: "method", label: "Method of the malware's first request", format: "choice", options: ["GET", "POST", "PUT", "CONNECT"], accept: ["POST"], coach: "The first row for the malware's stream." },
        { id: "path", label: "Path of that request, without the query string", format: "text", placeholder: "/...", accept: ["/v2/checkin"], coach: "http.request.uri up to the question mark." },
        { id: "ua", label: "Its User-Agent", format: "text", placeholder: "User-Agent string", accept: ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) NimbusSync/3.1", "re:nimbussync/3\\.1"], coach: "http.user_agent on the same row. It starts like a browser and ends with the tool's own name." },
        {
          id: "body", label: "What does the body report?", format: "choice",
          options: [
            "A host survey for the operator: host, user, OS, antivirus and running processes, including analysis tools",
            "The 7-Zip installer's license check",
            "An error report to Microsoft",
            "Stolen browser passwords",
          ],
          accept: ["A host survey for the operator: host, user, OS, antivirus and running processes, including analysis tools"],
          coach: "Read the JSON keys one by one.",
        },
        {
          id: "portal", label: "Can the portal capture be decrypted with the server's private key?", format: "choice",
          options: [
            "No: 0xc02f is an ECDHE suite, so the session secret was never sent and the server key only signed the handshake",
            "Yes: the suite name contains RSA, so the RSA key decrypts it",
            "Yes, once the capture is converted to pcapng",
            "No, because TLS 1.2 can never be decrypted",
          ],
          accept: ["No: 0xc02f is an ECDHE suite, so the session secret was never sent and the server key only signed the handshake"],
          coach: "Which part of the suite name is the key exchange, and which is the certificate's signature?",
        },
      ],
      hint: "The malware's stream has two requests. The first one carries a body.",
      where: "Rows for the malware's stream in the decrypted output, the follow output below it, and the ServerHello suite of the portal capture.",
      worked: "POST /v2/checkin, User-Agent Mozilla/5.0 (Windows NT 10.0; Win64; x64) NimbusSync/3.1, a JSON host survey (host, user, domain, OS, antivirus, processes including procmon64.exe and Wireshark.exe). Then GET /v2/tasks: it asks for work. The portal capture used TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: the key exchange was ECDHE, so the private key cannot decrypt it; only a key log or the terminating load balancer's session keys could.",
      debrief: "Decryption turns 'it talks to a new domain' into 'it reports the host and asks for tasks': a check-in and a tasking call are the two requests every implant makes. The process list in the body also tells you the malware can see your analysis tools. For captures you did not instrument, the suite decides: ECDHE and all of TLS 1.3 need session secrets; an RSA private key only helps with TLS_RSA_WITH suites.",
    },
  ],
};
