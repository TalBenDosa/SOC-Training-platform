import type { RoomExperience } from "./types";

// "Operation Tripwire" for the "network-detection-signatures" room.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// Larkspur Payments (fictional). Signature mechanic: the rule bench. The learner runs a rule's clauses
// against a set of captured requests (simulate) and decides, clause by clause, which packets it fires
// on; then reads the TLS handshake in a capture, tunes a detection_filter against real sources, reads
// eve.json and a rule profile, and follows a Zeek notice through conn.log and ssl.log by uid.
// Arcade mix: duel + spotdiff + tune (the keyword-spelling codebreak was cut in the clarity pass).
//
// Lab data differs from the graded tasks: the labs use the loader fetch to files-cache.example, the
// DNS rule for parked-cdn.example, update.northwind-tools.example in the capture, SSH sources in the
// tune lab, sids 1000301/1000530/1000820-series in the readers, and a Zeek notice for lk-ws-3104 to
// 203.0.113.77. Never the graded check-in from lk-ws-2207 to cdn-metrics.example (qf1, la1, wr1),
// sync.telemetry-hub.example (qf2), the edge alerts of f1, the backup server of ac1, or lk-db-03 (ac2).

export const NETWORK_DETECTION_SIGNATURES: RoomExperience = {
  roomId: "network-detection-signatures",
  codename: "Operation Tripwire",
  theme: "sensors",
  handler: { name: "Tomas Arendt", role: "Network Detection Engineer, Larkspur Payments" },
  briefing: [
    "Larkspur Payments. Card traffic for 3,000 merchants, one data center, and two Suricata sensors that have only ever run the public rule set.",
    "Last month an implant checked in from a finance laptop for nine days. The public rules never named it. Nobody at Larkspur could write one that would.",
    "Tomas Arendt is changing that. He wants analysts who can read a rule, write one, prove it on a capture, and know when it will lie.",
    "Take rules apart, match content in the right buffer, write for TLS, count and remember, test and read eve.json, tune for speed and noise, then write Zeek logic for what signatures cannot see.",
  ],
  mission: "Read and write Suricata and Snort 3 rules, place content in the right buffers, write TLS rules on SNI and JA4 and know their limits, use thresholds and flowbits, test on a pcap and read eve.json, tune a rule, and write a Zeek script that raises a notice.",
  estimate: "~105 min",
  look: { primary: "#34d399", secondary: "#60a5fa", warn: "#f97316" },
  scene: "facilitynetworkdetectionsignatures",
  layout: "facility",
  stations: [
    {
      id: "anatomy",
      label: "Rule Anatomy",
      topic: "IDS versus IPS, actions, header, sid, rev, classtype, metadata",
      tagline: "Action, header, options: read any rule in three parts",
      building: "archive",
      taskIds: ["ns-r1", "ns-q1"],
    },
    {
      id: "content",
      label: "Content and Buffers",
      topic: "content, nocase, depth, offset, distance, within, sticky buffers, fast_pattern, pcre",
      tagline: "The right bytes, in the right place",
      building: "lab",
      taskIds: ["ns-r2", "ns-m1", "ns-q2"],
    },
    {
      id: "tls",
      label: "Protocols and Encryption",
      topic: "flow, http.*, dns.query, tls.sni, certificate keywords, JA3, JA4 and their limits",
      tagline: "What the envelope still shows",
      building: "control",
      taskIds: ["ns-r3", "ns-qf1", "ns-qf2", "ns-q3"],
    },
    {
      id: "state",
      label: "Counting and Memory",
      topic: "threshold, detection_filter, suppress, flowbits, rule hygiene",
      tagline: "One alert per burst, and rules that remember",
      building: "office",
      taskIds: ["ns-r4", "ns-q4"],
    },
    {
      id: "test",
      label: "The Test Bench",
      topic: "suricata -T and -r, eve.json, fast.log, Snort 3 testing, inline IPS",
      tagline: "No rule ships without a capture",
      building: "factory",
      taskIds: ["ns-r5", "ns-o1", "ns-la1", "ns-f1"],
    },
    {
      id: "tune",
      label: "Speed and Noise",
      topic: "Rule profiling, fast patterns, false-positive tuning, Snort 3 versus Suricata",
      tagline: "Cheap to run, precise to read",
      building: "wing",
      taskIds: ["ns-r6", "ns-ac1", "ns-q5"],
    },
    {
      id: "zeek",
      label: "Zeek Logic",
      topic: "Zeek logs, events and handlers, notices, signatures",
      tagline: "What a connection did, not what a packet held",
      building: "vault",
      taskIds: ["ns-r7", "ns-qf3", "ns-ac2", "ns-wr1"],
      boss: true,
    },
  ],
  briefings: {
    "ns-r1": [
      {
        kind: "anatomy",
        title: "Take a Rule Apart",
        teaches: "Reading a Suricata rule part by part: action, header (protocol, addresses, ports, direction) and options. It practices the rule anatomy reading. On the job you read rules like this when an alert fires and you need to know exactly what traffic it was written to match.",
        hints: [
          "Split the rule at the opening bracket: everything before it is the action and header, everything inside is options.",
          "In the header, read protocol, source, arrow, destination; in the options, find the keywords that match traffic versus those that only label it.",
        ],
        primer: {
          title: "Three parts of every rule",
          points: [
            "Action: alert, drop, reject or pass.",
            "Header: protocol, source and destination with ports, and the direction arrow.",
            "Options in brackets: msg, matching keywords such as content and flow, then sid and rev.",
          ],
        },
        prompt: "Tomas opens line 14 of Larkspur's local.rules, a DNS rule running on the inline edge sensor. Scan each part.",
        source: "local.rules · line 14 · lk-ips-01",
        fields: [
          { key: "action", value: "drop", label: "What happens", note: "On the inline sensor the query is discarded and an alert written. On a SPAN sensor the same rule would only alert." },
          { key: "protocol", value: "dns", label: "Which traffic", note: "An application protocol: Suricata matches DNS on any port it detects it on." },
          { key: "source", value: "$HOME_NET any", label: "From", note: "Any Larkspur address, any source port. HOME_NET is set in suricata.yaml." },
          { key: "direction", value: "->", label: "Which way", note: "Client to server only. <> would match both ways; there is no <-." },
          { key: "destination", value: "any any", label: "To", note: "Any resolver, internal or external." },
          { key: "msg", value: "\"LK LOCAL DNS lookup of parked-cdn.example\"", label: "Alert title", note: "Prefixed with the owner, so nobody mistakes it for a public rule." },
          { key: "dns.query; content", value: "\"parked-cdn.example\"; nocase; endswith;", label: "Detection", note: "Sticky buffer, then the name, case-insensitive, anchored at the end so subdomains match and lookalikes after it do not." },
          { key: "classtype", value: "bad-unknown", label: "Category", note: "From classification.config; it sets the default priority." },
          { key: "sid; rev", value: "1000530; 2;", label: "Identity", note: "A local sid and the second version of the rule. Every edit raises rev." },
          { key: "metadata", value: "created_at 2026_10_02, updated_at 2026_11_14", label: "History", note: "Free key value pairs; record when and why the rule changed." },
        ],
        summary: "An inline DNS block for one parked domain and all its subdomains, owned by Larkspur, version 2. Every part of the rule answered one question: what to do, which traffic, which direction, what to look for, and who owns it.",
      },
    ],
    "ns-r2": [
      {
        kind: "simulate",
        title: "Run the Rule Against the Requests",
        teaches: "Running a content rule against several HTTP requests and seeing which ones match and why. It practices the content matching reading: buffers, modifiers and fast_pattern. On the job this is how you predict a rule's hits before it reaches a sensor.",
        hints: [
          "For each request, check every content in the rule against the buffer it is tied to.",
          "Apply the modifiers too: case sensitivity, position and distance can make a string that is present still fail to match.",
        ],
        primer: {
          title: "A content match needs all its conditions",
          points: [
            "Each content must appear in the buffer it is tied to (http.uri, http.user_agent and so on).",
            "Modifiers such as nocase, endswith and distance narrow where it may appear.",
            "If any condition fails, the rule does not alert for that request.",
          ],
        },
        prompt: "Tomas wrote a rule for a loader that fetches its second stage. Six requests from a capture go past the rule. For each one, decide whether each clause matches, then whether the rule fires. A rule fires only when every clause matches.",
        checks: [
          { name: "flow:established,to_server", question: "Is this a client request on an established connection?" },
          { name: "http.method; content:\"GET\"", question: "Is the method GET?" },
          { name: "http.uri; content:\"/dl/\"; startswith", question: "Does the normalized URI start with /dl/?" },
          { name: "content:\".php?id=\"; distance:0", question: "Does .php?id= appear later in the URI, exactly in that case?" },
          { name: "http.host; content:\"files-cache.example\"", question: "Is the normalized Host files-cache.example?" },
        ],
        scenarios: [
          {
            id: "r1", label: "GET /dl/inv.php?id=88", detail: "GET /dl/inv.php?id=88 HTTP/1.1   Host: files-cache.example   from 10.40.31.40 to 203.0.113.30",
            results: ["pass", "pass", "pass", "pass", "pass"],
            why: ["A request from the client after the handshake.", "GET.", "The URI starts with /dl/.", ".php?id= follows /dl/.", "Host matches."],
            verdict: "Alert fires. This is the request the rule was written for.",
          },
          {
            id: "r2", label: "GET /static/dl/inv.php?id=88", detail: "GET /static/dl/inv.php?id=88 HTTP/1.1   Host: files-cache.example",
            results: ["pass", "pass", "fail", "pass", "pass"],
            why: ["A client request.", "GET.", "startswith requires /dl/ at byte 0 of the URI; here it starts with /static/.", ".php?id= is present.", "Host matches."],
            verdict: "No alert. One failed clause is enough. If the loader can add a prefix, startswith is the wrong anchor.",
          },
          {
            id: "r3", label: "POST /dl/inv.php?id=88", detail: "POST /dl/inv.php?id=88 HTTP/1.1   Host: files-cache.example",
            results: ["pass", "fail", "pass", "pass", "pass"],
            why: ["A client request.", "The method is POST.", "The URI starts with /dl/.", ".php?id= follows.", "Host matches."],
            verdict: "No alert. The method clause is doing its job.",
          },
          {
            id: "r4", label: "GET /dl/INV.PHP?ID=88", detail: "GET /dl/INV.PHP?ID=88 HTTP/1.1   Host: files-cache.example",
            results: ["pass", "pass", "pass", "fail", "pass"],
            why: ["A client request.", "GET.", "Starts with /dl/.", "Content is case-sensitive without nocase, and the URI is not lower-cased by normalization: .PHP?ID= does not match.", "Host matches."],
            verdict: "No alert. If the loader varies case, add nocase to that content.",
          },
          {
            id: "r5", label: "GET /dl/inv.php?id=88, Host in capitals", detail: "GET /dl/inv.php?id=88 HTTP/1.1   Host: FILES-CACHE.EXAMPLE",
            results: ["pass", "pass", "pass", "pass", "pass"],
            why: ["A client request.", "GET.", "Starts with /dl/.", ".php?id= follows.", "http.host is normalized to lower case, so the capitals do not matter."],
            verdict: "Alert fires. Host normalization works for you, as long as the rule's content is lower case.",
          },
          {
            id: "r6", label: "Server reply 200 OK", detail: "HTTP/1.1 200 OK   Content-Type: application/octet-stream   from 203.0.113.30 to 10.40.31.40",
            results: ["fail", "fail", "fail", "fail", "fail"],
            why: ["This packet goes to the client, not to the server.", "A response has no request method.", "A response has no URI.", "No URI to search.", "Request buffers are not evaluated on the response."],
            verdict: "No alert. flow:to_server keeps the engine from even looking at the replies.",
          },
        ],
      },
      {
        kind: "spotdiff",
        title: "Reviewed Rule Versus Deployed Rule",
        teaches: "Comparing a reviewed rule with what was deployed and finding the edits that change what it matches. It practices the content matching and rule hygiene readings. On the job a rule that quietly stopped matching is found exactly this way, after a miss.",
        hints: [
          "Compare buffers, modifiers, direction and ports line by line between the two rules.",
          "Ignore message text and revision numbers; look for the edits that change which bytes are searched or how strictly.",
        ],
        primer: {
          title: "Edits that change matching",
          points: [
            "A changed buffer, direction or port changes what traffic is searched.",
            "A removed nocase or added depth can make a content miss.",
            "msg text and comments do not change matching; sid and rev changes only change bookkeeping.",
          ],
        },
        prompt: "The loader rule passed review, but the deployed copy on lk-ids-01 has never fired. Compare them line by line and find the edits that broke it. Some differences are harmless.",
        goodTitle: "Reviewed (rev 1)",
        suspectTitle: "Deployed on lk-ids-01",
        good: [
          "alert http $HOME_NET any -> $EXTERNAL_NET any (",
          "  msg:\"LK LOCAL Loader fetch from files-cache\";",
          "  flow:established,to_server;",
          "  http.method; content:\"GET\";",
          "  http.uri; content:\"/dl/\"; startswith;",
          "  content:\".php?id=\"; distance:0;",
          "  http.host; content:\"files-cache.example\";",
          "  classtype:trojan-activity;",
          "  sid:1000301; rev:1;)",
        ],
        suspect: [
          "alert http $HOME_NET any -> $EXTERNAL_NET any (",
          "  msg:\"LK LOCAL Loader download from files-cache\";",
          "  flow:established,to_client;",
          "  http.method; content:\"GET\";",
          "  http.uri; content:\"/dl/\"; startswith;",
          "  content:\".php?id=\"; depth:8;",
          "  http.host; content:\"Files-Cache.example\";",
          "  classtype:trojan-activity;",
          "  sid:1000301; rev:2;)",
        ],
        diffs: [
          { line: 2, why: "to_client points the rule at the server's replies, which carry no method, URI or Host to match." },
          { line: 5, why: "depth:8 is absolute: .php?id= would have to sit in the first 8 bytes of the URI, but /dl/ plus a file name already uses more than that." },
          { line: 6, why: "http.host is normalized to lower case, so a content with capitals can never match it." },
        ],
        decoys: [
          { line: 1, why: "msg is only the alert title; changing its words does not change what matches." },
          { line: 8, why: "rev went up, which is what should happen on any change. It does not affect matching." },
        ],
        lesson: "Three edits that look small: the wrong half of the flow, an absolute depth where a relative distance belonged, and capitals in a normalized buffer. Each one alone makes a rule silent.",
        hud: "Tap each line that stops the deployed rule from firing",
      },
    ],
    "ns-r3": [
      {
        kind: "pcap",
        title: "Read the Handshake",
        teaches: "Reading what a TLS handshake and an HTTP request expose for rule writing: SNI, version, fingerprint and user agent. It practices the protocol keywords reading. On the job these are the fields a rule can still match when the content is encrypted.",
        hints: [
          "Filter the TLS session and open the Client Hello for the server name and versions; open the HTTP request for its headers.",
          "The fingerprint comes from the hello's version, ciphers and extensions; the user agent is a header in the plain request.",
        ],
        primer: {
          title: "What a rule can see in encrypted traffic",
          points: [
            "tls.sni: the server name from the Client Hello.",
            "tls.version and the JA4 fingerprint: the client's TLS stack.",
            "In plain HTTP, http.user_agent and http.uri are readable too.",
          ],
        },
        prompt: "Tomas captured one HTTPS session and one plain HTTP request from lk-ws-3104 to a tool-update site. Use the packets to find what a rule could still match.",
        capture: "lk-ws-3104_update_1119.pcapng",
        packets: [
          { no: 1, time: "0.000000", src: "10.40.31.4", dst: "198.51.100.61", proto: "TCP", len: 66, info: "52114 > 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460", tree: ["Internet Protocol Version 4, Src: 10.40.31.4, Dst: 198.51.100.61", "Transmission Control Protocol, Src Port: 52114, Dst Port: 443, Seq: 0, Len: 0", "Flags: 0x002 (SYN)"] },
          { no: 2, time: "0.021804", src: "198.51.100.61", dst: "10.40.31.4", proto: "TCP", len: 66, info: "443 > 52114 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0", tree: ["Internet Protocol Version 4, Src: 198.51.100.61, Dst: 10.40.31.4", "Transmission Control Protocol, Src Port: 443, Dst Port: 52114, Seq: 0, Ack: 1, Len: 0", "Flags: 0x012 (SYN, ACK)"] },
          { no: 3, time: "0.021911", src: "10.40.31.4", dst: "198.51.100.61", proto: "TCP", len: 54, info: "52114 > 443 [ACK] Seq=1 Ack=1 Win=64240 Len=0", tree: ["Internet Protocol Version 4, Src: 10.40.31.4, Dst: 198.51.100.61", "Transmission Control Protocol, Src Port: 52114, Dst Port: 443, Seq: 1, Ack: 1, Len: 0", "Flags: 0x010 (ACK)"] },
          { no: 4, time: "0.022410", src: "10.40.31.4", dst: "198.51.100.61", proto: "TLSv1.3", len: 571, info: "Client Hello (SNI=update.northwind-tools.example)", tree: ["Internet Protocol Version 4, Src: 10.40.31.4, Dst: 198.51.100.61", "Transmission Control Protocol, Src Port: 52114, Dst Port: 443, Seq: 1, Ack: 1, Len: 517", "Transport Layer Security", "TLSv1.3 Record Layer: Handshake Protocol: Client Hello", "Handshake Type: Client Hello (1)", "Version: TLS 1.2 (0x0303)", "Cipher Suites (16 suites)", "Extension: server_name (len=34) name=update.northwind-tools.example", "Server Name: update.northwind-tools.example", "Extension: supported_versions (len=5) TLS 1.3, TLS 1.2", "Extension: application_layer_protocol_negotiation (len=14)", "[JA4: t13d1612h2_8daaf6152771_b186095e22b6]", "[JA3: 0c1c7f34d4a7e8eb5f6e3b7c2a1d9f08]"] },
          { no: 5, time: "0.045022", src: "198.51.100.61", dst: "10.40.31.4", proto: "TLSv1.3", len: 1514, info: "Server Hello, Change Cipher Spec, Application Data", tree: ["Internet Protocol Version 4, Src: 198.51.100.61, Dst: 10.40.31.4", "Transmission Control Protocol, Src Port: 443, Dst Port: 52114, Seq: 1, Ack: 518, Len: 1460", "Transport Layer Security", "TLSv1.3 Record Layer: Handshake Protocol: Server Hello", "Extension: supported_versions (len=2) TLS 1.3 (0x0304)", "TLSv1.3 Record Layer: Change Cipher Spec Protocol", "TLSv1.3 Record Layer: Application Data Protocol: Hypertext Transfer Protocol", "Opaque Type: Application Data (23)", "[Encrypted Application Data: the Certificate and the rest of the handshake]"] },
          { no: 6, time: "1.204118", src: "10.40.31.4", dst: "198.51.100.62", proto: "HTTP", len: 312, info: "GET /manifest/latest.json HTTP/1.1", tree: ["Internet Protocol Version 4, Src: 10.40.31.4, Dst: 198.51.100.62", "Transmission Control Protocol, Src Port: 52120, Dst Port: 80, Seq: 1, Ack: 1, Len: 258", "Hypertext Transfer Protocol", "GET /manifest/latest.json HTTP/1.1", "Host: dl.northwind-tools.example", "User-Agent: NorthwindUpdater/5.2 (Windows NT 10.0; Win64; x64)", "Accept: application/json"], data: "GET /manifest/latest.json HTTP/1.1\r\nHost: dl.northwind-tools.example\r\nUser-Agent: NorthwindUpdater/5.2 (Windows NT 10.0; Win64; x64)\r\nAccept: application/json\r\n\r\n" },
        ],
        objectives: [
          { id: "p1", task: "Type the server name the client asked for in the TLS session. This is what tls.sni would match.", hint: "tls.handshake.type == 1", answer: ["update.northwind-tools.example"], why: "The SNI is in the ClientHello, in the clear, in packet 4." },
          { id: "p2", task: "Which TLS version did the server choose? Type it as the ServerHello shows it.", hint: "tls.handshake.type == 2", answer: ["TLS 1.3", "1.3", "TLSv1.3"], why: "supported_versions in the ServerHello says TLS 1.3, so the Certificate is encrypted and tls.cert_* keywords cannot see it in this session." },
          { id: "p3", task: "Type the User-Agent of the plain HTTP request. This is what http.user_agent would hold.", hint: "http.request", answer: ["NorthwindUpdater/5.2 (Windows NT 10.0; Win64; x64)", "NorthwindUpdater/5.2"], why: "Packet 6 is unencrypted HTTP, so every header is readable." },
          { id: "p4", task: "Type the JA4 fingerprint of the client.", hint: "Look at the bracketed lines of the ClientHello.", answer: ["t13d1612h2_8daaf6152771_b186095e22b6"], why: "JA4 starts with t (TCP), 13 (TLS 1.3 offered), d (an SNI was sent), 16 ciphers, 12 extensions and h2 (the first ALPN value)." },
        ],
      },
      {
        kind: "duel",
        title: "Keep the Rule Alive",
        teaches: "Choosing how a rule should adapt each time an attacker changes one detail of the implant. It practices the protocol keywords and rule-writing readings. On the job detections built on behavior last longer than ones built on a single string the attacker controls.",
        hints: [
          "For each attacker move, ask which detail it changed and whether your rule depended on it.",
          "Pick the counter that matches something harder for the attacker to change, without widening the rule to normal traffic.",
        ],
        primer: {
          title: "Match what is hard to change",
          points: [
            "Strings the attacker controls (user agents, paths) change easily.",
            "Protocol state, flow direction, handshake fingerprints and timing are harder to change.",
            "Each counter-move should keep catching the implant without catching everyone else.",
          ],
        },
        prompt: "An attacker adapts each time your rule catches the implant. Play the one rule change that keeps it matching. A played card is gone.",
        attacker: "The implant's operator",
        moves: [
          { id: "m1", move: "Mixes capitals into the User-Agent", detail: "NWSync/2.0 becomes nWsYnC/2.0 on every check-in.", counter: "k1", hint: "Make the comparison ignore case.", why: "nocase on the http.user_agent content matches any mix of capitals." },
          { id: "m2", move: "Percent-encodes the path", detail: "/gate/poll is now sent as /gate/%70oll.", counter: "k2", hint: "Match the buffer that undoes encoding.", why: "http.uri is normalized, so %70 is decoded to p before matching. http.uri.raw would miss it." },
          { id: "m3", move: "Adds a random prefix to the path", detail: "Requests go to /k9q2/gate/poll, a new prefix each time.", counter: "k3", hint: "Anchor where the path stays the same.", why: "endswith anchors the content at the end of the URI, where the path does not change." },
          { id: "m4", move: "Moves to HTTPS", detail: "The same check-in, now inside TLS to a new host name.", counter: "k4", hint: "What is still readable in the ClientHello?", why: "The server name is in the clear in the ClientHello, so tls.sni still matches it." },
          { id: "m5", move: "Rotates the domain every day", detail: "Same TLS client, a new SNI each day.", counter: "k5", hint: "What does not change when the domain does?", why: "The client fingerprint stays the same across domains, so ja4.hash survives the rotation; pair it with host context to avoid shared-library noise." },
        ],
        cards: [
          { id: "k1", name: "nocase", effect: "The content ignores upper and lower case." },
          { id: "k2", name: "http.uri", effect: "Match the decoded, normalized URI." },
          { id: "k3", name: "endswith", effect: "The content must sit at the end of the buffer." },
          { id: "k4", name: "tls.sni", effect: "Match the server name in the ClientHello." },
          { id: "k5", name: "ja4.hash", effect: "Match the client's TLS fingerprint." },
          { id: "k6", name: "rev:2", effect: "Record a new version of the rule." },
          { id: "k7", name: "http.uri.raw", effect: "Match the URI exactly as sent, still encoded." },
          { id: "k8", name: "tls.cert_issuer", effect: "Match the issuer of the server certificate." },
        ],
        lesson: "Every evasion attacked one assumption in the rule. The counters came from buffers that normalize, anchors that sit where the attacker cannot change things, and handshake fields that survive encryption. rev records the change but never keeps a rule alive, and certificate fields are gone in TLS 1.3.",
      },
    ],
    "ns-r4": [
      {
        kind: "tune",
        title: "Tune the SSH Burst Rule",
        teaches: "Setting a detection_filter so an SSH brute-force rule fires on attacks but not on busy admins and automation. It practices the thresholds and flowbits reading. On the job thresholds are what make a counting rule usable.",
        hints: [
          "Look at the honest sources first: how many SSH connections do admins and automation make in a short time?",
          "Set the count and window just above the busiest honest source, so only brute-force bursts trip it.",
        ],
        primer: {
          title: "Count per source, over a window",
          points: [
            "track by_src counts per source address.",
            "count and seconds set how many events in how long before the rule fires.",
            "Admins and automation make bursts too; the threshold must sit above them.",
          ],
        },
        prompt: "Tomas is setting detection_filter on the SSH rule. Each source below is from last week's capture at the jump host. Set the count (failed logins in 60 seconds) and the speed (average seconds between attempts), then deploy. Catch all four scripted bursts with at most one false alarm.",
        eventColumn: "Source (worst 60 seconds last week)",
        dials: [
          { id: "count", label: "Failed logins in 60 s (count)", short: "count", min: 1, max: 40, step: 1, start: 3 },
          { id: "gap", label: "Seconds between attempts (at most)", short: "gap", unit: "s", min: 1, max: 30, step: 1, start: 30, dir: "below" },
        ],
        mode: "all",
        events: [
          { id: "b1", label: "203.0.113.150", bad: true, values: { count: 40, gap: 1 }, why: "40 failures a minute, one per second: a fast password-guessing tool. Any sensible threshold catches it." },
          { id: "b2", label: "198.51.100.17", bad: true, values: { count: 12, gap: 4 }, why: "12 failures with 4 seconds between them: a steady guesser. A count threshold above 12 misses it." },
          { id: "b3", label: "203.0.113.201", bad: true, values: { count: 25, gap: 2 }, why: "25 failures two seconds apart: plainly automated." },
          { id: "b4", label: "198.51.100.93", bad: true, values: { count: 9, gap: 6 }, why: "9 failures, 6 seconds apart: a slower guesser that stays under a high count. The count must be low enough to catch it." },
          { id: "n1", label: "10.40.9.21 (admin mistyping)", bad: false, values: { count: 5, gap: 9 }, why: "An admin mistyping makes 5 failures, 9 seconds apart: people pause between tries. The gap dial keeps it quiet." },
          { id: "n2", label: "10.40.9.30 (monitoring probe)", bad: false, values: { count: 2, gap: 30 }, why: "A monitoring probe fails twice, 30 seconds apart: far below any brute-force rate." },
          { id: "n3", label: "10.40.12.8 (SFTP batch after password change)", bad: false, values: { count: 14, gap: 4 }, why: "An SFTP batch job retries 14 times, 4 seconds apart, after a password change. It looks exactly like a guesser, so no count and gap setting can separate it: it is the honest false positive you fix by updating the job's password and documenting the exception." },
          { id: "n4", label: "10.40.9.22 (new admin, first login)", bad: false, values: { count: 3, gap: 12 }, why: "A new admin's first login fails 3 times, 12 seconds apart: human pacing." },
        ],
        goal: { catch: 4, maxFalse: 1 },
        deploys: 3,
        lesson: "A count of 9 at no more than 6 seconds apart catches every script and leaves the humans alone. The SFTP batch still trips it: that is a job for a documented suppress line for 10.40.12.8, not for loosening the rule until a real burst fits under it.",
      },
    ],
    "ns-r5": [
      {
        kind: "reader",
        title: "Read eve.json",
        teaches: "Reading Suricata's eve.json output after a test replay: alert records, flow IDs and the fields that tie them together. It practices the testing reading. On the job eve.json is where you confirm a rule fired, on what, and what else the flow did.",
        hints: [
          "Filter the lines by event_type, then read the alert records' signature and action.",
          "Use flow_id to find every other record from the same connection.",
        ],
        primer: {
          title: "One JSON line per event",
          points: [
            "event_type says what the line is: alert, flow, http, dns, tls.",
            "flow_id ties every record of one connection together.",
            "alert.signature_id and alert.action say which rule fired and whether it dropped.",
          ],
        },
        prompt: "Tomas replayed a capture from the edge with -r and opened eve.json. Read the records and answer from them.",
        source: "/tmp/out/eve.json · replay of edge-1119.pcap · lk-ips-01 config",
        lines: [
          "{\"timestamp\":\"2026-11-19T14:02:11.402118+0000\",\"flow_id\":901234417712,\"event_type\":\"dns\",\"src_ip\":\"10.40.31.4\",\"dest_ip\":\"10.40.1.53\",\"proto\":\"UDP\",\"dns\":{\"type\":\"query\",\"rrname\":\"parked-cdn.example\",\"rrtype\":\"A\"}}",
          "{\"timestamp\":\"2026-11-19T14:02:11.402118+0000\",\"flow_id\":901234417712,\"event_type\":\"alert\",\"src_ip\":\"10.40.31.4\",\"dest_ip\":\"10.40.1.53\",\"proto\":\"UDP\",\"app_proto\":\"dns\",\"alert\":{\"action\":\"blocked\",\"gid\":1,\"signature_id\":1000530,\"rev\":2,\"signature\":\"LK LOCAL DNS lookup of parked-cdn.example\",\"severity\":2}}",
          "{\"timestamp\":\"2026-11-19T14:05:40.118833+0000\",\"flow_id\":901234590341,\"event_type\":\"http\",\"src_ip\":\"10.40.31.40\",\"dest_ip\":\"203.0.113.30\",\"proto\":\"TCP\",\"http\":{\"hostname\":\"files-cache.example\",\"url\":\"/dl/inv.php?id=88\",\"http_method\":\"GET\",\"status\":200}}",
          "{\"timestamp\":\"2026-11-19T14:05:40.118833+0000\",\"flow_id\":901234590341,\"event_type\":\"alert\",\"src_ip\":\"10.40.31.40\",\"dest_ip\":\"203.0.113.30\",\"proto\":\"TCP\",\"app_proto\":\"http\",\"alert\":{\"action\":\"allowed\",\"gid\":1,\"signature_id\":1000301,\"rev\":1,\"signature\":\"LK LOCAL Loader fetch from files-cache\",\"severity\":1}}",
          "{\"timestamp\":\"2026-11-19T14:05:41.009214+0000\",\"flow_id\":901234590341,\"event_type\":\"fileinfo\",\"src_ip\":\"203.0.113.30\",\"dest_ip\":\"10.40.31.40\",\"proto\":\"TCP\",\"fileinfo\":{\"filename\":\"/dl/inv.php\",\"magic\":\"PE32+ executable (DLL) (GUI) x86-64, for MS Windows\",\"size\":388096,\"stored\":false}}",
          "{\"timestamp\":\"2026-11-19T14:09:03.771402+0000\",\"flow_id\":901234772001,\"event_type\":\"alert\",\"src_ip\":\"203.0.113.150\",\"dest_ip\":\"10.40.2.5\",\"proto\":\"TCP\",\"app_proto\":\"ssh\",\"alert\":{\"action\":\"allowed\",\"gid\":1,\"signature_id\":1000710,\"rev\":1,\"signature\":\"LK LOCAL SSH auth burst\",\"severity\":2}}",
          "{\"timestamp\":\"2026-11-19T14:10:00.000412+0000\",\"event_type\":\"stats\",\"stats\":{\"uptime\":480,\"decoder\":{\"pkts\":1840221},\"detect\":{\"alert\":3}}}",
        ],
        notes: {
          0: "A dns record: the parsed query itself, written alongside the alert for the same flow.",
          2: "An http record: the parsed request of the loader flow, with the 200 the server sent back.",
          4: "A fileinfo record: what the server returned in that flow. magic says it is a Windows DLL, not a PHP page.",
          5: "An alert, but allowed: this SSH rule runs as alert even on the inline sensor.",
          6: "A stats record: engine counters, not an alert.",
        },
        objectives: [
          { id: "e1", type: "line", task: "Tap the alert whose packet was stopped.", hint: "Read alert.action.", answer: [1], why: "Only the DNS rule 1000530 shows action blocked; it is a drop rule on the inline sensor." },
          { id: "e2", type: "value", task: "Type the flow_id that ties the loader alert to the file it delivered.", hint: "The alert and the fileinfo record share it.", answer: ["901234590341"], why: "flow_id 901234590341 links the http record, the alert and the fileinfo record of one connection." },
          { id: "e3", type: "count", task: "How many alert records are in this file?", hint: "Count lines with event_type alert.", answer: 3, match: "\"event_type\":\"alert\"", why: "Three alerts, which agrees with the stats counter detect.alert 3." },
        ],
        lesson: "An alert is one line among many. flow_id joins it to the protocol and file records of the same connection, and alert.action tells you whether anything was stopped.",
      },
      {
        kind: "sequence",
        title: "One Packet Through an Inline Sensor",
        teaches: "Ordering what happens to one packet in an inline Suricata sensor using NFQUEUE, from the kernel to the verdict. It practices the inline section of the testing reading. On the job it explains why an inline sensor that slows down or crashes can drop or pass traffic for everyone.",
        hints: [
          "Start in the kernel: the firewall rule decides which packets go to the queue.",
          "Suricata then decodes and matches, and only its verdict releases or drops the packet.",
        ],
        primer: {
          title: "Inline means the packet waits",
          points: [
            "The firewall hands the packet to a queue that Suricata reads.",
            "Suricata decodes, reassembles and matches rules.",
            "It returns a verdict: accept or drop. Until then, the packet is held.",
          ],
        },
        prompt: "lk-ips-01 runs Suricata inline with NFQUEUE. Tap the steps a DNS query takes from the client to the resolver, in order.",
        items: [
          { id: "c", text: "Suricata decodes the packet and updates the flow", note: "Decoding and flow tracking come before any rule." },
          { id: "a", text: "The client sends the query; the firewall's nftables rule hands it to queue 0", note: "In NFQUEUE mode the kernel waits for Suricata's verdict." },
          { id: "e", text: "The drop rule 1000530 matches dns.query", note: "Detection runs on the parsed DNS query." },
          { id: "b", text: "Suricata reads the packet from NFQUEUE", note: "suricata -q 0 binds to the queue." },
          { id: "f", text: "Suricata returns a drop verdict and writes alert.action blocked", note: "The kernel discards the packet; the client's lookup times out." },
          { id: "d", text: "The DNS parser extracts the query name", note: "The app-layer parser fills the dns.query buffer." },
        ],
        order: ["a", "b", "c", "d", "e", "f"],
        doneNote: "Inline, the verdict is part of the packet's path: nothing moves until Suricata answers. That is why an inline sensor's speed and its fail-open or fail-closed setting matter as much as its rules.",
      },
    ],
    "ns-r6": [
      {
        kind: "worksheet",
        title: "Read the Rule Profile",
        teaches: "Reading a rule-profiling report to find the rules that cost the most CPU and why. It practices the performance reading. On the job a few expensive rules can make a sensor drop packets, and this report is how you find them.",
        hints: [
          "Sort by total cost first, then look at how many times each rule was checked.",
          "A rule checked on almost every packet usually has a weak or missing fast_pattern.",
        ],
        primer: {
          title: "What the profile shows",
          points: [
            "Checks: how many times a rule was evaluated.",
            "Ticks or time: how much CPU it used in total and per check.",
            "A rule with a weak fast_pattern is evaluated on far more packets than it needs.",
          ],
        },
        prompt: "Tomas ran the edge sensor with profiling for an hour. Here is the top of rule_perf.log. Work out which rule to fix first.",
        caption: "rule_perf.log · lk-ips-01 · 1 hour",
        columns: ["Rule", "Checks", "Matches", "Avg Ticks", "% of rule time", "Fast pattern"],
        rows: [
          ["1000820", "4120332", "12", "2120", "61.20", "content:\"HTTP/1.1\""],
          ["1000821", "980114", "0", "1890", "12.97", "pcre only, no content"],
          ["1000301", "1204", "9", "5210", "0.04", "content:\".php?id=\""],
          ["1000530", "88", "88", "910", "0.00", "content:\"parked-cdn.example\""],
          ["1000710", "3302", "41", "740", "0.02", "flow and detection_filter, no content"],
        ],
        questions: [
          { id: "w1", q: "Which rule takes the biggest share of rule time?", hint: "Read the % column.", answer: ["1000820"], why: "61.20 percent. Its fast pattern HTTP/1.1 is in almost every request, so the rule is evaluated millions of times." },
          { id: "w2", q: "How many checks did rule 1000820 cost for each match? Round to the nearest thousand.", hint: "Checks divided by matches.", answer: ["343000", "343,000", "343 000"], why: "4,120,332 / 12 = 343,361, about 343,000 evaluations for every real match." },
          { id: "w3", q: "Which rule is checked almost a million times and never matches?", hint: "Look for 0 matches.", answer: ["1000821"], why: "A pcre with no content has nothing for the fast pattern screen, so it runs against everything it applies to. Add a content." },
          { id: "w4", q: "Which rule matched every time it was checked?", hint: "Checks equal matches.", answer: ["1000530"], why: "parked-cdn.example is so rare that the screen only wakes the rule when the domain is really there: 88 checks, 88 matches." },
        ],
      },
    ],
    "ns-r7": [
      {
        kind: "inspect",
        title: "Read a Zeek Script",
        teaches: "Reading a short Zeek script: which event it handles, what it tests and what notice it raises. It practices the Zeek reading. On the job you inherit scripts like this and must know what they catch and miss.",
        hints: [
          "Find the event the script handles, then the conditions inside it.",
          "Read the NOTICE call last: its note type and message are what appear in notice.log.",
        ],
        primer: {
          title: "Zeek scripts react to events",
          points: [
            "An event handler runs when Zeek sees something, such as a connection ending.",
            "Inside, conditions test fields such as duration or bytes.",
            "NOTICE raises an entry in notice.log with a note type and message.",
          ],
        },
        prompt: "Tomas left this script on lk-zeek-01 to flag uploads over plain HTTP. Open each line.",
        artifact: "site/big-post.zeek",
        items: [
          { id: "z1", text: "module BigPost;", tag: "Namespace", tone: "info", note: "Names inside become BigPost::name outside the file." },
          { id: "z2", text: "export { redef enum Notice::Type += { Large_POST }; const limit = 50000000 &redef; }", tag: "Export", tone: "info", note: "Adds a notice type and a threshold that local.zeek can change without editing this file." },
          { id: "z3", text: "event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)", tag: "Handler", tone: "trust", note: "Raised when a request or reply body has been fully seen. is_orig is true for the client's request." },
          { id: "z4", text: "if ( is_orig && stat$body_length > limit )", tag: "Condition", tone: "warn", note: "Only the client's message, and only bodies over 50 MB." },
          { id: "z5", text: "NOTICE([$note=Large_POST, $msg=fmt(\"%s sent %d bytes to %s\", c$id$orig_h, stat$body_length, c$http$host), $conn=c, $identifier=cat(c$id$orig_h, c$http$host), $suppress_for=1hr]);", tag: "Notice", tone: "warn", note: "Writes to notice.log once per client and host per hour, with the connection attached so the uid is recorded." },
        ],
      },
      {
        kind: "trace",
        title: "Follow the Notice by uid",
        teaches: "Following a Zeek notice to every log line of the same connection using its uid. It practices the Zeek reading's log relationships. On the job the uid is how you go from an alert to the full story in conn, dns, http and ssl logs.",
        hints: [
          "Copy the uid from the notice line.",
          "Search that uid in conn.log for totals, then in the protocol logs for details.",
        ],
        primer: {
          title: "One uid, many logs",
          points: [
            "Every Zeek log line for one connection carries the same uid.",
            "conn.log has the totals; protocol logs (dns, http, ssl) have the details.",
            "Search the uid across logs to rebuild the connection.",
          ],
        },
        prompt: "notice.log has a line from the LongConn script. Follow its uid through Zeek's logs and click the row that answers each step.",
        lead: "notice.log, 19 November: LongConn::Long_Connection for lk-ws-3104 (10.40.31.4).",
        steps: [
          {
            id: "z1",
            ask: "Which notice is about lk-ws-3104? Its uid is your key into the other logs.",
            source: "notice.log (zeek-cut -d ts uid note msg)",
            columns: ["ts", "uid", "note", "msg"],
            rows: [
              ["2026-11-19T21:12:40+0000", "CfJ8sX1x4b0u2PbyFa", "Signatures::Sensitive_Signature", "10.40.12.8: Script client User-Agent"],
              ["2026-11-19T22:41:05+0000", "C4nPq83t7nYg1sXk2e", "LongConn::Long_Connection", "10.40.31.4 -> 203.0.113.77:443/tcp lasted 3.0 hrs 7.0 secs"],
              ["2026-11-19T23:02:17+0000", "CmTq0b2r9WcV6uNh8d", "BigPost::Large_POST", "10.40.20.11 sent 61224003 bytes to backup.lkpay.example"],
            ],
            answer: 1,
            why: "The Long_Connection notice names 10.40.31.4, lk-ws-3104, and carries uid C4nPq83t7nYg1sXk2e.",
            learned: "uid C4nPq83t7nYg1sXk2e: 10.40.31.4 to 203.0.113.77:443 for about 3 hours",
          },
          {
            id: "z2",
            ask: "In conn.log, which row is the same connection?",
            source: "conn.log (zeek-cut -d ts uid id.resp_h duration orig_bytes resp_bytes conn_state)",
            columns: ["ts", "uid", "id.resp_h", "duration", "orig_bytes", "resp_bytes", "conn_state"],
            rows: [
              ["2026-11-19T19:39:52+0000", "C9bWm2Lq7aXe0oKs4j", "198.51.100.61", "0.81", "517", "4102", "SF"],
              ["2026-11-19T19:40:58+0000", "C4nPq83t7nYg1sXk2e", "203.0.113.77", "10807.0", "311840", "298112", "SF"],
              ["2026-11-19T19:41:03+0000", "CqZ1Lx0rT8bYv5Wn2m", "10.40.1.53", "0.002", "41", "57", "SF"],
            ],
            answer: 1,
            why: "Same uid. 10,807 seconds is three hours, with small and nearly equal byte counts each way: a quiet, interactive channel, not a download or an upload.",
            learned: "About 300 KB each way over three hours: steady small messages",
          },
          {
            id: "z3",
            ask: "In ssl.log, which row tells you the name the client asked for?",
            source: "ssl.log (zeek-cut -d ts uid version server_name established)",
            columns: ["ts", "uid", "version", "server_name", "established"],
            rows: [
              ["2026-11-19T19:39:52+0000", "C9bWm2Lq7aXe0oKs4j", "TLSv13", "update.northwind-tools.example", "T"],
              ["2026-11-19T19:40:58+0000", "C4nPq83t7nYg1sXk2e", "TLSv13", "relay.lantern-sync.example", "T"],
            ],
            answer: 1,
            why: "The matching uid shows server_name relay.lantern-sync.example over TLS 1.3. That name, not the IP, is what to check against the proxy, DNS history and threat intelligence next.",
            learned: "SNI relay.lantern-sync.example, TLS 1.3",
          },
        ],
      },
    ],
  },
};
