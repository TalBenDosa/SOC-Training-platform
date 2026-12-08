import type { RoomExperience } from "./types";

// "Operation Directory Notes" for the "directory-notes" room: an Active Directory case on the
// analysis workstation (src/lib/machine) with ldapsearch (tools/ldap.ts) over a snapshot of
// QuantumBank's directory, and chainsaw and evtx_dump over the logs of a DC, a file server, a SQL
// server and a workstation (image "directory-notes", src/lib/missions/machines/directoryNotes.ts).
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (case letter), r2 (LDAP filters, ldapsearch) | r3 (1644, SACL and 4662, the logon
// trail), q1, mt1 | m1 (the sweep) | m2 (the decoy) | m3 (every secret) | m4 (the password that
// worked) | m5 (ATT&CK, fixes, finding), qf1 (the weekly audit), o1 (the timeline: boss).
//
// Signature: reading the directory and the DC the way the case needs it, on ANOTHER domain
// (lab.example, DC-LAB1, WS-17): an ldapsearch output with folded and base64 values, and a 1644 with
// its unnamed values, each read line by line. Missions are the graded practice. Scene: an island
// campus of its own (facilitydirectorynotes). No films.

export const DIRECTORY_NOTES: RoomExperience = {
  roomId: "directory-notes",
  codename: "Operation Directory Notes",
  theme: "ad",
  handler: { name: "Lena Brunner", role: "IT Security Lead, QuantumBank" },
  briefing: [
    "QuantumBank, Zurich. A private bank with five hundred people in one Active Directory domain.",
    "Every domain account can read every colleague's description. Some of those descriptions hold more than a job title.",
    "This morning a file server refused a logon for an account that has never logged on, from a payments clerk's PC.",
    "Lena Brunner has the directory snapshot and four machines' logs on your bench. Find out what was read, and what it opened.",
  ],
  mission: "On your analysis workstation: find the password sweep in the DC's 1644 and explain why it was logged, prove the decoy's SACL caught the same session, list every secret the directory still holds with ldapsearch, follow the stolen service-account password to the servers it reached, then map, fix and write the finding.",
  estimate: "~110 min",
  look: { primary: "#93c5fd", secondary: "#fcd34d", warn: "#f87171" },
  scene: "facilitydirectorynotes",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "The Case Letter",
      topic: "The alert and the evidence · the directory through LDAP · RFC 4515 filters · AD's matching rules · ldapsearch and its output",
      tagline: "Read the letter, learn to ask the directory",
      building: "reception",
      taskIds: ["directory-notes-r1", "directory-notes-r2"],
    },
    {
      id: "dc",
      label: "What the DC Remembers",
      topic: "Event 1644 and its thresholds · SACLs, 4662 and decoys · 4648, 4768, 4769, 4771, 4776, 4624, 4625, 5140",
      tagline: "Who wrote down what",
      building: "lab",
      taskIds: ["directory-notes-r3", "directory-notes-q1", "directory-notes-mt1"],
    },
    {
      id: "sweep",
      label: "The Sweep",
      topic: "The filter, the client, the user · visited against returned · why it was logged",
      tagline: "What did they ask for?",
      building: "archive",
      taskIds: ["directory-notes-m1"],
    },
    {
      id: "decoy",
      label: "The Decoy",
      topic: "4662 and objectGUID · the nightly reader · the fake password tried",
      tagline: "Who touched the bait?",
      building: "vault",
      taskIds: ["directory-notes-m2"],
    },
    {
      id: "notes",
      label: "Every Note",
      topic: "description, info, comment · three languages · base64 values · the one the sweep missed",
      tagline: "What else is written down?",
      building: "office",
      taskIds: ["directory-notes-m3"],
    },
    {
      id: "use",
      label: "The Password That Worked",
      topic: "4648 · Kerberos 4768 and 4769 · 4624 type 3 · Recon$ · WinRM to SQL01",
      tagline: "Where did it go?",
      building: "control",
      taskIds: ["directory-notes-m4"],
    },
    {
      id: "finding",
      label: "Close It",
      topic: "ATT&CK · reset before you clean · the weekly audit · the finding · the timeline",
      tagline: "Will we know next time?",
      building: "ticket",
      taskIds: ["directory-notes-m5", "directory-notes-qf1", "directory-notes-o1"],
      boss: true,
    },
  ],
  briefings: {
    "directory-notes-r2": [
      {
        kind: "reader",
        title: "Read an ldapsearch Answer Line by Line",
        hints: ["Look for an attribute followed by two colons instead of one: its value is base64, so a text search cannot match words in it.", "A line starting with a single space continues the line above. Lines beginning with # are comments; look for a line that is neither data nor a comment, such as a reference."],
        teaches: "Reading ldapsearch output for what is text, what is base64, what is a wrapped value and what is only a comment. It practices the reading's section on reading the output. On the job a password in a base64 info attribute is easy to miss if you read only plain lines.",
        primer: {
          title: "LDIF in four rules",
          points: [
            "Lines starting with **#** are comments from ldapsearch, not data.",
            "**attr: value** is plain text. **attr:: value** (two colons) is base64: decode it.",
            "A line starting with one space continues the previous value.",
            "Each entry starts with dn: and ends with an empty line.",
          ],
          example: {
            label: "One entry from a school's directory",
            lines: [
              "description:: TW90IGRlIHBhc3NlOiBFdGUyMDI2ISAoc2FsbGUgZGUgcsOpdW5pb24p",
              "Decoded: 'Mot de passe: Ete2026! (salle de réunion)'. The é forces base64. A secret in a field every user can read.",
            ],
          },
        },
        prompt: "A colleague at lab.example searched DC-LAB1 for notes in info and pasted the answer into the ticket. Read it the way the case needs: what is text, what is encoded, what is one value split across lines, and what is not an entry at all.",
        source: "ldapsearch -x -y ~/.pw '(|(info=*)(comment=*))' sAMAccountName info comment · DC-LAB1",
        lines: [
          "# base <DC=lab,DC=example> (default) with scope subtree",
          "# filter: (|(info=*)(comment=*))",
          "# requesting: sAMAccountName info comment ",
          "",
          "# Kai Wolf, Sales, lab.example",
          "dn: CN=Kai Wolf,OU=Sales,DC=lab,DC=example",
          "info:: QmVyZWljaDogTcO8bmNoZW5zdGVpbg==",
          "sAMAccountName: k.wolf",
          "",
          "# svc_label, Service Accounts, lab.example",
          "dn: CN=svc_label,OU=Service Accounts,DC=lab,DC=example",
          "sAMAccountName: svc_label",
          "comment: Label printer integration, contact facilities before any change to th",
          " is account",
          "",
          "# search reference",
          "ref: ldap://ForestDnsZones.lab.example/DC=ForestDnsZones,DC=lab,DC=example",
          "",
          "# numEntries: 2",
        ],
        notes: {
          0: "The base came from ldaprc, hence (default). Scope subtree: the whole domain.",
          1: "The filter as you typed it: any value in info or in comment.",
          4: "The DN in friendly form: a comment, not data.",
          6: "Two colons: base64. Decoded, this is 'Bereich: Münchenstein': the ü forces the encoding.",
          12: "A long value folded at 78 columns, ldapsearch's default.",
          13: "The leading space means: this line continues the one above ('th' + 'is').",
          15: "A search reference to another partition: not an entry.",
          18: "Two entries, whatever the references add to numResponses.",
        },
        objectives: [
          { id: "b64", type: "line", task: "Tap the line whose value grep could never find a word in.", hint: "Look for two colons.", answer: [6], why: "A value after '::' is base64. The server matched the decoded text; anything reading the raw output (grep, a SIEM parser) sees only the encoding until you decode it." },
          { id: "fold", type: "line", task: "Tap the continuation line.", hint: "LDIF continues a value on a line that starts with one space.", answer: [13], why: "The space is not part of the value: 'to th' + 'is account' is 'to this account'. Unfold before you copy, or use -o ldif_wrap=no." },
          { id: "notentry", type: "line", task: "Tap the line that is not part of any entry, though it is not a comment either.", hint: "It names another partition.", answer: [16], why: "AD returns continuation references to the DNS and configuration partitions when you search the domain's root. They are pointers, not results, and -LLL prints them as '# refldap://' comment lines." },
        ],
        lesson: "One colon is text, two colons is base64, a leading space continues the line above, and a ref is not an entry. Decode, unfold and discard before you decide what the directory says.",
        fieldNote: "When you hand a colleague directory evidence, run it with -LLL -o ldif_wrap=no and decode the :: values in your notes, so nobody misses a word that was only ever stored encoded.",
      },
    ],
    "directory-notes-r3": [
      {
        kind: "reader",
        title: "A 1644 With No Field Names",
        hints: ["Read the Data lines in order: the base, then the filter, then entries visited and entries returned, then the client address and port.", "The filter is what makes a search worth an alert: look for wildcards on attributes where people store notes."],
        teaches: "Reading a Directory Service event 1644 by position: base, filter, client address and the visited and returned counts. It practices the reading's section on reading a 1644. On the job these positions are what a detection for directory sweeps keys on.",
        primer: {
          title: "1644 by position",
          points: [
            "Early values: the search base, then the filter, then entries visited and entries returned.",
            "Then the client address and port, the scope and the attributes requested.",
            "The filter is what the searcher asked for, so a filter like (description=*pwd*) states intent.",
            "1644 is written only when expensive and inefficient search logging is turned on.",
          ],
          example: {
            label: "One search at a hospital",
            lines: [
              "Base DC=med,DC=example; filter (&(objectCategory=person)(info=*pass*)); client 10.6.1.40:51200; attributes sAMAccountName,info.",
              "Someone at 10.6.1.40 hunted for passwords in info.",
            ],
          },
        },
        prompt: "DC-LAB1's Directory Service log, one event, as evtx_dump prints it. 1644's values are unnamed: you read them by position. Find the parts a detection needs.",
        source: "evtx_dump 'Directory Service.evtx' (one record, EventData only) · DC-LAB1",
        lines: [
          "<EventData>",
          "  <Data>DC=lab,DC=example</Data>",
          "  <Data> ( &amp;  (objectCategory=CN=Person,CN=Schema,CN=Configuration,DC=lab,DC=example)  ( |  (description=*pwd*)  (info=*pwd*) ) ) </Data>",
          "  <Data>1288</Data>",
          "  <Data>4</Data>",
          "  <Data>10.20.40.15:61702</Data>",
          "  <Data>subtree</Data>",
          "  <Data>sAMAccountName,description,info</Data>",
          "  <Data></Data>",
          "  <Data>idx_objectCategory:1288:N</Data>",
          "  <Data>3911</Data>",
          "  <Data>0</Data>",
          "  <Data>0</Data>",
          "  <Data>0</Data>",
          "  <Data>0</Data>",
          "  <Data>312</Data>",
          "  <Data>none</Data>",
          "  <Data>LAB\\j.pohl</Data>",
          "</EventData>",
        ],
        notes: {
          1: "1: the starting node (base).",
          2: "2: the filter, as the DC renders it: spaces everywhere, objectCategory expanded.",
          3: "3: visited entries.",
          4: "4: returned entries.",
          5: "5: the client, IP:port.",
          6: "6: scope.",
          7: "7: the attributes the client asked for.",
          9: "9: the index the DC used.",
          15: "15: search time in milliseconds.",
          17: "17: the account that searched.",
        },
        objectives: [
          { id: "filter", type: "line", task: "Tap the line that makes this search worth an alert.", hint: "What was searched for?", answer: [2], why: "Searching description and info for *pwd* is a hunt for written-down passwords. Alert on the terms (description=*pwd*), not on the exact string: the DC adds its own spacing and expands objectCategory." },
          { id: "client", type: "value", task: "Type the client's IP address (no port).", hint: "The fifth value.", answer: ["10.20.40.15"], why: "The client is IP:port, and the port changes per connection. The IP leads you to the machine and its own logs." },
          { id: "shape", type: "value", task: "Type the number of entries it returned.", hint: "Two counts follow the filter: visited, then returned.", answer: ["4"], why: "1288 visited, 4 returned: the shape of a sweep, and why it qualifies as inefficient (over the threshold, under 10% returned)." },
        ],
        lesson: "1644 is read by position: base, filter, visited, returned, client, scope, attributes, and the user last. The filter is the DC's rendering; the client is IP:port; visited against returned shows a sweep.",
        fieldNote: "Write the 1644 detection on the filter's terms (description, info, comment with password words, userPassword=*, adminCount=1 from workstations) and on visited-to-returned ratios, then exclude your own audit host by IP and account.",
      },
    ],
  },
};
