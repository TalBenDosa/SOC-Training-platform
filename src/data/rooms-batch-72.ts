/**
 * Learning Rooms -- Batch 72
 *
 * Rooms in this batch:
 *  1. remittance-thread -- The Remittance Thread: A Raw Message and a Mailbox, Taken Apart on the Bench
 *
 * A case on the analysis workstation (src/lib/machine): GlobalLogis Distribution's accounts payable in
 * Hamburg (image "remittance-thread", src/lib/missions/machines/remittanceThread.ts). The evidence is
 * the reported message as raw MIME (.eml, the way Exchange Online stored it), the user's mailbox
 * exported to PST and converted with readpst -e, and a UrlClickEvents export. Tools: emldump.py (new
 * on the workstation: src/lib/machine/tools/emldump.ts, after Didier Stevens' emldump.py 0.0.16),
 * decode (url-decode, from-base64), and grep/sed/cut/base64/sha256sum. The learner types what the
 * evidence shows; the server grades it (missions in src/lib/missions/rooms/remittanceThread.ts).
 *
 * LOG RULES: every artefact in the image is in its native format; readings use another company
 * (Vossberg Logistik, vossberg.example, fictional) and other names for their examples.
 */
import { REMITTANCE_THREAD_M1, REMITTANCE_THREAD_M2, REMITTANCE_THREAD_M3, REMITTANCE_THREAD_M4, REMITTANCE_THREAD_M5 } from "@/lib/missions/rooms/remittanceThread";

export const roomsBatch72 = [
  {
    id: "remittance-thread",
    title: "The Remittance Thread: A Raw Message and a Mailbox, Taken Apart on the Bench",
    description: "Work a supplier-fraud phish end to end from the raw message: read the Received chain to the hop your own mail service wrote, take the MIME tree apart with emldump.py and hash the HTML attachment it hides, follow In-Reply-To into an exported mailbox to prove the sender held the real thread, unwrap Safe Links and pivot on the Network Message ID into the click data.",
    difficulty: "advanced" as const,
    category: "Incident Response",
    estimatedMinutes: 105,
    xp: 540,
    icon: "📨",
    prerequisites: ["phishing-analysis", "email-protocols-forensics"],
    tasks: [
      {
        type: "reading" as const,
        id: "remittance-thread-r1",
        heading: "The Case Letter",
        content: `**What this room is.** An investigation of a reported email worked from the raw message and the user's mailbox on an analysis workstation, without ever opening the message in a mail client.
By the end you will be able to take a raw .eml apart part by part, prove where it came from and what it carried, follow its thread through an exported mailbox, and tie it to the clicks it caused.

**From:** Katarzyna Wojcik, SOC Lead, GlobalLogis Distribution
**To:** you
**Case:** IR-2611-0518, Accounts Payable, Hamburg

Good morning. Finance first, then everything else.

**The people.** Frauke Albers (f.albers) and Mehmet Yilmaz (m.yilmaz) work in Accounts Payable in Hamburg and pay our carriers and suppliers. One of them is Nordfracht Spedition, a Hamburg haulier we pay every month.

**What we know.**
- Wednesday 18 November, about 11:15 local: Mehmet clicked a link in a message from "Svenja Kroll" at Nordfracht and got a Microsoft block page. He called us. Frauke has the same message in her Inbox.
- The message asks us to pay invoice NF-2026-4471 to a new bank account. Friday is the payment run.
- 10:52 UTC: the M365 admin saved the message from Frauke's mailbox, raw. 11:20 UTC: he exported her whole mailbox to PST for us. 11:12 UTC: I pulled the morning's Safe Links clicks from advanced hunting.
- Nobody has spoken to Frauke yet. I want to know what she did before I call her.

**What I need from you, in this order.**
1. Where the message really came from, who it claims to be, where a reply goes, and why our filter let it in.
2. What is inside it: every part, the attachment, its hash, and what it does.
3. How the sender knew our thread, and whether Frauke answered.
4. Who clicked, when, and what Safe Links did.
5. ATT&CK, and a finding finance can act on.

**The evidence** is mounted read-only at /cases/remittance-thread. Start with README.txt. In short:
- message/: the reported message, raw MIME, as Exchange Online stored it.
- mailbox/: Frauke's mailbox, converted with readpst: one .eml per item.
- clicks/: the UrlClickEvents export and the query that made it.

**Time.** Hamburg is UTC+1 in November. Exchange Online's own stamps and the click export are UTC; a sender's Date: is its own local time. Answer in UTC.

**Rules of the house.** Nothing on the bench renders HTML or opens a link, and nothing should: we list, decode, hash and read. Scratch files go to /tmp. Do not browse to any address you find.`,
      },
      {
        type: "reading" as const,
        id: "remittance-thread-r2",
        heading: "Your Tools, Part 1: A Raw Message, Part by Part, with emldump",
        content: `**What this reading covers.** How a raw email is built (header fields and their folding, the MIME tree of multipart containers and boundaries, transfer encodings, file names), how Exchange Online lays out a message it has delivered, and how to take one apart with emldump.py: list the parts, select one, dump it decoded, hash it and read its headers.
After it you will be able to say what every part of a raw .eml is, extract any attachment byte for byte without a mail client, and hash and read it safely. The examples use another company, Vossberg Logistik (vossberg.example, fictional), its user Lena Peters, and other names.

### An .eml is text: header fields, an empty line, a body

A raw message (RFC 5322) is a block of **header fields**, one empty line, then the **body**. Each field is \`Name: value\`. A long value is **folded**: it continues on the next line, and a line that starts with a space or a tab belongs to the field above it.

\`\`\`
Received: from mail.kartonwerke-elbe.example (192.0.2.83) by
 DB1PEPF00004C2A.mail.protection.outlook.com (10.167.242.88) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.9320.14
 via Frontend Transport; Wed, 7 Oct 2026 07:12:04 +0000
\`\`\`

That is ONE Received field on four lines. Unfolding means deleting each line break that is followed by whitespace. The practical consequence: \`grep '^Received:'\` shows you only the first line of every hop. Use \`grep -A4 '^Received:'\`, or ask the parser (emldump \`-I\`, below), and never conclude that a value is missing because grep did not print it.

Header names are case-insensitive (\`CC\` and \`Cc\` are the same field), and a field may appear several times (Received always does). 

### MIME: one message, a tree of parts

MIME (RFC 2045 to 2049) turns one body into a tree. A container's \`Content-Type\` is \`multipart/<subtype>\` with a **boundary** parameter; inside the body, a line \`--BOUNDARY\` starts each part, and \`--BOUNDARY--\` closes the container. Text before the first delimiter (the preamble) and after the last (the epilogue) is not part of any part. Each part has its own header fields, an empty line and its own body, which can itself be a container.

| Container | What it holds | Where you meet it |
|---|---|---|
| multipart/mixed | the message's parts in order: the body, then attachments | every message with an attachment |
| multipart/alternative | the SAME content in several forms, simplest first (text/plain, then text/html); the client shows the last one it can render | almost every message from Outlook, Thunderbird, webmail |
| multipart/related | an HTML body plus the objects it references by Content-ID (\`cid:\`), such as a logo | signatures with images |
| multipart/report | a delivery or read report (DSN, MDN) | bounces |
| message/rfc822 | a whole message carried as one part | "forward as attachment", user reports |

Two parser rules change what you see. The **line break before a delimiter belongs to the delimiter** (RFC 2046), not to the part above it, so a part's text ends without it. And the client renders **only one** alternative: a phish can carry a harmless text/plain and a different text/html, and the user sees the HTML.

### How Exchange Online lays out a message it delivered

When you save a message from an Exchange Online mailbox, you get Exchange's MIME, not the sender's: Exchange keeps the header fields and the content and rebuilds the tree. It typically looks like this:

\`\`\`
multipart/mixed              boundary "_005_<letters and digits of the Message-ID>_"
  multipart/related          boundary "_004_..._"   type="multipart/alternative"
    multipart/alternative    boundary "_000_..._"
      text/plain             quoted-printable
      text/html              quoted-printable
    image/png                base64, Content-ID: <...>, Content-Disposition: inline
  application/pdf            base64, Content-Disposition: attachment
\`\`\`

The three boundaries share one string: Exchange builds it from the message's Message-ID (its letters and digits, the last domain label left out), so \`_005_\`, \`_004_\` and \`_000_\` tell you at a glance that the file is Exchange's rendering. Attachments carry \`Content-Disposition: attachment; filename="..."; size=6836; creation-date="Wed, 07 Oct 2026 07:12:04 GMT"; modification-date="..."\` (RFC 2183 parameters). \`size=\` is the attachment size Exchange stored, which counts its own properties as well as the file, so it is a few hundred bytes **larger** than the decoded length emldump shows: a sanity check that you have the right part, never a value to match exactly. An inline image is listed in the HTML as \`<img src="cid:image001.png@01DC5216.7A4E1B90">\` and carried as a part with the same \`Content-ID\`.

### Transfer encodings: why grep finds nothing

Mail is a 7-bit text channel, so bodies and attachments are encoded (\`Content-Transfer-Encoding\`):

| Encoding | What it does | What it does to your search |
|---|---|---|
| 7bit / 8bit | nothing: text as is, lines up to 998 bytes | none |
| quoted-printable | \`=\` becomes \`=3D\`, other unsafe bytes \`=XX\`; lines over 76 characters end in \`=\` (a soft break) and continue below | \`href="https\` is \`href=3D"https\`, and a long URL is cut into 76-character pieces |
| base64 | 3 bytes become 4 characters, 76 per line; the text grows by a third | nothing readable at all |

So the rule of the bench: **decode first, then grep and hash.** A search on the raw file for a URL or a form misses it; a hash of the base64 text matches no file anywhere.

### File names: three places, and what the user sees

A part's name can be in \`Content-Disposition: attachment; filename="..."\` or in \`Content-Type: ...; name="..."\`; parsers prefer the first. Non-ASCII names use **RFC 2231** (\`filename*=utf-8''Rechnung%20%C3%84.pdf\`), the standard way, or **RFC 2047** encoded words (\`name="=?utf-8?B?UmVjaG51bmc=?="\`), which RFC 2047 itself forbids inside a parameter but many mailers write anyway, so parsers accept both. Check three things on every attachment: the name, the declared type, and what the bytes really are. A message whose text promises a PDF and whose attachment is \`text/html\` named \`.htm\` is an HTML page that will open in a browser.

### emldump.py: list, select, dump, hash

**emldump.py** (Didier Stevens, version 0.0.16 on this bench) parses the file with Python's email package and numbers every part it walks, depth first, the message itself as 1.

\`\`\`
$ emldump.py Rechnung_2211.eml
1: M         multipart/mixed
2: M         multipart/related
3: M         multipart/alternative
4:       912 text/plain
5:      2210 text/html
6:      6604 image/png (image001.png)
7:      3388 text/html (Rechnung_2211.htm)
\`\`\`

Each line is: the index, \`M\` for a container (it has no payload of its own, so no length), the length of the **decoded** payload in bytes, the content type, and the file name in brackets.

| Command | What it gives |
|---|---|
| \`emldump.py FILE\` | the list above (it also reads stdin: \`cat FILE \\| emldump.py\`) |
| \`-s 7\` | select part 7; with no other option a hex and ASCII dump (offset, 16 bytes, text) |
| \`-s 7 -d\` | the decoded bytes of part 7, raw, to pipe into grep, sha256sum or a file in /tmp |
| \`-s 7 -x\` | hex bytes only |
| \`-s text/html\` | the **first** part of that type: in an Exchange message that is the body, never the attachment |
| \`-E '%SHA256%'\` | adds the SHA-256 of each decoded part to its line (also %MD5%, %SHA1%, %ENTROPY%, %HEADASCII%, %TAILHEX% and more; a leading \`!\` replaces the line) |
| \`-I\` | the names of the top-level header fields |
| \`-I -s Received -E '%RAW%'\` | the value of each Received field, folding included |
| \`-H\` | skip leading lines that are not header fields (a mailbox separator), which emldump otherwise warns about |

Selecting a container prints \`Warning: you selected a multipart stream\`; a selection that matches nothing prints \`Warning: no part was selected with expression ...\`. When you list without \`-s\`, emldump 0.0.16 also checks the header block, which it ends only at a line that is exactly CR LF: a file with Unix line endings (LF only, such as anything readpst writes) never matches that, so the list starts with \`Warning: the first block contains lines that are not a field.\` That line is about the file's line endings, not the message; the parts below it are listed correctly. A file saved with CR LF line endings, like the Vossberg examples here, lists without it.

\`\`\`
$ emldump.py -E '%SHA256%' Rechnung_2211.eml | tail -2
6:      6604 image/png (image001.png) fa12d006434b76c791247260ebd3a94dc720e64c54ee5f7cee6faa2cef11f49d
7:      3388 text/html (Rechnung_2211.htm) 0e71a2c4e0e953b0881ea29564982eaa96aecf68006c070118c973596ad76b0d
$ emldump.py -s 7 -d Rechnung_2211.eml | grep -n -i '<form\\|<input\\|<script\\|http-equiv'
14:<form method="post" action="https://sign.formfile-host.example/k/p.php">
15:<input type="hidden" name="e" value="bC5wZXRlcnNAdm9zc2JlcmcuZXhhbXBsZQ==">
\`\`\`

Hash with \`-E '%SHA256%'\`: emldump hashes the decoded bytes itself, for text and binary parts alike. Then search the tenant for that hash, not only for the file name.

### Reading an HTML attachment without opening it

An HTML attachment that asks for a password is a phishing page that travels inside the message, so it still works after the link in the body is blocked. Dump it and grep for what makes it act:

| Look for | Why |
|---|---|
| \`<form ... action=\` | where typed passwords go: a host to block |
| \`<input type="hidden"\` | often the victim's address, Base64 or plain: it was built for one person |
| \`<meta http-equiv="refresh"\`, \`location.href\`, \`window.location\` | a redirect to a hosted page |
| \`<script\`, \`atob(\`, \`unescape(\`, \`eval(\` | a page assembled at run time (HTML smuggling): peel it, never run it |
| \`data:\` URIs | content (images, sometimes whole files) carried inline |

A form with no script at all is common and effective: there is nothing for a script scanner to flag.

### Why this matters in an investigation

- **The question it answers:** what exactly did this message carry, and what would the attachment do, without opening it?
- **Where it shows in evidence:** the raw .eml headers, its MIME tree, each part's Content-Type, transfer encoding and file name, and emldump's hashes per part.
- **What you do next:** hash each attachment, decode it statically, and search for the same hash and sender across the tenant.
- **Classic pitfall:** grepping the raw message for a URL or a word, when the part is base64 or quoted-printable encoded and grep finds nothing.`,
        image: {
          src: "/lesson-images/raw-mail/mime-tree-emldump.svg",
          alt: "Three panels and a strip. Left: the raw .eml as text, header fields then boundary lines in amber opening and closing each part: multipart mixed, related and alternative, a plain and an HTML body in quoted-printable, a PNG in base64 and an attachment named Rechnung_2211.htm with size 3652. Middle: the same message drawn as a tree, mixed holding related, related holding alternative and the inline logo, alternative holding the two bodies, and the attachment marked in red. Right: emldump's list of seven numbered lines, M on the three containers, decoded lengths, and the attachment as part 7, with a note that -s text/html picks part 5. Bottom strip: a quoted-printable line with =3D and a soft break beside the same line decoded by emldump -s 5 -d, and a base64 line beside the decoded HTML of the attachment.",
          caption: "The same message as text, as a MIME tree and as emldump's numbered list, and what decoding gives back.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "emldump lists a message: `5: 2210 text/html`, `6: 6604 image/png (image001.png)`, `7: 3388 text/html (Rechnung_2211.htm)`. You need the SHA-256 of the attachment for the block list. Which command gives it?",
          options: [
            "emldump.py -E '%SHA256%' FILE, and read the line of part 7",
            "emldump.py -s text/html -d FILE | sha256sum",
            "grep -A60 'Rechnung_2211.htm' FILE | sha256sum",
            "sha256sum FILE",
          ],
          answer: 0,
          explanation: "-E '%SHA256%' hashes each decoded part, and part 7 is the attachment. -s text/html selects the FIRST text/html part, which is the body (part 5). Hashing grep output hashes the base64 text and the headers around it, which no saved file will ever match. sha256sum of the .eml hashes the whole message, not the attachment.",
        },
      },
      {
        type: "question" as const,
        id: "remittance-thread-q1",
        question: "At Vossberg Logistik, `grep -c 'kartonwerke-elbe' Rechnung_2211.eml` on the raw message returns 6, but `grep 'href=\"https://docs.kartonwerke' Rechnung_2211.eml` returns nothing, although the HTML body plainly links there. The body part is `Content-Transfer-Encoding: quoted-printable`. What is the best explanation?",
        options: [
          "The raw part reads href=3D, Safe Links wrapped the URL and soft breaks split it: search the decoded part",
          "The link sits only in the text/plain alternative, and that is the alternative a mail client shows",
          "grep stops reading a file after its first megabyte, so it never reaches the HTML part of the body",
          "Exchange removed the link at delivery, so all six hits for the domain must be in the header block",
        ],
        answer: 0,
        explanation: "In the raw file the anchor reads href=3D\"https://eur02.safelinks..., with the original URL percent-encoded inside url= and broken across 76-character lines ending in =. Decoding the part gives the HTML as the client renders it. The client renders the HTML alternative, not the plain text. grep has no such size limit. Exchange keeps the link (rewritten by Safe Links), and the six hits can be anywhere, including the body.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "remittance-thread-mt1",
        heading: "What the Raw Text Is Telling You",
        instructions: "Match what you see in a raw message to what it means.",
        pairs: [
          { id: "a", left: "A line that starts with a space, under Received:", right: "The same field continues: unfold it" },
          { id: "b", left: "=3D inside an HTML part", right: "A quoted-printable = sign" },
          { id: "c", left: "= at the very end of a body line", right: "A quoted-printable soft break: the line continues below" },
          { id: "d", left: "--_005_..._-- on its own line", right: "The outer multipart/mixed closes" },
          { id: "e", left: "Content-ID: <image001.png@01DC5216.7A4E1B90>", right: "An inline image the HTML shows with cid:" },
          { id: "f", left: "filename*=utf-8''Rechnung%20%C3%84.pdf", right: "An RFC 2231 encoded file name" },
          { id: "g", left: "6: M with no length in emldump's list", right: "A container: it has no payload of its own" },
        ],
        explanation: "A leading space or tab continues a folded field. =3D and a trailing = are quoted-printable: an escaped = sign and a soft line break, so decode before you search. A delimiter with two trailing dashes closes its container; _005_ is Exchange's outer mixed. Content-ID ties a part to a cid: reference in the HTML. filename*= with a charset and percent escapes is RFC 2231. M marks a multipart (or message/rfc822) part, which emldump cannot dump and lists without a length.",
        xp: 40,
      },
      REMITTANCE_THREAD_M1,
      REMITTANCE_THREAD_M2,
      {
        type: "reading" as const,
        id: "remittance-thread-r3",
        heading: "Your Tools, Part 2: Exchange Online's Stamps, the Thread, Safe Links and a Mailbox Export",
        content: `**What this reading covers.** The header fields Exchange Online adds to every inbound message (its Received lines, Authentication-Results with compauth, the anti-spam report, the Network Message ID), the three sender addresses, how threads are held together and what a reply inside a real thread proves, Safe Links' rewritten URLs and the UrlClickEvents table, and a mailbox exported to PST and converted with readpst.
After it you will be able to name the hop you can trust, read Microsoft's verdicts, join a message to its clicks and to its thread, and work a converted mailbox with grep. The examples use Vossberg Logistik (fictional) and other names.

### The hop you can trust in Microsoft 365

Each server that handles a message adds a Received field **on top**, so the chain reads from the bottom up. In an Exchange Online mailbox the top lines are Microsoft's own, all in UTC (+0000):

| Line (from the top) | What it is |
|---|---|
| \`from <mailbox server> by <mailbox server> with HTTPS\` | delivery into the mailbox |
| \`from <frontend> by <mailbox server> with Microsoft SMTP Server\` | inside Microsoft |
| \`from <edge>.eurprdNN.prod.outlook.com by <frontend>.outlook.office365.com ... via Frontend Transport\` | inside Microsoft |
| \`from <HELO> (<IP>) by <edge>.mail.protection.outlook.com (<internal IP>) ... via Frontend Transport\` | **the trusted hop**: Microsoft's edge recording who connected |
| anything below | written by the sender's side: testimony, not proof |

In the trusted line, \`<HELO>\` is the name the client gave (anyone can say anything), and the **IP in parentheses** is the address Microsoft saw connect: that is the one you look up and block. The address after \`by ...protection.outlook.com\` is Microsoft's own internal one. Below it you read the sender's servers. A Postfix line reads \`from HELO (reverse-DNS [IP]) by host (Postfix) with ESMTPSA id ...\`: **ESMTPSA** means the client authenticated (a mailbox or an SMTP account), and \`unknown\` means its IP had no reverse DNS. A private HELO literal such as \`[10.0.0.5]\` is the sending PC's own idea of its address.

### Authentication-Results and compauth

Exchange Online writes the SPF, DKIM and DMARC results for the message (RFC 8601 syntax, Microsoft's own wording) and adds **compauth**, its composite verdict:

\`\`\`
Authentication-Results: spf=pass (sender IP is 192.0.2.83)
 smtp.mailfrom=kartonwerke-elbe.example; dkim=pass (signature was
 verified) header.d=kartonwerke-elbe.example;dmarc=pass action=none
 header.from=kartonwerke-elbe.example;compauth=pass reason=100
\`\`\`

| Value | Meaning |
|---|---|
| \`spf=pass (sender IP is X) smtp.mailfrom=D\` | X may send for the envelope domain D |
| \`dkim=pass ... header.d=D\` | a valid signature by domain D (\`dkim=none\`: not signed) |
| \`dmarc=pass action=none header.from=D\` | the From domain D aligned with a passing SPF or DKIM; \`action=\` is what Exchange did on a failure (none, oreject, pct.quarantine ...) |
| \`compauth=pass reason=100\` | composite pass: SPF or DKIM passed and aligned with From |
| \`compauth=fail reason=000\` | DMARC failed and the domain's policy is quarantine or reject |
| \`compauth=fail reason=001\` | implicit failure: no records, or weak ones (~all, p=none) |
| \`compauth=fail reason=601\` | the From domain is one of your own accepted domains: spoofing yourself |
| \`compauth=pass reason=109\` | no DMARC record, but it would have passed |

**Every check answers one question: does the sending domain stand behind this message?** A domain the attacker registered stands behind his message perfectly. A look-alike passes everything, so the verdict comes from reading the domain, the Reply-To and the request.

Received-SPF repeats the SPF verdict in words (\`Pass (protection.outlook.com: domain of D designates X as permitted sender) ... client-ip=X; helo=H\`). **X-Forefront-Antispam-Report** carries the filter's own view: \`CIP\` (connecting IP), \`CTRY\` (its country), \`H\` (HELO), \`PTR\` (reverse DNS), \`SFV\` (NSPM not spam, SPM spam, SKN/SKA filtering skipped by a mail flow rule or an allowed sender, SKI skipped because the connecting IP is in the connection filter's IP Allow List (IPV:CAL says the same), SKS marked as spam by a rule before filtering), \`CAT\` (the policy that acted: PHSH, HPHISH, SPOOF, UIMP, DIMP, NONE ...), \`SCL\`, \`DIR:INB\`, and \`SFTY\` when a safety tip was added (9.19 domain impersonation, 9.20 user impersonation, 9.25 first contact). **X-Microsoft-Antispam** holds the bulk level \`BCL\`.

### Three addresses, three jobs

| Address | Field | What uses it |
|---|---|---|
| Header From (RFC 5322) | \`From:\` | what the user sees; DMARC's \`header.from\` |
| Envelope sender (RFC 5321 MAIL FROM) | \`Return-Path:\`, \`smtp.mailfrom\` | bounces; SPF |
| Reply address | \`Reply-To:\` | where the user's Reply goes, when it is present |

A Reply-To on another domain (\`Reply-To: Rolf Brandt <rb.rechnung@freebox.example>\` under a supplier's From) is the classic payment-fraud move: the user answers "the supplier" and the answer goes to the attacker.

### Threads: Message-ID, In-Reply-To, References

Every message gets a **Message-ID** from the client that wrote it (its format names the client: Outlook over SMTP writes \`<0a1b01dc...$...$@domain>\`, Exchange Online \`<AS8PR03MB...@...prod.outlook.com>\`, Thunderbird a UUID \`<5c1f...-...@domain>\`). A reply carries **In-Reply-To** (the ID of the one message it answers) and **References** (the IDs of the thread so far, oldest first). Clients build both from the message being answered; Exchange Online never writes them into an inbound message.

So a reply from an outside domain whose In-Reply-To is the ID of **your own** sent message, which quotes it word for word and carries the supplier's signature logo **byte for byte**, was written by someone who **held a copy** of that thread. Ask who received the message it answers: if only your user and the supplier did, the supplier's mailbox is the likely leak, and they must hear it from you by phone, today. Microsoft adds its own pair, **Thread-Topic** and **Thread-Index**, for Outlook's conversation view.

### The Network Message ID

Exchange Online gives every message delivered to your tenant a **Network Message ID**, a GUID stamped as \`X-MS-Exchange-Organization-Network-Message-Id\` (and in \`X-MS-Office365-Filtering-Correlation-Id\` and \`X-MS-Exchange-CrossTenant-Network-Message-Id\`). One message to two recipients keeps one Network Message ID. It is the key of every Defender email table (EmailEvents, EmailAttachmentInfo, EmailUrlInfo, EmailPostDeliveryEvents, UrlClickEvents): the sender's Message-ID is not.

### Safe Links: the link in the stored message is a wrapper

With URL rewriting on, Safe Links replaces every link in the body (both alternatives, never inside attachments) at delivery:

\`\`\`
https://eur02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fdocs.kartonwerke-elbe.example%2Fpay
  &data=05%7C02%7Cl.peters%40vossberg.example%7C7d20c4e1a9f3...%7C<tenant id>%7C0%7C0%7C<ticks>%7CUnknown%7C...
  &sdata=...&reserved=0
\`\`\`

- \`url=\` is the original, percent-encoded: \`... | decode url-decode\` gives it back. The HTML anchor usually also keeps it in an \`originalsrc=\` attribute.
- \`data=\` (split on \`%7C\`, the \`|\`) carries the recipient's address, a message GUID without dashes (the Network Message ID, in practice) and the tenant ID: each recipient's copy has its own wrapper. Microsoft does not document this layout, so quote the ID from the header, not from the wrapper. \`sdata=\` is an integrity value over \`data=\`: you can read a wrapper, not edit one into a working link.
- The verdict is taken **when the user clicks**, not at delivery: the same URL can be allowed at 07:31 and blocked at 08:46, once Microsoft has a verdict.

### UrlClickEvents

| Column | Meaning |
|---|---|
| Timestamp | when the user clicked (UTC) |
| Url | the ORIGINAL URL, not the wrapper |
| ActionType | ClickAllowed, ClickBlocked, ClickBlockedByTenantPolicy, UrlScanInProgress, UrlErrorPage |
| AccountUpn, IPAddress | who clicked, from which public IP |
| Workload | Email, Office or Teams |
| NetworkMessageId | the message the link was in |
| ThreatTypes | the verdict at the time of the click (Phish, Malware, empty) |
| IsClickedThrough | a boolean: true (1) if the user went on past the warning page with "Continue anyway" |
| ReportId | the click's id |

\`\`\`kql
UrlClickEvents
| where NetworkMessageId == "7d20c4e1-a9f3-4b02-08de-5b9c1e74d0a2"
| project Timestamp, AccountUpn, ActionType, Url, ThreatTypes, IsClickedThrough
\`\`\`

The portal's **Export** button saves the table as an Excel workbook; for a CSV on the bench, run the query through the Graph security API (\`POST /security/runHuntingQuery\`) and write its rows out: times come back as ISO 8601 UTC with seven fractional digits (\`2026-10-07T07:31:12.0041872Z\`). One click per line, so \`grep <NetworkMessageId> clicks.csv | cut -d, -f1-3\` answers the same question on the bench. **A ClickAllowed on a URL that now has a verdict is a finding on its own:** the user reached the page before anyone knew.

### A mailbox export, converted with readpst

Purview eDiscovery exports a mailbox as PST. On a Linux workstation **readpst** (libpst) converts it:

| Option | Output |
|---|---|
| (none) | one mbox file per folder |
| \`-r\` | recursive: a file called mbox in each folder |
| \`-M\` | one file per item, in folders named as in the PST, numbered from 1 |
| \`-e\` | as -M, with .eml (.ics, .vcf) extensions |
| \`-S\` | one file per item, attachments saved beside it |
| \`-o DIR\` | output directory (it must exist) |
| \`-D\` | include deleted items |
| \`-b\` | do not save the RTF body attachments |

How readpst writes an item matters when you read it:
- A **received** item starts with the **transport headers** Exchange kept (the whole Received chain, Authentication-Results, the X-MS- stamps), minus MIME-Version, Content-Type and Content-Transfer-Encoding. Then readpst writes **its own MIME**: \`multipart/mixed\` with a boundary \`--boundary-LibPST-iamunique-<random number>_-_-\` (so the delimiter lines start with four dashes), an \`alt-\` boundary for the plain and HTML bodies, bodies usually **unencoded** (grep works directly), attachments in base64 with \`filename*=utf-8''...\`. Part numbers differ from the raw message: compare parts by hash, never by index.
- A **sent** item has no transport headers. readpst builds \`From\`, \`Subject\`, \`To\`, \`Cc\`, \`Date\` and \`Message-Id\` from the item's properties: **To and Cc are display names only** (\`To: Rolf Brandt\`), the **Date is UTC** (\`+0000\`), and there is no In-Reply-To or References. To prove where a reply went, read the Reply-To of the message it answered.
- \`Status: RO\` marks an item that was read. readpst writes it right after the stored headers, so on a sent item, which has none, it is the very first line, above the headers readpst builds.

\`\`\`
$ grep -rl '0a1b01dc4e2a8b10' mailbox
mailbox/Inbox/5.eml
mailbox/Inbox/9.eml
mailbox/Sent Items/3.eml
$ grep -H '^Date:\\|^To:' mailbox/Sent\\ Items/*.eml | tail -2
mailbox/Sent Items/6.eml:To: Rolf Brandt
mailbox/Sent Items/6.eml:Date: Wed, 07 Oct 2026 07:40:03 +0000
\`\`\`

Quote or escape folder names that contain a space (\`'mailbox/Sent Items/5.eml'\`, \`mailbox/Sent\\ Items/*.eml\`). \`grep -rl ID mailbox\` finds every file that mentions an ID: the one whose own Message-Id it is, and every reply that names it.

### Mapping a thread-reply phish to ATT&CK (v19)

| Behavior | ID | Name |
|---|---|---|
| A message with a link to a sign-in page | T1566.002 | Phishing: Spearphishing Link (T1598.003 when the goal is information for later targeting) |
| An HTML attachment with a password form | T1566.001 | Phishing: Spearphishing Attachment (T1598.002 when the attachment only harvests information) |
| The user clicked the link | T1204.001 | User Execution: Malicious Link |
| A look-alike of the supplier's domain | T1583.001 | Acquire Infrastructure: Domains |

### Why this matters in an investigation

- **The question it answers:** who really sent this, did authentication pass, was it a reply in a real thread, and who clicked?
- **Where it shows in evidence:** Exchange Online's own Received stamps, Authentication-Results with compauth, the three addresses, Message-ID with In-Reply-To and References, the Network Message ID, Safe Links wrappers and UrlClickEvents.
- **What you do next:** take the Network Message ID to every mailbox that got it, and UrlClickEvents to every user who clicked.
- **Classic pitfall:** trusting the From line or a familiar thread. A reply-chain phish quotes a real thread from a stolen mailbox.`,
        image: {
          src: "/lesson-images/raw-mail/thread-click-evidence.svg",
          alt: "Four lanes of evidence for one fictional message at Vossberg Logistik. Lane one: three Received lines, the mailbox delivery on top, the line written by Exchange Online's edge shaded green as the trusted hop with the connecting IP 192.0.2.83, and the sender's own Postfix line shaded amber as testimony. Lane two: three message cards joined by arrows: the supplier's invoice with its Message-ID and logo hash, the customer's answer in Sent Items whose In-Reply-To names the invoice, and a look-alike reply in red whose In-Reply-To names the customer's own answer, with a free-mail Reply-To and the same logo hash. Lane three: a Safe Links URL with its url parameter decoded to the original link and its data parameter split into recipient, Network Message ID and tenant. Lane four: two UrlClickEvents rows for that Network Message ID, an allowed click and a later blocked one with ThreatTypes Phish, beside a readpst sent item whose To shows only a display name and whose Date is in UTC.",
          caption: "One message across four records: the trusted hop, the thread it answers, the Safe Links wrapper and the clicks it led to.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "A sent item in a readpst export reads `To: Rolf Brandt` and `Date: Wed, 07 Oct 2026 07:40:03 +0000`. It answers a message whose From is `rolf.brandt@kartonwerke-elbe.example` and whose Reply-To is `rb.rechnung@freebox.example`. Where did the answer go, and when, in Vossberg's local time (UTC+2 in October)?",
          options: [
            "To rb.rechnung@freebox.example, at 09:40 local",
            "To rolf.brandt@kartonwerke-elbe.example, at 07:40 local",
            "Nowhere: a To with no address means the message was never sent",
            "To rb.rechnung@freebox.example, at 05:40 local",
          ],
          answer: 0,
          explanation: "readpst prints the display name only for a sent item; the address is the Reply-To of the message answered, because the client sends a reply there when it is present. readpst writes the Date in UTC, so 07:40 UTC is 09:40 at UTC+2. The From address only receives replies when there is no Reply-To. A display-name-only To is how readpst writes every sent item, not a sign of failure. 05:40 subtracts the offset instead of adding it.",
        },
      },
      {
        type: "question" as const,
        id: "remittance-thread-q2",
        question: "Vossberg's UrlClickEvents shows l.peters clicking a link at 07:31 UTC with ActionType ClickAllowed and an empty ThreatTypes, and b.ozturk clicking the same Url at 08:46 UTC with ClickBlocked and ThreatTypes Phish. Both rows carry the same NetworkMessageId. What is the correct reading?",
        options: [
          "Both received the same message; Safe Links had no verdict when l.peters clicked and had one an hour later, so her visit to the page is a finding and her account needs attention",
          "l.peters's copy was not protected by Safe Links, because her row shows ClickAllowed",
          "The two clicks came from two different messages, because Safe Links writes a new NetworkMessageId for every recipient",
          "l.peters went past a warning page with Continue anyway, which is what ClickAllowed records",
        ],
        answer: 0,
        explanation: "One message to several recipients keeps one Network Message ID, and Safe Links decides at the moment of each click: no verdict at 07:31, Phish by 08:46. An allowed click on a URL now known bad means she reached the page. Her copy was protected (the click went through Safe Links, which is why it is in the table at all). Each recipient's wrapper differs (data= carries the address), but the Network Message ID does not. Going past the warning page is IsClickedThrough true (1), not ClickAllowed.",
        xp: 30,
      },
      REMITTANCE_THREAD_M3,
      REMITTANCE_THREAD_M4,
      REMITTANCE_THREAD_M5,
      {
        type: "ordering" as const,
        id: "remittance-thread-o1",
        heading: "Rebuild the Thread",
        instructions: "Put the case in the order it happened (UTC).",
        items: [
          { id: "d", text: "Frauke clicks the supplier portal link: ClickAllowed" },
          { id: "b", text: "Frauke answers the real Nordfracht: the invoice is in Friday's payment run" },
          { id: "g", text: "Mehmet clicks the same link: ClickBlocked, Phish" },
          { id: "a", text: "Nordfracht sends invoice NF-2026-4471 to Frauke, Cc Mehmet" },
          { id: "e", text: "Frauke writes that she signed in on the portal and asks for a letter" },
          { id: "c", text: "Exchange Online receives the look-alike reply from 203.0.113.77" },
          { id: "f", text: "Frauke tells finance the bank change is pending and keeps the old account" },
          { id: "h", text: "The M365 admin exports Frauke's mailbox to PST" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f", "g", "h"],
        explanation: "10 Nov 09:14 the real invoice; 13 Nov 10:02 Frauke's answer, the message the phish later replies to; 18 Nov 08:47 the look-alike reply arrives; 08:58 her first click; 09:06 her answer to the attacker; 09:35 her note to finance; 10:14 Mehmet's blocked click; 11:20 the export. The sender's Date (09:47 +0100) and the quote's 11:02 are local times: convert before you sort.",
        xp: 40,
      },
    ],
  },
];
