/**
 * Room "microsoft-365-security", signature exercise (room review wave 2): trace a
 * mailbox compromise through the Unified Audit Log. A Purview audit search export for
 * one finance user at Northgate Supply: the attacker's sign-in, an inbox rule, a
 * mailbox-level forwarding change and two MailItemsAccessed records, mixed with the
 * user's own activity (an old newsletter rule, a morning sign-in from the office).
 * The learner pivots from record to record and types the facts the incident needs.
 */
import type { MissionTask } from "../types";

const EXPORT = [
  "Microsoft Purview audit search export, user r.amari@northgate.example, 2026-01-15 to 2026-02-19 (AuditData shown per row)",
  "",
  "CreationDate,UserIds,Operations,AuditData",
  "2026-01-20T13:02:11,r.amari@northgate.example,New-InboxRule,{\"CreationTime\":\"2026-01-20T13:02:11\",\"Operation\":\"New-InboxRule\",\"RecordType\":1,\"Workload\":\"Exchange\",\"ResultStatus\":\"True\",\"UserId\":\"r.amari@northgate.example\",\"ClientIP\":\"203.0.113.10:49822\",\"Parameters\":[{\"Name\":\"Name\",\"Value\":\"Newsletters\"},{\"Name\":\"From\",\"Value\":\"news@supplychain-weekly.example\"},{\"Name\":\"MoveToFolder\",\"Value\":\"Newsletters\"},{\"Name\":\"StopProcessingRules\",\"Value\":\"True\"}]}",
  "2026-02-19T06:12:40,r.amari@northgate.example,UserLoggedIn,{\"CreationTime\":\"2026-02-19T06:12:40\",\"Operation\":\"UserLoggedIn\",\"RecordType\":15,\"Workload\":\"AzureActiveDirectory\",\"ResultStatus\":\"Success\",\"UserId\":\"r.amari@northgate.example\",\"ClientIP\":\"198.51.100.144\",\"ExtendedProperties\":[{\"Name\":\"UserAgent\",\"Value\":\"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36\"},{\"Name\":\"RequestType\",\"Value\":\"OAuth2:Authorize\"}],\"ApplicationId\":\"00000002-0000-0ff1-ce00-000000000000\"}",
  "2026-02-19T06:15:02,r.amari@northgate.example,New-InboxRule,{\"CreationTime\":\"2026-02-19T06:15:02\",\"Operation\":\"New-InboxRule\",\"RecordType\":1,\"Workload\":\"Exchange\",\"ResultStatus\":\"True\",\"UserId\":\"r.amari@northgate.example\",\"ClientIP\":\"198.51.100.144:50311\",\"Parameters\":[{\"Name\":\"Name\",\"Value\":\".\"},{\"Name\":\"SubjectOrBodyContainsWords\",\"Value\":\"invoice;payment;wire;remittance\"},{\"Name\":\"ForwardTo\",\"Value\":\"ap-review@mailroute-desk.example\"},{\"Name\":\"MarkAsRead\",\"Value\":\"True\"},{\"Name\":\"MoveToFolder\",\"Value\":\"RSS Subscriptions\"}]}",
  "2026-02-19T06:17:44,r.amari@northgate.example,Set-Mailbox,{\"CreationTime\":\"2026-02-19T06:17:44\",\"Operation\":\"Set-Mailbox\",\"RecordType\":1,\"Workload\":\"Exchange\",\"ResultStatus\":\"True\",\"UserId\":\"r.amari@northgate.example\",\"ClientIP\":\"198.51.100.144:50388\",\"Parameters\":[{\"Name\":\"Identity\",\"Value\":\"r.amari\"},{\"Name\":\"ForwardingSmtpAddress\",\"Value\":\"smtp:r.amari.files@inboxvault.example\"},{\"Name\":\"DeliverToMailboxAndForward\",\"Value\":\"True\"}]}",
  "2026-02-19T06:20:31,r.amari@northgate.example,MailItemsAccessed,{\"CreationTime\":\"2026-02-19T06:20:31\",\"Operation\":\"MailItemsAccessed\",\"RecordType\":50,\"Workload\":\"Exchange\",\"ResultStatus\":\"Succeeded\",\"UserId\":\"r.amari@northgate.example\",\"ClientIPAddress\":\"198.51.100.144\",\"ClientInfoString\":\"Client=OWA;Action=ViaProxy\",\"OperationCount\":214,\"OperationProperties\":[{\"Name\":\"MailAccessType\",\"Value\":\"Bind\"},{\"Name\":\"IsThrottled\",\"Value\":\"False\"}]}",
  "2026-02-19T06:41:07,r.amari@northgate.example,MailItemsAccessed,{\"CreationTime\":\"2026-02-19T06:41:07\",\"Operation\":\"MailItemsAccessed\",\"RecordType\":50,\"Workload\":\"Exchange\",\"ResultStatus\":\"Succeeded\",\"UserId\":\"r.amari@northgate.example\",\"ClientIPAddress\":\"198.51.100.144\",\"ClientInfoString\":\"Client=OWA;Action=ViaProxy\",\"OperationCount\":129,\"OperationProperties\":[{\"Name\":\"MailAccessType\",\"Value\":\"Bind\"},{\"Name\":\"IsThrottled\",\"Value\":\"False\"}]}",
  "2026-02-19T08:31:55,r.amari@northgate.example,UserLoggedIn,{\"CreationTime\":\"2026-02-19T08:31:55\",\"Operation\":\"UserLoggedIn\",\"RecordType\":15,\"Workload\":\"AzureActiveDirectory\",\"ResultStatus\":\"Success\",\"UserId\":\"r.amari@northgate.example\",\"ClientIP\":\"203.0.113.10\",\"ExtendedProperties\":[{\"Name\":\"UserAgent\",\"Value\":\"Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.17328; Pro)\"},{\"Name\":\"RequestType\",\"Value\":\"OAuth2:Token\"}],\"ApplicationId\":\"d3590ed6-52b3-4102-aeff-aad2292ab01c\"}",
  "2026-02-19T08:47:12,r.amari@northgate.example,MailItemsAccessed,{\"CreationTime\":\"2026-02-19T08:47:12\",\"Operation\":\"MailItemsAccessed\",\"RecordType\":50,\"Workload\":\"Exchange\",\"ResultStatus\":\"Succeeded\",\"UserId\":\"r.amari@northgate.example\",\"ClientIPAddress\":\"203.0.113.10\",\"ClientInfoString\":\"Client=Microsoft Outlook\",\"OperationCount\":6,\"OperationProperties\":[{\"Name\":\"MailAccessType\",\"Value\":\"Bind\"},{\"Name\":\"IsThrottled\",\"Value\":\"False\"}]}",
].join("\n");

export const M365_MAILBOX_TRACE: MissionTask = {
  type: "mission",
  id: "m365-sec-trace",
  heading: "Trace the Mailbox Compromise",
  mentor: "Dev Mistry, Incident Responder, Northgate Supply",
  story: "The same pattern as the j.chen alert, a month later and at another company. Northgate Supply's accounts-payable lead, Rania Amari, says a supplier asked why she ignored three payment emails she never saw. Dev runs a Purview audit search on her mailbox and hands you the export. \"One alert is never the whole story. Start from the sign-in nobody expected, then follow that address through every change it made and everything it read. Her own activity is in there too.\"",
  objective: "Pivot from the attacker's sign-in to every change and read it made, and type the facts the incident record needs.",
  artifacts: [{ id: "export", title: "Purview audit search export (one mailbox)", format: "mono", body: EXPORT }],
  steps: [
    {
      kind: "fields", id: "trace", xp: 60,
      prompt: "1. Find the sign-in that does not fit Rania's normal pattern. Note its **IP address**.\n2. Follow that address through the rows that come after it.\n3. Type the **time of the first malicious change**, both **forwarding destinations**, and the **number of mail items** the attacker opened.\n4. Choose the cleanup.",
      artifactIds: ["export"],
      fields: [
        {
          id: "ip", label: "Attacker's IP address", format: "ip", accept: ["198.51.100.144"],
          coach: "Rania works from the office address, which appears on her own rule in January and her Outlook sign-in at 08:31. One other address signs in before she is at work.",
          traps: [{ value: "203.0.113.10", say: "203.0.113.10 is the office: Rania's January newsletter rule and her 08:31 Outlook sign-in both come from it." }],
        },
        {
          id: "first", label: "First malicious change (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-02-19 06:15"], tolerance: 1,
          coach: "A sign-in is not a change. Find the first row after it, from the same address, that changes how her mailbox behaves.",
          traps: [
            { value: "2026-01-20 13:02", say: "The January rule moves a newsletter into a folder, from the office address. That is Rania's own housekeeping." },
            { value: "2026-02-19 06:12", say: "06:12 is the sign-in. The question asks for the first change the attacker made after getting in." },
          ],
        },
        {
          id: "ruleTo", label: "Inbox rule forwards to", format: "email", accept: ["ap-review@mailroute-desk.example"],
          coach: "The ForwardTo parameter of the 06:15 New-InboxRule.",
        },
        {
          id: "mailboxTo", label: "Mailbox forwarding goes to", format: "text", accept: ["r.amari.files@inboxvault.example", "smtp:r.amari.files@inboxvault.example"],
          coach: "Set-Mailbox's ForwardingSmtpAddress. The smtp: prefix is part of how Exchange writes it, not part of the address.",
          traps: [{ value: "ap-review@mailroute-desk.example", say: "That is the inbox rule's destination. Set-Mailbox set a second, separate forward at the mailbox level." }],
        },
        {
          id: "items", label: "Mail items the attacker opened", format: "int", accept: ["343"], tolerance: 0,
          coach: "MailItemsAccessed records are aggregated: OperationCount is how many items one record covers. Add every record from the attacker's address, and only those.",
          traps: [
            { value: "214", say: "214 is the first record only. A second record from the same address follows at 06:41." },
            { value: "349", say: "349 includes the 6 items Rania opened herself in Outlook from the office at 08:47." },
          ],
        },
        {
          id: "cleanup", label: "Cleanup", format: "choice",
          options: [
            "Delete the inbox rule",
            "Delete the inbox rule and clear the mailbox forwarding, then revoke her sessions and reset her password",
            "Reset her password",
            "Block the two forwarding domains at the mail gateway",
          ],
          accept: ["Delete the inbox rule and clear the mailbox forwarding, then revoke her sessions and reset her password"],
          coach: "Count the ways the attacker set up to keep getting her mail, and the way they got in. A cleanup that misses one leaves it running.",
          traps: [
            { value: "Delete the inbox rule", say: "The Set-Mailbox forwarding would keep copying every message, and the attacker's session would still be signed in." },
            { value: "Reset her password", say: "A password reset does not remove the rule or the forwarding, and existing sessions and tokens can live on until they are revoked." },
          ],
        },
      ],
      hint: "Sort the rows by time and color them by ClientIP. Everything the attacker did shares one address.",
      where: "The address that signs in at 06:12 appears on the rows at 06:15, 06:17, 06:20 and 06:41. Read ForwardTo, ForwardingSmtpAddress and OperationCount on those rows.",
      worked: "Attacker **198.51.100.144** signed in at 06:12. First change **06:15**: an inbox rule named '.' forwarding invoice and payment mail to **ap-review@mailroute-desk.example**, marking it read and hiding it in RSS Subscriptions. At 06:17 **Set-Mailbox** forwarded everything to **r.amari.files@inboxvault.example** while keeping copies. The attacker opened **343** items (214 + 129). Cleanup: **remove both forwards, revoke sessions, reset the password**.",
      debrief: "Two forwarding mechanisms is the point of this case: the inbox rule shows in Rania's Outlook rules, but the mailbox-level forward does not, and deleting only the rule would have left every message flowing out. MailItemsAccessed then answers the question Legal will ask: what did they read, not only what did they forward.",
    },
  ],
};
