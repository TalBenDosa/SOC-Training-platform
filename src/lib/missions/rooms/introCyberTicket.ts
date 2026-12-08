/**
 * Room "intro-cybersecurity", signature exercise (room review wave 2): the learner's
 * first ticket. A second Defender alert at ACME Corp, this time an email attachment
 * caught as Outlook saved it, plus the user's help-desk message. The learner fills the
 * Tier-1 ticket fields: device, user, file, sender, how it arrived, whether it ran,
 * and the next step. The guided alert in intro-cyber-la1 (a browser download) is the
 * worked example; this one is done alone.
 */
import type { MissionTask } from "../types";

export const INTRO_CYBER_TICKET: MissionTask = {
  type: "mission",
  id: "intro-cyber-ticket",
  heading: "Your First Ticket",
  mentor: "Maya Cohen, Senior Analyst, Northport SOC Academy",
  story: "Maya slides a second alert across the desk. \"You read one with me. This one is yours. Every Tier-1 ticket answers the same questions, in this order: **which device and which user**, **what file**, **how it arrived**, **did it run**, and **what happens next**. Fill them from the alert and the user's message, nothing from memory.\"",
  objective: "Fill the Tier-1 ticket fields for a Defender alert from the evidence.",
  artifacts: [
    {
      id: "alert", title: "Defender alert (as exported to the ticket)", format: "mono",
      body: "Alert:            'Donoff' malware was prevented\nSeverity:         Medium\nStatus:           New\nCategory:         Malware\nDetection source: Antivirus\nDevice:           LAPTOP-FIN-017\nUser:             ACMECORP\\m.ortiz\nFirst activity:   2024-04-02 09:14:51 UTC\n\nWindows event 1117 (Microsoft-Windows-Windows Defender/Operational)\n  Threat Name:     TrojanDownloader:O97M/Donoff.SBR!MTB\n  Category Name:   Trojan Downloader\n  Source Name:     Downloads and attachments\n  Process Name:    C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE\n  Detection User:  ACMECORP\\m.ortiz\n  Path:            file:_C:\\Users\\m.ortiz\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\8K2QZ1PB\\Remittance_Advice_0412.docm\n  Action Name:     Quarantine\n  Error Description: The operation completed successfully.",
    },
    {
      id: "helpdesk", title: "Help-desk message from m.ortiz, 09:22 UTC", format: "text",
      body: "Hi, I got an email from accounts@northwind-remit.example this morning saying a remittance was waiting and to open the attached advice. When I double-clicked the attachment, Word said it could not find the file and then a security pop-up appeared. Did I break something? I have not done anything else with it. Thanks, Marta Ortiz (Finance)",
    },
  ],
  steps: [
    {
      kind: "fields", id: "ticket", xp: 50,
      prompt: "Fill the ticket from the two pieces of evidence:\n1. The **device** and the **user**.\n2. The **file name** (name only, no folder).\n3. The **sender** of the email.\n4. **How it arrived**: read the Process Name.\n5. **Did it run?** Compare the action Defender took with what Marta saw.\n6. The **next step** for the SOC.",
      artifactIds: ["alert", "helpdesk"],
      fields: [
        { id: "device", label: "Device", format: "host", accept: ["LAPTOP-FIN-017"], coach: "The Device line of the alert." },
        { id: "user", label: "User", format: "account", accept: ["m.ortiz", "ACMECORP\\m.ortiz"], coach: "The User line, or Detection User in the event." },
        {
          id: "file", label: "File name", format: "text", accept: ["Remittance_Advice_0412.docm"],
          coach: "The last part of the Path, after the final backslash.",
          traps: [{ value: "OUTLOOK.EXE", say: "OUTLOOK.EXE is the program that was writing the file (Process Name). The file Defender caught is at the end of the Path." }],
        },
        { id: "sender", label: "Sender of the email", format: "email", accept: ["accounts@northwind-remit.example"], coach: "Marta names the sender in her message." },
        {
          id: "arrival", label: "How it arrived", format: "choice",
          options: ["An email attachment, saved by Outlook", "A web download in the browser", "A USB drive", "Installed by IT"],
          accept: ["An email attachment, saved by Outlook"],
          coach: "Process Name says which program was writing the file, and the Path sits in Outlook's attachment cache (Content.Outlook).",
        },
        {
          id: "ran", label: "Did the file run?", format: "choice",
          options: [
            "No: Defender quarantined it while Outlook saved it, so Word never opened it",
            "Yes: Word opened it and its macro ran",
            "Yes: Outlook ran it when the email arrived",
          ],
          accept: ["No: Defender quarantined it while Outlook saved it, so Word never opened it"],
          coach: "Action Name is Quarantine and it completed successfully. Then read what Word told Marta when she double-clicked.",
        },
        {
          id: "next", label: "Next step for the SOC", format: "choice",
          options: [
            "Find the email by its sender and check who else received it",
            "Reimage the laptop today",
            "Close the ticket: Defender handled it",
            "Disable Marta's account",
          ],
          accept: ["Find the email by its sender and check who else received it"],
          coach: "Defender stopped one copy on one laptop. A phishing email is rarely sent to one person.",
        },
      ],
      hint: "Every answer is in the two pieces of evidence. Start with the alert's header lines, then the event, then Marta's message.",
      where: "Device and User head the alert; the file name ends the Path; the program in Process Name tells you how it arrived; Action Name tells you what Defender did.",
      worked: "Device **LAPTOP-FIN-017**, user **m.ortiz**, file **Remittance_Advice_0412.docm**, sender **accounts@northwind-remit.example**. It arrived as an **email attachment**: OUTLOOK.EXE was writing it into Content.Outlook. It **did not run**: Defender quarantined it as Outlook saved it, which is why Word could not find it. Next: **find the email and see who else received it**.",
      debrief: "That is a complete Tier-1 ticket. The alert answered most of it, the user's message answered the rest, and the last line is the one that matters most: Defender protected one laptop, but the same email may sit in other mailboxes, and on a laptop without the latest protection it might run.",
    },
  ],
};
