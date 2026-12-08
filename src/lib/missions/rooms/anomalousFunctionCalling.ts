/**
 * anomalous-function-calling, wave 2 signature: reconcile a day of payment tool calls with the
 * database audit, then file the control change. The learner pairs spans with SQL Server Audit rows,
 * separates the explained gap (a timeout and its retry) from the two that are not explained (a value
 * mismatch and an EXECUTE with no call), and writes the finding with two controls and how to verify
 * them. Applies fcall-r3 (The Confused Deputy and the Downstream Record).
 */
import type { MissionTask } from "../types";

const SPANS = [
  "Execute tool spans, Ledgerline, 22 November (UTC) · attributes.gen_ai.tool.* and attributes.user.id",
  "",
  "start     tool.call.id  tool.name             user.id    arguments                                          error.type",
  "08:30:02  call_Aa11qT   lookup_supplier       p.venter   supplier_id 20931                                  (absent)",
  "09:12:15  call_Bb22wR   create_payment_batch  p.venter   batch_ref LB-PB-20261122-01, payment_count 12      (absent)",
  "10:40:51  call_Cc33eY   create_payment_batch  r.ngata    batch_ref LB-PB-20261122-02, payment_count 8       timeout",
  "10:41:30  call_Dd44rU   create_payment_batch  r.ngata    batch_ref LB-PB-20261122-02, payment_count 8       (absent)",
  "13:05:09  call_Ee55tI   create_payment_batch  j.owusu    batch_ref LB-PB-20261122-03, payment_count 15      (absent)",
].join("\n");

const AUDIT = [
  "SQL Server Audit, payments database, server_principal_name svc_ledgerline, 22 November (UTC)",
  "",
  "event_time  action_id  application_name        client_ip        object_name                statement",
  "02:17:44    EX         sqlcmd                  198.51.100.200   usp_CreatePaymentBatch     EXEC pay.usp_CreatePaymentBatch @BatchRef = N'LB-PB-20261122-00', @PaymentCount = 3, ...",
  "08:30:02    SL         ledgerline-toolrunner   10.60.14.21      Supplier                   SELECT ... FROM pay.Supplier WHERE SupplierId = 20931",
  "09:12:15    EX         ledgerline-toolrunner   10.60.14.21      usp_CreatePaymentBatch     EXEC pay.usp_CreatePaymentBatch @BatchRef = N'LB-PB-20261122-01', @PaymentCount = 12, ...",
  "10:41:30    EX         ledgerline-toolrunner   10.60.14.21      usp_CreatePaymentBatch     EXEC pay.usp_CreatePaymentBatch @BatchRef = N'LB-PB-20261122-02', @PaymentCount = 8, ...",
  "13:05:10    EX         ledgerline-toolrunner   10.60.14.21      usp_CreatePaymentBatch     EXEC pay.usp_CreatePaymentBatch @BatchRef = N'LB-PB-20261122-03', @PaymentCount = 40, ...",
].join("\n");

export const FCALL_RECONCILE: MissionTask = {
  type: "mission",
  id: "fcall-mx1",
  heading: "Reconcile a Day of Payment Calls",
  mentor: "Hannah Okafor, Accounts Payable Team Lead, Larkspur Bank",
  story: "Monday morning. Before the next payment run, Hannah wants Saturday's Ledgerline activity reconciled with the payments database: every tool call paired with its downstream row, every gap explained, and a fix for anything that should not have been possible.",
  objective: "Pair the spans with the audit rows, find what is not explained, and write the finding with two controls for the Ledgerline owner.",
  artifacts: [
    { id: "spans", title: "Tool call spans", format: "mono", body: SPANS },
    { id: "audit", title: "SQL Server Audit rows", format: "mono", body: AUDIT },
  ],
  steps: [
    {
      kind: "fields",
      id: "pair",
      xp: 35,
      prompt: "1. Pair each span with its audit row by minute, object and batch reference.\n2. Explain each span with no row, and each row with no span.\n3. Compare the values on every pair.",
      artifactIds: ["spans", "audit"],
      fields: [
        {
          id: "nospan", label: "batch_ref of the audit row with no tool call", format: "text", accept: ["LB-PB-20261122-00"],
          coach: "Look for an EXECUTE that no span asked for: check the application and the address too.",
        },
        {
          id: "ip", label: "client_ip of that row", format: "ip", accept: ["198.51.100.200"],
          coach: "The address on the same audit row.",
        },
        {
          id: "mismatch", label: "tool.call.id whose arguments do not match its audit row", format: "text", accept: ["call_Ee55tI"],
          coach: "Compare payment_count in each span with @PaymentCount in its row.",
          traps: [{ value: "call_Cc33eY", say: "That call timed out (error.type timeout) and was retried at 10:41:30 with the same values; the retry has its row. A failed call explains its own gap." }],
        },
        {
          id: "gap", label: "The span with no row that the evidence explains", format: "text", accept: ["call_Cc33eY"],
          coach: "Check error.type before calling a missing row a gap.",
        },
      ],
      hint: "Three outcomes from the reading: agree, call with no row, row with no call. Then compare the values.",
      where: "start and event_time, batch_ref and @BatchRef, payment_count and @PaymentCount, error.type, application_name and client_ip.",
      worked: "Agree: call_Aa11qT, call_Bb22wR, call_Dd44rU. Explained gap: **call_Cc33eY** (timeout, retried by call_Dd44rU). Mismatch: **call_Ee55tI** asked for 15 payments; the database created **40**. No call at all: the 02:17:44 EXECUTE of **LB-PB-20261122-00** from sqlcmd at **198.51.100.200**: the service login was used outside Ledgerline.",
      debrief: "Pairing every call with an independent record is what finds the two things no single log shows: a batch whose size changed between the assistant and the database, and a payment created with the assistant's login by something that is not the assistant.",
    },
    {
      kind: "report",
      id: "controls",
      xp: 35,
      prompt: "Write the finding and the control change for the Ledgerline owner. One slot per part.",
      slots: [
        {
          id: "finding", label: "Finding", maxWords: 60, placeholder: "The two unexplained items, with times and values",
          checks: [
            { label: "The out-of-band EXECUTE (02:17, sqlcmd or the outside address)", anyOf: ["02:17", "sqlcmd", "198.51.100.200", "-00"] },
            { label: "The value mismatch (15 asked, 40 created)", anyOf: ["40"] },
            { label: "Treats the svc_ledgerline credential as exposed", anyOf: ["exposed", "compromis", "stolen", "leaked", "rotate", "reset"] },
          ],
          forbidden: [
            { pattern: "re:\\bthe model (attacked|hacked|stole)", say: "The model only asks for tool calls. The 02:17 EXECUTE came from sqlcmd at an outside address, not from Ledgerline at all." },
          ],
        },
        {
          id: "control1", label: "Control 1: check the arguments before the tool runs", maxWords: 45, placeholder: "What the application checks, and against what",
          checks: [
            { label: "Validates or allowlists arguments", anyOf: ["allowlist", "allow list", "validat", "check the arguments", "argument"] },
            { label: "Against the approved change or the database result", anyOf: ["approved", "approval", "change", "match", "compare", "result"] },
          ],
        },
        {
          id: "control2", label: "Control 2: limit what the service login can do and from where", maxWords: 45, placeholder: "Principal per tool, source restriction",
          checks: [
            { label: "A separate database principal per tool, or least privilege", anyOf: ["separate", "per tool", "own login", "least privilege", "only execute", "only the"] },
            { label: "Restricts the login to the tool runner's address or application", anyOf: ["10.60.14.21", "tool runner", "toolrunner", "source address", "only from"] },
          ],
        },
        {
          id: "verify", label: "How you will verify both", maxWords: 40, placeholder: "The check you will run",
          checks: [
            { label: "Re-run the reconciliation or check the audit for rows from elsewhere", anyOf: ["reconcil", "re-run", "rerun", "audit", "pair"] },
          ],
        },
      ],
      solution: {
        slots: {
          finding: "Two items are not explained. At 02:17:44 sqlcmd at 198.51.100.200 ran pay.usp_CreatePaymentBatch as svc_ledgerline (LB-PB-20261122-00, 3 payments) with no tool call: treat the credential as exposed and rotate it. At 13:05 call_Ee55tI asked for 15 payments and the database created 40.",
          control1: "Validate tool arguments before execution against the approved change, and compare the database result with the arguments, rejecting any difference.",
          control2: "Give each tool its own database principal with only the permission it needs, and allow svc_ledgerline logins only from the tool runner at 10.60.14.21.",
          verify: "Re-run this reconciliation daily and alert on any audit row from an application or address other than the tool runner.",
        },
      },
      hint: "Finding first, then one control for the arguments and one for the login, then the check.",
      where: "Your step 1 answers, and the reading's confused deputy section.",
      worked: "Finding: 02:17:44 EXECUTE of LB-PB-20261122-00 by sqlcmd from 198.51.100.200, no tool call: svc_ledgerline exposed, rotate; call_Ee55tI asked 15, database created 40.\nControl 1: validate arguments against the approved change and compare results.\nControl 2: one database principal per tool, svc_ledgerline only from 10.60.14.21.\nVerify: daily reconciliation, alert on rows from anywhere else.",
      debrief: "The controls follow the two findings: one makes the application check what the model asked for before it acts, the other narrows what the borrowed login can do and from where. Saying how each will be verified turns a recommendation into a control someone can test.",
    },
  ],
};
