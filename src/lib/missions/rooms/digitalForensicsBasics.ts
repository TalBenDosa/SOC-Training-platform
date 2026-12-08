/**
 * digital-forensics-basics, signature exercise (room review wave 2):
 * "Verify the Evidence Before Anyone Opens It". The learner checks a delivered evidence set
 * against the collector's log and the custody form: which item fails hash verification, the
 * expected and actual SHA-256, the custody row where the chain lost its check, and whether
 * the collection order respected the order of volatility.
 * Replaces dfir-q1 (order of volatility as a pick) and dfir-q2 ("what shows the file has not
 * changed", a hash never computed).
 *
 * Sources: NIST SP 800-86 (collection, integrity, order of volatility); RFC 3227 (Guidelines for
 * Evidence Collection and Archiving: order of volatility, chain of custody); SANS FOR500/FOR508
 * acquisition practice (hash at collection, re-hash at every transfer).
 */
import type { MissionTask } from "../types";

const H_MEM = "b5a0720cc85cf18f7f42fc7dec0b5b174b2b284730fffad3eabe3bb3979edaef";
const H_TRIAGE = "49bd3492623810e17cfd29de7f79965b5c162db1d3271eda3efccb42cf4fc5f7";
const H_TRIAGE_NOW = "e5e8d604d7d52de3c2b6d50c77fb792d1f1835d71db0f9d64a74767c21637317";
const H_DISK = "635e885e4a294ccfa68556d228d450480ee6e0108c3ed6e74128217c7502a468";

export const DFIR_VERIFY: MissionTask = {
  type: "mission",
  id: "dfir-m1",
  heading: "Verify the Evidence Before Anyone Opens It",
  mentor: "Rosalind Achebe",
  story: "Three evidence items from the accounts workstation AAH-WS-114 arrived at the lab this morning. Before anyone mounts them, Rosalind wants the intake check done: every file re-hashed, every hash compared with the collector's log, every hand-over on the custody form checked. \"If a defense lawyer finds a break in this chain before we do, the finding is worth nothing. Find it first.\"",
  objective: "Verify the delivered evidence against the collection log and the custody form, and report what fails and where the chain broke.",
  artifacts: [
    {
      id: "dfir-m1-log", title: "collection-log.txt (collector's notes, case AAH-2025-031)", format: "mono",
      body: [
        "Case AAH-2025-031   Host AAH-WS-114 (Windows 11, accounts desk 3)   Collector: R. Achebe",
        "2025-09-16T13:55:40Z  Host contained by EDR network isolation. Powered on, user session locked.",
        "2025-09-16T14:02:11Z  AAH-031-02 triage   KAPE target !SANS_Triage to E:\\AAH-WS-114_triage.zip",
        `                      SHA256 ${H_TRIAGE}`,
        "2025-09-16T14:31:05Z  AAH-031-01 memory   winpmem_mini_x64 to E:\\AAH-WS-114.mem (17,179,869,184 bytes)",
        `                      SHA256 ${H_MEM}`,
        "2025-09-16T15:48:22Z  AAH-031-03 disk     FTK Imager, physical drive 0 to E:\\AAH-WS-114.E01 (single segment)",
        `                      SHA256 ${H_DISK}`,
        "2025-09-16T15:52:00Z  Collection complete. Drive E: sealed, bag AB-77310.",
      ].join("\n"),
    },
    {
      id: "dfir-m1-custody", title: "custody.csv (chain of custody form)", format: "mono",
      body: [
        "row,item,from,to,datetime_utc,method,sha256_rechecked",
        "1,AAH-031-01,R. Achebe,Evidence locker EL-3,2025-09-16T16:10Z,sealed bag AB-77310,match",
        "2,AAH-031-02,R. Achebe,Evidence locker EL-3,2025-09-16T16:10Z,sealed bag AB-77310,match",
        "3,AAH-031-03,R. Achebe,Evidence locker EL-3,2025-09-16T16:10Z,sealed bag AB-77310,match",
        "4,AAH-031-01,Evidence locker EL-3,J. Morrow (lab),2025-09-17T09:30Z,courier,match",
        "5,AAH-031-03,Evidence locker EL-3,J. Morrow (lab),2025-09-17T09:30Z,courier,match",
        "6,AAH-031-02,Evidence locker EL-3,J. Morrow (lab),2025-09-17T09:30Z,copied to \\\\lab-nas\\intake for indexing,",
        "7,AAH-031-02,J. Morrow (lab),P. Szabo (analysis),2025-09-17T13:05Z,network share \\\\lab-nas\\intake,",
      ].join("\n"),
    },
    {
      id: "dfir-m1-hash", title: "Intake re-hash at the lab today: sha256sum /evidence/AAH-2025-031/*", format: "mono",
      body: [
        "$ sha256sum /evidence/AAH-2025-031/*",
        `${H_DISK}  /evidence/AAH-2025-031/AAH-WS-114.E01`,
        `${H_MEM}  /evidence/AAH-2025-031/AAH-WS-114.mem`,
        `${H_TRIAGE_NOW}  /evidence/AAH-2025-031/AAH-WS-114_triage.zip`,
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "integrity", xp: 30,
      prompt: "1. For each file in the re-hash output, find the same item in the collection log.\n2. Compare the two SHA-256 values character by character (the first and last eight characters are a quick check, not a proof).\n3. Name the item that fails, with the value logged at collection and the value it has today.",
      artifactIds: ["dfir-m1-hash", "dfir-m1-log"],
      fields: [
        { id: "item", label: "Item that fails verification (item ID)", format: "text", placeholder: "AAH-031-0?", accept: ["AAH-031-02"], coach: "Match each file name to its item ID in the log, then compare hashes. Two items match exactly." },
        { id: "expected", label: "Its SHA-256 at collection", format: "hash", placeholder: "64 hex characters", accept: [H_TRIAGE], coach: "The SHA256 line under that item in collection-log.txt." },
        { id: "actual", label: "Its SHA-256 today", format: "hash", placeholder: "64 hex characters", accept: [H_TRIAGE_NOW], coach: "The value sha256sum printed for that file at intake." },
      ],
      hint: "Two of the three hashes are identical in both lists.",
      where: "collection-log.txt SHA256 lines against the sha256sum output, by file name.",
      worked: `AAH-031-02, the KAPE triage zip: logged ${H_TRIAGE}, today ${H_TRIAGE_NOW}. The memory image and the disk image match.`,
      debrief: "A hash computed at collection is the only proof that the file you analyze is the file you collected. One changed byte gives a completely different SHA-256, so a mismatch does not tell you how much changed, only that something did. Compare full values; tools do it for you with sha256sum -c against the logged list.",
    },
    {
      kind: "fields", id: "chain", xp: 30,
      prompt: "1. Follow the failing item through custody.csv, row by row.\n2. Find the first hand-over where nobody re-checked the hash, and read how it was moved.\n3. Check the collection log's order against the order of volatility.\n4. Decide what the failed item means for the case.",
      artifactIds: ["dfir-m1-custody", "dfir-m1-log"],
      fields: [
        { id: "row", label: "First custody row where the chain lost its check (row number)", format: "int", placeholder: "row", accept: ["6"], coach: "Look for an empty sha256_rechecked on the failing item. Rows 4 and 5 are the other items on the same courier run, and both were checked.", traps: [{ value: "7", say: "Row 7 is also unchecked, but the item was already unverified when it arrived there. The chain broke one row earlier." }] },
        {
          id: "order", label: "Did the collection respect the order of volatility?", format: "choice",
          options: [
            "Yes: memory, then triage, then the disk image",
            "No: the triage collection ran before the memory capture, so it changed memory before it was preserved",
            "No: the disk image should have come first",
            "It does not matter once the host is isolated",
          ],
          accept: ["No: the triage collection ran before the memory capture, so it changed memory before it was preserved"],
          coach: "Read the timestamps, not the item numbers. Memory is the most volatile item on a running host.",
        },
        {
          id: "impact", label: "What does the failed item mean for the case?", format: "choice",
          options: [
            "Record the mismatch and the break; findings from AAH-031-02 cannot stand on their own and need support from the verified memory and disk images",
            "Re-hash the file until the values match",
            "Nothing: the change happened inside the lab, so the evidence is still ours",
            "Discard all three items, because one failed",
          ],
          accept: ["Record the mismatch and the break; findings from AAH-031-02 cannot stand on their own and need support from the verified memory and disk images"],
          coach: "A failed item loses its own evidential value; the items that verify keep theirs. The record of the failure is itself part of the case file.",
        },
      ],
      hint: "The failing item was copied to a share at the same courier hand-over where the other two were re-checked.",
      where: "custody.csv rows for the failing item; the timestamps in collection-log.txt.",
      worked: "Row 6: at the 09:30 hand-over to the lab, AAH-031-02 was copied to a network share for indexing and nobody re-checked it (rows 4 and 5, the same courier run, were checked). The log shows triage at 14:02 before memory at 14:31, against the order of volatility. Record both; findings from the triage zip need support from the verified images.",
      debrief: "Integrity is checked at every hand-over, not once. The break here is a copy to an indexing share: an indexer that opens a zip can rewrite it. The order problem is separate and also goes in the report: running a collection tool first loads it into memory and changes the very state the memory image was meant to preserve.",
    },
  ],
};
