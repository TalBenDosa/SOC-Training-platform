/**
 * Postfix long queue ids (enable_long_queue_ids = yes), as postfix/src/global/mail_queue.h builds them:
 * the time in seconds (base 52, six or more characters), the microseconds (base 52, exactly four),
 * the separator "z", then the inode number (base 51, so it holds no "z"). The alphabet is
 * safe_ultostr's: digits, then upper and lower case letters without vowels.
 * CLI: npx tsx scripts/phish-qid.ts "2026-12-08T08:42:04Z" [usec] [inode]
 */
export const QID_ALPHABET = "0123456789BCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz";
const enc = (n: number, base: number, pad: number) => { let s = ""; do { s = QID_ALPHABET[n % base] + s; n = Math.floor(n / base); } while (n > 0); return s.padStart(pad, "0"); };
export function postfixQueueId(isoUtc: string, usec = 482193, inode = 3417529): string {
  const sec = Math.floor(Date.parse(isoUtc) / 1000);
  return `${enc(sec, 52, 6)}${enc(usec % 1000000, 52, 4)}z${enc(inode, 51, 0)}`;
}
/** Seconds since the epoch encoded in a long queue id, or null when it is not one. */
export function queueIdSeconds(id: string): number | null {
  const m = /^([0-9A-Za-z]{6})([0-9A-Za-z]{4})z([0-9B-DF-HJ-NP-TV-Zb-df-hj-np-tv-y]+)$/.exec(id);
  if (!m || /[AEIOUaeiou]/.test(id)) return null;
  let n = 0; for (const ch of m[1]) { const v = QID_ALPHABET.indexOf(ch); if (v < 0) return null; n = n * 52 + v; }
  return n;
}
if (require.main === module && process.argv[2]) console.log(postfixQueueId(process.argv[2], Number(process.argv[3] ?? 482193), Number(process.argv[4] ?? 3417529)));
