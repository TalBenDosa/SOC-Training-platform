/**
 * The publisher (Authenticode signer) of a signed file when no row of the case names it.
 *
 * Only two sources are allowed (T3V signer rule, 2026-12-09):
 *  - the file's own install folder, when it is the vendor's well-known location (Notepad++ under
 *    Program Files\Notepad++, OneDrive under its Microsoft folder). A file in a user-writable folder
 *    never gets a publisher this way, whatever its name: the folder is what makes it well known.
 *  - an inbox Windows binary under C:\Windows, which Windows signs.
 * Anything else stays unknown, and the tools print it the way Sysinternals sigcheck does for a
 * publisher it cannot name: "n/a". A Microsoft publisher is never guessed for any other file.
 */
const USER_WRITABLE = /\\(AppData|Temp|Users\\[^\\]+\\Downloads|ProgramData)\\/i;

const KNOWN_FOLDERS: [RegExp, string][] = [
  [/^[a-z]:\\windows\\/i, "Microsoft Windows"],
  [/^[a-z]:\\program files( \(x86\))?\\notepad\+\+\\/i, "Notepad++"],
  [/^[a-z]:\\program files( \(x86\))?\\microsoft onedrive\\/i, "Microsoft Corporation"],
  [/^[a-z]:\\program files\\windowsapps\\msteams_/i, "Microsoft Corporation"],
  [/^[a-z]:\\program files( \(x86\))?\\microsoft office\\/i, "Microsoft Corporation"],
  [/^[a-z]:\\program files( \(x86\))?\\microsoft\\edge\\/i, "Microsoft Corporation"],
  [/^[a-z]:\\program files( \(x86\))?\\google\\(update|chrome)\\/i, "Google LLC"],
  [/^[a-z]:\\program files( \(x86\))?\\mozilla firefox\\/i, "Mozilla Corporation"],
  [/^[a-z]:\\program files( \(x86\))?\\crowdstrike\\/i, "CrowdStrike, Inc."],
  [/^[a-z]:\\program files( \(x86\))?\\screenconnect client /i, "ConnectWise, LLC"],
  [/^[a-z]:\\program files( \(x86\))?\\cloudflared\\/i, "Cloudflare, Inc."],
  [/^[a-z]:\\program files( \(x86\))?\\vmware\\/i, "VMware, Inc."],
];

/** The well-known publisher of a signed file from its install folder, else undefined. */
export function knownPublisher(path: string): string | undefined {
  if (!path || USER_WRITABLE.test(path)) return undefined;
  return KNOWN_FOLDERS.find(([re]) => re.test(path))?.[1];
}

/** How sigcheck prints a signed file's publisher it cannot name. */
export const UNKNOWN_PUBLISHER = "n/a";
