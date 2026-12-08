/**
 * Domain tools by command name (MachineImage.tools opts an image in).
 *
 * MERGE-SAFE REGISTRY: imports above the map, one entry per line in it (merge=union in
 * .gitattributes; docs/MERGE-SAFE-REGISTRIES.md). Never reformat; run registries.test.ts after a merge.
 */
import type { Tool } from "../context";
import { last, lastb, utmpdump } from "./wtmp";
import { chainsaw, evtxDump, evtxecmd, hayabusaTool } from "./evtx";
import { tshark, capinfos } from "./pcap";
import { zeekCut } from "./zeek";
import { vol } from "./vol";
import { mftecmd, pecmd } from "./ntfs";
import { jsBeautify } from "./jsbeautify";
import { decodeTool } from "./decode";
import { regripper } from "./regripper";
import { wp } from "./wp";
import { ldapsearch } from "./ldap";
import { emldump } from "./emldump";
import { jq } from "./jq";

export const DOMAIN_TOOLS: Record<string, { tool: Tool; summary: string }> = {
  last: { tool: last, summary: "logins and reboots from a wtmp file (-f FILE, -F full times, -i IPs, -w full names)" },
  lastb: { tool: lastb, summary: "failed logins from a btmp file (-f FILE)" },
  utmpdump: { tool: utmpdump, summary: "every raw record of a wtmp or btmp file, with exact times" },
  chainsaw: { tool: chainsaw, summary: "hunt .evtx files with Sigma rules (hunt -s RULES --mapping MAP), or search them (search PATTERN, -e REGEX, -t TAU)" },
  hayabusa: { tool: hayabusaTool, summary: "timeline of rule hits from .evtx files (csv-timeline -d DIR [-m LEVEL] [-o FILE]), eid-metrics" },
  EvtxECmd: { tool: evtxecmd, summary: "parse .evtx files to CSV with event maps (-d DIR | -f FILE --csv /tmp)" },
  evtx_dump: { tool: evtxDump, summary: "print the records of one .evtx file as XML or JSON (-o json)" },
  tshark: { tool: tshark, summary: "read a capture: -r FILE, -Y display filter, -T fields -e FIELD, -t ud, -z conv,ip / endpoints,ip" },
  capinfos: { tool: capinfos, summary: "a capture file's packet count, time span, size and hashes" },
  "zeek-cut": { tool: zeekCut, summary: "columns of a Zeek log by field name, from stdin (-d/-u convert times)" },
  vol: { tool: vol, summary: "Volatility 3 over a memory image: vol -f FILE [-q] [-r csv|json] windows.PLUGIN [--pid N]" },
  "vol.py": { tool: vol, summary: "the same Volatility 3 command line, by its script name" },
  MFTECmd: { tool: mftecmd, summary: "parse NTFS metadata: -f '$MFT' --csv /tmp (one row per file name and stream), --de ENTRY (one record in full), -f '$J' [-m '$MFT'] --csv /tmp (the USN journal)" },
  PECmd: { tool: pecmd, summary: "parse Windows prefetch files: -f FILE.pf, or -d DIR (-q for one line per file, -k extra keywords)" },
  "js-beautify": { tool: jsBeautify, summary: "format JavaScript for reading, never running it (-x also decodes printable \\xNN escapes in strings; -o /tmp/FILE)" },
  decode: { tool: decodeTool, summary: "CyberChef-style recipe: decode 'from-base64 | charcode -31' INPUT (or stdin); xor, from-hex, unescape; decode -l lists operations" },
  rip: { tool: regripper, summary: "RegRipper 3.0 over a registry hive: rip -r NTUSER.DAT -p PLUGIN (rip -l lists the plugins)" },
  "rip.pl": { tool: regripper, summary: "the same RegRipper command line, by its script name" },
  regripper: { tool: regripper, summary: "the same RegRipper command line, as Debian/Kali package it" },
  wp: { tool: wp, summary: "WP-CLI over the collected WordPress copy: wp user list, wp plugin list, wp option get NAME (--path=DIR)" },
  ldapsearch: { tool: ldapsearch, summary: "search an LDAP directory: ldapsearch -x [-H URI] [-D BINDDN -y PWFILE] [-b BASE] [-s base|one|sub] [-LLL] FILTER [ATTR...]" },
  "emldump.py": { tool: emldump, summary: "Didier Stevens' MIME analyser over a raw .eml: list the parts, -s N -d dumps part N decoded, -E '%SHA256%' hashes every part, -I lists the headers" },
  jq: { tool: jq, summary: "JSON processor (jq 1.7): jq [-c] [-r] [-s] [-n] [--arg NAME VALUE] FILTER [FILE...]; .Records[], select(), group_by, sort_by, unique, length, @tsv; decompress .gz first (zcat F | jq ...)" },
};
