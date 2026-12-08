/**
 * zeek-cut: columns of a Zeek ASCII (TSV) log by field NAME, read from standard
 * input, as the zeek-aux zeek-cut prints them. It honours each header block it
 * meets (#separator, #set_separator, #fields, #types), so logs of different
 * shapes can be piped through one invocation, and converts `time` columns with
 * -d / -u / -D / -U (or $ZEEK_CUT_TIMEFMT).
 */
import type { Tool } from "../context";
import { strftime } from "../time";

const USAGE = `zeek-cut [options] [<columns>]

Extracts the given columns from ASCII Zeek logs on standard input, and outputs
them to standard output. If no columns are given, all are selected.
By default, zeek-cut does not include format header blocks in the output.

Example: cat conn.log | zeek-cut -d ts id.orig_h id.orig_p

    -c       Include the first format header block in the output.
    -C       Include all format header blocks in the output.
    -m       Include the first format header blocks in the output in minimal view.
    -M       Include all format header blocks in the output in minimal view.
    -d       Convert time values into human-readable format.
    -D <fmt> Like -d, but specify format for time (see strftime(3) for syntax).
    -F <ofs> Sets a different output field separator character.
    -h       Show help.
    -n       Print all fields *except* those specified.
    -u       Like -d, but print timestamps in UTC instead of local time.
    -U <fmt> Like -D, but print timestamps in UTC instead of local time.

For time conversion option -d or -u, the format string can be specified by
setting an environment variable ZEEK_CUT_TIMEFMT.
`;

const DEFAULT_TIMEFMT = "%Y-%m-%dT%H:%M:%S%z";

/** "\x09" style escapes in a #separator line. */
const unescape = (s: string) => s.replace(/\\x([0-9a-fA-F]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));

export const zeekCut: Tool = (args, stdin, ctx) => {
  type Mode = "" | "c" | "C" | "m" | "M";
  let headerMode = "" as Mode;
  let convert = false, negate = false;
  let timefmt: string | null = null;
  let ofs: string | null = null;
  const cols: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h" || a === "--help") return { out: USAGE };
    // getopt_long permutes: options may follow the column names (zeek-cut ts uid -u).
    if (a.startsWith("-") && a.length > 1) {
      for (let j = 1; j < a.length; j++) {
        const c = a[j];
        if ("cCmM".includes(c)) headerMode = c as Mode;
        else if (c === "d" || c === "u") convert = true;
        else if (c === "n") negate = true;
        else if (c === "D" || c === "U" || c === "F") {
          const v = j + 1 < a.length ? a.slice(j + 1) : args[++i];
          if (v === undefined) return { out: "", err: `zeek-cut: option requires an argument -- '${c}'\n${USAGE}`, code: 1 };
          if (c === "F") { if (v.length !== 1) return { out: "", err: "zeek-cut: field separator must be a single character\n", code: 1 }; ofs = v; }
          else { convert = true; timefmt = v; }
          break;
        } else return { out: "", err: `zeek-cut: invalid option -- '${c}'\n${USAGE}`, code: 1 };
      }
      continue;
    }
    cols.push(a);
  }
  if (stdin === null) {
    return { out: "", err: "zeek-cut: reads a Zeek log on standard input, for example: cat conn.log | zeek-cut ts uid   or   zeek-cut ts uid < conn.log\n", code: 1 };
  }
  const fmt = timefmt ?? ctx.state.vars?.ZEEK_CUT_TIMEFMT ?? DEFAULT_TIMEFMT;

  let sep = "\t", setSep = ",";
  let fields: string[] = [], types: string[] = [];
  let idx: number[] = [];
  let blocks = 0;
  let headerBuf: string[] = [];
  const out: string[] = [];
  const outSep = () => ofs ?? sep;

  const select = () => {
    if (!cols.length) return fields.map((_f, i) => i);
    if (negate) return fields.map((_f, i) => i).filter(i => !cols.includes(fields[i]));
    return cols.map(c => fields.indexOf(c));
  };
  const flushHeader = () => {
    if (!headerBuf.length) return;
    blocks++;
    const show = headerMode === "C" || headerMode === "M" || ((headerMode === "c" || headerMode === "m") && blocks === 1);
    if (show) {
      if (headerMode === "m" || headerMode === "M") out.push(idx.map(i => (i < 0 ? "" : fields[i])).join(outSep()));
      else {
        for (const h of headerBuf) {
          // zeek-cut.c output_indexes(): the rewritten #fields/#types lines use the output separator,
          // and a column the log does not have prints nothing between its separators.
          if (h.startsWith("#fields")) out.push(["#fields", ...idx.map(i => (i < 0 ? "" : fields[i]))].join(outSep()));
          else if (h.startsWith("#types")) out.push(["#types", ...idx.map(i => (i < 0 ? "" : convert && types[i] === "time" ? "string" : types[i]))].join(outSep()));
          else out.push(h);
        }
      }
    }
    headerBuf = [];
  };

  for (const line of stdin.split("\n")) {
    if (line === "") continue;
    if (line.startsWith("#")) {
      if (line.startsWith("#separator")) {
        const m = /^#separator[ \t](.*)$/.exec(line);
        if (m) sep = unescape(m[1]);
      } else {
        const parts = line.split(sep);
        if (parts[0] === "#set_separator") setSep = parts[1] ?? ",";
        if (parts[0] === "#fields") { fields = parts.slice(1); idx = select(); }
        if (parts[0] === "#types") types = parts.slice(1);
      }
      if (line.startsWith("#close")) { if (headerMode === "C") out.push(line); continue; }
      headerBuf.push(line);
      continue;
    }
    flushHeader();
    if (!fields.length) { fields = line.split(sep).map((_x, i) => String(i + 1)); idx = select(); }
    const vals = line.split(sep);
    out.push(idx.map(i => {
      if (i < 0) return "";
      const v = vals[i] ?? "";
      // output_time(): digits, then a decimal point; anything else is printed unchanged.
      if (convert && types[i] === "time" && /^\d+\.\d*$/.test(v)) return strftime(fmt, new Date(Math.floor(Number(v)) * 1000));
      return v;
    }).join(outSep()));
  }
  void setSep;
  return { out: out.length ? out.join("\n") + "\n" : "" };
};
