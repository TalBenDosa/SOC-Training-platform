/**
 * GNU-style option parsing for the built-ins: combined short flags (-inv),
 * values attached or separate (-n5, -n 5), long options (--count, --max-count=3),
 * "--" to end options, and operands anywhere (GNU permutes them).
 */

export interface OptSpec {
  /** Short flags without a value, e.g. "ivcnoh". */
  flags?: string;
  /** Short options that take a value, e.g. "efABCm". */
  values?: string;
  /** Long option -> short letter it aliases (with "=" suffix when it takes a value). */
  long?: Record<string, string>;
  /** Accept "-5" style numbers (head/tail); stored as opts.num. */
  numeric?: boolean;
  /** Stop parsing options at the first operand (awk, find). */
  stopAtOperand?: boolean;
}

export interface Parsed {
  /** Every occurrence, in order: [letter, value?]. */
  list: [string, string | undefined][];
  operands: string[];
  num?: string;
  error?: string;
}

export function parseOpts(cmd: string, args: string[], spec: OptSpec): Parsed {
  const flags = spec.flags ?? "", values = spec.values ?? "";
  const out: Parsed = { list: [], operands: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { out.operands.push(...args.slice(i + 1)); break; }
    if (a.startsWith("--") && a.length > 2) {
      const [name, val] = a.slice(2).split(/=(.*)/s, 2) as [string, string | undefined];
      const target = spec.long?.[name] ?? spec.long?.[`${name}=`];
      if (!target) { out.error = `${cmd}: unrecognized option '${a}'`; return out; }
      const takes = !!spec.long?.[`${name}=`];
      if (takes) {
        const v = val ?? args[++i];
        if (v === undefined) { out.error = `${cmd}: option '--${name}' requires an argument`; return out; }
        out.list.push([target, v]);
      } else out.list.push([target, undefined]);
      continue;
    }
    if (a.startsWith("-") && a.length > 1) {
      if (spec.numeric && /^-\d+$/.test(a)) { out.num = a.slice(1); continue; }
      for (let j = 1; j < a.length; j++) {
        const c = a[j];
        if (values.includes(c)) {
          const v = j + 1 < a.length ? a.slice(j + 1) : args[++i];
          if (v === undefined) { out.error = `${cmd}: option requires an argument -- '${c}'`; return out; }
          out.list.push([c, v]);
          break;
        }
        if (flags.includes(c)) { out.list.push([c, undefined]); continue; }
        if (spec.numeric && /\d/.test(c)) { out.num = a.slice(j); break; }
        out.error = `${cmd}: invalid option -- '${c}'`;
        return out;
      }
      continue;
    }
    out.operands.push(a);
    if (spec.stopAtOperand) { out.operands.push(...args.slice(i + 1)); break; }
  }
  return out;
}

export const has = (p: Parsed, c: string) => p.list.some(([k]) => k === c);
export const last = (p: Parsed, c: string) => { for (let i = p.list.length - 1; i >= 0; i--) if (p.list[i][0] === c) return p.list[i][1]; return undefined; };
export const all = (p: Parsed, c: string) => p.list.filter(([k]) => k === c).map(([, v]) => v ?? "");
