/** Date formatting the way the GNU tools print it. The workstation runs in UTC. */

export const WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
export const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n: number) => String(n).padStart(2, "0");
const e2 = (n: number) => String(n).padStart(2, " ");

/** strftime subset, UTC: %a %b %e %d %m %Y %y %H %M %S %s %F %T %Z %z %j %u %w %p %I %n %t %%. */
export function strftime(fmt: string, d: Date): string {
  return fmt.replace(/%([a-zA-Z%])/g, (_m, c: string) => {
    switch (c) {
      case "a": return WD[d.getUTCDay()];
      case "A": return ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"][d.getUTCDay()];
      case "b": case "h": return MON[d.getUTCMonth()];
      case "B": return ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"][d.getUTCMonth()];
      case "e": return e2(d.getUTCDate());
      case "d": return p2(d.getUTCDate());
      case "m": return p2(d.getUTCMonth() + 1);
      case "Y": return String(d.getUTCFullYear());
      case "y": return p2(d.getUTCFullYear() % 100);
      case "H": return p2(d.getUTCHours());
      case "I": return p2(((d.getUTCHours() + 11) % 12) + 1);
      case "p": return d.getUTCHours() < 12 ? "AM" : "PM";
      case "M": return p2(d.getUTCMinutes());
      case "S": return p2(d.getUTCSeconds());
      case "s": return String(Math.floor(d.getTime() / 1000));
      case "F": return `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())}`;
      case "T": return `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`;
      case "R": return `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}`;
      case "Z": return "UTC";
      case "z": return "+0000";
      case "j": {
        const start = Date.UTC(d.getUTCFullYear(), 0, 1);
        return String(Math.floor((d.getTime() - start) / 86400000) + 1).padStart(3, "0");
      }
      case "u": return String(d.getUTCDay() || 7);
      case "w": return String(d.getUTCDay());
      case "n": return "\n";
      case "t": return "\t";
      case "%": return "%";
      default: return `%${c}`;
    }
  });
}

/** `date` default output: "Tue Nov 17 10:42:00 UTC 2026". */
export const dateDefault = (d: Date) => strftime("%a %b %e %H:%M:%S %Z %Y", d);

/** Parses what `date -d` and `find -newermt` accept here: ISO-ish, "Nov 17 03:05:52 2026", "@epoch". */
export function parseDateArg(s: string, now: Date): Date | null {
  const t = s.trim();
  if (/^@\d+$/.test(t)) return new Date(Number(t.slice(1)) * 1000);
  const iso = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?\s*(?:Z|UTC)?$/i.exec(t);
  if (iso) return new Date(Date.UTC(+iso[1], +iso[2] - 1, +iso[3], +(iso[4] ?? 0), +(iso[5] ?? 0), +(iso[6] ?? 0)));
  const sys = /^(?:[A-Za-z]{3}\s+)?([A-Za-z]{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s+(?:UTC\s+)?(\d{4}))?$/.exec(t);
  if (sys) {
    const mon = MON.indexOf(sys[1][0].toUpperCase() + sys[1].slice(1).toLowerCase());
    if (mon < 0) return null;
    return new Date(Date.UTC(sys[6] ? +sys[6] : now.getUTCFullYear(), mon, +sys[2], +sys[3], +sys[4], +(sys[5] ?? 0)));
  }
  const hm = /^(\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(t);
  if (hm) return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), +hm[1], +hm[2], +(hm[3] ?? 0)));
  if (/^today$/i.test(t)) return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  if (/^yesterday$/i.test(t)) return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - 1));
  if (/^now$/i.test(t)) return now;
  return null;
}
