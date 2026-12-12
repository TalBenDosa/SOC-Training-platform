/**
 * The solo Live Feed's ordinary noise, drawn from the company pool (pure, no React).
 *
 * R8 (docs/LOG-REALISM-STANDARD.md): repeated benign rows are drawn fresh, never copied. The small
 * company pools (QuantumBank has about twenty ordinary rows) cycle within one shift, and the feed used
 * to show the same "security-admin added n.schulz to Core-Banking-DB-Admins" three times, and the
 * same mail three times. Now:
 *  - a one-off action (an account or group change, a mail, a ticket, a policy change) appears at most
 *    once per shift;
 *  - recurring telemetry (a sign-in, a process start, a connection, a DNS lookup, a VPN session) comes
 *    back as the same activity by ANOTHER person of the company, on that person's own machine.
 * R3: the swap is whole. The old feed changed only `user_email` and the prose ("raw fields left
 * intact"), so a row named one person and its record another. A variant replaces the person in every
 * form (mail address, login name, display name) across the whole row, and their workstation and its
 * address with the new person's own. A row that carries an authored SID, or a person with no known
 * name or machine where one is needed, is never varied (it is simply not repeated).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { isRehomeablePerson } from "@/lib/sim/nonHuman";
import { isPeerAddressedRecord } from "@/lib/sim/peerRecords";
import { hostOsFromRows } from "@/lib/sim/hostOs";
import { COMPANY_ASSETS, companyHostOs, type HostOs } from "@/lib/sim/companyProfilesMeta";
import { withCanonicalPids } from "@/lib/logs/native";
import { threadOf, withThread } from "@/lib/logs/native/sources/edr-normalize";

/** Telemetry a company produces over and over: a second occurrence is another instance, not a copy. */
export const RECURRING_TYPES = new Set([
  "auth_success", "auth_failure", "mfa_challenge", "mfa_denied", "process_create", "net_connection",
  "net_blocked", "dns_query", "vpn_login", "vpn_logout", "vpn_failed", "file_access", "sharepoint_access",
  "cloud_api_call", "http_request", "kerberos_tgt", "kerberos_tgs",
]);

export const isOnceOnlyNoise = (e: TelemetryEvent) =>
  !!(e.it_verify_result || e.fp_explanation || e.expected_verdict === "fp");

const PRIVATE = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/;
const HOSTISH = new Set(["edr", "sysmon", "av", "windows_security", "linux_audit", "firewall", "proxy", "dns"]);
const SERVERISH = /^(srv|svr|server|prod|db|web|app|sql|dc)[-_]|[-_](dc|fs|srv|sql|db|file|exch|app|web)[-_]?\d*$/i;
/** The pool row a shown row was drawn from (a variant is `<id>_v<n>`). */
const baseIdOf = (id: string) => id.replace(/_v\d+$/, "");
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function replaceAll(value: unknown, pairs: [RegExp, string][]): unknown {
  if (typeof value === "string") { let out = value; for (const [re, to] of pairs) out = out.replace(re, to); return out; }
  if (Array.isArray(value)) return value.map(v => replaceAll(v, pairs));
  if (value && typeof value === "object") {
    const o: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) o[k] = replaceAll(v, pairs);
    return o;
  }
  return value;
}

interface Person { email: string; name?: string; home?: string; user?: TelemetryEvent["user"]; title?: string }

/**
 * The kind of work a person does, from their job title: a row a re-homed person runs must be work they do (an
 * admin's RDP to the file server, a developer's rclone of build artifacts, a DevOps engineer's docker pull on the
 * production server never land on a risk analyst, a lawyer or a nurse: that would be the alert, not the noise).
 */
type RoleGroup = "tech" | "clinical" | "business";
const TECH_TITLE = /\b(it|admin\w*|devops|sre|engineer\w*|developer|dev|security|soc|network\w*|platform|cloud|sysadmin|infrastructure|dba|database|architect|helpdesk|service desk|support engineer)\b/i;
const CLINICAL_TITLE = /\b(doctor|physician|nurs\w*|cardiolog\w*|radiolog\w*|clinical|clinician|surgeon|pharmac\w*|medic\w*|resident|icu|ward|oncolog\w*|patholog\w*)\b/i;
function roleGroupOf(title: string | undefined, email: string): RoleGroup | undefined {
  if (title && TECH_TITLE.test(title)) return "tech";
  if (title && CLINICAL_TITLE.test(title)) return "clinical";
  if (title) return "business";
  return /^dr\./i.test(email) ? "clinical" : undefined;
}
/** Work only one job does at a business desk (a trader's Bloomberg, a quant's repository, a cloud console): same title only. */
const JOB_TOOL = /\b(repo|repository|git|vs ?code|visual studio|docker|kubectl|terraform|python|node\.exe|powershell|wsl|ssh|rdp|putty|wireshark|ec2|aws|azure portal|key ?vault|backtest|bloomberg|swift|payroll|azure policy|compliance scan)\b/i;
/** A business desk's own tool (a trading terminal, the payment network, payroll): never IT's daily work. */
const DESK_TOOL = /\b(backtest|bloomberg|swift|payroll)\b/i;
/** A person's title: what the company's rows show, else the roster, else the seat the company gives them. */
function titleOf(p: Person): string | undefined {
  const t = p.title ?? p.user?.title;
  if (t) return t;
  const [local, domain] = p.email.toLowerCase().split("@");
  const co = Object.values(COMPANY_ASSETS).find(a => a.domain === domain);
  const r = co?.roster.find(x => x.name.toLowerCase() === local);
  if (r) return r.title;
  const seat = co?.seats ? (Object.entries(co.seats) as [string, { user: string }[]][]).find(([, xs]) => xs.some(x => x.user.toLowerCase() === local))?.[0] : undefined;
  return seat === "developer" ? "Developer" : seat === "it" ? "IT" : seat === "finance" ? "Finance" : undefined;
}

export class NoiseDeck {
  private deck: TelemetryEvent[] = [];
  private pos = 0;
  private cycle = 0;
  private seenOnce = new Set<string>();
  private usedOneOff = new Set<string>();
  private variants = 0;
  private people: Person[] = [];
  private byEmail = new Map<string, Person>();
  private hostIp = new Map<string, string>();
  private hostOsMemo = new Map<string, HostOs | undefined>();
  /** Pool row id -> the people it has already been shown for this shift. */
  private usedPeople = new Map<string, Set<string>>();

  /** Hosts of the attacks dealt so far: no alarming row (a decoy, medium or worse, a block) lands on them. */
  private avoid = new Set<string>();
  /** VAR-009: the host each pid of this shift's noise already ran on. */
  private pidHost = new Map<number, string>();
  private instances = 0;
  /** VAR-A02: this training's own process instances (a pid is minted per process start, so per training). */
  private salt = "";
  /** VAR-A02: how often each pool row was shown this training. */
  private drawn = new Map<string, number>();
  private capRaise = 0;

  /**
   * `companyId` (the solo shift): every process of the training is its own instance, keyed by the training's seed
   * (VAR-009, VAR-A02), so no pid comes back in the next training; a recurring row is run by a person of the
   * company drawn per training (the authored person is one of them); and no pool row fills the feed (MAX_PER_ROW).
   * Without it (Team Training's deck) rows keep their pool pids and people, as before.
   */
  constructor(private pool: TelemetryEvent[], private rnd: () => number = Math.random, private companyId?: string) {
    this.learnCompany();
    if (companyId) this.salt = Math.floor(rnd() * 2 ** 32).toString(36);
    this.deck = this.shuffle(pool.filter(e => !isOnceOnlyNoise(e)));
  }

  /** VAR-A02: a recurring pool row is shown at most this often in one training while the pool has rows shown less. */
  static readonly MAX_PER_ROW = 4;
  /** VAR-A02: the share of first draws a solo training moves to another person of the company. */
  static readonly REHOME_FIRST = 0.85;

  /** The first `n` rows of a fresh shift (diverse sources: drawn from a shuffle of the whole pool). */
  backfill(n: number): TelemetryEvent[] {
    // The opening rows obey avoidAlarmsOn too: a decoy on the attack's desk reads as the incident from the first minute.
    const pick = this.shuffle(this.pool).filter(e => !this.blocked(e)).slice(0, n);
    for (const e of pick) this.markUsed(e);
    const taken = new Set(pick.map(e => e.id));
    this.deck = this.deck.filter(e => !taken.has(e.id)).concat(this.deck.filter(e => taken.has(e.id)));
    return pick.map(e => this.issue(e, false));
  }

  /**
   * Keep alarming noise off these hosts from now on (the hosts of an attack just dealt): a decoy export or a medium
   * alert on the very desk of the running attack reads as part of the incident, and the trainee cannot tell them apart.
   */
  avoidAlarmsOn(hosts: Iterable<string | null | undefined>): void {
    for (const h of hosts) if (h) this.avoid.add(h.toLowerCase());
  }

  /** Is this one of the hosts the dealt attacks keep quiet (ENG-005: no benign EDR alert lands on it either)? */
  isAvoided(host: string | null | undefined): boolean {
    return !!host && this.avoid.has(host.toLowerCase());
  }

  /**
   * VAR-009: a row as this shift shows it. A repeated row is another run of its process, so it gets a pid of its
   * own (the native engine's instance key with a new instance, so the row, its record, its text and the EDR alert
   * on it agree), and no pid ever runs on two machines in one shift.
   */
  private issue(e: TelemetryEvent, _repeat: boolean): TelemetryEvent {
    if (this.companyId) this.drawn.set(baseIdOf(e.id), (this.drawn.get(baseIdOf(e.id)) ?? 0) + 1);
    const pid = e.process?.pid;
    if (!this.companyId || typeof pid !== "number" || !e.hostname) return e;
    const host = e.hostname.toLowerCase();
    // VAR-A02: a first draw is a process start of this training too (its pool pid would come back every training).
    const t = threadOf(e);
    const unpin = (p?: { shownPid?: number }) => { if (!p) return p; const { shownPid: _s, ...rest } = p; return rest; };
    let out = e;
    for (let k = 0, prev: number | undefined; k < 8; k++) {
      out = withCanonicalPids(withThread(e, { ...t, proc: { ...unpin(t?.proc), inst: `${this.salt}n${++this.instances}` }, parent: unpin(t?.parent) }), this.companyId);
      const p = out.process?.pid;
      // A boot or logon-session process (svchost, explorer) is one per host whatever the instance: its pid stays.
      if (typeof p !== "number" || !this.pidHost.has(p) || p === prev) break;
      prev = p;
    }
    if (typeof out.process?.pid === "number") this.pidHost.set(out.process.pid, host);
    return out;
  }

  private publicClient(e: TelemetryEvent): boolean {
    return [e.src_ip, e.dst_ip].some(ip => !!ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && !PRIVATE.test(ip));
  }

  private blocked(e: TelemetryEvent): boolean {
    if (!this.avoid.size || !e.hostname || !this.avoid.has(e.hostname.toLowerCase())) return false;
    return ["medium", "high", "critical"].includes(String(e.severity)) || /blocked|ids_/.test(e.event_type)
      || (e.expected_verdict === "fp" && !!e.fp_explanation);
  }

  /** The next ordinary row: now and then an unsent once-only training row, else the deck. */
  next(): TelemetryEvent | null {
    if (this.rnd() < 0.10) {
      const unsent = this.pool.filter(e => isOnceOnlyNoise(e) && !this.seenOnce.has(e.id) && !this.blocked(e));
      if (unsent.length > 0) { const e = unsent[Math.floor(this.rnd() * unsent.length)]; this.markUsed(e); return this.issue(e, false); }
    }
    if (this.deck.length === 0) return null;
    // Bounded: two full passes cannot all be unusable unless the pool has nothing recurring.
    for (let tries = 0; tries < this.deck.length * 2 + 2; tries++) {
      if (this.pos >= this.deck.length) { this.deck = this.shuffle(this.deck); this.pos = 0; this.cycle++; }
      const e = this.deck[this.pos++];
      if (this.blocked(e)) continue;
      const oneOff = !RECURRING_TYPES.has(e.event_type);
      if (oneOff) {
        if (this.usedOneOff.has(e.id)) continue;
        this.markUsed(e);
        return this.issue(e, false);
      }
      // A full pass found every usable row at its cap: the cap rises by one for the rest of the training, so the
      // repeats spread over the whole pool instead of piling on one row.
      if (tries === this.deck.length) this.capRaise++;
      if (this.companyId && (this.drawn.get(e.id) ?? 0) >= NoiseDeck.MAX_PER_ROW + this.capRaise) continue;
      if (this.cycle === 0 && !this.usedOneOff.has(e.id)) {
        this.markUsed(e);
        // VAR-A02: who runs it differs per training (the authored person is one of the company's people).
        if (this.companyId && this.rnd() < NoiseDeck.REHOME_FIRST) {
          const v = this.variant(e);
          if (v && !this.blocked(v)) return this.issue(v, false);
        }
        return this.issue(e, false);
      }
      const v = this.variant(e);
      if (v && !this.blocked(v)) return this.issue(v, true);
      // Nobody else of the company does this work (a role only its own person holds): that person does it again,
      // as another run of the process, inside the row's cap.
      // A row from a public client address (a VPN connect from home) is left out: its record has no instance id of
      // its own, so it would be a copy.
      if (!v && this.companyId && isRehomeablePerson(e.user_email) && !this.publicClient(e)) {
        this.variants++;
        return this.issue({ ...e, id: `${e.id}_v${this.variants}` }, true);
      }
    }
    return null;
  }

  private markUsed(e: TelemetryEvent) {
    if (isOnceOnlyNoise(e)) this.seenOnce.add(e.id);
    this.usedOneOff.add(e.id);
  }

  private shuffle<T>(arr: T[]): T[] {
    const a = [...arr];
    for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(this.rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
    return a;
  }

  /** Who works here, under what name, at which machine, and each machine's own address. */
  private learnCompany() {
    const hostUsers = new Map<string, Map<string, number>>();
    const ipCounts = new Map<string, Map<string, number>>();
    for (const e of this.pool) {
      const u = e.user_email;
      if (isRehomeablePerson(u)) {
        const p = this.byEmail.get(u) ?? { email: u };
        if (!p.name && e.user?.full_name) p.name = e.user.full_name;
        if (!p.user && e.user) p.user = e.user;
        if (!p.title && e.user_title) p.title = e.user_title;
        if (!this.byEmail.has(u)) { this.byEmail.set(u, p); this.people.push(p); }
        if (e.hostname && !SERVERISH.test(e.hostname)) {
          const m = hostUsers.get(e.hostname) ?? new Map<string, number>();
          m.set(u, (m.get(u) ?? 0) + 1); hostUsers.set(e.hostname, m);
        }
      }
      const inbound = (e.network as { direction?: string } | undefined)?.direction === "inbound";
      if (e.hostname && e.src_ip && PRIVATE.test(e.src_ip) && HOSTISH.has(e.source) && !inbound && !isPeerAddressedRecord(e)) {
        const m = ipCounts.get(e.hostname) ?? new Map<string, number>();
        m.set(e.src_ip, (m.get(e.src_ip) ?? 0) + 1); ipCounts.set(e.hostname, m);
      }
    }
    for (const [h, m] of ipCounts) this.hostIp.set(h, [...m].sort((a, b) => b[1] - a[1])[0][0]);
    // A machine is a person's home when they are its main user; one home per person.
    const claimed = new Set<string>();
    const ranked = [...hostUsers].map(([h, m]) => [h, [...m].sort((a, b) => b[1] - a[1])[0]] as const).sort((a, b) => b[1][1] - a[1][1]);
    for (const [h, [u]] of ranked) {
      const p = this.byEmail.get(u);
      if (p && !p.home && !claimed.has(h)) { p.home = h; claimed.add(h); }
    }
  }

  /** The OS a machine runs: the company's registry when it keeps one, else what the pool's rows show. */
  private osOf(h: string, domain: string): HostOs | undefined {
    const key = `${domain}|${h}`;
    if (this.hostOsMemo.has(key)) return this.hostOsMemo.get(key);
    const co = Object.keys(COMPANY_ASSETS).find(c => COMPANY_ASSETS[c].domain === domain);
    const os = co && COMPANY_ASSETS[co].hostOs ? companyHostOs(co, h) : hostOsFromRows(h, this.pool);
    this.hostOsMemo.set(key, os);
    return os;
  }

  /** The same recurring activity by another person of the company, on their own machine. */
  private variant(e: TelemetryEvent): TelemetryEvent | null {
    const old = e.user_email;
    if (!isRehomeablePerson(old)) return null;
    const text = JSON.stringify(e);
    if (/S-1-5-21-/.test(text)) return null;
    const from = this.byEmail.get(old);
    const onHome = !!(e.hostname && from?.home && e.hostname === from.home);
    if (e.hostname && !onHome && !SERVERISH.test(e.hostname)) return null;   // someone else's desk: not ours to move
    // A public client address is where that person was (home, hotel, mobile): another person is never there.
    if ((e.src_ip && !PRIVATE.test(e.src_ip)) || (e.dst_ip && !PRIVATE.test(e.dst_ip) && e.source === "vpn")) return null;
    // Only someone who does that kind of work: an engineer's or admin's row goes to IT and engineering staff, a job
    // tool (a policy scan, a cloud console, RDP, a trading terminal) to IT staff or the same job, a server's row to
    // the same kind of staff; ordinary desk work (an unlock, a meeting, a mail) to anyone.
    const group = from ? roleGroupOf(titleOf(from), old) : undefined;
    const text0 = e.description ?? "";
    const onServer = !!e.hostname && SERVERISH.test(e.hostname);
    if (!group && onServer) return null;
    const sameWork = (p: Person) => {
      const g = roleGroupOf(titleOf(p), p.email);
      if (group === "tech") return g === "tech";
      const sameTitle = !!titleOf(p) && titleOf(p)!.toLowerCase() === titleOf(from!)?.toLowerCase();
      if (DESK_TOOL.test(text0)) return sameTitle;
      if (JOB_TOOL.test(text0)) return g === "tech" || sameTitle;
      if (onServer) return g === group || g === "tech";
      return true;
    };
    const needsName = !!(from?.name && text.includes(from.name));
    const namesDesk = !onHome && !!from?.home && new RegExp(`(?<![A-Za-z0-9_-])${esc(from.home)}(?![A-Za-z0-9_-])`).test(text);
    const rowOs = onHome ? this.osOf(e.hostname!, old.split("@")[1]) : undefined;
    const cands = this.people.filter(p => p.email !== old && p.email.split("@")[1] === old.split("@")[1]
      && sameWork(p)
      // A server's record that names the person's own desk (a DC's Kerberos row "from WS-MED-022") moves with them
      // to their own desk: someone with no desk of their own cannot take it.
      && (!namesDesk || (!!p.home && p.home !== from!.home && (!this.hostIp.has(from!.home!) || this.hostIp.has(p.home))))
      && (!onHome || (p.home && this.hostIp.has(p.home) === this.hostIp.has(e.hostname!)))
      // A MacBook's process row moves to another Mac, never onto a Windows desk.
      && (!onHome || !rowOs || [undefined, rowOs].includes(this.osOf(p.home!, p.email.split("@")[1])))
      && (!needsName || !!p.name));
    if (cands.length === 0) return null;
    // People this row has not shown yet come first, so a repeat is a new instance, not a copy.
    const used = this.usedPeople.get(e.id) ?? this.usedPeople.set(e.id, new Set([old])).get(e.id)!;
    const unused = cands.filter(p => !used.has(p.email));
    const pickFrom = unused.length ? unused : cands;
    const to = pickFrom[Math.floor(this.rnd() * pickFrom.length)];
    used.add(to.email);
    const pairs: [RegExp, string][] = [];
    const word = (s: string) => new RegExp(`(?<![A-Za-z0-9._-])${esc(s)}(?![A-Za-z0-9_-])`, "g");
    pairs.push([new RegExp(esc(old), "gi"), to.email]);
    pairs.push([word(old.split("@")[0]), to.email.split("@")[0]]);
    // The same login squashed the way Windows and SAM names write it ("MC\lwillems", "lwillems$"): that person too.
    const squash = (s: string) => s.replace(/[._]/g, "");
    const oldSq = squash(old.split("@")[0]), toSq = squash(to.email.split("@")[0]);
    if (oldSq !== old.split("@")[0] && oldSq.length >= 4) {
      pairs.push([word(oldSq), toSq]);
      pairs.push([word(oldSq.toUpperCase()), toSq.toUpperCase()]);
    }
    if (needsName && from?.name && to.name) pairs.push([new RegExp(esc(from.name), "g"), to.name]);
    if ((onHome || namesDesk) && to.home) {
      const desk = onHome ? e.hostname! : from!.home!;
      pairs.push([word(desk), to.home]);
      const a = this.hostIp.get(desk), b = this.hostIp.get(to.home);
      if (a && b) pairs.push([new RegExp(`(?<![\\d.])${esc(a)}(?![\\d])`, "g"), b]);
    }
    const { id, ts, ...rest } = e;
    const moved = replaceAll(rest, pairs) as Omit<TelemetryEvent, "id" | "ts">;
    this.variants++;
    const out = { ...moved, id: `${id}_v${this.variants}`, ts } as TelemetryEvent;
    // The person's own job, not the previous one's (a title is not a name, so the swap above leaves it).
    if (out.user_title !== undefined) out.user_title = to.title ?? to.user?.title;
    if (out.user) out.user = to.user ? { ...to.user } : { ...out.user, title: to.title, department: undefined };
    return out;
  }
}
