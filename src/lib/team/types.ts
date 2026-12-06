// lapsed (staff view only): the member's access to the organisation expired — they can't act or mark ready.
export interface RosterMember { user_id: string; role: string; status: string; name: string; handle: string | null; lapsed?: boolean }
// schema_version ≥ 2: server-side lifecycle/presence, answer key off the wire (migration 0071).
// stack: the security products the session runs on — only the categories that differ from the company (QA L3).
export interface SessionMeta { id: string; company_id: string; difficulty: string; status: string; org_id: string; schema_version?: number; stack?: Record<string, string>;
  /** Where the team investigates (config.console). Absent on an EDR session read from an older server. */
  console?: "edr" | "sentinel";
  /** The organization the exercise runs as (its English name = domain); null on Live-SOC-company sessions. */
  tenant?: { name: string; domain: string; netbios: string; brand: string } | null;
  env?: { platforms: string[]; industry: string } | null;
  /** Staff only: concurrent attack count (null = by team size) and chosen storylines per slot. */
  attack_plan?: { count: number | null; slots: (string | null)[]; bonus?: boolean };
  /** The shift length the instructor picked (minutes); null = the difficulty default. */
  shift_min?: number | null;
  /** The response targets the exercise admin set (config.sla, default when unset); the report measures MTTD / MTTR against them. */
  sla?: { detectMin: number; respondMin: number } }
/** plays: a team admin seated as a player while the shift is open (Run and play): no answers until the end. */
export interface Me { id: string; is_staff: boolean; role: string | null; plays?: boolean }
export interface Ev { seq: number; type: string; actor_id: string | null; role: string | null; payload: Record<string, unknown>; occurred_at?: string }
export type Ioc = { type: string; value: string; source: "picked" | "manual" };

// Shared working-scope shape (T2 sets, T3 confirms) — G-10.
export type ScopeState = { hosts: string[]; users: string[]; techniques: string[]; confirmed: boolean; by: string | null } | null;
