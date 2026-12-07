"use client";
/**
 * Team-SOC training, index (Phase 0.3). A team admin (an org_admin, or the platform
 * owner; owner decision 2026-11) sees the Session Builder (pick a
 * company + difficulty + optional storyline, invite org members with roles);
 * everyone sees the sessions they belong to and can enter the lobby. An org instructor
 * sees only the sessions they are seated in, and a line saying the admin runs exercises. The exercise
 * itself lives at /team/[id].
 *
 * Exercise-report #18: the builder now says exactly why "Create & open lobby" is
 * disabled (builderStatus), searches the roster, names the org it invites from
 * (candidates are scoped server-side to the caller's org — /api/team/candidates),
 * shows a loading state instead of a false "No active members", and lets staff
 * pin the storyline (team_sessions.scenario_id, already in the schema).
 */
import { parseTenant, TENANT_TEMPLATE } from "@/lib/team/tenant";
import { useEffect, useMemo, useState } from "react";
import { StackPicker, stackDelta } from "@/components/training/StackPicker";
import { EnvironmentPicker } from "@/components/training/EnvironmentPicker";
import { DEFAULT_ENV, type Platform, type TeamEnv } from "@/lib/team/environment";
import { teamLoad, SHIFT_CHOICES } from "@/lib/team/load";
import { defaultSlaFor, slaChoicesFor, type SlaTargets } from "@/lib/team/sla";
import { MAX_ATTACKS } from "@/lib/team/attackPlan";
import type { Stack } from "@/lib/logs/native/stack";
import { CONSOLE_CHOICES, envForConsole, stackForConsole, type InvestigationConsole } from "@/lib/team/investigationConsole";
import { ISOLATION_POLICIES, type IsolationPolicy } from "@/lib/team/isolationApproval";
import type { OwnerPlaySeat } from "@/lib/team/ownerPlays";

/** What an XDR session fixes in the product picker, and why (the XDR console is a Microsoft Sentinel workspace). */
const XDR_LOCKS = {
  edr: "Fixed by XDR: it reads endpoint activity from Defender for Endpoint.",
  idp: "Fixed by XDR: sign-ins come from Entra ID.",
  collab: "Fixed by XDR: mail and files come from Microsoft 365.",
  email_security: "Fixed by XDR: mail security comes from Defender for Office 365.",
  dns: "Fixed by XDR: DNS comes from Windows DNS.",
  waf: "Fixed by XDR: web traffic comes from Azure WAF.",
  web_server: "Fixed by XDR: the web server is IIS.",
};
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Topbar } from "@/components/nav/Topbar";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { usePageTitle } from "@/lib/hooks/usePageTitle";
import { useBrand } from "@/lib/brand/BrandContext";
import { contactLine } from "@/lib/brand/brand";
import { quotaMessage } from "@/lib/team/quota";
import { useOrgContext } from "@/lib/auth/useOrgContext";
import { COMPANY_PROFILES } from "@/lib/sim/companyProfilesMeta";
import { Users, Plus, Loader2, AlertTriangle, ChevronRight, Radio, Search, Building2, FileText, ArrowLeft } from "lucide-react";
import { ChoiceDoor } from "./_components/ChoiceDoor";
import { groupByCategory, type StoryCategory } from "@/lib/team/storyCategory";
import { builderStatus, filterCandidates, looksLikeEmail, MAX_INVITES, type Candidate } from "./_lib/builder";
import { teamIndexGate } from "./_lib/gating";
import { reconcileSlots } from "./_lib/storyPlatforms";

type Diff = "easy" | "medium" | "hard";
// Team role set: T1, T2 and T3 take MANY players; the SOC Manager is single-seat.
const PLAY_ROLES = [
  { id: "t1", label: "Tier-1 Triage" }, { id: "t2", label: "Tier-2 Investigator" },
  { id: "t3", label: "Tier-3 Investigator" }, { id: "mgr", label: "SOC Manager" },
];
const SINGLE_SEAT = new Set(["mgr"]); // at most one participant
const ORG_ROLE_LABEL: Record<string, string> = { org_admin: "admin", instructor: "instructor", student: "student" };

interface SessionRow {
  id: string; company_id: string; tenant_name?: string | null; difficulty: string; status: string; created_at: string;
  my_role: string | null; player_count: number; ready_count: number;
}
interface OrgInfo { id: string; name: string; is_root: boolean; team_quota?: { limit: number | null; used: number; remaining: number | null } }
/** `needs`: the platforms the storyline needs beyond the Environment sent (server-computed; [] = it fits as is). */
interface Storyline { id: string; title: string; complexity: string; steps: number; category: StoryCategory; needs?: Platform[] }
/** An attack slot switched off (attacks 2–3). */
const OFF = "__off__";

/** Seat names as players read them (the list showed raw codes such as t3 / mgr). */
const SEAT_LABEL: Record<string, string> = { t1: "Tier-1", t2: "Tier-2", t3: "Tier-3", mgr: "SOC Manager", manager: "SOC Manager", observer: "observer" };
/** When the exercise was created, so finished reports can be told apart. */
const fmtDay = (iso: string) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? "" : d.toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }); };

const STATUS_STYLE: Record<string, string> = {
  lobby: "border-neon-amber/40 bg-neon-amber/10 text-neon-amber",
  running: "border-neon-green/40 bg-neon-green/10 text-neon-green",
  paused: "border-cyber-500/40 bg-cyber-500/10 text-cyber-300",
  ended: "border-slate-600 bg-slate-800/60 text-slate-400",
  debriefed: "border-slate-600 bg-slate-800/60 text-slate-400",
};

export default function TeamIndexPage() {
  usePageTitle("Team training");
  const brand = useBrand();
  const router = useRouter();
  const { isPlatformAdmin, orgRole, orgName, orgId } = useOrgContext();
  // Only a team admin (org_admin of this org, or the platform owner) opens a lobby
  // (POST /api/team/sessions → requireTeamAdmin), so only they get the builder.
  const { canCreate, adminOnlyNote, emptyText } = teamIndexGate({ isPlatformAdmin, orgRole, orgId });

  const [sessions, setSessions] = useState<SessionRow[]>([]);
  const [loading, setLoading] = useState(true);
  // A team admin first chooses (Tal, 2026-12-07): a new exercise, or the reports of finished ones.
  const [view, setView] = useState<"choose" | "new" | "reports">("choose");
  const [error, setError] = useState<string | null>(null);

  // builder state
  // The exercise runs as the instructor's own organization: its English name is the domain
  // (acme → acme.com); employees, roles and every log are generated under it. Its environment
  // (platforms it runs, industry) and products decide the attacks drawn — the Live-SOC companies
  // stay on the dashboard.
  const company = TENANT_TEMPLATE;
  const [orgNameInput, setOrgNameInput] = useState("");
  const tenantCheck = orgNameInput.trim() ? parseTenant(orgNameInput) : null;
  const tenant = tenantCheck && !("error" in tenantCheck) ? tenantCheck : null;
  const [difficulty, setDifficulty] = useState<Diff>("medium");
  const [storylines, setStorylines] = useState<Storyline[] | null>(null);
  // picker options grouped by attack category (Phishing, Identity, AI, ...) instead of one long list
  // The list shows only the storylines this Environment runs: changing the Environment changes the list.
  const fitting = useMemo(() => (storylines ?? []).filter(s => !s.needs?.length), [storylines]);
  const storyGroups = useMemo(() => groupByCategory(fitting), [fitting]);
  // The attack plan: three attack slots, each a chosen storyline, "" = a random pick at start,
  // or OFF = no attack. A slot the instructor hasn't touched follows the team size (load.ts).
  const [slots, setSlots] = useState<string[]>(["", "", ""]);
  const [touched, setTouched] = useState<boolean[]>([false, false, false]);
  // One more random attack, released only once the team has caught every planned one.
  const [bonusAttack, setBonusAttack] = useState(true);
  // How long the live shift runs; the timeline is built to fit it (attacks all start in the first half).
  const [shiftMin, setShiftMin] = useState<number>(30);
  // The response targets the report measures (the log pace is set live, once the shift runs).
  const [sla, setSla] = useState<SlaTargets>(() => defaultSlaFor(30));
  // QA L3: a chosen storyline that stops fitting (environment / difficulty / products changed)
  // falls back to Random — and the builder SAYS so instead of clearing it silently.
  const [storyNote, setStoryNote] = useState<string | null>(null);
  // Security products the session runs on (spec §3); empty = the company's own.
  const [stack, setStack] = useState<Stack>({});
  const [investigationConsole, setInvestigationConsole] = useState<InvestigationConsole>("edr");
  // Who may isolate a host: the senior on shift approves each request (default), or every analyst isolates alone.
  const [isolation, setIsolation] = useState<IsolationPolicy>("senior");
  // Run and play (Tal 2026-12-06): the admin who opens the exercise may also play in it, and choose the
  // attacks or have them picked at random and hidden from them.
  const [ownerSeat, setOwnerSeat] = useState<"run" | OwnerPlaySeat>("run");
  const [hideAttacks, setHideAttacks] = useState(true);
  const hiding = ownerSeat !== "run" && hideAttacks;
  const chosenStack = stackForConsole(stack, investigationConsole);
  const stackParam = JSON.stringify(stackDelta(company, chosenStack));
  const [env, setEnv] = useState<TeamEnv>({ ...DEFAULT_ENV, platforms: [...DEFAULT_ENV.platforms] });
  const chosenEnv = envForConsole(env, investigationConsole);
  const envParam = JSON.stringify(chosenEnv);
  const [roster, setRoster] = useState<Candidate[] | null>(null);   // null = not loaded yet
  const [rosterError, setRosterError] = useState<string | null>(null);
  const [org, setOrg] = useState<OrgInfo | null>(null);
  const [query, setQuery] = useState("");
  const [emailMatch, setEmailMatch] = useState<{ q: string; user_id: string | null } | null>(null);
  const [picked, setPicked] = useState<Record<string, string>>({}); // user_id -> role
  const [creating, setCreating] = useState(false);

  async function load() {
    setError(null);
    const res = await fetch("/api/team/sessions").catch(() => null);   // P5-07: a network drop left "Loading…" forever
    setLoading(false);
    if (!res) { setError("Couldn't reach the server — check your connection and reload."); return; }
    if (!res.ok) { setError((await res.json().catch(() => ({})))?.error ?? "Failed to load."); return; }
    setSessions((await res.json()).sessions ?? []);
  }
  async function loadRoster() {
    setRosterError(null);
    const res = await fetch("/api/team/candidates").catch(() => null);
    if (!res || !res.ok) {
      setRosterError((await res?.json().catch(() => ({})))?.error ?? "network error");
      setRoster([]);
      return;
    }
    const data = await res.json();
    setOrg(data.org ?? null);
    setRoster(data.members ?? []);
  }
  useEffect(() => { load(); }, []);
  useEffect(() => { if (canCreate) loadRoster(); }, [canCreate]);

  // Every storyline at this difficulty on these products (staff-only list); each says which platforms
  // it needs beyond the Environment. A chosen one that stops being listed, or now needs a platform the
  // admin unticked, goes back to Random with a note (reconcileSlots).
  useEffect(() => {
    if (!canCreate) return;
    let cancelled = false;
    setStorylines(null);
    fetch(`/api/team/storylines?company=${encodeURIComponent(company)}&difficulty=${difficulty}&stack=${encodeURIComponent(stackParam)}&env=${encodeURIComponent(envParam)}`)
      .then(r => (r.ok ? r.json() : { storylines: [] }))
      .then(d => {
        if (cancelled) return;
        const list: Storyline[] = d.storylines ?? [];
        setStorylines(list);
        setSlots(cur => {
          const r = reconcileSlots(cur, list, OFF);
          if (!r.note) return cur;
          setStoryNote(r.note);
          return r.slots;
        });
      })
      .catch(() => { if (!cancelled) setStorylines([]); });
    return () => { cancelled = true; };
  }, [canCreate, company, difficulty, stackParam, envParam]);

  // A full e-mail in the search box → exact server-side match within the org
  // (the list itself never carries addresses). Debounced; POST keeps it out of URLs.
  useEffect(() => {
    const q = query.trim();
    if (!canCreate || !looksLikeEmail(q)) { setEmailMatch(null); return; }
    const t = setTimeout(async () => {
      const res = await fetch("/api/team/candidates", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: q }),
      }).catch(() => null);
      const data = res && res.ok ? await res.json().catch(() => ({})) : {};
      setEmailMatch({ q, user_id: typeof data.user_id === "string" ? data.user_id : null });
    }, 350);
    return () => clearTimeout(t);
  }, [query, canCreate]);

  const emailMode = looksLikeEmail(query);
  const emailId = emailMatch && emailMatch.q === query.trim() ? emailMatch.user_id : null;
  const visible = useMemo(
    () => (roster ? filterCandidates(roster, query, picked, emailId) : []),
    [roster, query, picked, emailId],
  );
  const orgLabel = org?.name ?? orgName ?? null;
  const quotaOut = !!org?.team_quota && org.team_quota.remaining != null && org.team_quota.remaining <= 0;
  const status = builderStatus({
    rosterLoading: roster === null, rosterError, rosterCount: roster?.length ?? 0, orgName: orgLabel, picked,
  });
  const roleCounts = PLAY_ROLES
    .map(r => ({ ...r, n: Object.values(picked).filter(v => v === r.id).length }))
    .filter(r => r.n > 0);

  function togglePick(userId: string) {
    setPicked(p => {
      const c = { ...p };
      if (c[userId]) delete c[userId]; else c[userId] = "t1";
      return c;
    });
  }

  // Enforce the single-seat role (SOC Manager): block a second assignment.
  function setRole(userId: string, role: string) {
    if (SINGLE_SEAT.has(role) && Object.entries(picked).some(([u, r]) => u !== userId && r === role)) {
      const lbl = PLAY_ROLES.find(r => r.id === role)?.label ?? role;
      setError(`${lbl} takes a single participant — it's already assigned.`);
      return;
    }
    setError(null);
    setPicked(p => ({ ...p, [userId]: role }));
  }

  // Untouched slots follow the team size (the same rule /start used to apply alone): slot 1
  // always runs, slots 2–3 run when the team is big enough — until the instructor sets them.
  const autoAttacks = teamLoad(difficulty, Object.values(picked).map(role => ({ role }))).stories;
  const rawSlot = (i: number) => (touched[i] || i === 0 ? slots[i] : i < autoAttacks ? "" : OFF);
  // Hidden attacks: every attack that runs is a random pick at start (the server enforces it too).
  const slotValue = (i: number) => { const v = rawSlot(i); return hiding && v !== OFF ? "" : v; };
  const active = Array.from({ length: MAX_ATTACKS }, (_, i) => slotValue(i)).filter(v => v !== OFF);
  const chosenCount = active.filter(Boolean).length;
  const setSlot = (i: number, id: string) => {
    setStoryNote(null);
    setSlots(cur => cur.map((v, k) => (k === i ? id : v)));
    setTouched(cur => cur.map((v, k) => (k === i ? true : v)));
  };

  async function createSession() {
    if (!tenant) { setError(tenantCheck && "error" in tenantCheck ? tenantCheck.error : "Enter your organization's name in English — it becomes the exercise's domain."); return; }
    if (!status.canCreate) { setError(status.blocker); return; }
    const invites = Object.entries(picked).map(([user_id, role]) => ({ user_id, role }));
    setCreating(true); setError(null);
    const res = await fetch("/api/team/sessions", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tenant_name: tenant.name, difficulty, invites, env: chosenEnv, stack: stackDelta(company, chosenStack), console: investigationConsole, isolation,
        // Slots 2–3 untouched → the count stays automatic (sized by whoever is in the lobby at start).
        attack_count: touched[1] || touched[2] ? active.length : null, scenario_ids: active.map(id => id || null), bonus_attack: bonusAttack, shift_min: shiftMin, sla,
        owner_seat: ownerSeat, hide_attacks: ownerSeat !== "run" && hideAttacks }),
    }).catch(() => null);
    setCreating(false);
    if (!res) { setError("Couldn't reach the server — check your connection and try again."); return; }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { setError(data?.error ?? "Could not create the session."); return; }
    router.push(`/team/${data.id}`);
  }

  const companyName = (s: { company_id: string; tenant_name?: string | null }) => s.tenant_name ?? COMPANY_PROFILES.find(c => c.id === s.company_id)?.name ?? s.company_id;

  const isClosed = (st: string) => st === "ended" || st === "debriefed";
  const closedCount = sessions.filter(x => isClosed(x.status)).length;
  // Admin choice screen: only exercises still open (a lobby or a live shift) under the two cards;
  // Reports: only finished ones. Everyone else sees all their sessions, as before.
  // The form view shows the form alone.
  const listMode: "all" | "open" | "reports" | "none" = !canCreate ? "all" : view === "reports" ? "reports" : view === "choose" ? "open" : "none";
  const listed = listMode === "all" ? sessions : sessions.filter(x => (listMode === "reports" ? isClosed(x.status) : !isClosed(x.status)));
  const listShown = listMode === "all" || listMode === "reports" || (listMode === "open" && !loading && listed.length > 0);
  return (
    <div>
      <Topbar title="Team training" subtitle="Run a shared SOC incident with your team" />
      <div className="container mx-auto max-w-[1000px] px-6 py-6 space-y-6">
        {error && (
          <div className="flex items-center gap-2 rounded-lg border border-severity-high/40 bg-severity-high/10 px-4 py-3 text-sm text-severity-high">
            <AlertTriangle className="h-4 w-4" />{error}
          </div>
        )}


        {adminOnlyNote && (
          <Card>
            <p className="flex items-center gap-2 text-sm text-slate-300"><Users className="h-4 w-4 shrink-0 text-cyber-300" aria-hidden />{adminOnlyNote}</p>
          </Card>
        )}

        {canCreate && view === "choose" && (
          <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
            <ChoiceDoor icon={Plus} label="New exercise" accent="cyan" onClick={() => setView("new")}
              title="Run an exercise"
              text="Choose the organization, the attacks and the team, then open the lobby."
              cta="Create an exercise" />
            <ChoiceDoor icon={FileText} label="Reports" accent="violet" onClick={() => setView("reports")}
              title="Exercise reports"
              text={`What happened in each finished shift, who did what, and what the team should improve.${loading ? "" : ` ${closedCount} finished exercise${closedCount === 1 ? "" : "s"}.`}`}
              cta="View reports" />
          </div>
        )}

        {canCreate && view !== "choose" && (
          <button type="button" onClick={() => setView("choose")} className="inline-flex items-center gap-1.5 text-sm text-slate-400 transition hover:text-cyber-300">
            <ArrowLeft className="h-4 w-4" aria-hidden /> Back
          </button>
        )}

        {canCreate && view === "new" && (
          <Card>
            <h2 className="flex items-center gap-2 text-sm font-bold text-white">
              <Plus className="h-4 w-4 text-cyber-300" /> New team exercise
            </h2>
            <div className="mt-4 grid gap-4 sm:grid-cols-4">
              <label className="block text-sm" htmlFor="team-org-name">
                <span className="mb-1 block text-xs uppercase tracking-wider text-slate-400">Organization (English)</span>
                <input id="team-org-name" value={orgNameInput} onChange={e => setOrgNameInput(e.target.value)} dir="ltr" lang="en"
                  placeholder="e.g. acme or acme-labs.io" autoComplete="off" spellCheck={false} maxLength={44}
                  aria-invalid={!!(tenantCheck && "error" in tenantCheck)} aria-describedby="team-org-help"
                  className={`w-full rounded-lg border bg-bg px-3 py-2 text-sm text-slate-200 focus:outline-none ${tenantCheck && "error" in tenantCheck ? "border-severity-high/60" : "border-border focus:border-cyber-500/50"}`} />
                <span id="team-org-help" className={`mt-1 block text-[11px] ${tenantCheck && "error" in tenantCheck ? "text-severity-high" : "text-slate-500"}`}>
                  {tenantCheck && "error" in tenantCheck ? tenantCheck.error
                    : tenant ? <>Domain <span className="font-mono text-slate-300">{tenant.domain}</span> · realm <span className="font-mono text-slate-300">{tenant.netbios}</span> — employees and roles are generated for it</>
                    : "Becomes the exercise's domain. Employees, roles and all logs are generated under it."}
                </span>
              </label>
              <label className="block text-sm">
                <span className="mb-1 block text-xs uppercase tracking-wider text-slate-400">Difficulty</span>
                <select value={difficulty} onChange={e => setDifficulty(e.target.value as Diff)}
                  className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm text-slate-200 focus:border-cyber-500/50 focus:outline-none">
                  <option value="easy">Easy</option><option value="medium">Medium</option><option value="hard">Hard</option>
                </select>
              </label>
              <label className="block text-sm" htmlFor="team-shift-min">
                <span className="mb-1 block text-xs uppercase tracking-wider text-slate-400">Shift length</span>
                <select id="team-shift-min" value={shiftMin} onChange={e => { const m = Number(e.target.value); setShiftMin(m); setSla(defaultSlaFor(m)); }} aria-describedby="team-shift-help"
                  className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm text-slate-200 focus:border-cyber-500/50 focus:outline-none">
                  {SHIFT_CHOICES.map(m => <option key={m} value={m}>{m} minutes</option>)}
                </select>
                <span id="team-shift-help" className="mt-1 block text-[11px] text-slate-500">Every chosen attack starts within the first half.</span>
              </label>
              <div className="block text-sm">
                <span className="mb-1 block text-xs uppercase tracking-wider text-slate-400">Attacks</span>
                <p className="rounded-lg border border-border bg-bg px-3 py-2 text-sm text-slate-200">
                  {/* Tal 2026-12-06: the bonus attack is counted too (3 + bonus read as "3 attacks"). */}
                  {active.length + (bonusAttack ? 1 : 0)} attack{active.length + (bonusAttack ? 1 : 0) === 1 ? "" : "s"}
                  <span className="block text-[11px] text-slate-500">
                    {active.length} at once{bonusAttack ? " + 1 bonus" : ""} · {hiding ? "hidden from you" : chosenCount ? `${chosenCount} chosen, ${active.length - chosenCount + (bonusAttack ? 1 : 0)} random` : "all random"}
                  </span>
                </p>
              </div>
            </div>
            <div className="mt-3 grid gap-3 sm:grid-cols-[2fr_3fr]">
              <fieldset className="text-sm">
                <legend className="mb-1 block text-xs uppercase tracking-wider text-slate-400">Response SLA</legend>
                <div className="grid grid-cols-2 gap-2">
                  <label className="block" htmlFor="team-sla-detect">
                    <span className="mb-0.5 block text-[11px] text-slate-400">Detect within</span>
                    <select id="team-sla-detect" value={sla.detectMin} onChange={e => setSla({ ...sla, detectMin: Number(e.target.value) })}
                      className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm text-slate-200 focus:border-cyber-500/50 focus:outline-none">
                      {slaChoicesFor(shiftMin).detect.filter(m => m < sla.respondMin).map(m => <option key={m} value={m}>{m} minutes</option>)}
                    </select>
                  </label>
                  <label className="block" htmlFor="team-sla-respond">
                    <span className="mb-0.5 block text-[11px] text-slate-400">Respond within</span>
                    <select id="team-sla-respond" value={sla.respondMin} onChange={e => { const r = Number(e.target.value); const d = slaChoicesFor(shiftMin).detect.filter(m => m < r); setSla({ respondMin: r, detectMin: d.includes(sla.detectMin) ? sla.detectMin : d[d.length - 1] ?? 3 }); }}
                      className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm text-slate-200 focus:border-cyber-500/50 focus:outline-none">
                      {slaChoicesFor(shiftMin).respond.filter(m => m > sla.detectMin).map(m => <option key={m} value={m}>{m} minutes</option>)}
                    </select>
                  </label>
                </div>
                <span className="mt-1 block text-[11px] text-slate-500">Counted from each attack&apos;s first log, up to half the shift. The report shows MTTD and MTTR against these.</span>
              </fieldset>
              <div className="self-end rounded-lg border border-border bg-bg px-3 py-2 text-[11px] text-slate-400">
                <span className="mb-0.5 block text-xs uppercase tracking-wider text-slate-400">Log pace</span>
                Every shift starts at Middle, the pace planned for your team. Once it runs, you make it calmer or busier from the Log pace card, also when you play.
              </div>
            </div>
            <div className="mt-3">
              <EnvironmentPicker value={chosenEnv} onChange={setEnv} storyCount={storylines ? fitting.length : null} defaultOpen idPrefix="team-env" />
            </div>
            <fieldset className="mt-3 rounded-lg border border-border bg-bg px-3 py-2.5">
              <legend className="px-1 text-xs uppercase tracking-wider text-slate-400">Attack storylines</legend>
              <div className="grid gap-2 sm:grid-cols-3">
                {Array.from({ length: MAX_ATTACKS }, (_, i) => {
                  const id = `team-attack-${i + 1}`;
                  const value = slotValue(i);
                  const takenElsewhere = new Set(Array.from({ length: MAX_ATTACKS }, (_, k) => (k === i ? "" : slotValue(k))).filter(v => v && v !== OFF));
                  return (
                    <label key={id} htmlFor={id} className="block text-sm">
                      <span className="mb-1 block text-[11px] text-slate-400">Attack {i + 1}{i === 0 ? " — primary incident" : ""}{i > 0 && !touched[i] ? " · by team size" : ""}</span>
                      <select id={id} value={value} disabled={storylines === null} onChange={e => setSlot(i, e.target.value)}
                        className={`w-full rounded-lg border border-border bg-bg-elevated px-2.5 py-2 text-xs disabled:opacity-50 focus:border-cyber-500/50 focus:outline-none ${value === OFF ? "text-slate-500" : "text-slate-200"}`}>
                        {i > 0 && <option value={OFF}>No attack</option>}
                        <option value="">{storylines === null ? "Loading storylines…" : hiding ? "Hidden: picked at random at start" : "Random — picked at start"}</option>
                        {!hiding && storyGroups.map(g => (
                          <optgroup key={g.id} label={`${g.label} (${g.items.length})`}>
                            {g.items.map(s => <option key={s.id} value={s.id} disabled={takenElsewhere.has(s.id)}>{s.title}{takenElsewhere.has(s.id) ? " (another attack)" : ""}</option>)}
                          </optgroup>
                        ))}
                      </select>
                    </label>
                  );
                })}
              </div>
              <label htmlFor="team-bonus-attack" className="mt-2 flex cursor-pointer items-start gap-2 rounded-md border border-border bg-bg-elevated px-2.5 py-2 text-xs text-slate-300">
                <input id="team-bonus-attack" type="checkbox" checked={bonusAttack} onChange={e => setBonusAttack(e.target.checked)} className="mt-0.5 accent-cyber-400" />
                <span>
                  <span className="font-medium text-slate-200">Bonus attack</span> — one more random attack, released only after the team has caught every attack above.
                  <span className="block text-[10px] text-slate-500">Attacks start at staggered times after a warm-up of ordinary traffic; the order and timing vary every session.</span>
                </span>
              </label>
              <p className="mt-1.5 text-[11px] text-slate-500">
                The list shows the storylines of the Environment above. Pick a storyline for each attack, leave it Random, or switch attacks 2–3 off. The logs, hosts and people for each attack are generated for your organization when the exercise starts.
              </p>
            </fieldset>
            <div className="mt-3 space-y-2">
              <fieldset className="rounded-lg border border-border bg-bg p-3">
                <legend className="px-1 text-sm font-semibold text-white">Investigate in</legend>
                <div className="grid gap-2 sm:grid-cols-2">
                  {CONSOLE_CHOICES.map(c => (
                    <label key={c.id} className={`flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 text-xs transition ${investigationConsole === c.id ? "border-cyber-500/60 bg-cyber-500/10" : "border-border hover:border-cyber-500/40"}`}>
                      <input type="radio" name="team-console" value={c.id} checked={investigationConsole === c.id} onChange={() => setInvestigationConsole(c.id)} className="mt-0.5 accent-cyber-400" />
                      <span><span className="block font-semibold text-slate-100">{c.label}</span><span className="text-[11px] text-slate-400">{c.hint}</span></span>
                    </label>
                  ))}
                </div>
                {investigationConsole === "sentinel" && <p className="mt-2 text-[11px] text-slate-500">This XDR session runs Defender for Endpoint, Entra ID, Microsoft 365, Defender for Office 365, Windows DNS, the Application Gateway WAF and IIS, and only attacks told in those records are offered. The firewall and remote access stay yours. An organization on other products (AWS, Okta, Google Workspace, CrowdStrike, nginx) investigates in the EDR console.</p>}
              </fieldset>
              <fieldset className="rounded-lg border border-border bg-bg p-3">
                <legend className="px-1 text-sm font-semibold text-white">Who can isolate a host</legend>
                <div className="grid gap-2 sm:grid-cols-2">
                  {ISOLATION_POLICIES.map(c => (
                    <label key={c.id} className={`flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 text-xs transition ${isolation === c.id ? "border-cyber-500/60 bg-cyber-500/10" : "border-border hover:border-cyber-500/30"}`}>
                      <input type="radio" name="team-isolation" value={c.id} checked={isolation === c.id} onChange={() => setIsolation(c.id)} className="mt-0.5 accent-cyber-400" />
                      <span><span className="block font-semibold text-slate-100">{c.label}</span><span className="text-[11px] text-slate-400">{c.hint}</span></span>
                    </label>
                  ))}
                </div>
              </fieldset>
              <StackPicker companyId={company} value={chosenStack} onChange={setStack} idPrefix="team-stack"
                locked={investigationConsole === "sentinel" ? XDR_LOCKS : {}} />
            </div>
            {storyNote && <p role="status" className="mt-1.5 rounded-lg border border-neon-amber/30 bg-neon-amber/[0.06] px-3 py-1.5 text-[11px] text-neon-amber">{storyNote}</p>}
            <p className="mt-1.5 text-[11px] text-slate-500">
              Attacks run concurrently — Attack 1 is the primary incident. Only staff see the storylines&apos; names — players have to work them out.
            </p>

            <fieldset className="mt-4 rounded-lg border border-border bg-bg px-3 py-2.5">
              <legend className="px-1 text-xs uppercase tracking-wider text-slate-400">Your seat</legend>
              <label htmlFor="team-owner-seat" className="block text-sm">
                <select id="team-owner-seat" value={ownerSeat} onChange={e => setOwnerSeat(e.target.value as "run" | OwnerPlaySeat)}
                  className="w-full rounded-lg border border-border bg-bg-elevated px-2.5 py-2 text-xs text-slate-200 focus:border-cyber-500/50 focus:outline-none sm:w-auto">
                  <option value="run">Run the exercise only</option>
                  <option value="t1">Run it and play as Tier-1</option>
                  <option value="t2">Run it and play as Tier-2</option>
                  <option value="t3">Run it and play as Tier-3</option>
                  <option value="mgr">Run it and play as SOC Manager</option>
                </select>
              </label>
              {ownerSeat === "run" ? (
                <p className="mt-1.5 text-[11px] text-slate-500">You watch the seats and see the answer key while the shift runs.</p>
              ) : (
                <div className="mt-2 space-y-1.5 text-xs text-slate-300">
                  <p className="text-[11px] text-slate-500">You play like everyone else: no answer key until the shift ends. You keep Pause, End shift and the log pace.</p>
                  <label className="flex cursor-pointer items-start gap-2"><input type="radio" name="team-owner-attacks" checked={hideAttacks} onChange={() => setHideAttacks(true)} className="mt-0.5 accent-cyber-400" />
                    <span><span className="font-medium text-slate-200">Hide the attacks from me</span>: picked at random when the shift starts.</span></label>
                  <label className="flex cursor-pointer items-start gap-2"><input type="radio" name="team-owner-attacks" checked={!hideAttacks} onChange={() => setHideAttacks(false)} className="mt-0.5 accent-cyber-400" />
                    <span><span className="font-medium text-slate-200">I choose the attacks</span> in Attack storylines above.</span></label>
                </div>
              )}
            </fieldset>

            <div className="mt-4">
              <div className="mb-1 flex flex-wrap items-baseline justify-between gap-2">
                <p className="text-xs uppercase tracking-wider text-slate-400">Invite &amp; assign roles</p>
                {orgLabel && (
                  <p className="inline-flex items-center gap-1 text-[11px] text-slate-400">
                    <Building2 className="h-3 w-3" aria-hidden /> Inviting from <bdi className="font-semibold text-slate-200">{orgLabel}</bdi>
                    {roster && !rosterError && <span className="text-slate-500">· {roster.length} active member{roster.length === 1 ? "" : "s"}</span>}
                  </p>
                )}
              </div>
              <p className="mb-2 text-[11px] text-slate-500">
                Tier-1, Tier-2 &amp; Tier-3 can hold several analysts each · the SOC Manager is single-seat · up to {MAX_INVITES} invitees now, more from inside the lobby.
              </p>
              {isPlatformAdmin && (
                <p className="mb-2 text-[11px] text-slate-500">
                  {org?.is_root
                    ? "You're in the Main environment (platform-level accounts). To run an exercise for a college, switch to its environment in the sidebar first."
                    : "Super-admin: the session is created in this environment. Switch environments in the sidebar to run one for another college."}
                </p>
              )}

              {roster === null ? (
                <div className="flex items-center gap-2 py-2 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" /> Loading members…</div>
              ) : rosterError ? (
                <p className="text-sm text-severity-high">Couldn&apos;t load members: {rosterError}</p>
              ) : roster.length === 0 ? (
                <p className="text-sm text-slate-400">No other active members in {orgLabel ?? "your organization"} yet. Add students to your class first.</p>
              ) : (
                <>
                  <div className="relative mb-2">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" aria-hidden />
                    <input value={query} onChange={e => setQuery(e.target.value)} type="search"
                      aria-label="Search members by name, handle or e-mail"
                      placeholder="Search by name, @handle or full e-mail…"
                      className="w-full rounded-lg border border-border bg-bg py-2 pl-8 pr-3 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
                  </div>
                  {emailMode && emailMatch?.q === query.trim() && !emailId && (
                    <p className="mb-2 text-[11px] text-slate-500">No active member of {orgLabel ?? "your organization"} has that e-mail.</p>
                  )}
                  {!emailMode && query.trim() && visible.length === 0 && (
                    <p className="mb-2 text-[11px] text-slate-500">No member matches &ldquo;{query.trim()}&rdquo;.</p>
                  )}
                  <div className="max-h-[360px] space-y-1.5 overflow-y-auto pr-1">
                    {visible.map(m => {
                      const on = !!picked[m.user_id];
                      return (
                        <div key={m.user_id} className={`flex items-center gap-3 rounded-lg border px-3 py-2 transition ${on ? "border-cyber-500/40 bg-cyber-500/[0.06]" : "border-border"}`}>
                          <input type="checkbox" checked={on} onChange={() => togglePick(m.user_id)} className="h-4 w-4 accent-cyber-500"
                            aria-label={`Invite ${m.display_name || m.handle || "member"}`} />
                          <span className="min-w-0 flex-1 truncate text-sm text-slate-200">
                            <bdi>{m.display_name || m.handle || m.user_id.slice(0, 8)}</bdi>
                            {m.handle && <span className="ml-1 font-mono text-[11px] text-slate-500">@{m.handle}</span>}
                            {m.role && m.role !== "student" && <span className="ml-1.5 rounded border border-border px-1 py-px text-[9px] uppercase tracking-wider text-slate-500">{ORG_ROLE_LABEL[m.role] ?? m.role}</span>}
                          </span>
                          <select value={picked[m.user_id] ?? "t1"} disabled={!on}
                            onChange={e => setRole(m.user_id, e.target.value)}
                            aria-label="Exercise role"
                            className="rounded-md border border-border bg-bg px-2 py-1 text-xs text-slate-200 disabled:opacity-40 focus:border-cyber-500/50 focus:outline-none">
                            {PLAY_ROLES.map(r => <option key={r.id} value={r.id}>{r.label}{SINGLE_SEAT.has(r.id) ? " · 1 seat" : " · multi"}</option>)}
                          </select>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}
            </div>

            {/* Team Training is limited per organization (0099): what is left, said plainly. */}
            {org?.team_quota && org.team_quota.limit != null && (
              <p className={`mt-3 rounded-lg border px-3 py-2 text-[11px] ${quotaOut ? "border-neon-amber/40 bg-neon-amber/[0.06] text-neon-amber" : "border-cyber-500/30 bg-cyber-500/[0.05] text-cyber-200"}`}>
                {org.team_quota.limit === 0 || quotaOut
                  ? quotaMessage(org.team_quota, contactLine(brand))
                    : `Team exercises: ${org.team_quota.remaining} of ${org.team_quota.limit} left. One is used when an exercise starts; a lobby that never starts is free.`}
                {isPlatformAdmin && quotaOut && " (As platform admin you can still run one.)"}
              </p>
            )}
            {status.warnings.map(w => (
              <p key={w} className="mt-3 rounded-lg border border-neon-amber/30 bg-neon-amber/[0.06] px-3 py-2 text-[11px] text-neon-amber">⚠ {w}</p>
            ))}
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <Button variant="primary" size="sm" disabled={creating || !status.canCreate || (quotaOut && !isPlatformAdmin)} onClick={createSession}
                aria-describedby="team-create-hint">
                {creating ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" /> : <Plus className="mr-1.5 h-4 w-4" />}
                Create &amp; open lobby
              </Button>
              {/* #18: say exactly why the button is disabled and what to do. */}
              <span id="team-create-hint" role="status" className={`min-w-0 flex-1 text-xs ${status.canCreate ? "text-slate-500" : "text-neon-amber"}`}>
                {status.blocker ?? `${roleCounts.map(r => `${r.n}× ${r.label}`).join(" · ")}. You'll run it as the exercise admin; each invitee clicks Ready in the lobby, then you press Start.`}
              </span>
            </div>
          </Card>
        )}

        {listShown && (
        <Card className="overflow-hidden p-0">
          <div className="px-4 py-3">
            <h2 className="flex items-center gap-2 text-sm font-bold text-white">
              {listMode === "reports" ? <FileText className="h-4 w-4 text-violet-300" /> : <Users className="h-4 w-4 text-cyber-300" />}
              {listMode === "reports" ? "Exercise reports" : listMode === "open" ? "Open exercises" : "Your sessions"}
            </h2>
            {listMode === "reports" && <p className="mt-0.5 text-xs text-slate-500">Finished exercises, newest first. Open one to read its shift report.</p>}
          </div>
          {loading ? (
            <div className="flex items-center gap-2 px-4 pb-4 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>
          ) : listed.length === 0 ? (
            <p className="px-4 pb-4 text-sm text-slate-400">{listMode === "reports" ? "No finished exercise yet. Reports appear here once a shift ends." : emptyText}</p>
          ) : (
            <div className="divide-y divide-border/60">
              {listed.map(s => {
                // Closed sessions (ended/debriefed) can't be entered — they're a
                // record only. Live/lobby/paused stay enterable.
                const closed = s.status === "ended" || s.status === "debriefed";
                const inner = (
                  <>
                    <span className={`rounded-full border px-2 py-0.5 text-[9px] font-bold uppercase tracking-wider ${STATUS_STYLE[s.status] ?? STATUS_STYLE.ended}`}>
                      {s.status === "running" ? <span className="inline-flex items-center gap-1"><Radio className="h-2.5 w-2.5" />live</span> : closed ? "closed" : s.status}
                    </span>
                    <div className="min-w-0 flex-1">
                      <p className={`truncate text-sm font-medium ${closed ? "text-slate-400" : "text-white"}`}><bdi>{companyName(s)}</bdi></p>
                      <p className="font-mono text-[11px] text-slate-500">
                        {fmtDay(s.created_at)} · {s.difficulty} · {closed ? `${s.player_count} player${s.player_count === 1 ? "" : "s"}` : `${s.ready_count}/${s.player_count} ready`}
                        {s.my_role && s.my_role !== "instructor" && <span className="ml-1 text-cyber-300">· you: {SEAT_LABEL[s.my_role] ?? s.my_role}</span>}
                        {s.my_role === "instructor" && <span className="ml-1 text-neon-amber">· you run it</span>}
                      </p>
                    </div>
                    {closed
                      ? <span className="shrink-0 rounded-md border border-border px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-cyber-300">Shift review</span>
                      : <ChevronRight className="h-4 w-4 text-slate-500" aria-hidden />}
                  </>
                );
                // U7: the whole row is the link. Closed sessions open their read-only
                // shift review (the room itself renders only the report once ended).
                return (
                  <Link key={s.id} href={`/team/${s.id}`}
                    aria-label={closed ? `${companyName(s)} — closed, open shift review` : `${companyName(s)} — ${s.status}, open session`}
                    className="flex items-center gap-3 px-4 py-3 transition hover:bg-white/[0.02] focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyber-500/60">{inner}</Link>
                );
              })}
            </div>
          )}
        </Card>
        )}
      </div>
    </div>
  );
}
