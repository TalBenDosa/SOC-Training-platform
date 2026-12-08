"use client";
import { useState, useMemo, memo, useRef, useContext, useEffect, useCallback, createContext } from "react";
import { createPortal } from "react-dom";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronRight, Info, AlertTriangle, Clock, ExternalLink, Shield, X, PhoneCall, CheckCircle2, Copy, BookOpen, Cpu } from "lucide-react";
import { ecsTechnique } from "@/lib/logs/ecsFields";

export type TimeFilter = "15m" | "1h" | "4h" | "all";
import { cn } from "@/lib/utils";
import { FloatingTip } from "@/components/ui/FloatingTip";
import { useDecoder } from "@/components/dashboard/Decoder";
import { looksEncoded } from "@/lib/decode/ops";
import type { LiveEvent } from "./useLiveEvents";
import { LOG_SOURCE_GUIDE } from "./logSourceGuide";
import { eventMatchesSearch } from "./eventSearch";
import { toRawLog } from "./rawLogFormat";
import { isNativeIpCheckField, isPublicIp } from "@/lib/edr/iocIntel";
import { IntelLookupContext } from "./intelLookupContext";
import { useNativeLog, useNativeRenderer, nativeRows, type NativeView, type NativeRenderer } from "@/lib/logs/native/NativeLogContext";
import { rawBlockRows, rowValues } from "@/lib/logs/native/fieldPaths";
import { windowsEventSections, windowsValueMeaning } from "@/lib/logs/windowsEventView";
import { hashString } from "@/lib/sim/rng";
import { techniqueById, tacticById } from "@/lib/mitre/attack";
import { mitreVisible } from "@/lib/sim/mitreVisible";
import { itVerifyAnswer, itVerifyApplies, remoteToolOf, type ItVerifyAnswer, IT_ADMIN_EVENT_TYPES } from "@/lib/sim/itVerify";
import { ItVerifyContext } from "./itVerifyContext";
import { EscalateCopyContext } from "./escalateCopyContext";
import { EdrPivotContext } from "./edrPivotContext";
import { ENDPOINT_FEED_SOURCES as ENDPOINT_PIVOT_SOURCES } from "@/lib/edr/endpointRows";

// L-01: the internal event id (b_… baseline, atk_evt_…<phase> attack) named the
// answer - and it was shown verbatim in the Analysis detail panel's event.id row,
// so a student could tell attack from noise, and read the kill-chain phase, without
// reading a single log. Display an OPAQUE, deterministic id derived from the real
// one; the semantic id stays on the engine object for catch/correlation/grading.
const opaqueEventId = (id: string) =>
  "EVT-" + hashString(id).toString(16).toUpperCase().padStart(8, "0");
import { DashboardTour, LogReadingTour } from "./OnboardingTour";
import { useFocusTrap } from "@/lib/a11y/useFocusTrap";
import { usePublishReportLocation } from "@/lib/feedback/reportLocation";
import { capitalizeAction } from "@/lib/sim/describeEvent";
import {
  ThreatIntelDrawer, isSha256Field, isIpCheckField, isDomainCheckField,
  type ThreatQuery,
} from "@/components/threat-intel/ThreatIntelDrawer";
import { useIntelQuery } from "./useIntelQuery";

// ─── Source styles ─────────────────────────────────────────────────────────────

const SOURCE_COLORS: Record<string, string> = {
  edr:        "bg-cyber-500/20 text-cyber-300 border-cyber-500/30",
  sysmon:     "bg-cyber-500/20 text-cyber-300 border-cyber-500/30",
  ad:         "bg-neon-blue/20 text-neon-blue border-neon-blue/30",
  o365:       "bg-neon-purple/20 text-neon-purple border-neon-purple/30",
  gws:        "bg-severity-medium/20 text-severity-medium border-severity-medium/30",
  okta:       "bg-neon-amber/20 text-neon-amber border-neon-amber/30",
  firewall:   "bg-severity-high/20 text-severity-high border-severity-high/30",
  dns:        "bg-neon-green/20 text-neon-green border-neon-green/30",
  vpn:        "bg-slate-400/20 text-slate-300 border-slate-400/30",
  cloudtrail: "bg-severity-medium/20 text-severity-medium border-severity-medium/30",
  proxy:      "bg-slate-400/20 text-slate-300 border-slate-400/30",
  // Scenario-pack source channels
  windows_security: "bg-neon-blue/20 text-neon-blue border-neon-blue/30",
  windows_system:   "bg-neon-blue/20 text-neon-blue border-neon-blue/30",
  linux_audit:      "bg-cyber-500/20 text-cyber-300 border-cyber-500/30",
  email_gateway:    "bg-neon-purple/20 text-neon-purple border-neon-purple/30",
  waf:              "bg-neon-amber/20 text-neon-amber border-neon-amber/30",
  web_server:       "bg-neon-amber/20 text-neon-amber border-neon-amber/30",
  db_monitor:       "bg-neon-green/20 text-neon-green border-neon-green/30",
  iam:              "bg-neon-amber/20 text-neon-amber border-neon-amber/30",
  siem:             "bg-slate-400/20 text-slate-300 border-slate-400/30",
  soar:             "bg-slate-400/20 text-slate-300 border-slate-400/30",
  ms_graph:         "bg-neon-blue/20 text-neon-blue border-neon-blue/30",
};

const SOURCE_LABEL: Record<string, string> = {
  edr:        "EDR",
  sysmon:     "Sysmon",
  ad:         "Active Directory",
  o365:       "Office 365",
  gws:        "Google Workspace",
  okta:       "Okta",
  firewall:   "Firewall",
  dns:        "DNS",
  vpn:        "VPN",
  cloudtrail: "Cloud",   // overridden per-event below: AWS vs Azure
  proxy:      "Proxy",
  windows_security: "Windows Security",
  windows_system:   "Windows System",
  linux_audit:      "Linux auditd",
  email_gateway:    "Email Gateway",
  waf:              "WAF",
  web_server:       "Web",
  vuln_scanner:     "Vulnerability Scanner",
  forensics:        "Forensics",
  itsm:             "ITSM",
  db_monitor:       "Database (DAM)",
  iam:              "IAM",
  siem:             "SIEM",
  soar:             "SOAR",
  ms_graph:         "Microsoft Graph Security",
  cloud_azure:      "Azure Activity",
  cloud_gcp:        "Google Cloud",
  k8s_audit:        "Kubernetes",
  vcs:              "GitHub",
};

/** A row's source badge: the product that wrote it (an Entra sign-in is Entra ID, never "Office 365" or the raw source key). */
export function sourceLabelOf(source: string, vendor?: string): string {
  // A ServiceNow record is a ticket system, not a SOAR (Tal 2026-12-06).
  if (/servicenow/i.test(vendor ?? "")) return "ServiceNow";
  if (/\bentra\b|azure active directory|azure ad\b/i.test(vendor ?? "") && ["o365", "iam", "cloud_azure", "mfa"].includes(source)) return "Entra ID";
  if (source === "cloud_azure" && /openai/i.test(vendor ?? "")) return "Azure OpenAI";
  if (source === "cloudtrail") return cloudLabel(vendor);
  return SOURCE_LABEL[source] ?? source.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
}

/** Derive the cloudtrail badge label from vendor field (AWS vs Azure vs generic). */
function cloudLabel(vendor?: string): string {
  if (!vendor) return "Cloud";
  const v = vendor.toLowerCase();
  if (v.includes("aws") || v.includes("guardduty") || v.includes("cloudtrail")) return "AWS";
  if (v.includes("azure") || v.includes("microsoft") || v.includes("entra")) return "Azure";
  return "Cloud";
}

// ─── Log Source Education Card ────────────────────────────────────────────────

function LogSourceCard({ source, vendor }: { source: string; vendor?: string }) {
  const [visible, setVisible] = useState(false);
  const anchor = useRef<HTMLButtonElement>(null);
  const key = source === "cloudtrail" ? "cloud" : source;
  const guide = LOG_SOURCE_GUIDE[key];
  const sourceLabel = sourceLabelOf(source, vendor);
  const sourceColor = SOURCE_COLORS[source] ?? SOURCE_COLORS.proxy;

  if (!guide) {
    return (
      <span className={cn("inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider", sourceColor)}>
        {sourceLabel}
      </span>
    );
  }

  return (
    <div className="relative inline-block">
      {/* A real <button> so keyboard users can reveal the card (focus/Enter),
          not just mouse hover. onClick is the touch/keyboard toggle. */}
      <button
        ref={anchor}
        type="button"
        aria-expanded={visible}
        className={cn("inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider cursor-help focus:outline-none focus-visible:ring-1 focus-visible:ring-cyber-500/60", sourceColor)}
        onMouseEnter={() => setVisible(true)}
        onMouseLeave={() => setVisible(false)}
        onFocus={() => setVisible(true)}
        onBlur={() => setVisible(false)}
        onClick={(e) => { e.stopPropagation(); setVisible(v => !v); }}
      >
        {sourceLabel}
      </button>
      <FloatingTip anchor={anchor} open={visible} width={288} onMouseEnter={() => setVisible(true)} onMouseLeave={() => setVisible(false)}>
        <div className="p-3">
          <p className="text-[10px] font-bold text-white mb-2">{guide.label}</p>
          <p className="text-[9px] text-slate-400 mb-2">{guide.vendors}</p>
          <div className="mb-2">
            <p className="text-[9px] font-semibold uppercase tracking-wider text-slate-400 mb-1">What it monitors</p>
            <ul className="space-y-0.5">
              {guide.whatMonitors.map((item, i) => (
                <li key={i} className="text-[10px] text-slate-300 flex gap-1.5"><span className="text-slate-400 shrink-0">•</span>{item}</li>
              ))}
            </ul>
          </div>
          <div className="mb-2">
            <p className="text-[9px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Key fields</p>
            <div className="flex flex-wrap gap-1">
              {guide.keyFields.map(f => (
                <code key={f} className="rounded bg-slate-800/80 px-1 py-0.5 font-mono text-[9px] text-cyber-300">{f}</code>
              ))}
            </div>
          </div>
          <div className="rounded border border-cyber-500/30 bg-cyber-500/5 px-2 py-1.5">
            <p className="text-[9px] font-semibold text-cyber-300 mb-0.5">Worth checking</p>
            <p className="text-[9px] text-slate-300">{guide.redFlag}</p>
          </div>
        </div>
      </FloatingTip>
    </div>
  );
}

// ─── Column header tooltip ─────────────────────────────────────────────────────

function HeaderTip({ label, tip, icon }: { label: string; tip: string; /** Show the label plainly with a "?" that opens the tip. */ icon?: boolean }) {
  const [visible, setVisible] = useState(false);
  const anchor = useRef<HTMLButtonElement>(null);
  if (icon) {
    return (
      <span className="inline-flex items-center gap-1">
        {label}
        <button
          ref={anchor}
          type="button"
          aria-label={`What is ${label}?`}
          aria-expanded={visible}
          className="inline-flex h-3.5 w-3.5 cursor-help items-center justify-center rounded-full border border-slate-500/70 text-[9px] font-bold leading-none text-slate-400 hover:border-slate-300 hover:text-slate-200 focus:outline-none focus-visible:ring-1 focus-visible:ring-cyber-500/60"
          onMouseEnter={() => setVisible(true)}
          onMouseLeave={() => setVisible(false)}
          onFocus={() => setVisible(true)}
          onBlur={() => setVisible(false)}
          onClick={(e) => { e.stopPropagation(); setVisible(v => !v); }}
        >?</button>
        <FloatingTip anchor={anchor} open={visible} width={220}>
          <p className="px-3 py-2 text-[10px] normal-case leading-relaxed tracking-normal text-slate-300">{tip}</p>
        </FloatingTip>
      </span>
    );
  }
  return (
    <div className="relative inline-block">
      {/* A real <button> so keyboard users can reveal the tip (focus/Enter),
          not just mouse hover. */}
      <button
        ref={anchor}
        type="button"
        aria-expanded={visible}
        className="cursor-help border-b border-dashed border-slate-600/60 hover:border-slate-400/60 transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-cyber-500/60"
        onMouseEnter={() => setVisible(true)}
        onMouseLeave={() => setVisible(false)}
        onFocus={() => setVisible(true)}
        onBlur={() => setVisible(false)}
        onClick={(e) => { e.stopPropagation(); setVisible(v => !v); }}
      >
        {label}
      </button>
      <FloatingTip anchor={anchor} open={visible} width={256}>
        <p className="px-3 py-2 text-[10px] normal-case leading-relaxed tracking-normal text-slate-300">{tip}</p>
      </FloatingTip>
    </div>
  );
}

// ─── Rule level badge ──────────────────────────────────────────────────────────

function RuleLevelBadge({ level }: { level: number }) {
  // Neutral, generic styling on purpose - the number conveys severity, but the
  // colour must NOT flag "this is the attack" for the student. A subtle tonal
  // step keeps it readable without turning high levels into a red giveaway.
  const tone =
    level >= 10 ? "bg-slate-500/25 text-slate-100 border-slate-400/40" :
    level >= 7  ? "bg-slate-600/25 text-slate-200 border-slate-500/40" :
                 "bg-slate-700/30 text-slate-400 border-slate-600/40";
  return (
    <span className={cn("inline-flex h-6 w-6 items-center justify-center rounded border font-mono text-xs font-bold", tone)}>
      {level}
    </span>
  );
}

// ─── Action outcome extraction ─────────────────────────────────────────────────

type ActionOutcome =
  | { status: "blocked";        label: string; detail?: string }
  | { status: "quarantined";    label: string; detail?: string }
  | { status: "process_killed"; label: string; detail?: string }
  | { status: "detected";       label: string; detail?: string }
  | { status: "allowed";        label: string; detail?: string }
  | null;

function extractActionOutcome(event: LiveEvent): ActionOutcome {
  const raw = event.raw ?? {};
  const actionResult   = String(raw["action_result"]    ?? "").toLowerCase();
  const quarantineSt   = String(raw["quarantine.status"] ?? "").toLowerCase();
  const policyAction   = String(raw["policy.action"]    ?? "").toLowerCase();
  const eventAction    = String(raw["event.action"]     ?? "").toLowerCase();
  const wafAction      = String(raw["waf.action"]       ?? "").toLowerCase();
  const sessionBlocked = String(raw["session.blocked"]  ?? "").toLowerCase();
  const idsAction      = String(raw["ids.action"]       ?? "").toLowerCase();
  const fwAction       = String(raw["firewall.action"]  ?? "").toLowerCase();

  if (actionResult === "process_killed" || raw["process.killed"] === "true") {
    const policyName = raw["policy.name"] ? ` (Policy: ${raw["policy.name"]})` : "";
    return { status: "process_killed", label: "Process Terminated", detail: `Malicious process killed by endpoint agent${policyName}` };
  }
  if (actionResult === "quarantined" || quarantineSt === "quarantined") {
    const threat = raw["threat.name"] ?? raw["malware.name"] ?? "";
    return { status: "quarantined", label: "File Quarantined", detail: threat ? `Threat "${threat}" quarantined` : "File moved to quarantine" };
  }
  if (
    actionResult === "blocked" || actionResult === "denied" ||
    eventAction  === "block"   || eventAction  === "deny"   ||
    wafAction    === "block"   || fwAction === "block" || fwAction === "deny" || fwAction === "drop" ||
    idsAction    === "block"   || sessionBlocked === "true"  ||
    policyAction === "blockaccess" || policyAction === "block"
  ) {
    let src = "Security control";
    if (wafAction === "block")            src = "WAF";
    else if (event.source === "firewall") src = "Firewall";
    else if (idsAction === "block")       src = "IDS/IPS";
    else if (policyAction === "blockaccess") src = "DLP";
    else if (event.source === "proxy" || sessionBlocked === "true") src = "Proxy";
    const ruleId = raw["waf.rule.id"] ?? raw["ids.rule.id"] ?? "";
    return { status: "blocked", label: "Blocked", detail: ruleId ? `${src} rule ${ruleId}` : `${src} blocked the connection/action` };
  }
  if (
    actionResult === "detected_not_blocked" || quarantineSt === "not_quarantined" ||
    policyAction === "notifyuser" || policyAction === "audit" ||
    raw["policy.action"] === "DetectionOnly"
  ) {
    const policyName = raw["policy.name"] ? `Policy: ${raw["policy.name"]}` : "";
    return { status: "detected", label: "⚠ Detected - NOT Blocked", detail: policyName || "Endpoint policy is detection-only. Manual response required." };
  }
  if (
    actionResult === "allowed" || actionResult === "allow" ||
    eventAction  === "allow"   || wafAction === "allow"    ||
    fwAction === "allow" || fwAction === "permit" || fwAction === "accept" ||
    policyAction === "allowed"
  ) {
    return { status: "allowed", label: "Allowed", detail: "Traffic / action permitted by policy" };
  }
  return null;
}


// ─── Raw-log view (highlighted + copy) ────────────────────────────────────────

/**
 * Lightweight, dependency-free field emphasis for the raw log. A real syntax
 * highlighter would need an external lib (blocked by CSP), so this keys off the
 * `lang` discriminator rawLogFormat already computes and colours field
 * names/keys brighter and string values softer with a couple of small regexes.
 */
function highlightRawLog(text: string, lang: "xml" | "syslog" | "json"): React.ReactNode[] {
  const KEY = "text-slate-100 font-semibold"; // field names / keys / tags - brighter
  const STR = "text-slate-400";               // string values - softer
  const NUM = "text-cyber-300";               // numbers / literals

  let re: RegExp;
  if (lang === "json") {
    // key string (followed by ':') | standalone string value | number | literal
    re = /("(?:[^"\\]|\\.)*")(\s*:)|("(?:[^"\\]|\\.)*")|(-?\d+(?:\.\d+)?)|\b(true|false|null)\b/g;
  } else if (lang === "syslog") {
    // key= (field name before '=') | quoted value
    re = /([\w.\-]+)(=)|("(?:[^"\\]|\\.)*")/g;
  } else {
    // <tag or </tag | attr= | quoted value
    re = /(<\/?)([A-Za-z][\w.\-:]*)|([\w.\-:]+)(=)|("(?:[^"\\]|\\.)*")/g;
  }

  const nodes: React.ReactNode[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  const push = (cls: string, s: string) => nodes.push(<span key={i++} className={cls}>{s}</span>);

  while ((m = re.exec(text)) !== null) {
    if (m.index > last) nodes.push(<span key={i++}>{text.slice(last, m.index)}</span>);
    if (lang === "json") {
      if (m[1] !== undefined)      { push(KEY, m[1]); nodes.push(<span key={i++}>{m[2]}</span>); }
      else if (m[3] !== undefined) push(STR, m[3]);
      else if (m[4] !== undefined) push(NUM, m[4]);
      else if (m[5] !== undefined) push(NUM, m[5]);
    } else if (lang === "syslog") {
      if (m[1] !== undefined)      { push(KEY, m[1]); nodes.push(<span key={i++}>{m[2]}</span>); }
      else if (m[3] !== undefined) push(STR, m[3]);
    } else {
      if (m[2] !== undefined)      { nodes.push(<span key={i++}>{m[1]}</span>); push(KEY, m[2]); }
      else if (m[3] !== undefined) { push(KEY, m[3]); nodes.push(<span key={i++}>{m[4]}</span>); }
      else if (m[5] !== undefined) push(STR, m[5]);
    }
    last = re.lastIndex;
  }
  if (last < text.length) nodes.push(<span key={i++}>{text.slice(last)}</span>);
  return nodes;
}

function RawLogView({ event, native }: { event: LiveEvent; native?: NativeView | null }) {
  const [copied, setCopied] = useState(false);
  // Native format (docs/log-schemas): the record exactly as the product emits it -
  // the wire line for text-native sources, the JSON object for JSON-native ones.
  const rawLog = native
    ? native.log.rawLine
      ? { format: `${native.product} - native ${native.log.format.toUpperCase()}`, text: native.log.rawLine, lang: (native.log.format === "xml" ? "xml" : "syslog") as "xml" | "syslog" }
      : { format: `${native.product} - native JSON`, text: [native.log, ...(native.related ?? [])].map(l => JSON.stringify(l.record, null, 2)).join("\n"), lang: "json" as const }
    : toRawLog(event);

  function handleCopy() {
    navigator.clipboard?.writeText(rawLog.text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <span className="inline-flex items-center gap-1.5 rounded border border-border/60 bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
          <BookOpen className="h-3 w-3 text-slate-400" />
          {rawLog.format}
        </span>
        <button
          onClick={handleCopy}
          className={cn(
            "inline-flex items-center gap-1.5 rounded border px-2 py-1 text-[10px] font-semibold transition-colors",
            copied
              ? "border-neon-green/50 text-neon-green"
              : "border-border/60 text-slate-400 hover:text-slate-200 hover:border-slate-500"
          )}
        >
          {copied
            ? <><CheckCircle2 className="h-3 w-3" /> Copied ✓</>
            : <><Copy className="h-3 w-3" /> Copy</>}
        </button>
      </div>
      <pre className="max-h-72 overflow-auto rounded border border-border bg-bg-elevated p-3 font-mono text-[11px] leading-relaxed text-slate-300 whitespace-pre">
        {highlightRawLog(rawLog.text, rawLog.lang)}
      </pre>
      <p className="text-[10px] leading-relaxed text-slate-400">
        This is how <span className="text-slate-400">{rawLog.format.split(",")[0]}</span> arrives in the SIEM before parsing - the same bytes a real analyst pivots on. The Analysis tab parses these fields into a readable view.
      </p>
    </div>
  );
}

// ─── Detail panel ─────────────────────────────────────────────────────────────

const SEVERITY_COLORS: Record<string, string> = {
  critical:      "text-severity-critical",
  high:          "text-severity-high",
  medium:        "text-severity-medium",
  low:           "text-slate-300",
  informational: "text-slate-400",
};

type DetailPanelProps = {
  event: LiveEvent;
  onThreatQuery: (q: ThreatQuery) => void;
  onXp?: (xp: number) => void;
  onPivot?: (field: "user" | "host" | "ip", value: string) => void;
  onAddIoc?: (value: string, type: string) => void;
  onEscalate?: (event: LiveEvent) => void;
  /** Team Tier-1: close the alert from the open log (false positive / benign + an optional
   *  note). Resolves to an error message, or null when it was closed. */
  onCloseAlert?: (event: LiveEvent, verdict: "false_positive" | "benign", note: string) => Promise<string | null>;
  /** Team Tier-1: add this log to the open case on its host. Resolves to an error message, or null. */
  onAddToCase?: (event: LiveEvent) => Promise<string | null>;
  /** Team feed: this row's triage state, shown at the top of the open log. */
  rowStatus?: (id?: string) => RowStatus | null;
};

/** Tier-1, on a host that already has an open case: add the log to it instead of a new escalation. */
function AddToCaseBar({ event, onAddToCase, status }: { event: LiveEvent; onAddToCase: NonNullable<DetailPanelProps["onAddToCase"]>; status: RowStatus | null }) {
  const caseTier = useContext(EscalateCopyContext)?.tier ?? "Tier-2";
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const hc = status?.hostCase;
  if (!hc || status?.escalated) return null;
  if (status?.attached) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-cyber-500/30 bg-cyber-500/5 px-4 py-2.5 text-sm text-cyber-200">
        <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden /> Added to {hc.owner ? `${hc.owner}'s` : "the"} case on <bdi className="font-mono">{hc.host}</bdi>{status.attached.by !== "you" ? ` by ${status.attached.by}` : ""}. It left the triage queue.
      </div>
    );
  }
  return (
    <div className="rounded-lg border border-cyber-500/50 bg-cyber-500/10 px-4 py-3" onClick={e => e.stopPropagation()}>
      <p className="text-sm font-semibold text-cyber-100">
        <bdi className="font-mono">{hc.host}</bdi> already has an open case{hc.owner ? <> with <bdi>{hc.owner}</bdi></> : ` waiting for ${caseTier}`}
      </p>
      <p className="mt-0.5 text-[11px] text-cyber-300/80">Case: <bdi>{hc.label}</bdi>. If this log is part of the same attack, add it to that case as evidence. No new escalation is needed.</p>
      <button type="button" disabled={busy}
        onClick={async () => { setBusy(true); setErr(null); const e = await onAddToCase(event); setBusy(false); if (e) setErr(e); }}
        className="mt-2 rounded-md border border-cyber-400/60 bg-cyber-500/20 px-3 py-1.5 text-xs font-semibold text-cyber-100 transition hover:bg-cyber-500/30 disabled:opacity-50">
        Add to the case
      </button>
      {err && <p role="alert" className="mt-1.5 text-[11px] text-neon-amber">{err}</p>}
    </div>
  );
}

/** The "close this alert" block of a Tier-1 open log: two plain choices and an optional note. */
function CloseAlertBar({ event, onCloseAlert, status }: { event: LiveEvent; onCloseAlert: NonNullable<DetailPanelProps["onCloseAlert"]>; status: RowStatus | null }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const closed = status?.disposed === "false_positive" || status?.disposed === "benign";
  if (status?.escalated) return null;
  if (closed) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-neon-green/30 bg-neon-green/5 px-4 py-2.5 text-sm text-neon-green">
        <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden /> Closed as {status!.disposed === "benign" ? "benign" : "false positive"}. It left the triage queue.
      </div>
    );
  }
  async function close(v: "false_positive" | "benign") {
    setBusy(true); setErr(null);
    const e = await onCloseAlert(event, v, note.trim());
    setBusy(false);
    if (e) setErr(e);
  }
  return (
    <div className="rounded-lg border border-slate-600/60 bg-slate-800/30 px-4 py-3" onClick={e => e.stopPropagation()}>
      <p className="text-sm font-semibold text-slate-100">Not an attack? Close this alert</p>
      <p className="mt-0.5 text-[11px] text-slate-400">Closing records your verdict and removes it from the triage queue. If it IS an attack, escalate it instead.</p>
      <input id={`close-note-${event.id}`} value={note} onChange={e => setNote(e.target.value)} dir="auto" maxLength={500}
        placeholder="Closing note (optional): why it's safe, e.g. approved change CHG-1234"
        className="mt-2 w-full rounded-md border border-border bg-bg px-2.5 py-1.5 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
      <div className="mt-2 flex flex-wrap gap-2">
        <button type="button" disabled={busy} onClick={() => close("false_positive")}
          className="rounded-md border border-slate-500/60 bg-slate-700/40 px-3 py-1.5 text-xs font-semibold text-slate-100 transition hover:bg-slate-700/70 disabled:opacity-50"
          title="The rule fired but this is not malicious (e.g. a known tool, a test, an approved change)">
          Close as false positive
        </button>
        <button type="button" disabled={busy} onClick={() => close("benign")}
          className="rounded-md border border-slate-500/60 bg-slate-700/40 px-3 py-1.5 text-xs font-semibold text-slate-100 transition hover:bg-slate-700/70 disabled:opacity-50"
          title="Expected, normal activity: nothing to act on">
          Close as benign
        </button>
      </div>
      {err && <p role="alert" className="mt-1.5 text-[11px] text-neon-amber">{err}</p>}
    </div>
  );
}

/** The SIEM-style field rows of an event with no native view (ECS helper rows + the raw fields). */
function legacyFieldRows(event: LiveEvent): [string, string][] {
  const ecsCore: [string, string][] = [
    ["event.id",       opaqueEventId(event.id)],
    ["event.provider", event.vendor ?? event.source.toUpperCase()],
    ["event.type",     event.event_type.replace(/_/g, " ")],
    ...(Object.entries(ecsTechnique(event.mitre_technique)) as [string, string][]),
    ...(event.user_email ? [["user.email",  event.user_email]           as [string, string]] : []),
    ...(event.hostname   ? [["host.name",   event.hostname]             as [string, string]] : []),
    ...(event.src_ip   ? [["source.ip",         event.src_ip]           as [string, string]] : []),
    ...(event.src_port ? [["source.port",        String(event.src_port)] as [string, string]] : []),
    ...(event.dst_ip   ? [["destination.ip",     event.dst_ip]           as [string, string]] : []),
    ...(event.dst_port ? [["destination.port",   String(event.dst_port)] as [string, string]] : []),
    ...(event.protocol ? [["network.protocol",   event.protocol]         as [string, string]] : []),
    ...(event.network?.url    ? [["url.full",          event.network.url]         as [string, string]] : []),
    ...(event.network?.domain ? [["dns.question.name", event.network.domain]      as [string, string]] : []),
    ...(event.network?.method ? [["http.request.method", event.network.method]    as [string, string]] : []),
    ...(event.network?.bytes_out ? [["network.bytes_out", `${event.network.bytes_out} B`] as [string, string]] : []),
    ...(event.network?.bytes_in  ? [["network.bytes_in",  `${event.network.bytes_in} B`]  as [string, string]] : []),
    ...(event.process?.name        ? [["process.name",        event.process.name]              as [string, string]] : []),
    ...(event.process?.pid         ? [["process.pid",         String(event.process.pid)]        as [string, string]] : []),
    ...(event.process?.cmdline     ? [["process.command_line", event.process.cmdline]           as [string, string]] : []),
    ...(event.process?.parent_name ? [["process.parent.name", event.process.parent_name]        as [string, string]] : []),
    ...(event.process?.parent_pid  ? [["process.parent.pid",  String(event.process.parent_pid)] as [string, string]] : []),
    ...(event.process?.user        ? [["user.name",           event.process.user]               as [string, string]] : []),
    ...(event.process?.integrity   ? [["process.integrity",   event.process.integrity]          as [string, string]] : []),
    ...(event.file?.path   ? [["file.path",        event.file.path]        as [string, string]] : []),
    ...(event.file?.sha256 ? [["file.hash.sha256", event.file.sha256]      as [string, string]] : []),
    ...(event.file?.size   ? [["file.size",        `${event.file.size} B`] as [string, string]] : []),
  ];

  const ecsCoreKeys = new Set(ecsCore.map(([k]) => k));

  const rawFields: [string, string][] = rawBlockRows(Object.fromEntries(Object.entries(event.raw ?? {})
    .filter(([k, v]) => !ecsCoreKeys.has(k) && v !== null && v !== undefined && v !== "" && typeof v !== "object" && typeof v !== "boolean")));

  const rawBool: [string, string][] = rawBlockRows(Object.fromEntries(Object.entries(event.raw ?? {})
    .filter(([k, v]) => !ecsCoreKeys.has(k) && typeof v === "boolean")));
  return [...ecsCore, ...rawFields, ...rawBool];
}

// ─── Field filters (Tal, 2026-10-28) ───────────────────────────────────────────
// Every field of an open log can become a feed filter: ＋ keeps only the logs with that
// value in the same field, − hides them. The fields are the ones the log table shows
// (native fields when the source has a native view, else the SIEM rows), so a filter
// added from one log matches the same field on every other log of the feed.

export interface FieldFilter { field: string; value: string; exclude?: boolean }
const FIELD_LABEL: Record<string, string> = { "@user_email": "Username", "@hostname": "Hostname", "@src_ip": "IP Address" };
/** Identity rows of "Basic Information" filter on the event itself, whatever its source. */
const BASIC_PROPS: Record<string, keyof LiveEvent> = { Username: "user_email", Hostname: "hostname", "IP Address": "src_ip" };
const FieldFilterContext = createContext<((f: FieldFilter) => void) | null>(null);
/** "process[0].name", "process[1].name" and "process.name" are the same field for filtering (older saved filters carry positions). */
const fieldKey = (k: string) => k.replace(/\[\d*\]/g, "");

export function fieldRowsOf(event: LiveEvent, render: NativeRenderer | null): [string, string][] {
  let native: NativeView | null = null;
  if (render) { try { native = render(event); } catch { native = null; } }
  return native ? nativeRows(native.log.record) : legacyFieldRows(event);
}

export function matchesFieldFilter(event: LiveEvent, f: FieldFilter, rows: () => [string, string][]): boolean {
  let hit: boolean;
  if (f.field.startsWith("@")) {
    hit = String(event[f.field.slice(1) as keyof LiveEvent] ?? "") === f.value;
  } else {
    const key = fieldKey(f.field);
    // A multi-valued field (shown as a JSON list) matches any of its values, as in Discover.
    hit = rows().some(([k, v]) => fieldKey(k) === key && (v === f.value || rowValues(v).includes(f.value)));
  }
  return f.exclude ? !hit : hit;
}

/** The ＋ / − pair next to a field value (only inside a feed that filters). */
/** One click from an encoded field value to the Decoder (only inside a DecoderProvider). */
function DecodeButton({ value }: { value: string }) {
  const dec = useDecoder();
  if (!dec || !looksEncoded(value)) return null;
  return (
    <button type="button" onClick={e => { e.stopPropagation(); dec.open(value); }} title="Open this value in the Decoder"
      className="shrink-0 rounded border border-neon-purple/40 bg-neon-purple/10 px-1.5 py-0.5 text-[10px] font-semibold text-neon-purple hover:bg-neon-purple/20">
      Decode
    </button>
  );
}

function FilterButtons({ field, value, label }: { field: string; value: string; label: string }) {
  const add = useContext(FieldFilterContext);
  if (!add || !value || value === "-") return null;
  const cls = "min-w-[18px] rounded border border-slate-500/60 bg-bg px-1 font-mono text-[11px] font-bold leading-4 text-slate-200 transition hover:border-cyber-400 hover:bg-cyber-500/15 hover:text-cyber-100";
  return (
    <span className="inline-flex shrink-0 gap-0.5">
      <button type="button" className={cls} title={`Show only logs where ${label} is ${value}`} aria-label={`Filter for ${label} ${value}`}
        onClick={e => { e.stopPropagation(); add({ field, value }); }}>+</button>
      <button type="button" className={cls} title={`Hide logs where ${label} is ${value}`} aria-label={`Filter out ${label} ${value}`}
        onClick={e => { e.stopPropagation(); add({ field, value, exclude: true }); }}>&minus;</button>
    </span>
  );
}

/** Panel body WITHOUT a table-cell wrapper - place this inside a <div> for any
 *  standalone use (e.g. Tier-2/Tier-3 "open the flagged log"). Inside the feed
 *  table, use <DetailPanel> (the <td> wrapper below) instead. */
export function DetailPanelBody({
  event,
  onThreatQuery,
  onPivot,
  onAddIoc,
  onEscalate,
  onCloseAlert,
  onAddToCase,
  rowStatus,
}: DetailPanelProps) {
  // Tells the global "Report a problem" button which log the learner has open.
  usePublishReportLocation({
    kind: "dashboard",
    targetId: String(event.id),
    where: `Live SOC feed › ${event.vendor ?? event.source} log`,
    step: `${event.hostname ? `${event.hostname} · ` : ""}${new Date(event.ts).toISOString().slice(11, 19)} UTC`,
    // LOG-027: the factual line the learner sees, never the authored description (it states the verdict).
    shown: event.displayDescription,
  });
  const [showRawJson, setShowRawJson] = useState(false);
  const [itVerifyState, setItVerifyState] = useState<"idle" | "verifying" | "done" | "failed">("idle");
  // Native-format view of this log (null → legacy SIEM-style fields below).
  const nativeView = useNativeLog(event);

  // "Verify with IT" (src/lib/sim/itVerify): every privileged / account change and every
  // remote-access tool gets the call. The answer follows the log's ground truth: on the
  // dashboard it is computed from the full event; in a team exercise the log carries no answer
  // key, so the team page provides a verifier that asks the server.
  const teamVerify = useContext(ItVerifyContext);
  const escalateCopy = useContext(EscalateCopyContext);
  const edrPivot = useContext(EdrPivotContext);
  const canEdrPivot = !!edrPivot && (!!edrPivot.consoleName || ENDPOINT_PIVOT_SOURCES.has(event.source)) && edrPivot.canOpen(event);
  const hasItVerify = teamVerify ? !!event.it_check : itVerifyApplies(event);
  const tool = hasItVerify ? remoteToolOf(event) : null;
  const [itAnswer, setItAnswer] = useState<ItVerifyAnswer | null>(null);
  const verifyResult = itAnswer?.result;

  function handleItVerify(e: React.MouseEvent) {
    e.stopPropagation();
    setItVerifyState("verifying");
    const ring = new Promise(r => setTimeout(r, 1400 + Math.random() * 600));
    const ask: Promise<ItVerifyAnswer | null> = teamVerify
      ? teamVerify(event.id).catch(() => null)
      : Promise.resolve(itVerifyAnswer(event));
    void Promise.all([ask, ring]).then(([a]) => {
      setItAnswer(a);
      setItVerifyState(a ? "done" : "failed");
    });
  }

  const severityColor = SEVERITY_COLORS[event.severity ?? ""] ?? "text-slate-300";
  const actionOutcome = extractActionOutcome(event);

  const actionLabel = actionOutcome
    ? actionOutcome.status === "detected" ? "DETECTED - NOT CONTAINED"
    : actionOutcome.status === "allowed"  ? "ALLOWED - NO ACTION TAKEN"
    : `${actionOutcome.label.toUpperCase()}${actionOutcome.detail ? ` · ${actionOutcome.detail}` : ""}`
    : null;

  const actionColor = actionOutcome
    // Neutral like every other detail row (F-05): a red "DETECTED" line flagged the attack's rows.
    ? actionOutcome.status === "detected" ? "text-slate-300"
    : actionOutcome.status === "allowed"  ? "text-slate-400"
    : "text-neon-green"
    : undefined;

  // The factual line (describeEvent): on an attack event the authored description states
  // the conclusion the analyst is meant to reach (L-05) - the row already hides it, and
  // the expanded panel must not hand it over either. Non-attack events show it as before.
  const fullDescription = event.displayDescription ?? event.description;
  const sha256 = event.file?.sha256 ?? (event.raw?.["file.hash.sha256"] as string | undefined);

  const basicInfo: [string, string, string?][] = [
    ["Timestamp",  event.ts ? new Date(event.ts).toLocaleString("en-GB") : "-"],
    ["Severity",   (event.severity ?? "-").toUpperCase(), severityColor],
    ...(actionLabel ? [["Response", actionLabel, actionColor] as [string, string, string]] : []),
    ["Username",   event.user_email ?? "-"],
    ["Hostname",   event.hostname   ?? "-"],
    ["IP Address", event.src_ip     ?? "-"],
  ];

  // No schema mixing: with a native view the table shows ONLY the product's own
  // fields (no ECS helper rows), exactly as its record carries them.
  const detailedFields: [string, string][] = nativeView ? nativeRows(nativeView.log.record) : legacyFieldRows(event);
  const NATIVE_DOMAIN_KEY = /(domain|hostname|host|query_?name|qname|url|fqdn|server_?name|appdomain)$/i;
  // A Graph alert's portal links and the tenant's own DNS domain are not indicators.
  const NOT_AN_INDICATOR = /^(alertWebUrl|incidentWebUrl|dnsDomain)$/;

  return (
    <div className="bg-bg-elevated">
      {/* Log reading tour - fires once on first-ever event expansion */}
      <LogReadingTour />
      <div className="border-t border-border/50 px-5 py-4 space-y-3">
        {/* Team exercise: an endpoint log whose host has EDR telemetry opens straight in the EDR console. */}
        {canEdrPivot && (
          <button
            type="button"
            onClick={e => { e.stopPropagation(); edrPivot!.open(event); }}
            className="flex w-full items-center justify-between gap-3 rounded-lg border border-cyber-500/50 bg-cyber-500/10 px-4 py-2.5 text-left transition-colors hover:bg-cyber-500/20"
          >
            <span className="flex flex-col">
              <span className="text-sm font-semibold text-cyber-200">Investigate this host in {edrPivot!.consoleName ?? "EDR"}</span>
              <span className="text-[11px] text-cyber-300/70">{edrPivot!.consoleName ? `Incidents, entities and logs for ${event.hostname}` : `Process tree, network and file activity on ${event.hostname}`}</span>
            </span>
            <Cpu className="h-4 w-4 shrink-0 text-cyber-300" aria-hidden />
          </button>
        )}
        {/* Team feed: where this alert stands (new / investigating · who / closed / escalated). */}
        {(() => {
          const st = rowStatus?.(event.id);
          if (!st) return null;
          const line = st.escalated ? (st.escalatedLabel ?? `Escalated to ${escalateCopy?.tier ?? "Tier-2"}`)
            : st.attached ? `Added to the open case on this host${st.attached.by !== "you" ? ` by ${st.attached.by}` : ""}`
            : st.disposed === "false_positive" ? "Closed: false positive" : st.disposed === "benign" ? "Closed: benign"
            : st.disposed ? `Verdict: ${st.disposed.replace("_", " ")} (not escalated yet)`
            : st.claim === "me" ? "Investigating: you" : st.claim === "other" ? `Investigating: ${st.claimBy ?? "a teammate"}`
            : st.triage ? `New: waiting ${st.triage.mins} min${st.triage.breached ? " (past its SLA)" : ""}, nobody has taken it` : null;
          return line ? <p className="rounded-md border border-border bg-bg px-3 py-1.5 text-xs text-slate-300"><span className="font-semibold text-slate-400">Status · </span>{line}</p> : null;
        })()}
        {onAddToCase && <AddToCaseBar event={event} onAddToCase={onAddToCase} status={rowStatus?.(event.id) ?? null} />}
        {/* Escalate-this-log CTA - Tier-1 only (parent passes onEscalate). Opens the
            structured escalation report pre-loaded with THIS log + its indicators. */}
        {onEscalate && (
          <button
            onClick={e => { e.stopPropagation(); onEscalate(event); }}
            className="flex w-full items-center justify-between gap-3 rounded-lg border border-amber-500/50 bg-amber-500/10 px-4 py-2.5 text-left transition-colors hover:bg-amber-500/20"
          >
            <span className="flex items-center gap-2.5">
              <span className="text-lg leading-none">🚩</span>
              <span className="flex flex-col">
                <span className="text-sm font-semibold text-amber-200">{escalateCopy?.title ?? `Escalate this log to ${escalateCopy?.tier ?? "Tier-2"}`}</span>
                <span className="text-[11px] text-amber-300/70">{escalateCopy?.hint ?? "Flag it and write a short report - case info + indicators"}</span>
              </span>
            </span>
            <span className="shrink-0 rounded-md border border-amber-400/60 bg-amber-400/20 px-3 py-1 text-xs font-semibold text-amber-100">
              {escalateCopy?.cta ?? "Open report →"}
            </span>
          </button>
        )}
        {onCloseAlert && <CloseAlertBar event={event} onCloseAlert={onCloseAlert} status={rowStatus?.(event.id) ?? null} />}
        {/* Header */}
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Info className="h-4 w-4 text-slate-400" />
            <span className="text-sm font-semibold text-white">Log Analysis</span>
          </div>
          {/* Analysis ↔ Raw log segmented control - Raw shows the authentic vendor wire format */}
          <div className="inline-flex items-center rounded-md border border-border/70 bg-bg-elevated p-0.5 text-[11px] font-semibold" role="group" aria-label="Log view">
            <button
              type="button"
              aria-pressed={!showRawJson}
              onClick={() => setShowRawJson(false)}
              className={cn("rounded px-2.5 py-1 transition-colors", !showRawJson ? "bg-cyber-500/20 text-cyber-200" : "text-slate-400 hover:text-slate-200")}
            >
              Analysis
            </button>
            <button
              type="button"
              aria-pressed={showRawJson}
              onClick={() => setShowRawJson(true)}
              className={cn("rounded px-2.5 py-1 transition-colors", showRawJson ? "bg-cyber-500/20 text-cyber-200" : "text-slate-400 hover:text-slate-200")}
            >
              Raw log
            </button>
          </div>
        </div>

        {/* IT Verification Widget - shown for admin/privileged action events */}
        {!showRawJson && hasItVerify && (
          <div className="rounded border border-border/60 bg-bg-panel px-4 py-3 space-y-2.5">
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-400">IT Verification</p>
            {itVerifyState === "idle" && (
              <>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  {tool
                    ? `This log shows ${tool}, a remote-access tool. Ask the IT Help Desk whether it is approved here and whether anyone requested it.`
                    : IT_ADMIN_EVENT_TYPES.has(event.event_type)
                      ? "This event involves a privileged administrative action. Verify with the IT Help Desk whether a change ticket was raised for this activity."
                      : "Ask the IT Help Desk whether this activity is expected: whether a ticket, request or change covers it."}
                </p>
                <button
                  onClick={handleItVerify}
                  className="inline-flex items-center gap-2 rounded border border-cyber-500/50 bg-cyber-500/10 px-3 py-1.5 text-xs font-semibold text-cyber-300 hover:bg-cyber-500/20 transition-colors"
                >
                  <PhoneCall className="h-3.5 w-3.5" />
                  Verify with IT
                </button>
              </>
            )}
            {itVerifyState === "verifying" && (
              <div className="flex items-center gap-2.5 py-1 text-[11px] text-slate-400">
                <div className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-cyber-500/30 border-t-cyber-400" />
                Contacting IT Help Desk&hellip;
              </div>
            )}
            {itVerifyState === "failed" && (
              <div className="flex flex-wrap items-center gap-2 py-1 text-[11px] text-slate-400">
                Couldn&apos;t reach the IT Help Desk.
                <button type="button" onClick={handleItVerify} className="rounded border border-border px-2 py-0.5 text-[11px] text-slate-300 hover:bg-white/5">Call again</button>
              </div>
            )}
            {itVerifyState === "done" && verifyResult === "confirmed" && (
              <div className="rounded border border-neon-green/40 bg-neon-green/5 px-3 py-2.5">
                <div className="flex items-start gap-2.5">
                  <CheckCircle2 className="h-4 w-4 text-neon-green mt-0.5 shrink-0" />
                  <div>
                    <p className="text-xs font-semibold text-neon-green mb-1">{tool ? "IT: approved" : "IT: authorized"}</p>
                    <p className="text-[11px] leading-relaxed text-slate-300">{itAnswer?.message}</p>
                  </div>
                </div>
              </div>
            )}
            {itVerifyState === "done" && verifyResult === "unverified" && (
              <div className="rounded border border-severity-critical/40 bg-severity-critical/5 px-3 py-2.5">
                <div className="flex items-start gap-2.5">
                  <AlertTriangle className="h-4 w-4 text-severity-critical mt-0.5 shrink-0" />
                  <div>
                    <p className="text-xs font-semibold text-severity-critical mb-1">{tool ? "IT: not an approved tool" : "IT: no authorization on file"}</p>
                    <p className="text-[11px] leading-relaxed text-slate-300">{itAnswer?.message}</p>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {showRawJson ? (
          <RawLogView event={event} native={nativeView} />
        ) : (
          <>
            {/* Basic Info */}
            <div id="ef-detail-basic-info" className="rounded border border-border/60 bg-bg-panel px-4 py-3">
              <p className="mb-3 text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-400">Basic Information</p>
              <div className="space-y-2">
                {fullDescription && (
                  <div className="flex flex-wrap gap-x-3 gap-y-0.5 pb-2 mb-1 border-b border-border/40">
                    <span className="w-36 shrink-0 text-[11px] text-slate-400">Description</span>
                    <span className="min-w-[12rem] flex-1 text-[11px] leading-relaxed text-slate-200 break-words">{fullDescription}</span>
                  </div>
                )}
                {/* SHA256 - opens internal panel */}
                {sha256 && /^[a-f0-9]{64}$/i.test(sha256) && (
                  <div className="flex gap-3 pb-2 mb-1 border-b border-border/40 items-start">
                    <span className="w-36 shrink-0 text-[11px] text-slate-400">File Hash</span>
                    <div className="flex flex-col gap-1.5 min-w-0">
                      <span className="font-mono text-[10px] text-neon-amber break-all">{sha256}</span>
                      <button
                        onClick={e => { e.stopPropagation(); onThreatQuery({ type: "hash", value: sha256, event }); }}
                        className="inline-flex w-fit items-center gap-1.5 rounded border border-severity-critical/50 bg-severity-critical/10 px-3 py-1 text-[10px] font-bold text-severity-critical hover:bg-severity-critical/20 transition"
                      >
                        <Shield className="h-3 w-3" />
                        Check Hash · Threat Intel
                      </button>
                    </div>
                  </div>
                )}
                {basicInfo.map(([label, value, colorClass]) => {
                  // G-04 click-to-pivot: for the identity rows, offer a chip that
                  // filters the whole feed to this host/user/IP (team feed only -
                  // single-player omits onPivot, so no chip renders).
                  const pivotField: "user" | "host" | "ip" | null =
                    label === "Username" ? "user" : label === "Hostname" ? "host" : label === "IP Address" ? "ip" : null;
                  const canPivot = !!onPivot && !!pivotField && !!value && value !== "-";
                  // T1-5: add this identity value to the Tier-1 escalation report as an IOC.
                  const iocType = label === "Username" ? "user" : label === "Hostname" ? "host" : label === "IP Address" ? "ip" : null;
                  const canIoc = !!onAddIoc && !!iocType && !!value && value !== "-";
                  return (
                    // Wraps instead of squeezing: in a narrow panel (the team T2 inbox) the
                    // value drops below its label at full width rather than breaking into
                    // two-character lines.
                    <div key={label} className="flex flex-wrap gap-x-3 gap-y-0.5 items-center">
                      <span className="w-36 shrink-0 text-[11px] text-slate-400">{label}</span>
                      <span className={cn("min-w-[12rem] flex-1 font-mono text-[11px] text-slate-200 [overflow-wrap:anywhere]", colorClass)}>{value}</span>
                      <span className="ml-auto shrink-0 flex items-center gap-1.5">
                        {BASIC_PROPS[label] && <FilterButtons field={`@${BASIC_PROPS[label]}`} value={value} label={label} />}
                        {canIoc && (
                          <button
                            onClick={e => { e.stopPropagation(); onAddIoc!(value, iocType!); }}
                            title={`Add ${value} to the escalation as an IOC`}
                            className="rounded border border-neon-green/40 bg-neon-green/10 px-1.5 py-0.5 text-[10px] font-semibold text-neon-green hover:bg-neon-green/20"
                          >＋ IOC</button>
                        )}
                        {canPivot && (
                          <button
                            type="button"
                            onClick={e => { e.stopPropagation(); onPivot!(pivotField!, value); }}
                            title={`Filter the feed to ${value}`}
                            aria-label={`Pivot: filter the feed to ${value}`}
                            className="rounded border border-cyber-500/40 bg-cyber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-cyber-300 hover:bg-cyber-500/20"
                          >⤢ pivot</button>
                        )}
                      </span>
                    </div>
                  );
                })}
                {/* MITRE ATT&CK mapping lives here in the expanded panel - the
                    student must open the row to see the technique (it is
                    deliberately absent from the always-visible row). */}
                {event.mitre_technique && mitreVisible(event) && (
                  <div className="flex gap-3 items-center pt-1">
                    <span className="w-36 shrink-0 text-[11px] text-slate-400">MITRE ATT&CK</span>
                    <MitreBadge technique={event.mitre_technique} />
                  </div>
                )}
              </div>
            </div>

            {/* Email header investigation was intentionally removed - that
                exercise was not well enough characterised to grade fairly, so
                analysts no longer investigate raw mail headers here. */}

            {/* Detailed Log Data */}
            <div id="ef-detail-log-data" className="rounded border border-border/60 bg-bg-panel px-4 py-3">
              <p className="mb-3 text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-400">
                Detailed Log Data{nativeView ? <span className="ml-2 normal-case tracking-normal text-slate-500">- {nativeView.product}, native fields</span> : null}
              </p>
              <div className="space-y-1.5">
                {(() => {
                  // A Windows event reads as Event Viewer lays it out: grouped, each code with its meaning.
                  const winRecord = nativeView?.log.sourceId === "windows_security" ? nativeView.log.record : null;
                  const renderRow = ([k, v]: [string, string]) => {
                  const leaf       = k.split(".").pop() ?? k;
                  const meaning    = winRecord ? windowsValueMeaning(k, v, winRecord) : undefined;
                  const showHash   = isSha256Field(nativeView ? leaf.replace(/\[\d+\]$/, "") : k, v) || (!!nativeView && /^[a-f0-9]{64}$/i.test(v) && /sha|hash|digest/i.test(k));
                  // TOOL-007: a version field ("agentVersion") is not an address, even when it reads like one.
                  const showIp     = nativeView ? isNativeIpCheckField(leaf.replace(/\[\d+\]$/, ""), v) : isIpCheckField(k, v);
                  const showDomain = nativeView
                    ? NATIVE_DOMAIN_KEY.test(leaf.replace(/\[\d+\]$/, "")) && !NOT_AN_INDICATOR.test(leaf) && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(v.replace(/^https?:\/\//, "").split("/")[0]) && !isPublicIp(v)
                    : isDomainCheckField(k, v);
                  const hasBtn     = showHash || showIp || showDomain;

                  return (
                    <div key={k} className={cn("flex flex-wrap gap-x-3 gap-y-0.5", hasBtn ? "items-start py-0.5" : "items-baseline")}>
                      <span className="w-64 max-w-full shrink-0 font-mono text-[10px] text-slate-400 [overflow-wrap:anywhere]">{k}</span>
                      <div className="flex min-w-[12rem] flex-1 flex-col gap-1.5">
                        <span className="flex items-start gap-2">
                          <span className={cn(
                            "min-w-0 flex-1 font-mono text-[10px] [overflow-wrap:anywhere]",
                            showHash ? "text-neon-amber" : showIp ? "text-neon-blue" : "text-slate-300"
                          )}>{v}{meaning && <span className="ml-2 font-sans text-slate-400">({meaning})</span>}</span>
                          <DecodeButton value={v} />
                          <FilterButtons field={k} value={v} label={k} />
                        </span>

                        {/* SHA256 → internal threat panel */}
                        {showHash && (
                          <button
                            onClick={e => { e.stopPropagation(); onThreatQuery({ type: "hash", value: v, event }); }}
                            className="inline-flex w-fit items-center gap-1 rounded border border-neon-amber/50 bg-neon-amber/10 px-2 py-0.5 text-[9px] font-bold text-neon-amber hover:bg-neon-amber/20 transition"
                          >
                            <Shield className="h-2.5 w-2.5" /> Check Hash · Threat Intel
                          </button>
                        )}

                        {/* Public IP → internal threat panel */}
                        {showIp && (
                          <button
                            onClick={e => { e.stopPropagation(); onThreatQuery({ type: "ip", value: v, event }); }}
                            className="inline-flex w-fit items-center gap-1 rounded border border-neon-blue/50 bg-neon-blue/10 px-2 py-0.5 text-[9px] font-bold text-neon-blue hover:bg-neon-blue/20 transition"
                          >
                            <Shield className="h-2.5 w-2.5" /> Check IP · Threat Intel
                          </button>
                        )}

                        {/* Domain → internal threat panel (was an external VirusTotal link -
                            removed because platform domains are fictional and VT either shows
                            nothing or unrelated real-world data for them) */}
                        {showDomain && (
                          <button
                            onClick={e => { e.stopPropagation(); onThreatQuery({ type: "domain", value: v, event }); }}
                            className="inline-flex w-fit items-center gap-1 rounded border border-neon-green/50 bg-neon-green/10 px-2 py-0.5 text-[9px] font-bold text-neon-green hover:bg-neon-green/20 transition"
                          >
                            <Shield className="h-2.5 w-2.5" /> Check Domain · Threat Intel
                          </button>
                        )}

                        {/* ＋IOC - add this hash/IP/domain straight to the Tier-1 escalation
                            report (team feed only), so it isn't hand-retyped. */}
                        {onAddIoc && hasBtn && (
                          <button
                            type="button"
                            aria-label={`Add ${v} as an IOC`}
                            onClick={e => { e.stopPropagation(); onAddIoc!(v, showHash ? "sha256" : showIp ? "ip" : "domain"); }}
                            className="inline-flex w-fit items-center gap-1 rounded border border-cyber-500/50 bg-cyber-500/10 px-2 py-0.5 text-[9px] font-bold text-cyber-300 hover:bg-cyber-500/20 transition"
                          >＋ IOC</button>
                        )}
                      </div>
                    </div>
                  );
                  };
                  if (winRecord) return windowsEventSections(winRecord).map(sec => (
                    <div key={sec.title} className="space-y-1.5 pb-1">
                      <p className="pt-1 text-[10px] font-semibold uppercase tracking-[0.12em] text-cyber-300">{sec.title}</p>
                      {sec.rows.map(renderRow)}
                    </div>
                  ));
                  return detailedFields.map(renderRow);
                })()}
              </div>
            </div>
          </>
        )}


      </div>
    </div>
  );
}

/** Table-cell wrapper - the feed renders the expanded row as a <tr><td colSpan>. */
export function DetailPanel({ columns = 8, ...props }: DetailPanelProps & { columns?: number }) {
  // Exactly the table's column count: a span past the last column makes table-fixed add a phantom column on the right.
  return <td colSpan={columns} className="bg-bg-elevated p-0"><DetailPanelBody {...props} /></td>;
}


// ─── MITRE Technique Badge + Slideout ─────────────────────────────────────────

function MitreSlideout({ techniqueId, onClose }: { techniqueId: string; onClose: () => void }) {
  // The built-in library is a curated subset: a sub-technique missing from it falls back to its
  // parent (T1055.001 → T1055), and an ID missing altogether still opens, with the official link.
  // (A badge whose technique wasn't in the library used to do nothing at all.)
  const exact = techniqueById(techniqueId);
  const parentId = techniqueId.split(".")[0];
  const parent = !exact && parentId !== techniqueId ? techniqueById(parentId) : undefined;
  const technique = exact ?? parent;
  const tactic = technique ? tacticById(technique.tactic) : undefined;

  // a11y: modal slide-out - focus trapped inside, Escape closes, focus returns.
  const dialogRef = useRef<HTMLDivElement>(null);
  useFocusTrap(true, dialogRef, { onEscape: onClose });

  if (typeof document === "undefined") return null;

  // Portalled to <body>: rendered in place, the drawer lived inside the team page's sticky
  // feed column - its own stacking context - so the role column painted OVER it and the
  // panel showed half-hidden behind the cards (Tal, 2026-10-08).
  return createPortal(
    <>
      <motion.div
        initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
        className="fixed inset-0 z-[70] bg-black/60 backdrop-blur-[1px]"
        onClick={onClose}
      />
      <motion.div
        ref={dialogRef}
        role="dialog" aria-modal="true" aria-labelledby="mitre-slideout-title" tabIndex={-1}
        initial={{ x: 440 }} animate={{ x: 0 }} exit={{ x: 440 }}
        transition={{ type: "spring", damping: 28, stiffness: 260 }}
        className="fixed right-0 top-0 z-[71] h-screen w-full overflow-y-auto overscroll-contain border-l border-border/80 bg-bg-elevated shadow-2xl sm:w-[440px]"
      >
        <div className="sticky top-0 z-10 flex items-start justify-between gap-3 border-b border-border/60 bg-bg-elevated/95 px-5 py-4 backdrop-blur">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="rounded border border-neon-purple/50 bg-neon-purple/10 px-1.5 py-0.5 font-mono text-[11px] font-bold text-neon-purple">{techniqueId}</span>
              {tactic && <span className="text-[10px] text-slate-400">{tactic.name}</span>}
            </div>
            <h3 id="mitre-slideout-title" className="text-base font-semibold text-white">{exact?.name ?? (parent ? `${parent.name}: sub-technique` : "MITRE ATT&CK technique")}</h3>
            {parent && <p className="mt-1 text-[11px] text-slate-400">Sub-technique of {parent.id} {parent.name}. The guidance below is for the parent technique.</p>}
          </div>
          <button type="button" onClick={onClose} aria-label="Close MITRE details" className="mt-0.5 shrink-0 rounded p-1 text-slate-400 hover:bg-slate-700/50 hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="px-5 py-4 space-y-5">
          {!technique && (
            <p className="text-xs leading-relaxed text-slate-300">
              This technique isn&apos;t in the platform&apos;s built-in ATT&amp;CK library yet. Open it on MITRE ATT&amp;CK for the full description, detection guidance and mitigations.
            </p>
          )}
          {technique && <>
          {/* What attacker does */}
          {technique.whatAttackerDoes && (
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-400 mb-2">What the attacker does</p>
              <p className="text-xs leading-relaxed text-slate-200">{technique.whatAttackerDoes}</p>
            </div>
          )}

          {/* Log indicators */}
          {technique.logIndicators && technique.logIndicators.length > 0 && (
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-400 mb-2">What to look for in logs</p>
              <ul className="space-y-1.5">
                {technique.logIndicators.map((ind, i) => (
                  <li key={i} className="flex items-start gap-2 text-xs text-slate-300">
                    <span className="mt-0.5 shrink-0 text-neon-green">•</span>
                    <span>{ind}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Detection hint */}
          {technique.detection_hint && (
            <div className="rounded border border-neon-amber/30 bg-neon-amber/5 px-3 py-2.5">
              <p className="text-[9px] font-semibold text-neon-amber mb-1">Detection tip</p>
              <p className="text-[11px] leading-relaxed text-slate-300">{technique.detection_hint}</p>
            </div>
          )}

          {/* Data sources */}
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-400 mb-1.5">Data sources</p>
            <div className="flex flex-wrap gap-1">
              {technique.data_sources.map((ds: string) => (
                <span key={ds} className="rounded border border-slate-600/50 bg-slate-800/50 px-2 py-0.5 text-[9px] text-slate-400">{ds}</span>
              ))}
            </div>
          </div>

          </>}
          {/* External link */}
          <a
            href={`https://attack.mitre.org/techniques/${techniqueId.replace(".", "/")}/`}
            target="_blank" rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded border border-cyber-500/40 bg-cyber-500/10 px-2.5 py-1.5 text-xs text-cyber-300 transition hover:bg-cyber-500/20"
          >
            View on MITRE ATT&CK <ExternalLink className="h-3 w-3" />
          </a>
        </div>
      </motion.div>
    </>,
    document.body,
  );
}

/** "T1110.003 Password Spraying": analysts do not remember IDs (demo feedback 2026-11). */
export function mitreLabel(technique: string): string {
  const t = techniqueById(technique) ?? techniqueById(technique.split(".")[0]);
  return t ? `${technique} ${t.name}` : technique;
}

function MitreBadge({ technique, compact }: { technique: string; compact?: boolean }) {
  const [open, setOpen] = useState(false);
  const name = techniqueById(technique)?.name ?? techniqueById(technique.split(".")[0])?.name;
  return (
    <>
      <button
        onClick={e => { e.stopPropagation(); setOpen(true); }}
        className={cn("inline-flex min-w-0 max-w-full items-center gap-1 rounded border border-neon-purple/40 bg-neon-purple/10 px-1.5 py-0.5 text-[9px] text-neon-purple hover:bg-neon-purple/20 transition", compact && "w-full")}
        title={`MITRE ATT&CK ${mitreLabel(technique)}: open the technique`}
      >
        <span className="shrink-0 font-mono font-bold">{technique}</span>
        {name && <span className="min-w-0 truncate font-sans font-semibold">{name}</span>}
      </button>
      <AnimatePresence>
        {open && <MitreSlideout techniqueId={technique} onClose={() => setOpen(false)} />}
      </AnimatePresence>
    </>
  );
}

// ─── SOC Methodology Banner ───────────────────────────────────────────────────

function SocMethodologyBanner() {
  const [expanded, setExpanded] = useState(false);

  const steps = [
    { num: "1", label: "Source", detail: "Which tool logged this? What does that tool monitor? (Hover the SOURCE badge)" },
    { num: "2", label: "Actors", detail: "Who is the user? What machine? What process? What started it?" },
    { num: "3", label: "Behavior", detail: "Is this normal for this context? Would a legitimate user do exactly this?" },
    { num: "4", label: "Pattern", detail: "Does this match a known attack? Expand the row to see its MITRE ATT&CK mapping." },
    { num: "5", label: "Decide", detail: "What happened, and what would you do? Normal activity needs no action; an attack goes into your Incident Report." },
  ];

  return (
    <div className="border-b border-border/40 bg-bg-elevated">
      <button
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded(v => !v)}
        className="w-full flex items-center gap-3 px-4 py-2 hover:bg-white/[0.02] transition text-left"
      >
        <BookOpen className="h-3 w-3 text-cyber-500 shrink-0" />
        <span className="text-[9px] font-bold uppercase tracking-[0.18em] text-cyber-500">SOC Analysis Guide</span>
        <div className="flex items-center gap-2 ml-2 flex-1">
          {!expanded && steps.map(s => (
            <span key={s.num} className="hidden sm:flex items-center gap-1 text-[9px] text-slate-400">
              <span className="font-bold text-slate-400">{s.num}.</span> {s.label}
              {s.num !== "5" && <span className="text-slate-500 ml-1">→</span>}
            </span>
          ))}
        </div>
        <span className="text-[9px] text-slate-400 ml-auto shrink-0">{expanded ? "▲ hide" : "▼ show steps"}</span>
      </button>

      {expanded && (
        <div className="px-4 pb-3 grid grid-cols-5 gap-2">
          {steps.map(s => (
            <div key={s.num} className="rounded border border-border/40 bg-bg-panel p-2.5">
              <div className="flex items-center gap-1.5 mb-1.5">
                <span className="flex h-4 w-4 items-center justify-center rounded-full bg-cyber-500/15 text-[9px] font-bold text-cyber-400">{s.num}</span>
                <span className="text-[10px] font-bold text-white">{s.label}</span>
              </div>
              <p className="text-[9px] leading-relaxed text-slate-400">{s.detail}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ─── Event row ────────────────────────────────────────────────────────────────

const EventRow = memo(function EventRow({
  event, isNew, onThreatQuery, onXp, onRowOpened, onPivot, onAddIoc, onEscalate, onCloseAlert, onAddToCase, rowStatus, openNonce, wide,
}: {
  /** The table has room for the MITRE column (not in the narrow team column). The Source IP column was removed (owner, 2026-11-12): the address is in the row's fields. */
  wide?: boolean;
  /** Team Tier-1 "Take next alert": a new value opens this row and scrolls it into view. */
  openNonce?: number;
  event: LiveEvent;
  isNew: boolean;
  onThreatQuery: (q: ThreatQuery) => void;
  onXp?: (xp: number) => void;
  onRowOpened?: (eventId?: string, dwellMs?: number) => void;
  onPivot?: (field: "user" | "host" | "ip", value: string) => void;
  onAddIoc?: (value: string, type: string) => void;
  onEscalate?: (event: LiveEvent) => void;
  onCloseAlert?: DetailPanelProps["onCloseAlert"];
  onAddToCase?: DetailPanelProps["onAddToCase"];
  rowStatus?: (id?: string) => RowStatus | null;
}) {
  const [expanded, setExpanded] = useState(false);
  // Timestamp of the current open, so dwell can be measured expand→collapse.
  const openedAtRef = useRef<number | null>(null);

  function toggleExpanded() {
    // Side effect lives in the handler, not inside setExpanded's updater -
    // React (Strict Mode) may invoke an updater function twice to check for
    // impurities, which would double-count this if it lived there.
    if (!expanded) {
      // Transition INTO "opened": record the open (dwell not yet known → 0) so
      // MTTA / "events opened" can be counted even if the row is never closed.
      openedAtRef.current = Date.now();
      onRowOpened?.(event.id, 0);
    } else {
      // Transition INTO "closed": report the dwell for this event so the report
      // can measure investigation depth. Same event id → caller dedups/maxes.
      const dwellMs = openedAtRef.current != null ? Date.now() - openedAtRef.current : 0;
      openedAtRef.current = null;
      onRowOpened?.(event.id, dwellMs);
    }
    setExpanded(v => !v);
  }
  // Opened from outside (Take next alert): open once per new nonce, never close an open row.
  const rowRef = useRef<HTMLTableRowElement>(null);
  useEffect(() => {
    if (openNonce == null) return;
    if (!expanded) toggleExpanded();
    const reduce = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    requestAnimationFrame(() => rowRef.current?.scrollIntoView({ block: "center", behavior: reduce ? "auto" : "smooth" }));
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs per request only
  }, [openNonce]);

  const timeStr = event.ts
    ? new Date(event.ts).toLocaleTimeString("en-GB", { hour12: false })
    : "-";
  const detailId = `ef-detail-${event.id}`;

  return (
    <>
      <motion.tr
        ref={rowRef}
        layout
        initial={isNew ? { opacity: 0, y: -8 } : false}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.25 }}
        // Mouse users click anywhere on the row; keyboard / AT users get the real
        // <button> in the first cell (the <tr> keeps its row semantics).
        onClick={toggleExpanded}
        className={cn(
          "group cursor-pointer border-t border-border/60 transition-colors",
          expanded ? "bg-bg-hover" : "hover:bg-bg-hover/60",
        )}
      >
        <td className="w-6 pl-3">
          <button
            type="button"
            aria-expanded={expanded}
            aria-controls={expanded ? detailId : undefined}
            aria-label={`Log details: ${timeStr}${event.hostname ? `, ${event.hostname}` : ""}`}
            onClick={(e) => { e.stopPropagation(); toggleExpanded(); }}
            className="flex items-center rounded"
          >
            <ChevronRight aria-hidden="true" className={cn("h-3 w-3 text-slate-400 transition-transform", expanded && "rotate-90")} />
          </button>
        </td>
        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400 truncate">{timeStr}</td>
        <td className="py-2.5 pr-3 font-mono text-xs text-slate-200 truncate" title={event.hostname ?? undefined}>{event.hostname ?? "-"}</td>
        <td className="py-2.5 pr-3 overflow-hidden">
          <LogSourceCard source={event.feed_source ?? event.source} vendor={event.vendor} />
        </td>
        <td className="py-2 pr-3 text-xs text-slate-300 overflow-hidden">
          <div className="flex items-start gap-1.5">
            {/* Fired-times counter badge */}
            {(() => {
              const ft = Number(event.raw?.["firedtimes"] ?? 0);
              if (ft <= 1) return null;
              // One neutral tone for any count (F-05): red at 50+ marked the brute-force bursts.
              const color = "border-slate-500/50 bg-slate-500/10 text-slate-300";
              return (
                <span className={cn("shrink-0 inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold tabular-nums", color)}
                  title={`Rule fired ${ft} times`}>
                  {ft}×
                </span>
              );
            })()}

            {/* Description block: user chip + role chip + dry action */}
            <div className="min-w-0 flex-1">
              {event.user_email && (() => {
                const username  = event.user_email.split("@")[0];
                const userTitle = event.user_title ?? (event.user as { title?: string } | undefined)?.title;
                // Strip the username from the start of the description so it isn't
                // duplicated - also handles a possessive form ("Username's …").
                const rawDesc = event.displayDescription ?? "";
                const escaped  = username.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                const stripped = rawDesc
                  .replace(new RegExp(`^${escaped}(?:['’]s)?[\\s\\-:·,]+`, "i"), "");
                // A verb is capitalised, a process / file / domain keeps its case ("powershell.exe", not "Powershell.exe").
                const cleanDesc = (stripped !== rawDesc ? capitalizeAction(stripped) : stripped).trim() || rawDesc;

                return (
                  <>
                    {/* Row 1: username + role */}
                    <div className="flex items-center gap-1 mb-0.5 flex-wrap">
                      <span className="font-mono text-[11px] font-bold text-cyber-300 leading-none">{username}</span>
                      {userTitle && (
                        <span className="rounded border border-slate-600/50 bg-slate-800/70 px-1.5 py-px text-[9px] font-medium text-slate-400 leading-none">
                          {userTitle}
                        </span>
                      )}
                    </div>
                    {/* Row 2: dry action text */}
                    <span className="line-clamp-1 text-[11px] leading-snug text-slate-400" title={cleanDesc}>{cleanDesc}</span>
                  </>
                );
              })()}

              {/* No user_email: fall back to single-line description */}
              {!event.user_email && (
                <span className="line-clamp-2 leading-relaxed" title={event.displayDescription}>{event.displayDescription}</span>
              )}

              {/* Triage state (team feed only) - neutral, reflects the player's OWN
                  actions (no ground-truth leak): claimed / triaged / escalated. */}
              {(() => {
                const st = rowStatus?.(event.id);
                if (!st) return null;
                return (
                  <div className="mt-1 flex flex-wrap items-center gap-1">
                    {st.claim === "other" && !st.disposed && !st.escalated && <span title="A teammate took this alert and is investigating it" className="rounded border border-neon-amber/40 bg-neon-amber/10 px-1 py-px text-[9px] font-semibold text-neon-amber">🔎 Investigating · <bdi>{st.claimBy ?? "teammate"}</bdi></span>}
                    {st.claim === "me" && !st.disposed && !st.escalated && <span title="You took this alert" className="rounded border border-cyber-500/40 bg-cyber-500/10 px-1 py-px text-[9px] font-semibold text-cyber-300">🔎 Investigating · you</span>}
                    {(st.disposed === "false_positive" || st.disposed === "benign") && <span className="rounded border border-slate-600/60 bg-slate-800/70 px-1 py-px text-[9px] font-semibold text-slate-300">✓ Closed · {st.disposed === "benign" ? "benign" : "false positive"}</span>}
                    {(st.disposed === "true_positive" || st.disposed === "suspicious") && !st.escalated && <span className="rounded border border-neon-amber/40 bg-neon-amber/10 px-1 py-px text-[9px] font-semibold text-neon-amber">{st.disposed === "suspicious" ? "Suspicious" : "True positive"} · not escalated yet</span>}
                    {st.escalated && <span className="rounded border border-neon-green/40 bg-neon-green/10 px-1 py-px text-[9px] font-semibold text-neon-green">↗ {st.escalatedLabel ?? "Escalated to Tier-2"}</span>}
                    {st.attached && <span title="Added to the open case on this host as evidence" className="rounded border border-cyber-500/40 bg-cyber-500/10 px-1 py-px text-[9px] font-semibold text-cyber-200">📁 In the case</span>}
                    {st.hostCase && !st.attached && !st.escalated && <span title={`Open case on this host: ${st.hostCase.label}. Add this log to it rather than escalating again.`} className="rounded border border-cyber-500/40 bg-cyber-500/10 px-1 py-px text-[9px] font-semibold text-cyber-200">📁 Case open{st.hostCase.owner ? <> · <bdi>{st.hostCase.owner}</bdi></> : ""}</span>}
                    {st.contained && <span title="This host is already isolated from the network by the EDR. The case is in hand: add what you see to it rather than opening a new one." className="rounded border border-neon-green/40 bg-neon-green/10 px-1 py-px text-[9px] font-semibold text-neon-green">🛡 Host isolated · <bdi>{st.contained.by}</bdi></span>}
                    {st.triage && (
                      <span title={st.triage.orphan ? "Past its triage SLA and nobody has taken it" : st.triage.breached ? "Past its triage SLA" : st.claim ? "Open for this long: taken, no verdict yet" : "In the triage queue: waiting for a Tier-1 analyst to take it"}
                        className={cn("rounded border px-1 py-px font-mono text-[9px] font-semibold",
                          st.triage.orphan ? "border-severity-high/60 bg-severity-high/15 text-severity-high"
                          : st.triage.breached ? "border-severity-high/40 bg-severity-high/10 text-severity-high"
                          : "border-border text-slate-400")}>
                        ⏱ {st.claim ? "Open" : "New · waiting"} {st.triage.mins}m{st.triage.orphan ? " · past SLA, nobody took it" : st.triage.breached ? " · past SLA" : ""}
                      </span>
                    )}
                  </div>
                );
              })()}
            </div>
          </div>
        </td>
        <td className="py-2.5 pr-3">
          <RuleLevelBadge level={event.ruleLevel} />
        </td>
        {wide && (
          <td className="py-2.5 pr-3 overflow-hidden">
            {/* Only where a real product tags the log (a detection: mitreVisible); a raw log has no technique. */}
            {event.mitre_technique && mitreVisible(event)
              ? <MitreBadge technique={event.mitre_technique} compact />
              : <span className="text-[10px] text-slate-500">-</span>}
          </td>
        )}
        <td className="py-2.5 pr-3">
          {/* No verdict/grading UI here by design - classifying a row would
              instantly reveal ground truth (a hint). The analyst reads the log,
              forms their own conclusion, and the Incident Report is the single
              place they state and are graded on their findings. */}
          <div className="flex items-center gap-1.5">
            {/* Rule ID. The MITRE column beside it shows the technique, by name, only where
                a real product tags the log (detections, mitreVisible), never on raw logs, so
                it marks detections, not attacks: benign detections carry one too. */}
            <span className="min-w-0 truncate font-mono text-[10px] text-slate-400" title={event.ruleId ? String(event.ruleId) : undefined}>{event.ruleId}</span>
          </div>
        </td>
      </motion.tr>

      <AnimatePresence>
        {expanded && (
          <motion.tr
            key={`${event.id}-detail`}
            id={detailId}
            initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            transition={{ duration: 0.15 }}
          >
            <DetailPanel columns={wide ? 8 : 7} event={event} onThreatQuery={onThreatQuery} onXp={onXp} onPivot={onPivot} onAddIoc={onAddIoc} onEscalate={onEscalate} onCloseAlert={onCloseAlert} onAddToCase={onAddToCase} rowStatus={rowStatus} />
          </motion.tr>
        )}
      </AnimatePresence>
    </>
  );
});

// ─── Feed ──────────────────────────────────────────────────────────────────────

const TIME_OPTIONS: { label: string; value: TimeFilter; ms: number | null }[] = [
  { label: "15 min", value: "15m", ms: 15 * 60_000 },
  { label: "1 hour", value: "1h",  ms: 60 * 60_000 },
  { label: "4 hours",value: "4h",  ms: 4 * 60 * 60_000 },
  { label: "All",    value: "all", ms: null },
];

/** Team feed only: the player's own triage state for a row + the SLA age of an
 *  alert that still needs triage (the Tier-1 queue lives in the SIEM rows). */
export interface RowStatus {
  disposed?: string;
  claim?: "me" | "other";
  /** Display name of the teammate investigating it (claim === "other"). */
  claimBy?: string;
  escalated?: boolean;
  /** Where the escalation went, or who opened the case ("Escalated to Tier-3", "Case opened by you (Tier-3)"). */
  escalatedLabel?: string;
  triage?: { mins: number; breached: boolean; orphan: boolean };
  /** The row's host is isolated from the EDR console right now (and who did it). */
  contained?: { by: string };
  /** The row's host has an open case (another log's escalation): who owns it, what it is. */
  hostCase?: { owner: string | null; label: string; host: string };
  /** This log was added to that case as evidence (by whom: "you" or a name). */
  attached?: { by: string };
}

export interface EventFeedProps {
  events: LiveEvent[];
  newIds?: Set<string>;
  severityFilter: "all" | "low" | "medium" | "high";
  sourceFilter: string;
  search: string;
  userFilter?: string;
  hostFilter?: string;
  ipFilter?: string;
  mitreFilter?: string;
  onXp?: (xp: number) => void;
  /** Phase-1 telemetry (ANALYST_TELEMETRY_PLAN.md) - fired on every open/close
   * transition of a row: on open with dwellMs=0 (records the open for MTTA /
   * "events opened"), on close with the measured expand→collapse dwell. The
   * event id lets the caller dedup opens and attribute dwell per event. Both
   * args are optional so single-arg `() => void` callers stay source-compatible. */
  onRowOpened?: (eventId?: string, dwellMs?: number) => void;
  /** G-04 click-to-pivot: when provided, DetailPanel shows a "pivot" chip on the
   * host/user/IP rows that filters the whole feed to that value. Omitted by the
   * single-player dashboard, so no chip renders there. */
  onPivot?: (field: "user" | "host" | "ip", value: string) => void;
  /** T1-5: when provided, DetailPanel shows a "＋IOC" button on the host/user/IP
   * rows that adds the value to the Tier-1 escalation report. Team feed only. */
  onAddIoc?: (value: string, type: string) => void;
  /** Log-anchored escalation: when provided, DetailPanel shows a "🚩 Escalate this
   * log" CTA at the top of the log panel. Clicking it opens the structured
   * escalation report pre-loaded with this event. Tier-1 team feed only. */
  onEscalate?: (event: LiveEvent) => void;
  /** Team feed only: returns the player's own triage state for a row (claimed /
   * dispositioned / escalated) so the shared feed shows what's already handled.
   * Reflects the player's actions, not ground truth - no answer leakage. */
  rowStatus?: (id?: string) => RowStatus | null;
  /** Team Tier-1: close an alert from its open log (see DetailPanelProps.onCloseAlert). */
  onCloseAlert?: DetailPanelProps["onCloseAlert"];
  onAddToCase?: DetailPanelProps["onAddToCase"];
  /** Shown instead of the default when `events` is empty (e.g. an empty team triage view). */
  emptyMessage?: string;
  /** false = keep the caller's order and hide the Newest / Oldest toggle (a priority-ordered queue). */
  sortable?: boolean;
  /** Team Tier-1: open this log's row (a new nonce opens it again), e.g. after "Take next alert". */
  openEvent?: { id: string; nonce: number } | null;
  /** Fill the parent's height (a flex column) instead of the fixed 530px table: the team exercise's sticky feed column. */
  fill?: boolean;
}

/** Newest-first or oldest-first by event time; the choice is remembered in this browser. */
export type FeedOrder = "newest" | "oldest";
const ORDER_KEY = "soc-feed-order";
export function sortFeed<T extends { ts?: string }>(events: T[], order: FeedOrder): T[] {
  const at = (e: T) => { const t = e.ts ? Date.parse(e.ts) : NaN; return Number.isFinite(t) ? t : null; };
  // Stable: rows with equal (or missing) times keep the order they came in.
  return events.map((e, i) => ({ e, i, t: at(e) })).sort((a, b) => {
    if (a.t == null || b.t == null || a.t === b.t) return order === "newest" ? b.i - a.i : a.i - b.i;
    return order === "newest" ? b.t - a.t : a.t - b.t;
  }).map(x => x.e);
}

export function EventFeed({
  events, newIds = new Set(),
  severityFilter, sourceFilter, search,
  userFilter = "all", hostFilter = "all", ipFilter = "all", mitreFilter = "all",
  onXp, onRowOpened, onPivot, onAddIoc, onEscalate, onCloseAlert, onAddToCase, rowStatus, emptyMessage, sortable = true, openEvent, fill = false,
}: EventFeedProps) {
  const [timeFilter, setTimeFilter] = useState<TimeFilter>("all");
  // The extra MITRE column only when the table has the width for it.
  // A callback ref: the table mounts after the feed's first render, so observe when it appears.
  const [tableEl, tableBox] = useState<HTMLDivElement | null>(null);
  const [wide, setWide] = useState(false);
  useEffect(() => {
    if (!tableEl) return;
    setWide(tableEl.getBoundingClientRect().width >= 1000);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => setWide(e.contentRect.width >= 1000));
    ro.observe(tableEl);
    return () => ro.disconnect();
  }, [tableEl]);
  // Log order (Tal, 2026-10-18: newest logs on top, or switch to oldest first).
  const [order, setOrder] = useState<FeedOrder>("newest");
  useEffect(() => { try { const v = localStorage.getItem(ORDER_KEY); if (v === "newest" || v === "oldest") setOrder(v); } catch { /* storage blocked */ } }, []);
  const pickOrder = (o: FeedOrder) => { setOrder(o); try { localStorage.setItem(ORDER_KEY, o); } catch { /* storage blocked */ } };
  // Stage B2: on the solo dashboard a lookup first asks the server for that value's verdict (the page holds no
  // truth table of the story); the drawer opens once the answer is in, a loading panel until then, and only
  // for the latest click (PRO-106, useIntelQuery.ts).
  const intelLookup = useContext(IntelLookupContext);
  const { query: threatQuery, pending: threatPending, failed: threatFailed, set: setThreatQuery, retry: retryThreatQuery } = useIntelQuery(intelLookup);
  const [fieldFilters, setFieldFilters] = useState<FieldFilter[]>([]);
  const addFieldFilter = useCallback((f: FieldFilter) => setFieldFilters(cur => [...cur.filter(x => !(x.field === f.field && x.value === f.value)), f]), []);
  const renderNative = useNativeRenderer();

  // Memoize the filter pass: it scans up to 100 events with 6 predicates and,
  // combined with each EventRow's framer-motion `layout` animation, previously
  // re-ran and re-laid-out the whole table on any parent state change.
  const filtered = useMemo(() => {
    const opt = TIME_OPTIONS.find(o => o.value === timeFilter);
    const cutoff = opt?.ms ? Date.now() - opt.ms : null;
    return events.filter(ev => {
      if (cutoff !== null && ev.ts && new Date(ev.ts).getTime() < cutoff) return false;
      if (severityFilter !== "all") {
        const lvl = ev.ruleLevel;
        // 3-15 scale (liveEventEnrich LEVEL_BANDS): low = 3-6, medium = 7-9, high = 10-15
        if (severityFilter === "low"    && lvl > 6)              return false;
        if (severityFilter === "medium" && (lvl < 7 || lvl > 9)) return false;
        if (severityFilter === "high"   && lvl < 10)             return false;
      }
      if (sourceFilter !== "all" && (ev.feed_source ?? ev.source) !== sourceFilter) return false;
      if (userFilter  !== "all"  && ev.user_email     !== userFilter)     return false;
      if (hostFilter  !== "all"  && ev.hostname       !== hostFilter)     return false;
      if (ipFilter    !== "all"  && ev.src_ip         !== ipFilter)       return false;
      // TOOL-001: a technique filters only where a product shows it (a detection), never a hidden mapping.
      if (mitreFilter !== "all"  && (!mitreVisible(ev) || ev.mitre_technique !== mitreFilter)) return false;
      // Free-text search: substring across a flattened event (incl. stringified
      // `raw`) plus optional `field:value` tokens - see eventSearch.ts.
      // TOOL-008: search reads the native record the learner sees, too.
      if (search && !eventMatchesSearch(ev, search, renderNative)) return false;
      if (fieldFilters.length) {
        let rows: [string, string][] | null = null;
        const rowsOf = () => (rows ??= fieldRowsOf(ev, renderNative));
        if (!fieldFilters.every(f => matchesFieldFilter(ev, f, rowsOf))) return false;
      }
      return true;
    });
  }, [events, timeFilter, severityFilter, sourceFilter, userFilter, hostFilter, ipFilter, mitreFilter, search, fieldFilters, renderNative]);
  const shown = useMemo(() => (sortable ? sortFeed(filtered, order) : filtered), [filtered, order, sortable]);

  return (
    <div className={cn("flex flex-col", fill && "lg:min-h-0 lg:flex-1")}>
      {/* Time-range filter */}
      <div id="ef-filter-row" className="flex items-center gap-2 border-b border-border/40 bg-bg-elevated/60 px-4 py-2">
        <Clock className="h-3 w-3 shrink-0 text-slate-400" />
        <span id="ef-time-range-label" className="text-[10px] font-semibold uppercase tracking-wider text-slate-400 mr-1">Time range</span>
        <div className="flex items-center gap-1" role="group" aria-labelledby="ef-time-range-label">
          {TIME_OPTIONS.map(opt => (
            <button key={opt.value} type="button" aria-pressed={timeFilter === opt.value} onClick={() => setTimeFilter(opt.value)}
              className={cn(
                "rounded px-2.5 py-0.5 text-[10px] font-semibold transition",
                timeFilter === opt.value
                  ? "bg-cyber-500/20 text-cyber-300 border border-cyber-500/40"
                  : "text-slate-400 hover:text-slate-300 border border-transparent hover:border-border/60"
              )}
            >
              {opt.label}
            </button>
          ))}
        </div>
        {sortable && (
          <div className="ml-auto flex items-center gap-1" role="group" aria-label="Log order">
            {([["newest", "Newest first"], ["oldest", "Oldest first"]] as const).map(([o, label]) => (
              <button key={o} type="button" aria-pressed={order === o} onClick={() => pickOrder(o)}
                className={cn("rounded px-2 py-0.5 text-[10px] font-semibold transition",
                  order === o ? "bg-cyber-500/20 text-cyber-300 border border-cyber-500/40" : "text-slate-400 hover:text-slate-300 border border-transparent hover:border-border/60")}>
                {label}
              </button>
            ))}
          </div>
        )}
        <span className={cn("font-mono text-[10px] text-slate-400", !sortable && "ml-auto")}>{filtered.length} events</span>
      </div>

      {fieldFilters.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 border-b border-border/40 bg-bg-elevated/40 px-4 py-1.5" aria-label="Field filters">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Filters</span>
          {fieldFilters.map(f => (
            <span key={`${f.field}=${f.value}`} className={cn("inline-flex max-w-full items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px]",
              f.exclude ? "border-severity-high/40 bg-severity-high/10 text-severity-high" : "border-cyber-500/40 bg-cyber-500/10 text-cyber-200")}>
              <span className="min-w-0 truncate" title={`${f.exclude ? "NOT " : ""}${f.field.replace(/^@/, "")}: ${f.value}`}>
                {f.exclude ? "NOT " : ""}{FIELD_LABEL[f.field] ?? f.field}: <bdi>{f.value}</bdi>
              </span>
              <button type="button" aria-label={`Remove filter ${f.field} ${f.value}`} onClick={() => setFieldFilters(cur => cur.filter(x => x !== f))} className="shrink-0 hover:text-white"><X className="h-3 w-3" aria-hidden /></button>
            </span>
          ))}
          <button type="button" onClick={() => setFieldFilters([])} className="ml-1 text-[10px] text-slate-400 underline-offset-2 hover:text-slate-200 hover:underline">Clear all</button>
        </div>
      )}

      <SocMethodologyBanner />

      <div id="ef-event-table" ref={tableBox} className={cn("overflow-y-auto overflow-x-auto", fill ? "max-h-[530px] lg:max-h-none lg:min-h-0 lg:flex-1" : "max-h-[max(530px,calc(100vh_-_16rem))]")}>
        {/* Fixed column widths so the table FITS its container (the team exercise puts it
            in a ~650px column): Description takes whatever is left and the narrow cells
            truncate, instead of the table forcing a sideways scroll. min-w only kicks in
            on phone widths, where horizontal scroll is the lesser evil. */}
        <table className="w-full min-w-[560px] table-fixed text-xs">
          <colgroup>
            <col className="w-6" />
            <col className="w-[76px]" />
            <col className="w-[118px]" />
            <col className="w-[116px]" />
            <col />
            <col className="w-[56px]" />
            {wide && <col className="w-[190px]" />}
            <col className="w-[84px]" />
          </colgroup>
          {/* Opaque and above the rows: source badges and tooltips in the rows are positioned
              elements, so without a z-index they painted over the header while scrolling. */}
          <thead className="sticky top-0 z-20 bg-bg-elevated shadow-[0_1px_0_0_rgba(148,163,184,0.25)]">
            <tr className="text-left text-[10px] font-semibold uppercase tracking-widest text-slate-400">
              <th className="w-6 pl-3 py-2"><span className="sr-only">Expand</span></th>
              <th id="ef-th-time"    className="py-2 pr-3"><HeaderTip label="Time"       tip="When the event occurred. Unusual hours (3 AM logins, weekend data transfers) are red flags worth investigating." /></th>
              <th id="ef-th-agent"   className="py-2 pr-3"><HeaderTip label="Agent Name" tip="The hostname of the computer or device where this event was recorded." /></th>
              <th id="ef-th-source"  className="py-2 pr-3"><HeaderTip label="Source"     tip="Which security tool detected this event. Each tool sees different activity - EDR sees processes, Firewall sees network traffic, AD sees logins. Hover over the badge for details." /></th>
              <th id="ef-th-desc"    className="py-2 pr-3"><HeaderTip label="Description" tip="A plain-language summary of what happened, generated from the raw log fields. Click the row to see all raw fields and a guided analysis." /></th>
              <th id="ef-th-level"   className="py-2 pr-3"><HeaderTip label="Level"      tip="Rule level 3-15 (Wazuh-style). 3-6: low. 7-9: medium. 10-12: high. 13-15: critical. A starting point, not a verdict: false positives fire high rules too, and real attacks often show at low levels." /></th>
              {wide && <th id="ef-th-mitre" className="py-2 pr-3"><HeaderTip icon label="MITRE" tip="ATT&CK technique. Click a badge for details." /></th>}
              <th id="ef-th-ruleid"  className="py-2 pr-4"><HeaderTip label="Rule ID"    tip="The detection rule that fired on this event." /></th>
            </tr>
          </thead>
          <FieldFilterContext.Provider value={addFieldFilter}>
          <tbody>
            <AnimatePresence initial={false}>
              {shown.map(ev => (
                <EventRow
                  key={ev.id}
                  wide={wide}
                  event={ev}
                  isNew={newIds.has(ev.id)}
                  onThreatQuery={setThreatQuery}
                  onXp={onXp}
                  onRowOpened={onRowOpened}
                  onPivot={onPivot}
                  onAddIoc={onAddIoc}
                  onEscalate={onEscalate}
                  onCloseAlert={onCloseAlert}
                  onAddToCase={onAddToCase}
                  rowStatus={rowStatus}
                  openNonce={openEvent && openEvent.id === ev.id ? openEvent.nonce : undefined}
                />
              ))}
            </AnimatePresence>
            {filtered.length === 0 && (
              <tr>
                <td colSpan={wide ? 8 : 7} className="py-8 text-center text-xs text-slate-400">
                  {events.length === 0
                    ? (emptyMessage ?? "Press Start to begin your shift.")
                    : "No events match the current filter."}
                </td>
              </tr>
            )}
          </tbody>
          </FieldFilterContext.Provider>
        </table>
      </div>

      {/* Threat Intel Drawer */}
      <AnimatePresence>
        {threatQuery && (
          <ThreatIntelDrawer key="threat-drawer" query={threatQuery} onClose={() => setThreatQuery(null)} />
        )}
        {!threatQuery && threatPending && (
          <motion.div
            key="threat-pending"
            role="status"
            aria-live="polite"
            initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            className="fixed right-4 top-20 z-50 flex max-w-sm items-center gap-3 rounded-lg border border-border bg-bg-panel px-4 py-3 shadow-xl"
          >
            {threatFailed ? (
              <>
                <p className="text-xs text-slate-200">Lookup failed for <bdi className="font-mono">{threatPending.value}</bdi>. The threat-intel service did not answer.</p>
                <button type="button" onClick={retryThreatQuery} className="ml-auto text-xs font-bold text-cyber-300 hover:text-white">Retry</button>
              </>
            ) : (
              <>
                <span className="h-3 w-3 shrink-0 animate-spin rounded-full border-2 border-cyber-400 border-t-transparent" aria-hidden="true" />
                <p className="text-xs text-slate-200">Looking up <bdi className="font-mono">{threatPending.value}</bdi> in threat intel...</p>
              </>
            )}
            <button type="button" onClick={() => setThreatQuery(null)} className={`${threatFailed ? "" : "ml-auto "}text-xs text-slate-400 hover:text-white`}>{threatFailed ? "Close" : "Cancel"}</button>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Dashboard orientation tour - fires once for new users */}
      <DashboardTour />
    </div>
  );
}
