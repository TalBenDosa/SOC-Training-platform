/**
 * Telemetry & alert types used across the platform UI and generators.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type AlertStatus = "new" | "triaging" | "investigating" | "contained" | "resolved" | "false_positive" | "escalated";
export type ExpectedVerdict = "tp" | "fp" | "escalate" | "informational";

export type LogSource =
  // Endpoint
  | "edr" | "sysmon" | "av" | "windows_security" | "linux_audit"
  // Network
  | "firewall" | "ids" | "vpn" | "proxy" | "dns" | "dhcp" | "nac" | "waf"
  // Identity
  | "ad" | "okta" | "iam" | "mfa"
  // Cloud / SaaS
  | "o365" | "gws" | "cloudtrail" | "cloud_azure" | "cloud_gcp"
  // Collaboration
  | "exchange" | "sharepoint" | "teams" | "email_gateway"
  // Security tooling
  | "dlp" | "ueba" | "threat_intel" | "db_monitor" | "siem" | "soar"
  // Vulnerability scanners (Tenable, Qualys) and offline forensic tooling (memory and disk analysis)
  | "vuln_scanner" | "forensics"
  // IT service management (ServiceNow incident, change and request records)
  | "itsm"
  // Business systems / infrastructure (non-security sources that still
  // surface in an investigation — HR lifecycle events, source-control /
  // CI audit trails, hypervisor management planes, infra monitoring)
  | "hr" | "vcs" | "virtualization" | "infra_monitor"
  // Web tier: an origin web server's access log (IIS, nginx)
  | "web_server"
  // An application's own structured log (a service's JSON stdout shipped to the SIEM)
  | "app_log"
  // Legacy
  | "k8s_audit";

export type EventType =
  | "process_create" | "process_terminate" | "process_access"
  | "file_create" | "file_access" | "file_modify" | "file_delete" | "file_rename" | "file_copy"
  | "registry_set" | "registry_delete" | "registry_rename"
  | "net_connection" | "net_blocked" | "dns_query" | "http_request" | "http_blocked"
  | "auth_success" | "auth_failure" | "mfa_challenge" | "mfa_denied" | "mfa_push_sent"
  | "account_create" | "account_modify" | "account_delete" | "account_lockout"
  | "group_modify" | "privilege_escalation" | "role_assignment"
  | "email_received" | "email_sent" | "email_clicked" | "email_blocked" | "email_quarantined"
  | "vpn_login" | "vpn_logout" | "vpn_failed"
  | "cloud_api_call" | "cloud_storage_access" | "cloud_role_change"
  | "dlp_alert" | "dlp_block" | "data_classified"
  | "ueba_anomaly" | "risk_score_change"
  | "av_detection" | "av_quarantine" | "av_blocked"
  | "ids_signature" | "ids_blocked"
  | "waf_allow" | "waf_block"
  | "db_query" | "db_auth" | "db_schema_change"
  | "edr_alert" | "scheduled_task" | "service_install"
  // Sysmon 6 (driver loaded) and Sysmon 7 / EDR image-load records: a file mapped into memory, not a start or an install.
  | "driver_load" | "image_load"
  | "sharepoint_access" | "sharepoint_download" | "sharepoint_share"
  | "teams_message" | "teams_file_share"
  | "threat_intel_match" | "ioc_hit"
  | "dhcp_lease" | "nac_quarantine" | "nac_allow"
  | "linux_execve" | "linux_priv_change" | "linux_cron"
  | "kerberos_tgt" | "kerberos_tgs" | "audit_log_cleared"
  | "mfa_disabled" | "policy_modification" | "privileged_operation"
  | "ssh_login" | "ssh_failed" | "sudo_command"
  | "db_failed" | "k8s_pod_create" | "k8s_pod_delete" | "k8s_exec" | "k8s_rbac"
  | "create_remote_thread"
  | "siem_alert"
  | "vulnerability_finding"
  | "artifact_collection" | "memory_analysis"
  | "app_consent" | "saas_activity"
  | "ticket_update" | "device_inventory";

export interface TelemetryEvent {
  id: string;
  ts: string;                   // ISO timestamp
  source: LogSource;
  vendor?: string;
  event_type: EventType;
  description?: string;         // Short analyst-facing summary (not revealing answer)
  expected_verdict?: ExpectedVerdict;
  hostname?: string;
  asset_id?: string;
  user?: {
    full_name?: string;
    email?: string;
    department?: string;
    title?: string;
  };
  user_email?: string;          // kept for backwards-compat
  user_title?: string;          // short role label shown as a chip in the feed (e.g. "Developer", "Trader")
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  protocol?: string;
  geo?: {
    country?: string; city?: string; latitude?: number; longitude?: number;
    /** Network owner of the client IP (one value per IP across a story — threadIdentityContext). */
    asn?: number; as_org?: string; isp?: string;
    /** The IP is an anonymizer (Tor exit / anonymous VPN / proxy network). */
    anonymous?: boolean;
  };
  process?: {
    name: string;
    pid: number;
    path?: string;
    parent_name?: string;
    parent_pid?: number;
    cmdline?: string;
    user?: string;
    integrity?: "low" | "medium" | "high" | "system";
    hash?: { sha256?: string; md5?: string };
    /** process_access: the process this one opened. A scenario fact (the target's OS pid is not on
     *  every vendor record — Falcon's handle-op event names only the target image), read by the EDR
     *  console so `ps` prints the pid the story's own command lines use. */
    target?: { name: string; pid?: number };
  };
  file?: {
    name?: string;
    path: string;
    sha256?: string;
    md5?: string;
    size?: number;
    extension?: string;
  };
  network?: {
    url?: string;
    domain?: string;
    method?: string;
    status?: number;
    bytes_in?: number;
    bytes_out?: number;
    user_agent?: string;
  };
  registry?: {
    path?: string;
    key?: string;
    value?: string;
  };
  dns?: {
    query?: string;
    query_type?: string;
    response?: string;
    rcode?: string;
  };
  authentication?: {
    method?: string;
    mfa_type?: string;
    result?: string;
    logon_type?: number;
  };
  cloud?: {
    provider?: string;
    service?: string;
    api_call?: string;
    region?: string;
    resource?: string;
  };
  rule?: {
    name?: string;
    category?: string;
    id?: string;
  };
  mitre_technique?: string;
  mitre_tactic?: string;
  severity?: Severity;
  // ── EDR / SIEM correlation & alert classification (SPEC-edr-scenario-integration) ──
  /**
   * Shared correlation id across every event of ONE attack chain — SIEM logs AND
   * their EDR telemetry alike. Models a SIEM "Incident" (Sentinel) / "notable"
   * (Splunk): it's the explicit join that lets an EDR detection be tied to the
   * firewall/AD/O365 logs of the same incident, and lets the EDR console build a
   * SEPARATE, isolated case per incident_id. Format: `inc:<pack-slug>:<n>`.
   */
  incident_id?: string;
  /**
   * Marks an EDR event as ALERT-grade (a detection) rather than pivot-only
   * telemetry. Only 1-3 detections per incident are shown as top-level feed/scenario
   * rows; the rest of the `source:"edr"` process_create telemetry surfaces ONLY
   * inside the EDR console's process tree — this is what prevents an "EDR flood".
   */
  is_detection?: boolean;
  /**
   * Marks a baseline / ambient-context event (a "here is what normal looked like"
   * record) that is deliberately declared out of the incident's strict causal
   * order. The scenario-integrity gate (F-03) allows such an event to sit out of
   * ts order; every other event must be chronological. It does not affect display
   * (the feed and tables sort by ts regardless).
   */
  is_baseline?: boolean;
  /**
   * Three-way triage classification, set on the incident's primary detection:
   *  - "edr":     endpoint-observable only → investigate in the EDR console.
   *  - "hybrid":  host artifacts AND a control-plane facet → detection surfaces in
   *               SIEM, pivot into EDR for the correlated host.
   *  - "non_edr": control-plane only (cloud IdP / SaaS / network / email) → no host
   *               process to walk; investigated in SIEM/identity, NO "Investigate in
   *               EDR" affordance. Derived by classifyScope() from the incident's events.
   */
  edr_scope?: "edr" | "hybrid" | "non_edr";
  /**
   * Story difficulty tier, stamped when the event is drawn into an attack story.
   * Drives progressive log fidelity: advanced-tier events get realistic benign
   * "noise" metadata so they read like production logs, while foundation-tier
   * events stay clean for a brand-new learner. Absent on benign / company-profile events.
   */
  tier?: "foundation" | "core" | "advanced";
  /** Mark this event as a training False Positive — looks alarming, but is actually benign. */
  fp_explanation?: string;
  /**
   * An attack step that blends in: why this real attack row looks ordinary at first glance (author and
   * debrief note). Unlike fp_explanation it does NOT make the row a decoy, so it stays ground truth.
   */
  blend_note?: string;
  /**
   * IT verification result for admin-action events.
   * "confirmed"  → IT says the change was authorised (expected activity — mark benign).
   * "unverified" → IT could not find a ticket — treat as suspicious, investigate.
   */
  it_verify_result?: "confirmed" | "unverified";
  it_verify_message?: string;
  /**
   * The IT answer for a story step whose verdict that answer must NOT change: a defender's
   * own containment action, a genuine HR record inside an insider story. (it_verify_result
   * "confirmed" makes a step an FP decoy; this does not.) Read by itVerifyAnswer().
   */
  it_context?: { result: "confirmed" | "unverified"; message: string };
  /** Team feed only: the log offers "Verify with IT" (set on the server, the answer stays there). */
  it_check?: boolean;
  raw: Record<string, unknown>;
}

export interface Alert {
  id: string;
  alert_uid: string;
  title: string;
  description: string;
  source: LogSource;
  vendor: string;
  severity: Severity;
  status: AlertStatus;
  confidence: number;
  risk_score: number;
  mitre_tactic?: string;
  mitre_technique?: string;
  hostname?: string;
  user_email?: string;
  src_ip?: string;
  dst_ip?: string;
  src_country?: string;
  dst_country?: string;
  process?: { name: string; cmdline?: string; parent?: string; sha256?: string };
  url?: string;
  domain?: string;
  detected_at: string;
  related_events: string[];
}

export interface IOC {
  type: "ip" | "domain" | "url" | "sha256" | "md5" | "email" | "user" | "host";
  value: string;
  first_seen?: string;
  last_seen?: string;
  count?: number;
  reputation?: "malicious" | "suspicious" | "unknown" | "clean";
  tags?: string[];
}

export interface ScenarioBundle {
  scenario_id: string;
  title: string;
  threat_actor: string;
  attack_kind: string;
  /**
   * What the SOC actually receives when the ticket opens: the triggering alert
   * and the asset, nothing more. It must NOT contain the attack chain, the
   * attribution, or the impact — those are the analyst's findings.
   *
   * This exists because `narrative` was rendered above the log table in every
   * phase, and it described the whole intrusion in order. In the LockBit
   * scenario four of the five questions were answerable from that paragraph
   * without opening a single log, which is the opposite of the exercise.
   */
  briefing?: string;
  /** The full story. Shown only in the debrief, after the report is submitted. */
  narrative: string;
  learning_objectives: string[];
  alerts: Alert[];
  events: TelemetryEvent[];
  iocs: IOC[];
  killchain: { ts: string; phase: string; action: string }[];
  questions: ScenarioQuestion[];
}

export interface ScenarioQuestion {
  id: string;
  prompt: string;
  hint?: string;
  kind: "single" | "multi" | "text";
  options?: { value: string; label: string }[];
  answer: string | string[];
  xp: number;
  explanation: string;
}
