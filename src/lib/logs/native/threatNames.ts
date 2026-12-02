/**
 * Detection names follow the product that shows the row.
 *
 * Stories are often authored on Microsoft Defender and name their malware the Microsoft way
 * ("Trojan:Win32/Wacatac.B!ml", "HackTool:Win32/Mimikatz.A"). When the row is shown as another
 * EDR (the company's own Falcon, SentinelOne or Sophos), that name would out the story: no other
 * console prints a Microsoft-format name. It becomes the shown product's own label instead -
 * Sophos prints its ML/PE-A or Mal/Generic-S family names, SentinelOne and Falcon name the
 * threat after its file.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { edrFacts } from "./sources/edr-normalize";

export type ThreatNs = "crowdstrike" | "s1" | "sophos" | "mde";

/** A Microsoft Defender detection name ("Type:Platform/Family.Variant!Suffix"). */
export const MS_THREAT_NAME = /\b(?:Trojan|TrojanDownloader|TrojanDropper|Backdoor|HackTool|Ransom|Behavior|Exploit|PWS|VirTool|Worm|Virus|Spyware):(?:Win32|Win64|O97M|VBA|Script|PowerShell|MSIL|JS|VBS|Linux|MacOS)\/[\w.!-]+/g;

const PRODUCTS = /(CrowdStrike Falcon(?: Elite)?|SentinelOne(?: Singularity)?|Sophos Intercept X)/;

export function threatNsOfVendor(vendor?: string): ThreatNs | null {
  const v = (vendor ?? "").toLowerCase();
  if (v.includes("crowdstrike") || v.includes("falcon")) return "crowdstrike";
  if (v.includes("sentinelone") || v.includes("singularity")) return "s1";
  if (v.includes("sophos")) return "sophos";
  if (v.includes("defender") || v.includes("microsoft")) return "mde";
  return null;
}

/** The event with any Microsoft-format detection name replaced by the shown product's own label. */
export function withVendorThreatName(e: TelemetryEvent, target: ThreatNs | null = threatNsOfVendor(e.vendor)): TelemetryEvent {
  if (!target || target === "mde") return e;
  const blob = `${e.description ?? ""} ${JSON.stringify(e.raw ?? {})}`;
  MS_THREAT_NAME.lastIndex = 0;
  if (!MS_THREAT_NAME.test(blob)) return e;
  MS_THREAT_NAME.lastIndex = 0;
  const f = edrFacts(e);
  const path = f.file.path ?? e.file?.path ?? f.proc.path ?? e.process?.path;
  const base = path?.split(/[\\/]/).pop() ?? f.proc.name ?? e.process?.name;
  const label = target === "sophos"
    ? (/\.(exe|dll|scr|sys|com)$/i.test(base ?? "") ? "ML/PE-A" : "Mal/Generic-S")
    : base ?? "a malicious file";
  const sub = (v: string) => v.replace(MS_THREAT_NAME, label);
  const raw: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(e.raw ?? {})) raw[k] = typeof v === "string" ? sub(v) : v;
  // Named after its file, "detected <name> in update.exe" would read "detected update.exe in update.exe".
  const once = (v: string) => {
    if (!base || label !== base) return v;
    const esc = base.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return v.replace(new RegExp(`${MS_THREAT_NAME.source} (?:in|at) \\S*${esc}`, "g"), base);
  };
  // A product swap leaves "<EDR> Antivirus detected" or "Windows <EDR> flagged" behind.
  const description = e.description
    ? sub(once(e.description))
      .replace(new RegExp(`\\b${PRODUCTS.source} Antivirus\\b`), "$1")
      .replace(new RegExp(`\\bWindows ${PRODUCTS.source}\\b`), "$1")
    : e.description;
  return { ...e, description, raw: raw as typeof e.raw };
}
