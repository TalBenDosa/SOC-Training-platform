/**
 * Analysis-workstation image builders by machine id (MissionTask.machine).
 *
 * MERGE-SAFE REGISTRY: one entry per line, imports above the map, entries in it. It is marked
 * `merge=union` in .gitattributes, so two branches that each add a line merge without a
 * conflict. Never put two entries on one line or code below the list.
 * src/lib/registries.test.ts checks duplicates and that every entry still resolves.
 */
import type { MachineImage } from "@/lib/machine/types";
import { buildColdBastion } from "./coldBastion";
import { buildQuietInstaller } from "./quietInstaller";
import { buildLoudNeighbour } from "./loudNeighbour";
import { buildSecondSvchost } from "./secondSvchost";
import { buildDownloadsFolder } from "./downloadsFolder";
import { buildPasteTrap } from "./pasteTrap";
import { buildPluginNight } from "./pluginNight";
import { buildDirectoryNotes } from "./directoryNotes";
import { buildQuietInstallerReturns } from "./quietInstallerReturns";
import { buildPluginNightDayAfter } from "./pluginNightDayAfter";
import { buildEdgeFirewallDrill } from "./edgeFirewallDrill";
import { buildLogonTrailDrill } from "./logonTrailDrill";
import { buildRemittanceThread } from "./remittanceThread";
import { buildStatementRun } from "./statementRun";

// ---- MERGE BUFFER: keep these four comment lines. They keep the import block and the
// ---- list far enough apart that git merges an import added by one branch and an entry
// ---- added by another as two separate changes (union then keeps both cleanly).
// ---- See docs/MERGE-SAFE-REGISTRIES.md.

export const REGISTRY: Record<string, () => MachineImage> = {
  "cold-bastion": buildColdBastion,
  "quiet-installer": buildQuietInstaller,
  "loud-neighbour": buildLoudNeighbour,
  "second-svchost": buildSecondSvchost,
  "downloads-folder": buildDownloadsFolder,
  "paste-trap": buildPasteTrap,
  "plugin-night": buildPluginNight,
  "directory-notes": buildDirectoryNotes,
  "quiet-installer-returns": buildQuietInstallerReturns,
  "plugin-night-day-after": buildPluginNightDayAfter,
  "edge-firewall-drill": buildEdgeFirewallDrill,
  "logon-trail-drill": buildLogonTrailDrill,
  "remittance-thread": buildRemittanceThread,
  "statement-run": buildStatementRun,
};
