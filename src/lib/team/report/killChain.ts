/**
 * The Lockheed Martin Cyber Kill Chain, for the shift report (Tal, 2026-12-08): each attack's strip
 * shows the seven phases and where the team caught it. Steps carry an ATT&CK tactic; the mapping
 * follows the usual tactic-to-phase table (Splunk Security Essentials, MITRE's own crosswalk).
 */
export const KILL_CHAIN = [
  "Reconnaissance",
  "Weaponization",
  "Delivery",
  "Exploitation",
  "Installation",
  "Command & Control",
  "Actions on Objectives",
] as const;
export type KillChainPhase = (typeof KILL_CHAIN)[number];

const BY_TACTIC: Record<string, KillChainPhase> = {
  "reconnaissance": "Reconnaissance",
  "resource development": "Weaponization",
  "initial access": "Delivery",
  "execution": "Exploitation",
  "persistence": "Installation",
  "privilege escalation": "Installation",
  "defense evasion": "Installation",
  "stealth": "Installation",
  "defense impairment": "Installation",
  "evasion": "Installation",
  "impair process control": "Actions on Objectives",
  "inhibit response function": "Actions on Objectives",
  "command and control": "Command & Control",
  "credential access": "Actions on Objectives",
  "discovery": "Actions on Objectives",
  "lateral movement": "Actions on Objectives",
  "collection": "Actions on Objectives",
  "exfiltration": "Actions on Objectives",
  "impact": "Actions on Objectives",
  // ATLAS tactics that have no ATT&CK twin.
  "ml model access": "Delivery",
  "ml attack staging": "Weaponization",
};

/** The kill-chain phase of an ATT&CK tactic name, or null when it is empty or unknown. */
export function killChainPhase(tactic: string): KillChainPhase | null {
  return BY_TACTIC[tactic.trim().toLowerCase()] ?? null;
}

export type PhaseCell = { phase: KillChainPhase; steps: number; found: number; firstFoundS: number | null };

/**
 * One cell per phase for an attack's ordered steps. A step with no tactic takes the phase of the step
 * before it (or after it, when it opens the attack), so an untagged log never falls out of the chain.
 */
export function killChainCells(findings: { stage: string; found: boolean; foundS: number | null }[]): { cells: PhaseCell[]; caughtAt: KillChainPhase | null; phaseOf: (KillChainPhase | null)[] } {
  const raw = findings.map(f => killChainPhase(f.stage));
  const phaseOf = raw.map((p, i) => p ?? raw.slice(0, i).reverse().find(Boolean) ?? raw.slice(i + 1).find(Boolean) ?? null);
  const cells: PhaseCell[] = KILL_CHAIN.map(phase => ({ phase, steps: 0, found: 0, firstFoundS: null }));
  findings.forEach((f, i) => {
    const ph = phaseOf[i];
    if (!ph) return;
    const c = cells[KILL_CHAIN.indexOf(ph)];
    c.steps++;
    if (f.found) { c.found++; if (f.foundS != null && (c.firstFoundS == null || f.foundS < c.firstFoundS)) c.firstFoundS = f.foundS; }
  });
  // Caught at: the phase of the step the team acted on first in time.
  let first = -1;
  findings.forEach((f, i) => {
    if (!f.found || !phaseOf[i]) return;
    if (first < 0 || (f.foundS ?? Infinity) < (findings[first].foundS ?? Infinity)) first = i;
  });
  return { cells, caughtAt: first < 0 ? null : phaseOf[first], phaseOf };
}
