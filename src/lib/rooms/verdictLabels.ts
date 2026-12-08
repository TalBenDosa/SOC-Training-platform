/**
 * Task-level wording for the analyst_choice verdict buttons.
 *
 * The five verdict KEYS are fixed (grading, telemetry and the TriageDesk styles
 * use them), but their default labels are SOC-queue words ("Escalate to T2"),
 * which do not fit every hand-off: in an Incident Response room the escalation
 * goes to the incident commander, legal or the Practice Director. A task may set
 * `labels` to rename any button and its one-line description:
 *
 *   labels: {
 *     escalate: { label: "Escalate to the incident commander", desc: "Declare and hand over now" },
 *     true_positive: { desc: "Confirmed incident: contain it yourself now" },
 *   }
 *
 * Rename a verdict only when the default wording is wrong for the room, and never
 * rename the correct verdict alone: a lone custom button points at the answer. The
 * room integrity test enforces that (verdictLabels.test.ts).
 */
export type VerdictKey = "true_positive" | "benign_true_positive" | "false_positive" | "escalate" | "informational";

export type VerdictLabels = Partial<Record<VerdictKey, { label?: string; desc?: string }>>;

export function applyVerdictLabels<T extends { key: string; label: string; desc: string }>(
  base: readonly T[],
  labels?: VerdictLabels,
): (Omit<T, "label" | "desc"> & { label: string; desc: string })[] {
  return base.map(v => {
    const o = labels?.[v.key as VerdictKey];
    return { ...v, label: o?.label?.trim() || v.label, desc: o?.desc?.trim() || v.desc };
  });
}
