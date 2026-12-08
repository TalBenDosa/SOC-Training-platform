/**
 * Report steps show the mission's artifacts beside the slots. ReportStep has no artifactIds in its
 * type, but MissionPlayer renders `artifactIds` for any step that carries it and the sanitizer passes
 * it through, so the evidence a learner writes from stays on screen while writing.
 */
import type { MissionTask } from "../types";

export function showArtifactsOnReports(task: MissionTask, ids?: string[]): MissionTask {
  const all = ids ?? (task.artifacts ?? []).map(a => a.id);
  for (const step of task.steps) {
    if (step.kind === "report") Object.assign(step, { artifactIds: all });
  }
  return task;
}
