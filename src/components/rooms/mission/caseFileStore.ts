"use client";
/**
 * The room's case file on this device (localStorage, beside the notebook): one record per mission,
 * written by MissionPlayer from its own step states. Grading never reads it.
 */
import { useEffect, useState } from "react";
import type { CaseFileStore, CaseMissionRecord } from "./caseFile";

const EMPTY: CaseFileStore = { missions: {} };
const key = (roomId: string) => `soc-mission-casefile:${roomId}`;
const listeners = new Map<string, Set<(s: CaseFileStore) => void>>();

function read(roomId: string): CaseFileStore {
  try {
    const raw = window.localStorage.getItem(key(roomId));
    if (!raw) return EMPTY;
    const s = JSON.parse(raw) as Partial<CaseFileStore>;
    return { missions: s.missions && typeof s.missions === "object" && !Array.isArray(s.missions) ? s.missions : {} };
  } catch {
    return EMPTY;
  }
}

/** Saves one mission's record; a no-op when nothing changed, so listeners only hear real changes. */
export function saveCaseMission(roomId: string, rec: CaseMissionRecord) {
  const cur = read(roomId);
  if (JSON.stringify(cur.missions[rec.taskId]) === JSON.stringify(rec)) return;
  const next: CaseFileStore = { missions: { ...cur.missions, [rec.taskId]: rec } };
  try { window.localStorage.setItem(key(roomId), JSON.stringify(next)); } catch { /* private mode: lives for this page only */ }
  listeners.get(roomId)?.forEach(fn => fn(next));
}

export function loadCaseMission(roomId: string, taskId: string): CaseMissionRecord | undefined {
  return read(roomId).missions[taskId];
}

export function useCaseFile(roomId: string): CaseFileStore {
  const [s, setS] = useState<CaseFileStore>(EMPTY);
  useEffect(() => {
    setS(read(roomId));
    const set = listeners.get(roomId) ?? new Set();
    set.add(setS);
    listeners.set(roomId, set);
    return () => { set.delete(setS); };
  }, [roomId]);
  return s;
}
