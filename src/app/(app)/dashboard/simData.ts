/**
 * The solo dashboard's training level.
 *
 * Stage B2 (dashboard review 2026-11-29, SEC-002): this file used to lazy-load the whole simulation
 * (noise pools and the attack-story catalog) into the browser, where the page dealt a guest's story. The
 * server now runs every training, guests included, so nothing of the simulation is loaded here and the
 * story catalog is never part of a client chunk (scripts/check-client-answer-leak.mjs checks it).
 * Defined in this leaf module so page.tsx and its imports form no cycle.
 */
export type Difficulty = "easy" | "medium" | "hard";
