/**
 * Solo pools round (2026-12-12): single-player stories written to fill the thin solo deal pools (easy at every
 * company, hard at quantumbank) with attacks of kinds other than endpoint malware: cloud, identity, mail, web
 * and insider. Every story is solo only (mode "solo"), never teamOnly.
 *
 *  - aws.ts      : a leaver's key still active; a served .env file and its AWS key; a root console takeover;
 *                  a customer database snapshot shared with an outside account
 *  - identity.ts : a text-message lookalike page and rejected pushes; an Entra password spray; an inbox rule
 *                  after a sign-in from abroad; a shared-document lure stopped at MFA; a service-desk reset of
 *                  an Okta administrator
 *  - qb.ts       : a relayed Okta sign-in that mails a client new settlement details; card testing on a
 *                  checkout; a departing banker's client book upload; an Anyone link on a deal-room file
 */
import type { AiStoryDef } from "../ai-stories/wave2";
import { SOLO_POOLS_AWS } from "./aws";
import { SOLO_POOLS_IDENTITY } from "./identity";
import { SOLO_POOLS_QB } from "./qb";

/**
 * The Okta emitter prints a display name made from the authored login ("C Lambert" for c.lambert@...). The engine
 * re-homes the login to a roster person but not that name, so the rendered record would name two people. Without
 * the authored name the native module derives it from the re-homed login, one person in every row.
 */
const oneOktaName = (d: AiStoryDef): AiStoryDef => ({
  ...d,
  events: d.events.map(e => {
    if (!e.raw || !("okta.actor.displayName" in e.raw)) return e;
    const { ["okta.actor.displayName"]: _drop, ...raw } = e.raw as Record<string, unknown>;
    return { ...e, raw } as typeof e;
  }),
});

export const SOLO_POOLS_STORIES: AiStoryDef[] = [...SOLO_POOLS_AWS, ...SOLO_POOLS_IDENTITY, ...SOLO_POOLS_QB].map(oneOktaName);
