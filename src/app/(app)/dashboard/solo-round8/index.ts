/**
 * Solo round 8 (Tal, 2026-12-02): single-player attacks that succeed and move. Lateral movement, privilege
 * escalation, and attacks that got in (a brute force that worked, an AI agent that was turned, a cloud account
 * that was taken). Every story is solo only (mode "solo"), told from the defender's side: the records the
 * company's own products wrote, never attack tooling.
 *
 *  - lateral.ts    : one reused local administrator password across workstations; a WinRM hop chain to servers
 *  - privesc.ts    : a weak Windows service turned to SYSTEM; delegated AD rights used to join an admin group
 *  - bruteforce.ts : an SSH brute force that worked, then sudo and SSH onward; a legacy-auth spray that worked, then internal phishing
 *  - cloud-ai.ts   : an AWS console password guessed, then an administrator of its own; a help-desk AI agent turned by a ticket
 */
import type { AiStoryDef } from "../ai-stories/wave2";
import { SOLO_R8_LATERAL } from "./lateral";
import { SOLO_R8_PRIVESC } from "./privesc";
import { SOLO_R8_BRUTEFORCE } from "./bruteforce";
import { SOLO_R8_CLOUD_AI } from "./cloud-ai";

export const SOLO_ROUND8_STORIES: AiStoryDef[] = [...SOLO_R8_LATERAL, ...SOLO_R8_PRIVESC, ...SOLO_R8_BRUTEFORCE, ...SOLO_R8_CLOUD_AI];
