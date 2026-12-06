import { NextResponse } from "next/server";
import type { SupabaseClient } from "@supabase/supabase-js";
import { playsBlind } from "./ownerPlays";

/**
 * Run and play (Tal 2026-12-06): an answer route refuses a team admin who holds a playing seat in this
 * session while it is open. Returns the 403 to send, or null when the caller may read.
 */
export async function refuseIfPlaying(admin: SupabaseClient, sessionId: string, userId: string, sessionStatus: string): Promise<NextResponse | null> {
  const { data: row } = await admin.from("team_session_members").select("role, status").eq("session_id", sessionId).eq("user_id", userId).maybeSingle();
  if (!playsBlind(true, row?.role, row?.status, sessionStatus)) return null;
  return NextResponse.json({ error: "You are playing in this exercise, so the attack plan stays hidden until it ends." }, { status: 403 });
}
