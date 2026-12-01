"use client";
/**
 * The training's 30-minute countdown (CODE-006). It reads the feed's own clock (useLiveEvents' elapsed(): streamed
 * time, which stops while the feed is paused and is the clock the server bounds), so the countdown and the feed
 * can never disagree. The page used to keep a second clock that credited each paused second by moving the start
 * forward 1000 ms per interval tick; a background tab throttles intervals (about once a minute after five
 * minutes hidden), so a long pause was credited as a few seconds and the training ended early.
 */
import { useEffect, useRef, useState } from "react";

/**
 * Seconds of training elapsed (capped at the limit), refreshed once a second while `running`. `onTimeUp` fires
 * once per run when the feed's clock reaches `limitMs`.
 */
export function useTrainingCountdown(running: boolean, elapsedMs: () => number, limitMs: number, onTimeUp: () => void): number {
  const [sec, setSec] = useState(0);
  const firedRef = useRef(false);
  const elapsedRef = useRef(elapsedMs);
  elapsedRef.current = elapsedMs;
  const timeUpRef = useRef(onTimeUp);
  timeUpRef.current = onTimeUp;
  useEffect(() => {
    firedRef.current = false;
    if (!running) return;
    setSec(0);
    const tick = () => {
      const el = elapsedRef.current();
      setSec(Math.min(Math.floor(el / 1000), Math.floor(limitMs / 1000)));
      if (el >= limitMs && !firedRef.current) { firedRef.current = true; timeUpRef.current(); }
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, [running, limitMs]);
  return sec;
}
