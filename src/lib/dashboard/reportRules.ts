/**
 * Rules of the solo dashboard's incident reports that the page and the grader share (wave 0 of the
 * 2026-11-29 review, CASE-006 / SEC-007). Kept tiny and dependency-free so the page can import it.
 */

/**
 * How many reports one incident accepts. A real ticket is reviewed a few times, not hundreds: past this
 * the server refuses to grade the incident again, and the wrong-attack note is shown only on the last
 * attempt. A decision for Tal; change it here only.
 */
export const MAX_REPORT_ATTEMPTS = 3;
