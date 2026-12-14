/**
 * R6 playtest: "Today" on a text carries the date (every case's today is Tue 8 Dec 2026), and the
 * older rows lose the stray comma, so a text's time can be matched to log rows without guessing.
 */
export const smsTimeLabel = (t: string): string => t.replace(/^Today\b/, "Today, Tue 8 Dec").replace(/^(\w{3} \d{1,2} \w{3}), (\d)/, "$1 $2");
