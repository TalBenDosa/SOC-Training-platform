/**
 * elastic-stack-investigation, wave 2, roadmap item 1: the change calendar is evidence before the
 * threshold-alert verdict (es-ac1). The learner names the record that covers the scanner's failures.
 */
import { changeCheck } from "./changeCheck";

export const ES_CHANGE = changeCheck({
  id: "es-cv1",
  heading: "Find the Change That Covers the Failures",
  story: "Before the verdict on the threshold alert below, check the change calendar. Brightwater clears a burst of failed logons only with a scheduled change that names this scanner, this account and this window.",
  eventTitle: "The alert (Kibana, Security alert summary)",
  event: [
    "kibana.alert.rule.name   Brightwater - 25+ failed logons from one source",
    "@timestamp               2026-11-17T22:16:05.000Z   (Tuesday)",
    "source.ip                10.30.8.15   (host bw-vscan01)",
    "user.name                svc_vscan   (all 212 failures)",
    "host.name                48 distinct servers, for example bw-sql-02, bw-file-01, bw-app-07",
    "event.code               4625, SubStatus 0xc000006a",
  ].join("\n"),
  calendarTitle: "Change calendar export, IT Security, week of 16 November",
  calendar: [
    "number     state      schedule (UTC)               scanner (source)          account     targets",
    "CHG-20466  Approved   Wednesdays 22:00 to 23:00    bw-vscan01 (10.30.8.15)   svc_vscan   workstation network 10.40.0.0/16",
    "CHG-20477  Closed     2026-11-10 14:00 to 15:00    -                         svc_vscan   rotate the svc_vscan password",
    "CHG-20481  Approved   Tuesdays 22:00 to 23:00      bw-vscan01 (10.30.8.15)   svc_vscan   server network 10.30.0.0/16 (bw-* servers)",
    "CHG-20490  Approved   Tuesdays 22:00 to 23:00      bw-vscan02 (10.30.8.16)   svc_vscan2  DMZ 172.20.0.0/24",
  ].join("\n"),
  covering: ["CHG-20481"],
  nearMisses: [
    { id: "CHG-20466", say: "Same scanner and account, but read its day: 17 November is a Tuesday. Its targets are the workstations, too." },
    { id: "CHG-20490", say: "Right day and hours, but compare its scanner address and account with source.ip and user.name." },
    { id: "CHG-20477", say: "That change explains why the password is wrong, but it does not schedule a scan, and its window closed a week ago." },
  ],
  closest: "CHG-20490",
  whyAnswer: "It names another host or resource",
  whyCoach: "CHG-20490 is Tuesday at the same hours. Compare its scanner with source.ip.",
  hint: "Source address, account, day and hour, and the targets. One record matches all of them.",
  where: "The source address, the account, the time and the host in the alert, then each calendar row.",
  worked: "**CHG-20481**: bw-vscan01 (10.30.8.15), svc_vscan, Tuesdays 22:00 to 23:00, the bw-* servers. CHG-20490 is the second scanner in the DMZ; CHG-20466 is the Wednesday workstation scan; CHG-20477 is last week's password rotation, which explains the 0xc000006a failures but schedules nothing.",
  debrief: "A scanner hits a failed-logon rule every week, so its alerts get closed by habit. Name the record that covers the scanner, the account, the day and the targets. The rotation change is useful context for the cause, and it is also a reminder: fix the scanner profile, do not add a blanket exception for its address.",
});
