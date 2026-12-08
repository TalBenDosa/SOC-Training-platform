/**
 * ot-ics-security (room review wave 2).
 *  - OT_MX1 (signature): who wrote to the dosing controllers? Separate polling from writes in the
 *    passive sensor's Modbus log, find the source with no engineering role, and scope which
 *    controllers it really changed (an exception reply means the write was refused).
 *  - OT_CC1: the maintenance calendar check before the recalibration verdict (ot-ac1).
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

const MODBUS = [
  "$ zeek-cut -d ts id.orig_h id.resp_h tid unit func address quantity request_values exception < modbus_detailed.log \\",
  "    | grep -v -P '\\t172\\.20\\.5\\.20\\t'          # HMI-01's 2-second polling (1,794 READ rows this hour) left out",
  "# OT-SENSOR-02, Plant 3 floor SPAN, 2026-08-19 09:00 to 10:00 UTC",
  "ts                    id.orig_h     id.resp_h     tid   unit func                      address quantity request_values exception",
  "2026-08-19T09:12:00Z  172.20.3.10   172.20.5.40   2210  1    READ_HOLDING_REGISTERS    0       40       -              -",
  "2026-08-19T09:12:00Z  172.20.3.10   172.20.5.41   2211  1    READ_HOLDING_REGISTERS    0       40       -              -",
  "2026-08-19T09:12:01Z  172.20.3.10   172.20.5.42   2212  1    READ_HOLDING_REGISTERS    0       40       -              -",
  "2026-08-19T09:38:12Z  10.50.12.77   172.20.5.40   8831  1    READ_HOLDING_REGISTERS    0       125      -              -",
  "2026-08-19T09:38:14Z  10.50.12.77   172.20.5.41   8832  1    READ_HOLDING_REGISTERS    0       125      -              -",
  "2026-08-19T09:38:15Z  10.50.12.77   172.20.5.42   8833  1    READ_HOLDING_REGISTERS    0       125      -              -",
  "2026-08-19T09:39:40Z  10.50.12.77   172.20.5.40   8838  1    READ_HOLDING_REGISTERS    19      2        -              -",
  "2026-08-19T09:41:07Z  10.50.12.77   172.20.5.40   8842  1    WRITE_MULTIPLE_REGISTERS  19      2        1500,1         -",
  "2026-08-19T09:41:31Z  10.50.12.77   172.20.5.41   8845  1    WRITE_MULTIPLE_REGISTERS  19      2        1500,1         ILLEGAL_DATA_ADDRESS",
  "2026-08-19T09:41:52Z  10.50.12.77   172.20.5.42   8849  1    WRITE_MULTIPLE_REGISTERS  19      2        1500,1         -",
  "2026-08-19T09:42:00Z  172.20.3.10   172.20.5.40   2240  1    READ_HOLDING_REGISTERS    0       40       -              -",
  "2026-08-19T09:42:00Z  172.20.3.10   172.20.5.41   2241  1    READ_HOLDING_REGISTERS    0       40       -              -",
  "2026-08-19T09:42:01Z  172.20.3.10   172.20.5.42   2242  1    READ_HOLDING_REGISTERS    0       40       -              -",
].join("\n");

const ASSETS = [
  "Meridian Valley Water Authority, Plant 3: OT asset register (extract)",
  "Address        Name          Purdue level  Role",
  "172.20.5.40    plc-dose-03   Level 1       Dosing pump controller, Line 3",
  "172.20.5.41    plc-dose-04   Level 1       Dosing pump controller, Line 4 (registers 19 and 20, the remote speed override, write-protected since the March audit)",
  "172.20.5.42    plc-dose-05   Level 1       Dosing pump controller, Line 5",
  "172.20.5.9     ENG-WS-02     Level 2       Engineering workstation: the only station allowed to write setpoints",
  "172.20.5.20    HMI-01        Level 2       Operator HMI: reads every 2 seconds, writes only when an operator acts",
  "172.20.3.10    HIST-01       Level 3       Process historian: reads every 30 minutes",
  "10.50.0.0/16   (corporate)   Level 4       Corporate IT network: no Modbus role on the plant floor",
].join("\n");

const LEVELS = ["Level 1", "Level 2", "Level 3", "Level 4"];

export const OT_MX1: MissionTask = {
  type: "mission",
  id: "ot-mx1",
  heading: "Who Wrote to the Dosing Controllers?",
  story: "The plant manager has one question before deciding whether Lines 3 to 5 keep running: which controllers did 10.50.12.77 actually change? You have the passive sensor's Modbus log for the hour, with the HMI's routine polling filtered out, and the OT asset register.",
  objective: "Separate reads from writes, place the writer on the Purdue model, and scope the controllers it changed.",
  artifacts: [
    { id: "modbus", title: "Zeek modbus_detailed.log, 09:00 to 10:00 UTC", format: "mono", body: MODBUS },
    { id: "assets", title: "OT asset register", format: "mono", body: ASSETS },
  ],
  steps: [
    {
      kind: "fields",
      id: "scope",
      prompt: [
        "1. Group the rows by source (id.orig_h) and look up each source in the asset register.",
        "2. For each source, split READ rows (polling, reconnaissance) from WRITE rows (changes).",
        "3. For each write, read the exception column: a Modbus exception reply means the controller refused it.",
        "4. Type the writer, its Purdue level, its first write, how many reads it made first, and the controllers it changed.",
      ].join("\n"),
      artifactIds: ["modbus", "assets"],
      fields: [
        { id: "src", label: "Source that wrote", format: "ip", accept: ["10.50.12.77"], coach: "Only one source has WRITE rows in this hour." },
        { id: "level", label: "Its Purdue level, by the register", format: "choice", options: LEVELS, accept: ["Level 4"],
          coach: "The address is not on the plant floor list; which network range is it in?",
          traps: [{ value: "Level 2", say: "Level 2 is where ENG-WS-02 and HMI-01 sit, the stations with a reason to talk Modbus. 10.50.12.77 is in the corporate range, Level 4." }] },
        { id: "first", label: "First write (UTC)", format: "utc", accept: ["2026-08-19T09:41:07Z"], tolerance: 0, coach: "The first WRITE_MULTIPLE_REGISTERS row from that source." },
        { id: "reads", label: "Reads by that source before its first write", format: "int", accept: ["4"], coach: "Count its READ_HOLDING_REGISTERS rows before the first write." },
        { id: "changed", label: "Addresses of the controllers whose registers it changed", format: "set", item: "ip", accept: ["172.20.5.40", "172.20.5.42"],
          coach: "Every write row is an attempt. Which ones came back with no exception?",
          traps: [{ value: "172.20.5.41", say: "172.20.5.41 (plc-dose-04) answered the write with ILLEGAL_DATA_ADDRESS: its remote speed registers are write-protected, so nothing changed there. It was targeted, not changed.", item: true }] },
      ],
      xp: 45,
      hint: "Reads are noise until a write follows them from the same source. Then they are the attacker's reconnaissance.",
      where: "The func and exception columns, filtered by id.orig_h; the Purdue level column of the register.",
      worked: "10.50.12.77 is in the corporate range (Level 4) and has no Modbus role. It read all three controllers (09:38:12 to 09:38:15) and plc-dose-03's registers 19 and 20 (09:39:40): four reads. From 09:41:07 it wrote 1500,1 to address 19 on each controller. plc-dose-03 and plc-dose-05 accepted; plc-dose-04 refused with ILLEGAL_DATA_ADDRESS. The historian's 30-minute reads and HMI-01's polling are routine.",
      debrief: "On a protocol with no authentication, the passive log is the whole record: who spoke, what function, which register, and whether the controller said no. The scope for the operators is two controllers to restore and one that held, not three.",
    },
    {
      kind: "fields",
      id: "respond",
      prompt: [
        "1. Pick the response the plant can take now without stopping the process.",
      ].join("\n"),
      artifactIds: ["assets"],
      fields: [
        { id: "action", label: "Response", format: "choice",
          options: [
            "Block 10.50.12.77 at the IT/OT boundary and have operators restore setpoints on plc-dose-03 and plc-dose-05 from the HMI",
            "Power-cycle all three dosing controllers to clear the attacker",
            "Install an EDR agent on the dosing controllers",
            "Disconnect HMI-01 so nothing can write to the controllers",
          ],
          accept: ["Block 10.50.12.77 at the IT/OT boundary and have operators restore setpoints on plc-dose-03 and plc-dose-05 from the HMI"],
          coach: "Cut off the source at the boundary, and fix the process values where they changed, with the plant running.",
          traps: [
            { value: "Power-cycle all three dosing controllers to clear the attacker", say: "Nothing of the attacker lives in the controllers; the source is on the corporate network. A restart stops dosing and may reload the bad setpoint." },
            { value: "Install an EDR agent on the dosing controllers", say: "PLCs cannot run EDR agents; that is why this room relies on passive sensors." },
            { value: "Disconnect HMI-01 so nothing can write to the controllers", say: "That blinds the operators who must restore the setpoints, and the attacker never used the HMI." },
          ] },
      ],
      xp: 20,
      hint: "The process has to keep running safely: contain the source, correct the values.",
      where: "The reading on responding without breaking the plant.",
      worked: "Block 10.50.12.77 at the IT/OT boundary firewall (Level 3.5) and have operators restore the dosing setpoints on plc-dose-03 and plc-dose-05 from the HMI, under the plant's procedure; then find how a corporate address reached the plant floor.",
      debrief: "OT response protects the physical process first: remove the source's path, restore the values, and only then investigate the corporate host.",
    },
  ],
};

export const OT_CC1: MissionTask = changeCheck({
  id: "ot-cc1",
  heading: "Before the Verdict: Which Maintenance Ticket Covers the 02:15 Writes?",
  story: "19 August, 02:15 UTC. The write rule fires on a burst of WRITE_MULTIPLE_REGISTERS from 172.20.5.9 to plc-dose-04. Before anyone calls it maintenance, you check the plant's maintenance log: plc-dose-04 has more than one ticket this month.",
  alert: {
    title: "OT-SENSOR-02 alert, Zeek modbus_detailed (first write of the burst)",
    body: [
      "ts=2026-08-19T02:15:00Z id.orig_h=172.20.5.9 id.orig_p=52011 id.resp_h=172.20.5.41 id.resp_p=502",
      "tid=4471 unit=1 func=WRITE_MULTIPLE_REGISTERS address=29 quantity=2 request_values=1200,0 exception=-",
      "burst: 14 write sessions 02:15:00 to 02:16:31, all from 172.20.5.9 to 172.20.5.41",
    ].join("\n"),
  },
  calendar: {
    title: "Plant 3 maintenance log, August 2026 (times UTC)",
    body: [
      "Ticket           | Work                                          | Controller   | From station        | Window                  | State",
      "MAINT-2026-0812  | Quarterly setpoint recalibration, Line 4      | plc-dose-04  | ENG-WS-02 172.20.5.9 | 12 Aug 02:00 to 03:00  | Completed",
      "MAINT-2026-0819  | Quarterly setpoint recalibration, Line 4      | plc-dose-04  | ENG-WS-02 172.20.5.9 | 19 Aug 02:00 to 03:00  | Approved, line offline",
      "MAINT-2026-0820  | Firmware update, Line 3 dosing controller     | plc-dose-03  | ENG-WS-02 172.20.5.9 | 20 Aug 01:00 to 03:00  | Approved",
      "MAINT-2026-0822  | Replace flow sensor FT-405                    | (field device)| technician on site | 22 Aug 08:00 to 12:00  | Approved",
    ].join("\n"),
  },
  recordNoun: "maintenance ticket",
  record: ["MAINT-2026-0819", "MAINT20260819", "2026-0819"],
  coachRecord: "Two tickets recalibrate plc-dose-04 from ENG-WS-02. Which one is for the night of the alert?",
  nearMiss: {
    id: "MAINT-2026-0812",
    reason: "Its window was a different night",
    say: "MAINT-2026-0812 is the same work, controller and station, but on 12 August, and it is Completed. The writes are on 19 August.",
  },
  otherTraps: [
    { value: "MAINT-2026-0820", say: "MAINT-2026-0820 is a firmware update on plc-dose-03, the next night." },
  ],
  reasonOptions: ["Its window was a different night", "It is for a different controller", "It names a different station", "Nothing, it covers the alert as well"],
  coachReason: "Same controller, same station. Compare the dates.",
  hint: "Controller, station, window: a ticket covers writes only when all three match the alert.",
  where: "The alert's ts, id.orig_h and id.resp_h; the ticket's Controller, From station and Window columns.",
  worked: "MAINT-2026-0819 covers it: plc-dose-04 (172.20.5.41), from ENG-WS-02 (172.20.5.9), 19 Aug 02:00 to 03:00 with the line offline; the burst runs 02:15:00 to 02:16:31. MAINT-2026-0812 is the same recalibration a week earlier, already completed.",
  debrief: "Recurring maintenance makes look-alike tickets: same work, same station, a different night. Matching the date is what stops last week's ticket from clearing tonight's writes.",
});
