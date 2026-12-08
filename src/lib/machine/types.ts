/**
 * The simulated investigation workstation: a terminal that behaves like a Linux
 * analysis box, running entirely in the browser over a virtual filesystem of
 * evidence files. No VM, no server shell: `run()` in shell.ts is a pure,
 * deterministic interpreter over a MachineImage.
 *
 * An image is EVIDENCE ONLY. It ships to the browser (/api/missions/machines/<id>),
 * so it never holds an answer, a label that names one, or anything the grader
 * keeps server-side.
 */

/** One file in the image. Directories are implied by the paths (plus `dirs`). */
export interface MachineFile {
  /**
   * Text content. For a `binary` file, a latin1 string (each char is one byte,
   * 0-255), so hashes, `xxd` and `strings` see real bytes. A `.gz` file stores
   * its UNCOMPRESSED text here: zcat/zgrep read it, cat shows it is compressed.
   */
  content: string;
  /** `ls -l` mode string, e.g. "-rw-r-----". Default "-rw-r--r--". */
  mode?: string;
  /** "user:group" or "user" (group = user). Default "root:root". */
  owner?: string;
  /** Last modification, ISO UTC. Default: the image's `now`. */
  mtime?: string;
  /** Last access (atime), ISO UTC, fractional seconds allowed. Default: mtime. Shown by stat, ls -lu. */
  atime?: string;
  /** Last inode change (ctime), ISO UTC. Default: mtime. Shown by stat, ls -lc; find -newerct / -cmin. */
  ctime?: string;
  /** Creation (ext4 crtime, stat's Birth), ISO UTC. Default: unknown ("-"). */
  birth?: string;
  /** cat refuses to print it (prints a notice); strings, xxd and hashes work. */
  binary?: boolean;
  /** Structured data for a domain tool, e.g. the utmp records of wtmp/btmp. */
  records?: unknown;
  /** What `file` prints for it (overrides the content-based guess). */
  magic?: string;
  /** Size `ls -l` shows (a .gz file is smaller than its text). Default: the byte length. */
  size?: number;
  /**
   * "utmp": the bytes are encoded from `records` (struct utmp) when first read, so
   * the image ships compact records instead of kilobytes of NUL padding. `content`
   * is ignored (leave it ""); the file is binary.
   */
  encoding?: "utmp";
}

/** Metadata for a directory (all optional). */
export interface MachineDir {
  mode?: string;
  owner?: string;
  mtime?: string;
  atime?: string;
  ctime?: string;
  birth?: string;
}

export interface MachineImage {
  id: string;
  /** The workstation's own hostname (the prompt, `hostname`). */
  host: string;
  user: string;
  home: string;
  /** Where the shell starts. */
  cwd: string;
  /** Printed when the terminal opens. */
  banner?: string;
  /** The workstation clock, ISO UTC: `date`, and `ls -l` recency. */
  now?: string;
  /** `id` output pieces. */
  uid?: number;
  groups?: string;
  /** Kernel release for `uname`. */
  kernel?: string;
  /** Domain tools this image opts into (see tools/index.ts), e.g. ["last", "lastb", "utmpdump"]. */
  tools?: string[];
  /** Explicit directories (empty ones too) and their metadata, by absolute path. */
  dirs?: Record<string, MachineDir>;
  /** Absolute path -> file. */
  files: Record<string, MachineFile>;
}

/**
 * One utmp record (wtmp/btmp). Either a RAW record (`time`) as the file holds it,
 * or a SESSION shorthand: a USER_PROCESS with `login` and `logout` expands into
 * its USER_PROCESS and DEAD_PROCESS pair (tools/wtmp.ts, expandRecords).
 */
export interface UtmpRecord {
  type: "USER_PROCESS" | "DEAD_PROCESS" | "BOOT_TIME" | "RUN_LVL" | "LOGIN_PROCESS";
  user: string;
  /** ut_line: "pts/1", "ssh:notty", "~". */
  tty: string;
  /** ut_host: the remote address, or the kernel release on a boot record. */
  host: string;
  /** ut_pid. */
  pid?: number;
  /** ut_id; derived from the tty when absent ("ts/1"). */
  id?: string;
  /** Raw record time (ISO). */
  time?: string;
  /** Session shorthand: login time (ISO). */
  login?: string;
  /** Session shorthand: logout time (ISO); null = still logged in / still running. */
  logout?: string | null;
  /** Microseconds of the timestamp (utmpdump shows them). */
  usec?: number;
}

/** Per-session shell state. Kept in memory by the bench; never sent anywhere. */
export interface ShellState {
  image: MachineImage;
  cwd: string;
  oldpwd?: string;
  history: string[];
  /** Files written under /tmp this session (absolute path -> content). */
  tmp: Record<string, string>;
  /** $? of the last command. */
  status: number;
  /** Shell variables set with NAME=value or export. */
  vars?: Record<string, string>;
}

export interface RunResult {
  output: string;
  state: ShellState;
  /** The line asked to clear the screen (`clear`, Ctrl+L). */
  clear?: boolean;
}

/** What a command returns. */
export interface CmdResult {
  out: string;
  err?: string;
  code?: number;
  clear?: boolean;
}
