import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, relative } from "node:path";
import {
  CVE,
  FIXED_35_MAX,
  FIXED_35_MIN,
  FIXED_BUILD_481_WIN11_26H2,
  FIXED_BUILDS,
  FIXED_BUILDS_35,
  KNOWN_CVE_KBS,
  MSRC_GUIDE,
  SERVER_KB_TABLE,
  VERDICT_RANK,
  compareBuilds,
  frameworkFromReleaseDword,
  kbForOsFramework,
  type Finding,
  type Verdict,
} from "./data.js";

export interface ScanResult {
  root: string;
  findings: Finding[];
  overall: Verdict;
  exitCode: number;
  artifactsSeen: number;
}

// bin/obj are scanned: a classic page hiding in build output is still
// a classic artifact, so skipping those dirs would be false-SAFE.
const SKIP_DIRS = new Set(["node_modules", ".git", "dist"]);
const PAGE_EXTS = [".aspx", ".ascx", ".asax", ".ashx"];
const AFFECTED_4X = ["4.6.2", "4.7", "4.7.1", "4.7.2", "4.8", "4.8.1"];

function exitCodeFor(overall: Verdict): number {
  if (overall === "EXPOSED" || overall === "NO-FIX" || overall === "AT-RISK") {
    return 1;
  }
  if (overall === "UNKNOWN") return 2;
  return 0;
}

export function overallVerdict(findings: Finding[]): Verdict {
  let worst: Verdict = "NOT-AFFECTED";
  for (const f of findings) {
    if (VERDICT_RANK[f.verdict] > VERDICT_RANK[worst]) worst = f.verdict;
  }
  // EXPOSED and NO-FIX share the top rank; keep the first top finding.
  const top = findings.find((f) => VERDICT_RANK[f.verdict] === 5);
  if (top) return top.verdict;
  return worst;
}

/* ---------------- page language ---------------- */

export type PageLanguage = "VB" | "C#" | "default-VB" | "other";

export function pageLanguage(content: string): PageLanguage {
  const directive = content.match(/<%@[^%]*%>/);
  const scope = directive ? directive[0] : content.slice(0, 2000);
  const m = scope.match(/language\s*=\s*"?([A-Za-z#]+)"?/i);
  if (!m || !m[1]) return "default-VB";
  const lang = m[1].toLowerCase();
  if (lang === "vb" || lang === "visualbasic") return "VB";
  if (lang === "c#" || lang === "csharp") return "C#";
  return "other";
}

/* ---------------- container images ---------------- */

export interface ImageJudgment {
  verdict: Verdict;
  reason: string;
  action: string;
}

const INSTALL_VERB =
  /\b(wusa(\.exe)?|dism(\.exe)?\b[^&|;]*\/add-package|add-windowspackage|install-windowsupdate|start-process|saps)\b/i;
const ECHO_TOKEN = /\b(echo|write-host|write-output|printf)\b/i;
const UNINSTALL_TOKEN =
  /(\bwusa(\.exe)?\b[^&|;]*\/uninstall\b|\bdism(\.exe)?\b[^&|;]*\/remove-package\b|remove-windowspackage|uninstall-windowsupdate|\bwmic(\.exe)?\b[^&|;]*\bqfe\b[^&|;]*\bcall\s+uninstall\b)/i;
const CLASSIC_TOKEN =
  /Web-Asp-Net|IIS-ASPNET|aspnet_regiis|System\.Web|NET-Framework-45-ASPNET|AspNet45/i;

export interface DockerfileStage {
  image: string;
  /** Image after resolving a FROM <stage-alias> chain. */
  effectiveImage: string;
  line: number;
  alias: string | null;
  /** Known CVE KBs net-installed in this stage (install minus uninstall). */
  kbInstalls: string[];
  /** KBs net-installed that are not known CVE KBs. */
  unrecognizedKbs: string[];
  installsClassic: boolean;
  /** Known KBs that were installed and then removed in this stage. */
  negatedKbs: string[];
  /** KBs whose downloaded/copied package file was later overwritten. */
  overwrittenKbs: string[];
  /**
   * Exact KBs baked into a fixed base-image tag. The fix is part of
   * the stage net state: uninstalling that KB in the shipped stage
   * (or a stage it inherits from) removes it again.
   */
  bakedInKbs: string[];
  /**
   * KBs whose only install is error-masked (for example followed by
   * `|| exit 0`) or conditional, so the install is not proven.
   */
  unprovenKbs: string[];
  /**
   * A heredoc in this stage could not be analyzed (unterminated, or
   * run by an interpreter whose body is not shell commands), so a
   * safe verdict for the shipped stage is unproven.
   */
  heredocUnproven: boolean;
  /**
   * An opaque PowerShell command in this stage could not be decoded
   * or analyzed (a missing or malformed -EncodedCommand payload, an
   * Invoke-Expression over base64 or a non-literal value, or a verb
   * built by string concatenation that cannot be resolved), so a
   * safe verdict for the shipped stage is unproven, exactly like an
   * unanalyzable heredoc.
   */
  opaqueUnproven: boolean;
}

interface StageVar {
  /** Literal value, or null when it cannot be derived in the stage. */
  value: string | null;
  /** ENV values persist into a stage that inherits this one; ARG do not. */
  env: boolean;
}

interface StageState {
  stage: DockerfileStage;
  /** Normalized package-file path -> KB id that file currently carries. */
  fileKbs: Map<string, string>;
  workdir: string;
  /** WORKDIR named a variable that cannot be derived: relative paths
   *  may land anywhere, so they prove nothing and clear bindings. */
  workdirUnknown: boolean;
  /** ARG/ENV literals declared so far in this stage. */
  vars: Map<string, StageVar>;
  /** True after SHELL ["powershell", ...]; the default shell is cmd. */
  shellPowershell: boolean;
  /**
   * Directory links created in this stage (mklink /J, a junction or
   * symbolic link): normalized link path -> normalized target path,
   * so a write through the link names the target file.
   */
  links: Map<string, string>;
}

interface Heredoc {
  delimiter: string;
  body: string[];
  /** Quoted delimiter (<<"EOF"): no variable expansion in the body. */
  quoted: boolean;
  terminated: boolean;
}

interface LogicalLine {
  text: string;
  line: number;
  heredocs: Heredoc[];
}

/** Heredoc markers (<<EOF, <<-EOF, <<"EOF") outside quotes in a line. */
function heredocMarkers(
  text: string,
): Array<{ delimiter: string; quoted: boolean }> {
  const markers: Array<{ delimiter: string; quoted: boolean }> = [];
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? "";
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch !== "<" || text[i + 1] !== "<" || text[i + 2] === "<") continue;
    const m = text
      .slice(i)
      .match(/^<<-?\s*(["']?)([A-Za-z_][A-Za-z0-9_]*)\1(?![A-Za-z0-9_])/);
    if (m?.[2]) {
      markers.push({ delimiter: m[2], quoted: (m[1] ?? "") !== "" });
      i += m[0].length - 1;
    }
  }
  return markers;
}

function logicalLines(content: string): LogicalLine[] {
  const rawLines = content.split(/\r?\n/);
  const out: LogicalLine[] = [];
  // A parser directive can move the escape character to a
  // backtick, in which case a trailing backslash is a Windows
  // path separator, never a line continuation.
  let escapeChar = "\\";
  for (const raw of rawLines) {
    const directive = raw.trim().match(/^#\s*escape\s*=\s*([\\`])\s*$/i);
    if (directive?.[1]) {
      escapeChar = directive[1];
      break;
    }
    if (raw.trim() !== "" && !raw.trim().startsWith("#")) break;
  }
  let i = 0;
  while (i < rawLines.length) {
    const first = (rawLines[i] ?? "").trim();
    if (first === "" || first.startsWith("#")) {
      i += 1;
      continue;
    }
    const startLine = i + 1;
    let current = "";
    // Join continuation lines; comment lines inside a continuation
    // are dropped, as before.
    while (i < rawLines.length) {
      const line = (rawLines[i] ?? "").trim();
      i += 1;
      if (line.startsWith("#")) continue;
      // A WORKDIR / COPY / ADD / ARG / ENV line ending in a
      // Windows path separator (WORKDIR C:\) names that path;
      // the backslash is not a continuation that swallows the
      // next instruction. A separated continuation token
      // (a trailing space then the escape character) still
      // joins, as does any other instruction line.
      const pathTrailingBackslash =
        escapeChar === "\\" &&
        current === "" &&
        /^(?:workdir|copy|add|arg|env)\b/i.test(line) &&
        /(?:[A-Za-z]:|\\\\)[^\s]*\\$/.test(line) &&
        !/\s\\$/.test(line);
      if (
        !pathTrailingBackslash &&
        (line.endsWith(escapeChar) ||
          (escapeChar === "\\" && line.endsWith("`")))
      ) {
        current += line.slice(0, -1) + " ";
      } else {
        current += line;
        break;
      }
    }
    if (current === "") continue;
    // A heredoc body is never instructions: consume it here so a
    // body line like FROM or COPY cannot pose as a Dockerfile line.
    const heredocs: Heredoc[] = [];
    for (const marker of heredocMarkers(current)) {
      const body: string[] = [];
      let terminated = false;
      while (i < rawLines.length) {
        const raw = rawLines[i] ?? "";
        i += 1;
        if (raw.trim() === marker.delimiter) {
          terminated = true;
          break;
        }
        body.push(raw);
      }
      heredocs.push({ ...marker, body, terminated });
    }
    out.push({ text: current, line: startLine, heredocs });
  }
  return out;
}

/**
 * Split a RUN body into commands on &&, ||, ;, | and a bare cmd &
 * outside quotes, keeping the operator between each pair. The
 * operators matter: an install whose failure is masked by a later
 * `|| exit 0`, `; echo` or pipe does not prove the KB landed.
 */
function splitCommandsWithOps(body: string): {
  segments: string[];
  ops: string[];
} {
  const parts: string[] = [];
  const ops: string[] = [];
  let current = "";
  let quote: string | null = null;
  // Separators inside a scriptblock, hashtable, array literal or
  // parenthesized expression belong to that construct, not to the
  // command chain: @{Path='x';Force=$true} and { ri x; ri y } are
  // one segment each and are analyzed as such downstream.
  let depth = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i] ?? "";
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "{" || ch === "(" || ch === "[") {
      depth += 1;
      current += ch;
      continue;
    }
    if (ch === "}" || ch === ")" || ch === "]") {
      depth = Math.max(0, depth - 1);
      current += ch;
      continue;
    }
    if (depth > 0) {
      current += ch;
      continue;
    }
    const two = body.slice(i, i + 2);
    if (two === "&&" || two === "||") {
      parts.push(current);
      ops.push(two);
      current = "";
      i += 1;
      continue;
    }
    if (ch === ";" || ch === "|") {
      parts.push(current);
      ops.push(ch);
      current = "";
      continue;
    }
    if (
      ch === "&" &&
      current.trim() !== "" &&
      body[i - 1] !== ">" &&
      body[i - 1] !== "<" &&
      body[i + 1] !== ">"
    ) {
      parts.push(current);
      ops.push("&");
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(current);
  const segments: string[] = [];
  const keptOps: string[] = [];
  parts.forEach((part, idx) => {
    const trimmed = part.trim();
    if (trimmed === "") return;
    if (segments.length > 0) keptOps.push(ops[idx - 1] ?? ";");
    segments.push(trimmed);
  });
  return { segments, ops: keptOps };
}

function stripQuotes(token: string): string {
  return token.replace(/^["']+|["']+$/g, "");
}

function baseName(path: string): string {
  const clean = stripQuotes(path).split(/[?#]/)[0] ?? path;
  return (clean.split(/[\\/]/).pop() ?? clean).toLowerCase();
}

/** Whitespace tokenize respecting single/double quotes. */
function tokenize(body: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: string | null = null;
  for (const ch of body) {
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current !== "") tokens.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  if (current !== "") tokens.push(current);
  return tokens;
}

/**
 * Placeholders for characters a PowerShell backtick escape made
 * literal (backtick, quotes, dollar, space and separators), so the
 * escaped character cannot act as syntax while the segment is
 * analyzed. Path normalization restores the real character.
 */
const ESCAPED_CHARS: Record<string, string> = {
  "\ue000": "`",
  "\ue001": '"',
  "\ue002": "'",
  "\ue003": "$",
  "\ue004": " ",
  "\ue005": ";",
  "\ue006": "|",
  "\ue007": "&",
  "\ue008": "(",
  "\ue009": ")",
  "\ue00a": "{",
  "\ue00b": "}",
  "\ue00c": "#",
  "\ue00d": "<",
  "\ue00e": ">",
};

function restoreEscaped(text: string): string {
  return text.replace(/[\ue000-\ue00e]/g, (ch) => ESCAPED_CHARS[ch] ?? ch);
}

/**
 * Normalize a package path for binding identity. A binding is tied to
 * the exact file path: installing a same-named file in another
 * directory is a different file and proves nothing. Windows spellings
 * of the same file are folded together: an extended-length or device
 * prefix (\\?\C:\..., \\.\C:\..., \\?\UNC\server\share\...) names the
 * plain path, an admin share on this same machine
 * (\\localhost\C$\..., \\.\C$\..., \\127.0.0.1\C$\...,
 * \\::1.ipv6-literal.net\C$\..., \\0.0.0.0\C$\...) names the local
 * drive path, and Win32 strips a trailing dot or space from every
 * path component, so update.msu. is update.msu. A root-relative path
 * (\app\update.msu) keeps its leading slash with no drive, a
 * drive-relative path (C:app\update.msu) keeps its drive with no
 * slash, and a plain relative path with no known WORKDIR stays
 * relative: those spellings do not prove which file they name, so
 * they never create proof by themselves, but a write through one of
 * them deletes any binding it may land on (see writeMayHitBinding).
 */
/**
 * Does an admin-share host name this same machine? Besides
 * localhost, "." and the dotted loopback range, the numeric
 * inet_aton spellings of a loopback address (127.1, 127.0.1, the
 * single decimal/hex/octal 32-bit form of 127.0.0.1, and 0
 * for 0.0.0.0) are treated conservatively as this machine, so
 * the 127.1 and single-number admin shares
 * name the local drive path. A numeric host outside 127.0.0.0/8
 * is another machine and stays distinct.
 */
function isSelfShareHost(host: string): boolean {
  if (
    host === "localhost" ||
    host === "localhost." ||
    host === "." ||
    host === "::1" ||
    host === "[::1]" ||
    host === "::1.ipv6-literal.net"
  ) {
    return true;
  }
  const parts = host.split(".");
  if (parts.length > 4) return false;
  const values: number[] = [];
  for (const part of parts) {
    let value: number;
    if (/^0x[0-9a-f]+$/.test(part)) value = parseInt(part, 16);
    else if (/^0[0-7]+$/.test(part)) value = parseInt(part, 8);
    else if (/^(0|[1-9][0-9]*)$/.test(part)) value = parseInt(part, 10);
    else return false;
    values.push(value);
  }
  const last = values[values.length - 1] ?? 0;
  const head = values.slice(0, -1);
  if (head.some((v) => v > 255)) return false;
  if (last >= 256 ** (5 - values.length)) return false;
  let addr = last;
  head.forEach((v, i) => {
    addr += v * 256 ** (3 - i);
  });
  return addr === 0 || Math.floor(addr / 256 ** 3) === 127;
}

function normalizePath(raw: string, workdir: string): string {
  let path = restoreEscaped(stripQuotes(raw.trim()))
    .replace(/;$/, "")
    .replace(/\\/g, "/");
  path = path.toLowerCase();
  if (path.startsWith("//?/unc/")) {
    path = "//" + path.slice("//?/unc/".length);
  }
  // Admin share on this machine names the local drive path. An admin
  // share on another host is a different machine and stays distinct.
  const selfShare = path.match(/^\/\/([^/]+)\/([a-z])\$(?=\/|$)/);
  if (selfShare?.[1] && selfShare[2] && isSelfShareHost(selfShare[1])) {
    path = selfShare[2] + ":" + path.slice(selfShare[0].length);
    if (!path.includes("/")) path += "/";
  } else if (
    path.startsWith("//?/") ||
    path.startsWith("//./") ||
    path.startsWith("/??/")
  ) {
    path = path.slice(4);
  }
  const isAbsolute = /^[a-z]:\//.test(path) || path.startsWith("/");
  const isDriveRelative = /^[a-z]:(?![/])/.test(path);
  if (!isAbsolute && !isDriveRelative && workdir !== "") {
    path = workdir.replace(/\/$/, "") + "/" + path;
  }
  const prefixMatch = path.match(/^([a-z]:\/|[a-z]:|\/)/);
  const prefix = prefixMatch?.[1] ?? "";
  const rest = path.slice(prefix.length);
  const segments: string[] = [];
  for (const rawSeg of rest.split("/")) {
    if (rawSeg === "" || rawSeg === ".") continue;
    if (rawSeg === "..") {
      segments.pop();
      continue;
    }
    const seg = rawSeg.replace(/[. ]+$/, "");
    if (seg !== "") segments.push(seg);
  }
  return prefix + segments.join("/");
}

interface ParsedKey {
  /** Drive letter with colon ("c:"), or null when none is named. */
  drive: string | null;
  /** Anchored at a drive root: c:/... or root-relative /... */
  rooted: boolean;
  segments: string[];
}

function parseKey(key: string): ParsedKey {
  const driveMatch = key.match(/^([a-z]:)(\/?)/);
  if (driveMatch?.[1]) {
    return {
      drive: driveMatch[1],
      rooted: driveMatch[2] === "/",
      segments: key
        .slice(driveMatch[0].length)
        .split("/")
        .filter((s) => s !== ""),
    };
  }
  return {
    drive: null,
    rooted: key.startsWith("/"),
    segments: key.split("/").filter((s) => s !== ""),
  };
}

/**
 * An 8.3 short name (UPDATE~1.MSU) may name a longer file in the same
 * directory whose stem starts with the short stem. Writing through
 * the short name can therefore overwrite that bound file, so a write
 * segment matches a bound segment when either side is the 8.3 form
 * of the other. This only ever deletes bindings; an install through
 * a short name still proves nothing by itself.
 */
function shortNameParts(seg: string): { prefix: string; ext: string } | null {
  const m = seg.match(/^([^.~]{1,6})~\d+(?:\.([^.]{1,3}))?$/);
  if (!m?.[1]) return null;
  return { prefix: m[1], ext: m[2] ?? "" };
}

function segmentMatches(writeSeg: string, boundSeg: string): boolean {
  if (writeSeg === boundSeg) return true;
  const matchesShort = (
    short: { prefix: string; ext: string },
    longSeg: string,
  ): boolean => {
    const dot = longSeg.indexOf(".");
    const stem = (dot < 0 ? longSeg : longSeg.slice(0, dot)).replace(
      /[ .]/g,
      "",
    );
    const ext = dot < 0 ? "" : longSeg.slice(dot + 1);
    if (!stem.startsWith(short.prefix)) return false;
    return short.ext === "" ? ext === "" : ext.startsWith(short.ext);
  };
  const writeShort = shortNameParts(writeSeg);
  if (writeShort && matchesShort(writeShort, boundSeg)) return true;
  const boundShort = shortNameParts(boundSeg);
  return boundShort !== null && matchesShort(boundShort, writeSeg);
}

/**
 * May a write through writeKey land on the bound file boundKey?
 * Absolute spellings must name the same path. A root-relative write
 * (\app\update.msu) is anchored at the root of an unnamed drive, so
 * it may hit that path on any drive. A drive-relative (C:app\...) or
 * plain relative (update.msu, app\update.msu) write with no known
 * WORKDIR is anchored at an unknown current directory, so it may hit
 * any bound path ending with its segments (on the named drive, when
 * one is named). This only ever deletes bindings; an ambiguous
 * spelling never proves an install by itself.
 */
function writeMayHitBinding(writeKey: string, boundKey: string): boolean {
  const write = parseKey(writeKey);
  const bound = parseKey(boundKey);
  if (write.segments.length === 0) return false;
  if (
    write.drive !== null &&
    bound.drive !== null &&
    write.drive !== bound.drive
  ) {
    return false;
  }
  const tailMatches = (offset: number): boolean =>
    write.segments.every((seg, i) =>
      segmentMatches(seg, bound.segments[offset + i] ?? ""),
    );
  if (write.rooted) {
    // Rooted writes name one exact path; a root-relative write may
    // be on the bound file's drive, an absolute write must match it.
    if (write.drive !== null && bound.drive === null) return false;
    return write.segments.length === bound.segments.length && tailMatches(0);
  }
  // Unrooted write: unknown current directory, so any bound path
  // ending with the written segments may be the file written.
  if (write.segments.length > bound.segments.length) return false;
  return tailMatches(bound.segments.length - write.segments.length);
}

/**
 * May deleting or overwriting the directory destKey remove the bound
 * file boundKey below it? Same anchoring rules as writeMayHitBinding,
 * except the destination is a prefix of the bound path rather than
 * the whole file path.
 */
function destMayCoverBinding(destKey: string, boundKey: string): boolean {
  const dest = parseKey(destKey);
  const bound = parseKey(boundKey);
  if (
    dest.drive !== null &&
    bound.drive !== null &&
    dest.drive !== bound.drive
  ) {
    return false;
  }
  if (dest.segments.length === 0) return true;
  if (dest.segments.length > bound.segments.length) return false;
  const prefixAt = (offset: number): boolean =>
    dest.segments.every((seg, i) =>
      segmentMatches(seg, bound.segments[offset + i] ?? ""),
    );
  if (dest.rooted) {
    if (dest.drive !== null && bound.drive === null) return false;
    return prefixAt(0);
  }
  for (
    let offset = 0;
    offset + dest.segments.length <= bound.segments.length;
    offset++
  ) {
    if (prefixAt(offset)) return true;
  }
  return false;
}

/**
 * A variable reference that survived expansion cannot be derived
 * from ARG/ENV literals in the stage. A destination written through
 * such a variable may be anywhere, so it clears every binding
 * instead of posing as an unrelated path. PowerShell constants
 * ($null, $true, $false) are not variables.
 */
function hasUnresolvedVar(text: string): boolean {
  const stripped = text.replace(/\$(?:null|true|false)\b/gi, "");
  return (
    /\$\{?[A-Za-z_]/.test(stripped) ||
    /\$env:/i.test(stripped) ||
    /%[A-Za-z_][A-Za-z0-9_]*%/.test(stripped)
  );
}

function lookupVar(
  vars: Map<string, StageVar>,
  name: string,
  caseInsensitive: boolean,
): StageVar | undefined {
  const exact = vars.get(name);
  if (exact || !caseInsensitive) return exact;
  for (const [key, value] of vars) {
    if (key.toLowerCase() === name.toLowerCase()) return value;
  }
  return undefined;
}

/**
 * Expand Dockerfile-level $VAR and ${VAR} references from ARG/ENV
 * literals declared in the stage. Docker substitution is exact-case.
 * ${VAR:-default} and ${VAR-default} fall back to the literal
 * default; other modifiers, and variables with no derivable literal
 * value, are left in place so hasUnresolvedVar can treat any
 * destination through them conservatively.
 */
function expandDockerVars(vars: Map<string, StageVar>, text: string): string {
  return text.replace(
    /\$\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (whole, braced: string | undefined, modifier: string, plain) => {
      const name = braced ?? (plain as string);
      if (/^(null|true|false)$/i.test(name)) return whole;
      const entry = lookupVar(vars, name, false);
      const value = entry?.value ?? null;
      if (braced !== undefined && modifier !== "") {
        const fallback = modifier.match(/^(:-|-)([\s\S]*)$/);
        if (fallback) {
          if (value !== null && (value !== "" || fallback[1] === "-")) {
            return value;
          }
          if (value === "" || entry === undefined) {
            return expandDockerVars(vars, fallback[2] ?? "");
          }
          return whole;
        }
        return whole;
      }
      return value ?? whole;
    },
  );
}

/**
 * Expand shell-level references in a RUN segment: %VAR% under cmd
 * (the default Windows shell) and $env:VAR under PowerShell. Shell
 * variable names are case-insensitive on Windows. A reference with
 * no derivable literal is left in place for conservative handling.
 */
/**
 * Windows environment values that are fixed on a container host
 * unless the stage declares its own ARG/ENV literal for the name:
 * %SystemDrive% / $env:SystemDrive /
 * [Environment]::GetEnvironmentVariable('SystemDrive') is C:,
 * %SystemRoot% and %windir% are C:\\Windows, and so on. A name
 * with no fixed value stays unresolved and is handled
 * conservatively by the caller.
 */
const KNOWN_ENV_DEFAULTS: Record<string, string> = {
  systemdrive: "C:",
  systemroot: "C:\\Windows",
  windir: "C:\\Windows",
  programfiles: "C:\\Program Files",
  "programfiles(x86)": "C:\\Program Files (x86)",
  commonprogramfiles: "C:\\Program Files\\Common Files",
  programdata: "C:\\ProgramData",
  allusersprofile: "C:\\ProgramData",
  public: "C:\\Users\\Public",
};

function envValue(
  vars: Map<string, StageVar> | undefined,
  name: string,
): string | null {
  const declared = vars ? lookupVar(vars, name, true) : undefined;
  if (declared) return declared.value;
  return KNOWN_ENV_DEFAULTS[name.toLowerCase()] ?? null;
}

/**
 * [Environment]::GetFolderPath values that are fixed on a
 * container host, keyed by SpecialFolder name and by its enum
 * number. A folder under a user profile (Desktop, MyDocuments,
 * UserProfile, ApplicationData and friends) has no fixed value:
 * null, so the caller blocks a safe verdict instead of guessing.
 * A stage ARG/ENV literal for the underlying environment name
 * wins, exactly as for $env: and GetEnvironmentVariable.
 */
function specialFolderPath(
  vars: Map<string, StageVar> | undefined,
  folder: string,
): string | null {
  const byNumber: Record<string, string> = {
    "20": "fonts",
    "25": "commondesktopdirectory",
    "35": "commonapplicationdata",
    "36": "windows",
    "37": "system",
    "38": "programfiles",
    "41": "systemx86",
    "42": "programfilesx86",
    "43": "commonprogramfiles",
    "44": "commonprogramfilesx86",
    "46": "commondocuments",
    "53": "commonmusic",
    "54": "commonpictures",
    "55": "commonvideos",
  };
  const name = byNumber[folder.trim()] ?? folder.trim().toLowerCase();
  const windows = envValue(vars, "SystemRoot") ?? "C:\\Windows";
  const programFiles = envValue(vars, "ProgramFiles") ?? "C:\\Program Files";
  const programData = envValue(vars, "ProgramData") ?? "C:\\ProgramData";
  const publicDir = envValue(vars, "Public") ?? "C:\\Users\\Public";
  const fixed: Record<string, string> = {
    windows,
    system: windows + "\\System32",
    systemx86: windows + "\\SysWOW64",
    fonts: windows + "\\Fonts",
    resources: windows + "\\resources",
    programfiles: programFiles,
    programfilesx86:
      envValue(vars, "ProgramFiles(x86)") ?? "C:\\Program Files (x86)",
    commonprogramfiles:
      envValue(vars, "CommonProgramFiles") ?? programFiles + "\\Common Files",
    commonprogramfilesx86: "C:\\Program Files (x86)\\Common Files",
    commonapplicationdata: programData,
    commondesktopdirectory: publicDir + "\\Desktop",
    commondocuments: publicDir + "\\Documents",
    commonmusic: publicDir + "\\Music",
    commonpictures: publicDir + "\\Pictures",
    commonvideos: publicDir + "\\Videos",
    commonstartmenu: programData + "\\Microsoft\\Windows\\Start Menu",
    commonprograms: programData + "\\Microsoft\\Windows\\Start Menu\\Programs",
    commonstartup:
      programData + "\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
    commontemplates: programData + "\\Microsoft\\Windows\\Templates",
    commonadmintools:
      programData +
      "\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools",
  };
  return fixed[name] ?? null;
}

function expandShellVars(
  state: StageState,
  text: string,
  shell: "cmd" | "powershell" | "other",
): string {
  if (shell === "other") return text;
  const pattern =
    shell === "cmd"
      ? /%([A-Za-z_][A-Za-z0-9_()]*)%/y
      : /\$\{env:([A-Za-z_][A-Za-z0-9_()]*)\}|\$env:([A-Za-z_][A-Za-z0-9_()]*)/iy;
  let out = "";
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    pattern.lastIndex = i;
    const match = pattern.exec(text);
    if (match) {
      const name = match[1] ?? match[2] ?? "";
      const value = envValue(state.vars, name);
      if (value === null) {
        // No derivable literal: left in place so the caller can
        // block a safe verdict instead of guessing the path.
        out += match[0];
      } else {
        const before = text.slice(0, i).replace(/\s+$/, "");
        const prev = before.slice(-1);
        const after = text.slice(i + match[0].length).replace(/^\s+/, "");
        const next = after.slice(0, 1);
        // A reference in operand position (a parenthesized concat
        // ri ($env:SystemDrive + '\app\update.msu'), a call
        // argument, an assignment or hash value, a bare path
        // token) expands to the quoted literal the equivalent
        // GetEnvironmentVariable call folds to, so concatenation
        // joins it into the one path it names. A reference glued
        // to a prefix (/kb:$env:KB, -Path:$env:APP\...) or inside
        // a quoted string expands raw, as the shell would.
        const operand =
          i === 0 ||
          /\s/.test(text[i - 1] ?? "") ||
          "(,;|&+[{".includes(prev) ||
          (shell === "powershell" && prev === "=");
        const concatOperand =
          ("(+".includes(prev) && "+),".includes(next)) || prev === "+";
        const quoted =
          !value.includes("'") &&
          prev !== ":" &&
          ((quote === null && operand) || (quote === '"' && concatOperand));
        out += quoted ? "'" + value + "'" : value;
      }
      i += match[0].length - 1;
      continue;
    }
    const ch = text[i] ?? "";
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    }
    out += ch;
  }
  return out;
}

function isRelativePath(raw: string): boolean {
  const path = stripQuotes(raw.trim()).replace(/\\/g, "/");
  return !/^[a-z]:\//i.test(path) && !path.startsWith("/");
}

function recordOverwritten(state: StageState, kb: string): void {
  if (!state.stage.overwrittenKbs.includes(kb)) {
    state.stage.overwrittenKbs.push(kb);
  }
}

/** Delete every binding: the write destination may be anywhere. */
function clearAllBindings(state: StageState): void {
  for (const [key, bound] of [...state.fileKbs]) {
    recordOverwritten(state, bound);
    state.fileKbs.delete(key);
  }
}

/**
 * Set or clear the KB binding of a package file. Writing a file whose
 * new content carries no (or a different) KB deletes the old binding:
 * only a file still bound at install time counts.
 */
/** Resolve a normalized key through directory links in the stage. */
function resolveLinkKey(state: StageState, key: string): string {
  let out = key;
  for (let round = 0; round < 10; round++) {
    let best: string | null = null;
    for (const link of state.links.keys()) {
      if (
        (out === link || out.startsWith(link + "/")) &&
        (best === null || link.length > best.length)
      ) {
        best = link;
      }
    }
    if (best === null) break;
    out = (state.links.get(best) ?? best) + out.slice(best.length);
  }
  return out;
}

/**
 * Record a link created in the stage. A directory link (mklink /J
 * or /D, a junction, a symbolic link to a directory) makes every
 * path under the link name the target path. A hard link or a
 * symbolic link to a file carries the target binding at the link
 * name, so installing through either name counts and deleting one
 * name leaves the other. A link whose ends cannot be derived may
 * alias any bound directory, so no binding stays proven.
 */
function recordLink(
  state: StageState,
  linkRaw: string | null,
  targetRaw: string | null,
  isDirectory: boolean,
): void {
  if (
    !linkRaw ||
    !targetRaw ||
    hasUnresolvedVar(linkRaw) ||
    hasUnresolvedVar(targetRaw)
  ) {
    clearAllBindings(state);
    return;
  }
  if (!isDirectory) {
    setBinding(state, linkRaw, lookupBinding(state, targetRaw) ?? null);
    return;
  }
  const linkKey = normalizePath(linkRaw, state.workdir);
  let targetKey: string;
  if (isRelativePath(targetRaw) && /^[a-z]:\//.test(linkKey)) {
    // A relative symbolic-link target resolves from the link's
    // parent directory, not from the workdir.
    const parent = linkKey.replace(/\/[^/]*$/, "");
    targetKey = normalizePath(parent + "/" + targetRaw, "");
  } else {
    targetKey = normalizePath(targetRaw, state.workdir);
  }
  clearBindingsUnder(state, linkRaw);
  state.links.set(linkKey, resolveLinkKey(state, targetKey));
}

function setBinding(
  state: StageState,
  targetRaw: string,
  kb: string | null,
): void {
  const target = stripQuotes(targetRaw.trim());
  if (target === "" || /^\$null$/i.test(target) || target === "/dev/null") {
    return;
  }
  if (
    /[*?]/.test(target) ||
    hasUnresolvedVar(target) ||
    (state.workdirUnknown && isRelativePath(target))
  ) {
    // A wildcard, a destination through a variable that cannot be
    // derived, or a relative destination under an unknown WORKDIR
    // may land on any bound file: no binding stays proven, and the
    // write itself binds nothing.
    clearAllBindings(state);
    return;
  }
  const key = resolveLinkKey(state, normalizePath(target, state.workdir));
  // A write through an 8.3 short name, a root-relative or
  // drive-relative spelling, or a relative path with no known
  // WORKDIR may land on a bound file even though the spelled paths
  // differ: that binding is gone.
  for (const [boundKey, bound] of [...state.fileKbs]) {
    if (boundKey === key) continue;
    if (writeMayHitBinding(key, boundKey)) {
      recordOverwritten(state, bound);
      state.fileKbs.delete(boundKey);
    }
  }
  const previous = state.fileKbs.get(key);
  if (kb) {
    state.fileKbs.set(key, kb);
  } else {
    if (previous) recordOverwritten(state, previous);
    state.fileKbs.delete(key);
  }
}

function lookupBinding(state: StageState, fileRaw: string): string | undefined {
  if (
    hasUnresolvedVar(fileRaw) ||
    (state.workdirUnknown && isRelativePath(fileRaw))
  ) {
    return undefined;
  }
  return state.fileKbs.get(
    resolveLinkKey(state, normalizePath(fileRaw, state.workdir)),
  );
}

/**
 * Delete every package binding at or under a destination directory.
 * A directory COPY/ADD (or archive extract, recursive copy, directory
 * delete) can overwrite any file below its destination, so no
 * binding under it stays proven.
 */
function clearBindingsUnder(state: StageState, destRaw: string): void {
  if (
    hasUnresolvedVar(destRaw) ||
    (state.workdirUnknown && isRelativePath(destRaw))
  ) {
    clearAllBindings(state);
    return;
  }
  const dest = resolveLinkKey(state, normalizePath(destRaw, state.workdir));
  for (const [key, bound] of [...state.fileKbs]) {
    if (destMayCoverBinding(dest, key)) {
      recordOverwritten(state, bound);
      state.fileKbs.delete(key);
    }
  }
}

function kbInText(text: string): string | null {
  const m = text.match(/\bKB(\d{7})\b/i);
  return m?.[1] ? "KB" + m[1] : null;
}

function addInstall(state: StageState, kb: string): void {
  const list = KNOWN_CVE_KBS.has(kb)
    ? state.stage.kbInstalls
    : state.stage.unrecognizedKbs;
  if (!list.includes(kb)) list.push(kb);
  // A reinstall after an uninstall is net-installed again, and an
  // unconditional install supersedes an earlier masked/conditional one.
  state.stage.negatedKbs = state.stage.negatedKbs.filter((k) => k !== kb);
  state.stage.unprovenKbs = state.stage.unprovenKbs.filter((k) => k !== kb);
}

function removeInstall(state: StageState, kb: string): void {
  const wasInstalled =
    state.stage.kbInstalls.includes(kb) ||
    state.stage.unrecognizedKbs.includes(kb) ||
    state.stage.bakedInKbs.includes(kb);
  state.stage.kbInstalls = state.stage.kbInstalls.filter((k) => k !== kb);
  state.stage.unrecognizedKbs = state.stage.unrecognizedKbs.filter(
    (k) => k !== kb,
  );
  // Uninstalling the exact KB of a fixed base tag removes the
  // baked-in fix: the shipped stage is unpatched again.
  state.stage.bakedInKbs = state.stage.bakedInKbs.filter((k) => k !== kb);
  if (wasInstalled && KNOWN_CVE_KBS.has(kb)) {
    if (!state.stage.negatedKbs.includes(kb)) {
      state.stage.negatedKbs.push(kb);
    }
  }
}

/** Package-file references (.msu/.cab) mentioned in a command. */
function packageFilesIn(text: string): string[] {
  return [...text.matchAll(/[^\s"';]+\.(?:msu|cab)\b/gi)].map((m) => m[0]);
}

interface PsArgs {
  positional: string[];
  named: Map<string, string>;
  /** An unknown or ambiguous parameter: paths cannot be proven. */
  unknown: boolean;
}

const PS_COMMON_VALUE_PARAMS = [
  "erroraction",
  "warningaction",
  "informationaction",
  "progressaction",
  "errorvariable",
  "warningvariable",
  "informationvariable",
  "outvariable",
  "outbuffer",
  "pipelinevariable",
];
const PS_COMMON_SWITCH_PARAMS = ["verbose", "debug", "confirm", "whatif"];

/**
 * Parse PowerShell cmdlet arguments: named (-Path value,
 * -Path:value, any unambiguous parameter-name prefix), switch and
 * positional forms. An unknown or ambiguous parameter, or a value
 * parameter with no value, marks the command unparseable so the
 * caller deletes bindings conservatively instead of guessing which
 * token was the path.
 */
function parsePsArgs(
  tokens: string[],
  valueParams: string[],
  switchParams: string[],
): PsArgs {
  const positional: string[] = [];
  const named = new Map<string, string>();
  let unknown = false;
  let restPositional = false;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i] ?? "";
    if (restPositional) {
      positional.push(token);
      continue;
    }
    if (token === "--") {
      restPositional = true;
      continue;
    }
    const flag = token.match(/^-([A-Za-z][A-Za-z0-9]*)(?:[:=]([\s\S]*))?$/);
    if (!flag?.[1]) {
      positional.push(token);
      continue;
    }
    const name = flag[1].toLowerCase();
    const allValue = [...valueParams, ...PS_COMMON_VALUE_PARAMS];
    const allSwitch = [...switchParams, ...PS_COMMON_SWITCH_PARAMS];
    const matches = [...allValue, ...allSwitch].filter((p) =>
      p.startsWith(name),
    );
    if (matches.length !== 1) {
      unknown = true;
      continue;
    }
    const param = matches[0] ?? "";
    if (allSwitch.includes(param)) continue;
    let value = flag[2];
    if (value === undefined || value === "") {
      value = tokens[i + 1];
      if (value === undefined || /^-[A-Za-z]/.test(value)) {
        unknown = true;
        continue;
      }
      i += 1;
    }
    named.set(param, value);
  }
  return { positional, named, unknown };
}

/** Split a comma-joined PowerShell array argument into its items. */
function splitComma(values: Array<string | undefined>): string[] {
  return values.flatMap((v) =>
    v === undefined ? [] : v.split(",").filter((item) => item !== ""),
  );
}

/**
 * Unescape PowerShell backtick escapes in a command segment, so
 * wu`sa.exe, /un`install and /k`b: are analyzed as the command that
 * actually runs. Inside single quotes a backtick is literal, as in
 * PowerShell. An escaped syntax character (quote, dollar, space,
 * separator) becomes a placeholder so it cannot act as syntax. A
 * backtick that cannot be resolved (trailing, or before a character
 * with no literal reading) is flagged; the caller blocks a safe
 * verdict when such a segment touches the patch state.
 */
function unescapeBackticks(segment: string): {
  text: string;
  unresolved: boolean;
} {
  if (!segment.includes("`")) return { text: segment, unresolved: false };
  const placeholders: Record<string, string> = {
    "`": "\ue000",
    '"': "\ue001",
    "'": "\ue002",
    $: "\ue003",
    " ": "\ue004",
    ";": "\ue005",
    "|": "\ue006",
    "&": "\ue007",
    "(": "\ue008",
    ")": "\ue009",
    "{": "\ue00a",
    "}": "\ue00b",
    "#": "\ue00c",
    "<": "\ue00d",
    ">": "\ue00e",
  };
  let out = "";
  let unresolved = false;
  let quote: string | null = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i] ?? "";
    if (quote === "'") {
      out += ch;
      if (ch === "'") quote = null;
      continue;
    }
    if (ch === '"' || (ch === "'" && quote === null)) {
      quote = quote === ch ? null : ch;
      out += ch;
      continue;
    }
    if (ch !== "`") {
      out += ch;
      continue;
    }
    const next = segment[i + 1];
    if (next === undefined) {
      unresolved = true;
      continue;
    }
    i += 1;
    // A backtick before a letter is the literal letter, in command
    // position and inside the double-quoted -Command string alike
    // (r`ni, upd`ate.msu, i`ex): folding it to a control character
    // would hide the verb that actually runs.
    if (/[A-Za-z0-9/._:\\-]/.test(next)) {
      out += next;
    } else if (placeholders[next] !== undefined) {
      out += placeholders[next];
    } else {
      unresolved = true;
      out += next;
    }
  }
  return { text: out, unresolved };
}

/**
 * Start-BitsTransfer downloads Source onto Destination; both are
 * positional parameters (0 and 1) as well as named ones, and any
 * unambiguous parameter-name prefix is accepted. A destination that
 * is a directory (trailing slash or extensionless) receives the
 * source file name inside it, so every binding under it is gone,
 * like an archive extract. A destination that cannot be parsed may
 * land anywhere, so every binding is deleted.
 */
function processBitsTransfer(
  state: StageState,
  segment: string,
  writeUnproven: boolean,
  pipelineValues?: string[] | null,
): boolean {
  const verb = segment.match(/\bstart-bitstransfer\b/i);
  if (!verb || verb.index === undefined) return false;
  const tokens = tokenize(segment.slice(verb.index + verb[0].length));
  const valueParams = [
    "source",
    "destination",
    "description",
    "displayname",
    "priority",
    "transfertype",
    "credential",
    "proxyusage",
    "proxylist",
    "proxycredential",
    "authentication",
    "transferpolicy",
    "retryinterval",
    "retrytimeout",
    "notifycmdline",
    "customheaders",
  ];
  const switchParams = ["asynchronous"];
  let source: string | null = null;
  let destination: string | null = null;
  const positional: string[] = [];
  let unparseable = false;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i] ?? "";
    const flag = token.match(/^-([A-Za-z]+)(?:[:=]([\s\S]*))?$/);
    if (!flag?.[1]) {
      positional.push(token);
      continue;
    }
    const name = flag[1].toLowerCase();
    const matches = [...valueParams, ...switchParams].filter((p) =>
      p.startsWith(name),
    );
    if (matches.length !== 1) {
      // Unknown or ambiguous parameter: the destination cannot be
      // proven from this command line.
      unparseable = true;
      break;
    }
    const param = matches[0] ?? "";
    if (switchParams.includes(param)) continue;
    let value = flag[2];
    if (value === undefined || value === "") {
      value = tokens[i + 1];
      if (value === undefined || value.startsWith("-")) {
        unparseable = true;
        break;
      }
      i += 1;
    }
    if (param === "source") source = value;
    else if (param === "destination") destination = value;
  }
  for (const extra of positional) {
    if (source === null) source = extra;
    else if (destination === null) destination = extra;
    else unparseable = true;
  }
  if (source === null && pipelineValues && pipelineValues.length > 0) {
    source = pipelineValues[0] ?? null;
  }
  if (unparseable || destination === null || destination === "") {
    clearAllBindings(state);
    return true;
  }
  const kb = writeUnproven || source === null ? null : kbInText(source);
  for (const dest of destination.split(",").filter((d) => d !== "")) {
    if (/[\\/]$/.test(dest) || dest === "." || !baseName(dest).includes(".")) {
      // Directory destination: the downloaded file lands inside it
      // under the source name; no binding under it stays proven.
      clearBindingsUnder(state, dest);
      const file = source === null ? "" : baseName(source);
      if (kb && file.includes(".")) {
        setBinding(state, dest.replace(/[\\/]?$/, "/") + file, kb);
      }
    } else {
      setBinding(state, dest, kb);
    }
  }
  return true;
}

/**
 * ren/rename (cmd) and Rename-Item with its rni alias (PowerShell)
 * rename a file or directory in place: the bound file is no longer
 * at its old path, so its binding is gone, exactly like del.
 * Renaming a bound file to a plain new name rebinds it at the
 * sibling path; renaming a directory deletes every binding under
 * the old path. Named (-Path/-LiteralPath/-NewName), positional and
 * pipeline forms are all parsed; an unparseable form may rename any
 * bound file, so every binding is deleted.
 */
function processRen(
  state: StageState,
  segment: string,
  pipelineValues?: string[] | null,
): boolean {
  const verb = segment.match(
    /(?:^|[\s({;=])(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(rename-item|rni|rename|ren)(?=\s|$)/i,
  );
  if (!verb || verb.index === undefined) return false;
  const tokens = tokenize(segment.slice(verb.index + verb[0].length)).filter(
    (t) => !/^\/[a-z?]+$/i.test(t),
  );
  const args = parsePsArgs(
    tokens,
    ["path", "literalpath", "newname", "credential"],
    ["force", "passthru"],
  );
  const namedSource = args.named.get("path") ?? args.named.get("literalpath");
  const sources = splitComma([namedSource]);
  let source: string | null = sources[0] ?? null;
  let newName: string | null = args.named.get("newname") ?? null;
  const positional = [...args.positional];
  if (
    source === null &&
    pipelineValues &&
    pipelineValues.length > 0 &&
    positional.length <= 1
  ) {
    // Pipeline form: the piped path is renamed to the one positional
    // new name.
    source = pipelineValues[0] ?? null;
    if (newName === null) newName = positional.shift() ?? null;
  } else {
    if (source === null) source = positional.shift() ?? null;
    if (newName === null) newName = positional.shift() ?? null;
  }
  if (
    args.unknown ||
    sources.length > 1 ||
    positional.length > 0 ||
    source === null ||
    source === ""
  ) {
    clearAllBindings(state);
    return true;
  }
  if (/[*?]/.test(source)) {
    const dirPart = source.replace(/[\\/][^\\/]*[*?][^\\/]*$/, "");
    clearBindingsUnder(state, dirPart === source ? "" : dirPart);
    return true;
  }
  const kb = lookupBinding(state, source);
  clearBindingsUnder(state, source);
  if (
    kb &&
    newName !== null &&
    newName !== "" &&
    !/[\\/]/.test(newName) &&
    baseName(source).includes(".")
  ) {
    const dir = source.replace(/[\\/][^\\/]*$/, "");
    const target = dir === source ? newName : dir + "/" + newName;
    setBinding(state, target, kb);
    // Renaming the bound file itself is not an overwrite loss.
    state.stage.overwrittenKbs = state.stage.overwrittenKbs.filter(
      (k) => k !== kb,
    );
  }
  return true;
}

/**
 * .NET IO file verbs delete or overwrite a binding exactly like
 * their cmdlet equivalents: [IO.File]::Delete/Copy/Move/
 * AppendAllText/Create/WriteAllText/Replace/OpenWrite,
 * [IO.Directory]::Delete/Move, the VisualBasic FileSystem
 * DeleteFile/CopyFile/MoveFile family, an instance
 * (Get-Item <path>).Delete()/MoveTo()/CopyTo(), a FileInfo/
 * DirectoryInfo/StreamWriter/FileStream construction, and a known
 * path variable's .Delete(). Read-only members (Exists,
 * ReadAllText, OpenRead) write nothing and are left alone. A
 * destructive call whose target cannot be derived is opaque: it
 * may land on any bound file, so it blocks a safe verdict instead
 * of passing unexamined. Returns true when handled here.
 */
function processDotNetIo(
  state: StageState,
  segment: string,
  writeUnproven: boolean,
  psVars?: Map<string, PsVar>,
): boolean {
  const argValue = (arg: string | undefined): string | null =>
    arg === undefined ? null : literalCallArg(arg, psVars);
  // Copy/move semantics shared by the static and instance forms:
  // the destination takes the source binding (or none, when the
  // write may never have run); a move also clears the source.
  const applyCopyMove = (
    source: string | null,
    dest: string | null,
    isMove: boolean,
    isDirectory: boolean,
  ): void => {
    if (dest === null || dest === "") {
      markOpaque(state);
      return;
    }
    if (isDirectory) {
      clearBindingsUnder(state, dest);
      if (isMove) {
        if (source === null) markOpaque(state);
        else clearBindingsUnder(state, source);
      }
      return;
    }
    const kb =
      writeUnproven || source === null
        ? null
        : (kbInText(source) ?? lookupBinding(state, source) ?? null);
    setBinding(state, dest, kb);
    if (isMove) {
      if (source === null) markOpaque(state);
      else {
        setBinding(state, source, null);
        if (kb) {
          state.stage.overwrittenKbs = state.stage.overwrittenKbs.filter(
            (k) => k !== kb,
          );
        }
      }
    }
  };
  const applyDelete = (target: string | null): void => {
    if (target === null || target === "") markOpaque(state);
    else clearBindingsUnder(state, target);
  };
  const applyOverwrite = (target: string | null): void => {
    if (target === null || target === "") markOpaque(state);
    else setBinding(state, target, null);
  };

  // One static .NET IO call, however it was reached: directly
  // ([IO.File]::Delete), through a type variable ($t::Delete), or
  // by reflection (GetMethod('Delete').Invoke(...)). Returns true
  // when the call was a destructive verb handled here; read-only
  // members write nothing and return false.
  const applyStatic = (
    kind: string,
    method: string,
    args: string[],
  ): boolean => {
    if (
      method === "delete" ||
      method === "deletefile" ||
      method === "deletedirectory"
    ) {
      applyDelete(argValue(args[0]));
      return true;
    }
    if (
      method === "copy" ||
      method === "copyfile" ||
      method === "copydirectory"
    ) {
      applyCopyMove(
        argValue(args[0]),
        argValue(args[1]),
        false,
        kind === "directory" || method === "copydirectory",
      );
      return true;
    }
    if (
      method === "move" ||
      method === "movefile" ||
      method === "movedirectory"
    ) {
      applyCopyMove(
        argValue(args[0]),
        argValue(args[1]),
        true,
        kind === "directory" || method === "movedirectory",
      );
      return true;
    }
    if (method === "renamefile" || method === "renamedirectory") {
      // RenameFile(source, newName): the bound file leaves its path.
      const source = argValue(args[0]);
      const newName = argValue(args[1]);
      if (source === null) markOpaque(state);
      else {
        const kb = lookupBinding(state, source);
        clearBindingsUnder(state, source);
        if (kb && newName && !/[\\/]/.test(newName)) {
          const dir = source.replace(/[\\/][^\\/]*$/, "");
          setBinding(state, dir === source ? newName : dir + "/" + newName, kb);
          state.stage.overwrittenKbs = state.stage.overwrittenKbs.filter(
            (k) => k !== kb,
          );
        }
      }
      return true;
    }
    if (
      /^(appendalltext|appendalllines|appendtext|create|createtext|writealltext|writeallbytes|writealllines|openwrite|encrypt|decrypt)$/.test(
        method,
      )
    ) {
      applyOverwrite(argValue(args[0]));
      return true;
    }
    if (method === "replace") {
      // Replace(source, destination, backup): destination takes the
      // source content, the backup file is overwritten too.
      applyCopyMove(argValue(args[0]), argValue(args[1]), false, false);
      if (args[2] !== undefined && !/^\$null$/i.test(args[2].trim())) {
        applyOverwrite(argValue(args[2]));
      }
      return true;
    }
    if (method === "open") {
      // File.Open(path, mode): Create/CreateNew/Append/Truncate
      // write; Open/OpenOrCreate may only read. An underivable
      // mode in a file call is treated as a write.
      const mode = (args[1] ?? "").toLowerCase();
      if (
        /openread|openorcreate/.test(mode) &&
        !/create(?!or)/.test(mode.replace("openorcreate", ""))
      ) {
        return false;
      }
      if (args[1] === undefined) return false;
      applyOverwrite(argValue(args[0]));
      return true;
    }
    if (method === "createsymboliclink" || method === "createhardlink") {
      recordLink(
        state,
        argValue(args[0]),
        argValue(args[1]),
        method === "createsymboliclink" && kind === "directory",
      );
      return true;
    }
    // Exists/ReadAllText/OpenRead/OpenText/GetAttributes and
    // Directory.CreateDirectory/GetFiles write nothing here.
    return false;
  };
  const DESTRUCTIVE_METHOD =
    /^(delete|copy|move|append|create|write|replace|openwrite|encrypt|decrypt|deletefile|copyfile|movefile|renamefile|deletedirectory|copydirectory|movedirectory|renamedirectory|createsymboliclink|createhardlink)/;

  let handled = false;
  // Static [IO.File]/[System.IO.Directory] and FileSystem calls.
  const staticCall =
    /\[\s*(?:system\.)?(?:io\s*\.\s*(file|directory)|microsoft\.visualbasic\.fileio\.filesystem|visualbasic\.fileio\.filesystem)\s*\]\s*::\s*([a-z]+)\s*\(/gi;
  for (const match of segment.matchAll(staticCall)) {
    const kind = (match[1] ?? "file").toLowerCase();
    const method = (match[2] ?? "").toLowerCase();
    const open = (match.index ?? 0) + match[0].length - 1;
    const call = parseCallArgs(segment, open);
    if (!call) {
      if (DESTRUCTIVE_METHOD.test(method)) {
        markOpaque(state);
        handled = true;
      }
      continue;
    }
    if (applyStatic(kind, method, call.args)) handled = true;
  }
  if (handled) return true;

  // Reflection: [IO.File].GetMethod('Delete', ...).Invoke($null,
  // @('C:\app\update.msu')), the same through a method variable
  // ($m.Invoke(...)), a type variable ($t::Delete(...)), or
  // InvokeMember. A destructive reflected call is decoded and
  // judged as the static call it runs; one that cannot be decoded
  // is opaque and blocks a safe verdict. A reflected read-only
  // member (Exists, ReadAllText) writes nothing.
  const invokeTargetArgs = (invokeArgs: string[]): string[] | null => {
    const raw = (invokeArgs[1] ?? "").trim();
    if (raw === "") return null;
    const uncast = raw.replace(/^\[\s*object\s*\[\s*\]\s*\]\s*/i, "");
    const items = arrayArgItems(uncast);
    if (items !== null) return items.map((item) => "'" + item + "'");
    const varRef = uncast.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
    const known = varRef?.[1]
      ? psVars?.get(varRef[1].toLowerCase())
      : undefined;
    if (known?.kind === "array") {
      return known.items.map((item) => "'" + item + "'");
    }
    if (known?.kind === "string") return ["'" + known.value + "'"];
    const single = literalCallArg(uncast, psVars);
    return single === null ? null : ["'" + single + "'"];
  };
  const applyReflected = (
    kind: string,
    method: string | null,
    targetArgs: string[] | null,
  ): boolean => {
    if (method === null || !DESTRUCTIVE_METHOD.test(method)) {
      if (method !== null) return true;
      markOpaque(state);
      return true;
    }
    if (targetArgs === null) {
      markOpaque(state);
      return true;
    }
    applyStatic(kind, method, targetArgs);
    return true;
  };
  const reflected =
    /\[\s*(?:system\.)?(?:io\s*\.\s*(file|directory)|microsoft\.visualbasic\.fileio\.filesystem)\s*\]\s*(?:::|\.)\s*(getmethods?|invokemember)\s*\(/gi;
  for (const match of segment.matchAll(reflected)) {
    const kind = (match[1] ?? "file").toLowerCase();
    const open = (match.index ?? 0) + match[0].length - 1;
    const call = parseCallArgs(segment, open);
    if (!call) {
      markOpaque(state);
      return true;
    }
    const method =
      literalCallArg(call.args[0] ?? "", psVars)?.toLowerCase() ?? null;
    if ((match[2] ?? "").toLowerCase() === "invokemember") {
      // InvokeMember(name, flags, binder, target, argsArray)
      const targetArgs = invokeTargetArgs(["", call.args[4] ?? ""]);
      return applyReflected(kind, method, targetArgs);
    }
    const after = segment.slice(call.end + 1);
    const invoke = after.match(/^\s*\.\s*invoke\s*\(/i);
    if (!invoke) {
      // GetMethod without an Invoke in this segment runs nothing
      // here; an assignment of it is recorded as a method variable.
      continue;
    }
    const invokeCall = parseCallArgs(after, invoke[0].length - 1);
    if (!invokeCall) {
      markOpaque(state);
      return true;
    }
    return applyReflected(kind, method, invokeTargetArgs(invokeCall.args));
  }
  if (/\bgetmethods?\s*\(/i.test(segment) && /\.invoke\s*\(/i.test(segment)) {
    // A reflected invoke through a type this analyzer cannot name
    // (for example [type]::GetType(...).GetMethod(...).Invoke(...))
    // may run any destructive verb: opaque, never a silent pass.
    const named = segment.match(/getmethods?\s*\(\s*(['"])([A-Za-z]+)\1/i);
    if (!named?.[2] || DESTRUCTIVE_METHOD.test(named[2].toLowerCase())) {
      markOpaque(state);
      return true;
    }
    return true;
  }
  const varInvokeMethod = segment.match(
    /\$([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*invoke\s*\(/i,
  );
  if (varInvokeMethod?.[1]) {
    const known = psVars?.get(varInvokeMethod[1].toLowerCase());
    if (known?.kind === "method") {
      const open = (varInvokeMethod.index ?? 0) + varInvokeMethod[0].length - 1;
      const call = parseCallArgs(segment, open);
      if (!call) {
        markOpaque(state);
        return true;
      }
      return applyReflected(
        known.typeKind,
        known.method,
        invokeTargetArgs(call.args),
      );
    }
  }
  const varStatic = /\$([A-Za-z_][A-Za-z0-9_]*)\s*::\s*([a-z]+)\s*\(/gi;
  for (const match of segment.matchAll(varStatic)) {
    const method = (match[2] ?? "").toLowerCase();
    const known = psVars?.get((match[1] ?? "").toLowerCase());
    if (known?.kind === "type") {
      const typeName = known.value.toLowerCase().replace(/^system\./, "");
      const kind =
        typeName === "io.directory"
          ? "directory"
          : typeName === "io.file" ||
              typeName.endsWith("visualbasic.fileio.filesystem")
            ? "file"
            : null;
      if (kind === null) {
        if (DESTRUCTIVE_METHOD.test(method)) {
          markOpaque(state);
          return true;
        }
        continue;
      }
      const open = (match.index ?? 0) + match[0].length - 1;
      const call = parseCallArgs(segment, open);
      if (!call) {
        if (DESTRUCTIVE_METHOD.test(method)) markOpaque(state);
        return true;
      }
      if (applyStatic(kind, method, call.args)) return true;
      continue;
    }
    if (DESTRUCTIVE_METHOD.test(method)) {
      // A destructive static call through a type that cannot be
      // derived may delete any bound file.
      markOpaque(state);
      return true;
    }
  }

  // Instance form with a literal receiver path:
  // (Get-Item 'C:\app\update.msu').Delete(),
  // ([IO.FileInfo]'C:\app\update.msu').Delete(),
  // [IO.FileInfo]::new('C:\app\update.msu').MoveTo('...'),
  // (New-Object IO.FileInfo 'C:\app\update.msu').Delete().
  const instanceCall =
    /(?:\(\s*(?:get-item|get-childitem|gi|gci)\s+(?:-(?:path|literalpath)\s+)?(['"]?)([^\s'")]+)\1\s*\)|\(\s*\[\s*(?:system\.)?io\s*\.\s*(?:fileinfo|directoryinfo)\s*\]\s*(['"])([^'"]+)\3\s*\)|\[\s*(?:system\.)?io\s*\.\s*(fileinfo|directoryinfo)\s*\]\s*::\s*new\s*\(\s*(['"])([^'"]+)\6\s*\)|\(\s*new-object\s+(?:system\.)?io\s*\.\s*(fileinfo|directoryinfo)\s+(?:\(\s*)?(['"])([^'"]+)\9\s*\)?\s*\))\s*\.\s*(delete|moveto|copyto|create|openwrite|appendtext|createtext)\s*\(/gi;
  for (const match of segment.matchAll(instanceCall)) {
    const receiver = match[2] ?? match[4] ?? match[7] ?? match[10] ?? "";
    const isDirectory =
      /directoryinfo/i.test(match[0]) &&
      !/fileinfo/i.test(match[0].replace(/directoryinfo/gi, ""));
    const method = (match[11] ?? "").toLowerCase();
    const open = (match.index ?? 0) + match[0].length - 1;
    const call = parseCallArgs(segment, open);
    const dest = call ? argValue(call.args[0]) : null;
    if (method === "delete") applyDelete(receiver);
    else if (method === "moveto") {
      applyCopyMove(receiver, dest, true, isDirectory);
    } else if (method === "copyto") {
      applyCopyMove(receiver, dest, false, isDirectory);
    } else applyOverwrite(receiver);
    handled = true;
  }
  if (handled) return true;

  // Constructing a writer truncates or appends its path:
  // [IO.StreamWriter]::new('...'), New-Object IO.StreamWriter '...',
  // [IO.FileStream]::new('...', [IO.FileMode]::Create).
  const writerCall =
    /(?:\[\s*(?:system\.)?io\s*\.\s*(streamwriter|filestream)\s*\]\s*::\s*new|new-object\s+(?:system\.)?io\s*\.\s*(streamwriter|filestream))\s*\(?\s*(['"]?)([^\s'"),]+)\3/gi;
  for (const match of segment.matchAll(writerCall)) {
    const kind = (match[1] ?? match[2] ?? "").toLowerCase();
    const rest = segment.slice((match.index ?? 0) + match[0].length);
    if (
      kind === "filestream" &&
      /filemode\]?\s*::\s*(open|openorcreate)\b/i.test(rest) &&
      !/filemode\]?\s*::\s*(create|append|truncate)/i.test(rest)
    ) {
      continue;
    }
    applyOverwrite(match[4] ?? null);
    handled = true;
  }
  if (handled) return true;

  // A variable receiver: $f.Delete() where $f was assigned a
  // literal path (or a Get-Item/FileInfo of one) deletes that
  // path; an underivable receiver may delete any bound file.
  const varCall = segment.match(
    /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(delete|moveto|copyto|create|openwrite|appendtext|createtext)\s*\(([\s\S]*)\)\s*$/i,
  );
  if (varCall?.[1] && varCall[2]) {
    const known = psVars?.get(varCall[1].toLowerCase());
    const method = varCall[2].toLowerCase();
    const args = splitTopLevel(varCall[3] ?? "", ",");
    if (known?.kind === "string") {
      if (method === "delete") applyDelete(known.value);
      else if (method === "moveto") {
        applyCopyMove(known.value, argValue(args[0]), true, false);
      } else if (method === "copyto") {
        applyCopyMove(known.value, argValue(args[0]), false, false);
      } else applyOverwrite(known.value);
    } else {
      markOpaque(state);
    }
    return true;
  }
  return false;
}

/**
 * If a segment writes a file (download, copy/move, delete, content
 * write, redirection), update bindings accordingly and report whether
 * the segment was fully handled as a write. Overwriting a bound file
 * with content that carries no KB deletes its binding.
 */
function processFileWrite(
  state: StageState,
  segment: string,
  writeUnproven = false,
  pipelineValues?: string[] | null,
  psVars?: Map<string, PsVar>,
): boolean {
  const lower = segment.toLowerCase();

  // Redirection writes the target file, whatever the producer was,
  // including the numbered and all-streams forms (2>, *>>).
  const redirect = segment.match(/(?:^|\s)(?:[0-9*])?>>?\s*["']?([^\s"';|&]+)/);
  const isEcho = ECHO_TOKEN.test(segment);

  // Echo narration writes nothing but its redirection target: a
  // download or rename verb mentioned in echoed text never runs.
  if (/^\s*(echo|write-host|write-output|printf)\b/i.test(segment)) {
    if (redirect?.[1] && !/^\d+$/.test(redirect[1])) {
      setBinding(state, redirect[1], null);
    }
    return true;
  }

  if (processBitsTransfer(state, segment, writeUnproven, pipelineValues)) {
    return true;
  }
  if (processRen(state, segment, pipelineValues)) return true;
  if (processDotNetIo(state, segment, writeUnproven, psVars)) return true;

  // Links: mklink /J or /D (junction / directory symbolic link),
  // mklink /H (hard link), a plain mklink, fsutil hardlink create,
  // ln -s, and New-Item -ItemType Junction/SymbolicLink/HardLink
  // make the link name alias the target, so a later delete, copy
  // or install through the link names the target file.
  const mklink = segment.match(
    /^\s*(?:[&.]\s*)?(?:[^\s"']*[\\/])?mklink(\.exe)?(?=\s|$)/i,
  );
  if (mklink) {
    const tokens = tokenize(
      segment.slice((mklink.index ?? 0) + mklink[0].length),
    );
    const flags = tokens
      .filter((t) => /^\/[a-z]+$/i.test(t))
      .join(" ")
      .toLowerCase();
    const positional = tokens.filter((t) => !/^\/[a-z]+$/i.test(t));
    const link = positional[0] ?? null;
    const target = positional[1] ?? null;
    const isDirectory =
      /\/(j|d)\b/.test(flags) ||
      (!/\/h\b/.test(flags) &&
        target !== null &&
        lookupBinding(state, target) === undefined &&
        !/\.(msu|cab)$/i.test(target));
    recordLink(state, link, target, isDirectory);
    return true;
  }
  const fsutilHardlink = segment.match(
    /^\s*(?:[^\s"']*[\\/])?fsutil(\.exe)?\s+hardlink\s+create(?=\s|$)/i,
  );
  if (fsutilHardlink) {
    const positional = tokenize(
      segment.slice((fsutilHardlink.index ?? 0) + fsutilHardlink[0].length),
    );
    recordLink(state, positional[0] ?? null, positional[1] ?? null, false);
    return true;
  }
  const lnLink = segment.match(
    /^\s*(?:[^\s"']*[\\/])?ln\s+-[a-z]*s[a-z]*(?=\s|$)/i,
  );
  if (lnLink) {
    const positional = tokenize(
      segment.slice((lnLink.index ?? 0) + lnLink[0].length),
    ).filter((t) => !t.startsWith("-"));
    const target = positional[0] ?? null;
    const link = positional[1] ?? null;
    recordLink(
      state,
      link,
      target,
      target !== null &&
        lookupBinding(state, target) === undefined &&
        !/\.(msu|cab)$/i.test(target),
    );
    return true;
  }
  const newItemLink = segment.match(
    /^\s*(?:[&.]\s*)?(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(new-item|ni)(?=\s|$)/i,
  );
  if (newItemLink?.[1]) {
    const tokens = tokenize(
      segment.slice((newItemLink.index ?? 0) + newItemLink[0].length),
    );
    const args = parsePsArgs(
      tokens,
      [
        "path",
        "literalpath",
        "name",
        "itemtype",
        "type",
        "target",
        "value",
        "credential",
      ],
      ["force", "passthru"],
    );
    const itemType = (
      args.named.get("itemtype") ??
      args.named.get("type") ??
      ""
    ).toLowerCase();
    if (/^(junction|symboliclink|hardlink)$/.test(itemType)) {
      let link =
        args.named.get("path") ??
        args.named.get("literalpath") ??
        args.positional[0] ??
        null;
      const itemName = args.named.get("name");
      if (link !== null && itemName !== undefined && !/[\\/]/.test(itemName)) {
        link = link.replace(/[\\/]?$/, "/") + itemName;
      }
      const target =
        args.named.get("target") ??
        args.named.get("value") ??
        args.positional[1] ??
        null;
      const isDirectory =
        itemType === "junction" ||
        (itemType === "symboliclink" &&
          target !== null &&
          lookupBinding(state, target) === undefined &&
          !/\.(msu|cab)$/i.test(target));
      recordLink(state, args.unknown ? null : link, target, isDirectory);
      return true;
    }
  }

  // .NET WebClient download: DownloadFile(source, destination) is
  // the classic Windows idiom; the destination is the second
  // argument and overwriting a bound file deletes its binding.
  const webClient = segment.match(/downloadfile(?:async)?\s*\(([^)]*)\)/i);
  if (webClient?.[1] !== undefined) {
    const args: string[] = [];
    let current = "";
    let quote: string | null = null;
    for (const ch of webClient[1]) {
      if (quote) {
        if (ch === quote) quote = null;
        else current += ch;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        continue;
      }
      if (ch === ",") {
        args.push(current.trim());
        current = "";
        continue;
      }
      current += ch;
    }
    args.push(current.trim());
    const source = args[0] ?? "";
    const target = args[1] ?? "";
    if (target !== "") {
      setBinding(state, target, writeUnproven ? null : kbInText(source));
    } else {
      // A download whose destination cannot be parsed may land on
      // any bound file.
      clearAllBindings(state);
    }
    return true;
  }

  // Direct .NET file writes overwrite their first-argument path.
  const dotNetWrite = segment.match(
    /writeall(?:bytes|text|lines)\s*\(\s*["']([^"']+)["']/i,
  );
  if (dotNetWrite?.[1]) {
    setBinding(state, dotNetWrite[1], null);
    return true;
  }

  // aria2c writes -o <file> inside -d <dir> (default: workdir).
  if (/\baria2c(\.exe)?\b/i.test(segment)) {
    const dirFlag = segment.match(/(?:--dir(?:=|\s+)|-d\s+)["']?([^\s"';]+)/i);
    const outFlag = segment.match(/(?:--out(?:=|\s+)|-o\s+)["']?([^\s"';]+)/i);
    const url = segment.match(/https?:\/\/[^\s"';]+/i)?.[0];
    const file = outFlag?.[1] ?? (url ? baseName(url) : null);
    if (file) {
      const target = dirFlag?.[1]
        ? dirFlag[1].replace(/[\\/]?$/, "/") + file
        : file;
      const sourcePart = url ?? segment.replace(target, "");
      setBinding(state, target, writeUnproven ? null : kbInText(sourcePart));
      return true;
    }
    clearAllBindings(state);
    return true;
  }

  const downloadVerb =
    /\b(invoke-webrequest|invoke-restmethod|iwr|irm|curl(\.exe)?|wget(\.exe)?|start-bitstransfer|bitsadmin|certutil(\.exe)?)\b/i;
  if (downloadVerb.test(segment)) {
    let target: string | null = null;
    const outFlag = segment.match(
      /(?:-outfile|--output|-destination|-o|-O)(?:[:=]|\s+)\s*["']?([^\s"';]+)|(?:^|(?<=\s))-o(?!utfile(?:[:=\s]|$)|nline\b|utput\b)([^\s"';]+)/i,
    );
    const outValue = outFlag?.[1] ?? outFlag?.[2];
    if (outValue && !/^https?:/i.test(outValue)) {
      target = outValue;
    } else if (/\bcurl(\.exe)?\b[^&|;]*\s-O\b/i.test(segment)) {
      const url = segment.match(/https?:\/\/[^\s"';]+/i)?.[0];
      if (url) target = baseName(url);
    } else if (/\bwget(\.exe)?\b/i.test(segment)) {
      const url = segment.match(/https?:\/\/[^\s"';]+/i)?.[0];
      if (url) target = baseName(url);
    } else if (/certutil|bitsadmin/i.test(segment)) {
      const tokens = tokenize(segment).filter((t) => !t.startsWith("-"));
      const last = tokens[tokens.length - 1];
      if (last && !/^https?:/i.test(last) && /\.(msu|cab)$/i.test(last)) {
        target = last;
      }
    }
    if (!target && redirect?.[1]) target = redirect[1];
    if (target) {
      // The KB must come from the source (URL/path), not the target name.
      // A conditional or error-masked download may never have run, so
      // it cannot bind the file it would have written.
      const sourcePart = segment.replace(target, "");
      setBinding(state, target, writeUnproven ? null : kbInText(sourcePart));
      return true;
    }
    return false;
  }

  // Archive extraction overwrites whatever sits under the destination.
  if (/\b(expand-archive|unzip|tar)\b/i.test(segment)) {
    const destFlag = segment.match(
      /(?:-destinationpath|-destination|-d|-C)(?:[:=]|\s+)\s*["']?([^\s"';]+)/i,
    );
    clearBindingsUnder(state, destFlag?.[1] ?? state.workdir);
    return true;
  }
  // 7z/7za extract (x/e) into -o<dest> (default: workdir); creating
  // or updating an archive (a/u) overwrites the archive file itself.
  const sevenZip = segment.match(
    /(?:^|[\s"'])(?:[^\s"']*[\\/])?7z[ar]?(\.exe)?\s+([a-z])\b/i,
  );
  if (sevenZip?.[2]) {
    const verb = sevenZip[2].toLowerCase();
    if (verb === "x" || verb === "e") {
      const outFlag = segment.match(/-o\s*["']?([^\s"';]+)/i);
      clearBindingsUnder(state, outFlag?.[1] ?? state.workdir);
      return true;
    }
    if (verb === "a" || verb === "u") {
      const positional = tokenize(segment).filter(
        (t) => !t.startsWith("-") && !/^7z/i.test(baseName(t)),
      );
      const archive = positional[1] ?? positional[0];
      if (archive) setBinding(state, archive, null);
      else clearAllBindings(state);
      return true;
    }
  }
  // unrar extract (x/e) writes under its last positional argument.
  if (/(?:^|[\s"'])(?:[^\s"']*[\\/])?unrar(\.exe)?\s+[xe]\b/i.test(segment)) {
    const positional = tokenize(segment).filter(
      (t) => !t.startsWith("-") && !/^unrar/i.test(baseName(t)),
    );
    const dest = positional[positional.length - 1];
    clearBindingsUnder(
      state,
      positional.length >= 3 && dest ? dest : state.workdir,
    );
    return true;
  }

  // expand.exe decompresses a cabinet file onto its destination:
  // `expand evil.cab C:\app\update.msu` overwrites that file, and
  // extracting into a directory (destination with a trailing slash
  // or no file extension, or -f:<pattern> selecting members)
  // overwrites whatever sits under it. `expand -d` only lists the
  // cabinet contents and writes nothing.
  const expandVerb = segment.match(
    /^\s*(?:[^\s"']*[\\/])?expand(\.exe)?(?:\s+([\s\S]*))?$/i,
  );
  const startProcessExpand =
    !expandVerb && /^\s*(?:[&.]\s*)?(start-process|saps|start)\b/i.test(segment)
      ? tokenize(segment)
          .flatMap((t) => t.split(/[\s,]+/))
          .filter((t) => t !== "")
      : null;
  const expandAt = startProcessExpand
    ? startProcessExpand.findIndex((t) =>
        /^(?:[^\s"']*[\\/])?expand(\.exe)?$/i.test(t),
      )
    : -1;
  if (expandVerb || expandAt >= 0) {
    const args = expandVerb
      ? tokenize(expandVerb[2] ?? "")
      : (startProcessExpand ?? [])
          .slice(expandAt + 1)
          .filter((t) => !/^-(argumentlist|filepath)$/i.test(t));
    if (args.some((t) => /^-[d?]$/.test(t))) return true;
    const positional = args.filter((t) => !t.startsWith("-"));
    const dest = positional[1];
    if (dest === undefined) {
      // No destination named: extraction lands in the workdir, or
      // the command cannot be parsed; either way no binding under
      // the workdir (or anywhere, when unknown) stays proven.
      if (positional.length === 1) {
        clearBindingsUnder(state, state.workdir);
      } else {
        clearAllBindings(state);
      }
      return true;
    }
    if (/[\\/]$/.test(dest) || dest === "." || !baseName(dest).includes(".")) {
      clearBindingsUnder(state, dest);
    } else {
      setBinding(state, dest, null);
    }
    return true;
  }

  // Copy/move verbs and their standard PowerShell aliases (cpi, mi,
  // cp, mv, copy, move) are one verb family: overwriting or moving
  // a bound file deletes its binding. Named (-Path/-LiteralPath/
  // -Destination in any order), positional and pipeline forms are
  // parsed; an unparseable form may land anywhere.
  const copyVerb = segment.match(
    /^\s*(?:[&.]\s*)?(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(copy-item|move-item|cpi|mi|xcopy|robocopy|copy|move|cp|mv)(?=\s|$)/i,
  );
  if (copyVerb?.[1]) {
    const verbName = copyVerb[1].toLowerCase();
    const isMove = /^(move-item|mi|move|mv)$/.test(verbName);
    const isDirCopyTool = verbName === "xcopy" || verbName === "robocopy";
    const tokens = tokenize(
      segment.slice((copyVerb.index ?? 0) + copyVerb[0].length),
    ).filter((t) => !/^\/[a-z]+$/i.test(t));
    const args = isDirCopyTool
      ? { positional: tokens, named: new Map<string, string>(), unknown: false }
      : parsePsArgs(
          tokens,
          [
            "path",
            "literalpath",
            "destination",
            "filter",
            "include",
            "exclude",
            "credential",
            "fromsession",
            "tosession",
          ],
          ["recurse", "force", "passthru", "container"],
        );
    const namedSources = splitComma([
      args.named.get("path") ?? args.named.get("literalpath"),
    ]);
    const positional = [...args.positional];
    let dest: string | null = args.named.get("destination") ?? null;
    let sources: string[];
    if (namedSources.length > 0) {
      sources = namedSources;
      if (dest === null) dest = positional.shift() ?? null;
    } else if (
      pipelineValues &&
      pipelineValues.length > 0 &&
      (dest !== null || positional.length <= 1)
    ) {
      // Pipeline form: piped paths are the sources; the one
      // positional argument, when present, is the destination.
      sources = [...pipelineValues];
      if (dest === null) dest = positional.shift() ?? null;
    } else {
      sources = splitComma([positional.shift()]);
      if (dest === null) dest = positional.shift() ?? null;
    }
    const extraPositional = isDirCopyTool ? [] : positional;
    if (args.unknown || extraPositional.length > 0) {
      clearAllBindings(state);
      return true;
    }
    if (dest === null || dest === "") {
      // No destination named: the file lands in the workdir under
      // its own name, or the form cannot be proven; either way no
      // binding under the workdir (or anywhere) stays proven.
      clearBindingsUnder(state, state.workdir);
      return true;
    }
    if (sources.length === 0) {
      // Pipeline input: the content arriving at the destination is
      // unproven, and a move may have taken the bound file itself.
      if (isMove) clearAllBindings(state);
      else setBinding(state, dest, null);
      return true;
    }
    for (const src of sources) {
      const srcIsDir =
        isDirCopyTool ||
        /-recurse\b/i.test(segment) ||
        /[\\/]$/.test(src) ||
        src === "." ||
        src === "./" ||
        src === ".." ||
        src === "../" ||
        (!baseName(src).includes(".") && !/\.(msu|cab)$/i.test(dest));
      if (srcIsDir) {
        // A directory copy can overwrite any bound file under the
        // destination; its contents are unproven, so no new binding.
        clearBindingsUnder(state, dest);
        if (isMove) clearBindingsUnder(state, src);
        continue;
      }
      const isDirDest =
        /[\\/]$/.test(dest) || dest === "." || sources.length > 1;
      const target = isDirDest
        ? dest.replace(/[\\/]?$/, "/") + baseName(src)
        : dest;
      const kb = writeUnproven
        ? null
        : (kbInText(src) ?? lookupBinding(state, src) ?? null);
      setBinding(state, target, kb);
      if (isMove) {
        setBinding(state, src, null);
        // Moving the bound file itself is not an overwrite loss.
        if (kb) {
          state.stage.overwrittenKbs = state.stage.overwrittenKbs.filter(
            (k) => k !== kb,
          );
        }
      }
    }
    return true;
  }

  // Delete verbs and their standard PowerShell aliases (ri, rd,
  // rm, rmdir, del, erase). A pipeline or unparseable delete may
  // remove any bound file.
  const deleteVerb = segment.match(
    /^\s*(?:[&.]\s*)?(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(remove-item|ri|del|erase|rmdir|rd|rm)(?=\s|$)/i,
  );
  if (deleteVerb?.[1]) {
    const tokens = tokenize(
      segment.slice((deleteVerb.index ?? 0) + deleteVerb[0].length),
    ).filter((t) => !/^\/[a-z]+$/i.test(t));
    const args = parsePsArgs(
      tokens,
      ["path", "literalpath", "filter", "include", "exclude", "credential"],
      ["recurse", "force"],
    );
    const targets = [
      ...splitComma([args.named.get("path") ?? args.named.get("literalpath")]),
      ...args.positional.flatMap((t) => splitComma([t])),
      // Pipeline form with no path argument deletes the piped paths.
      ...(args.named.has("path") ||
      args.named.has("literalpath") ||
      args.positional.length > 0
        ? []
        : (pipelineValues ?? [])),
    ];
    if (args.unknown || targets.length === 0) {
      clearAllBindings(state);
      return true;
    }
    for (const target of targets) {
      if (/[*?]/.test(target)) {
        // A wildcard delete clears the directory it ranges over.
        const dirPart = target.replace(/[\\/][^\\/]*[*?][^\\/]*$/, "");
        clearBindingsUnder(state, dirPart === target ? "" : dirPart);
      } else {
        // Deleting a directory deletes every binding under it too.
        clearBindingsUnder(state, target);
      }
    }
    return true;
  }

  // Content-write verbs and their standard PowerShell aliases (sc,
  // ac, clc, ni, si, cli, tee, epcsv). Export-Csv and Export-Clixml
  // write their -Path file exactly like Out-File, including in
  // pipeline form. Short aliases only count in command position, so
  // a path component named sc or ac is not a verb.
  const contentVerb =
    segment.match(
      /^\s*(?:[&.]\s*)?(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(sc|ac|clc|ni|si|cli|tee|epcsv)(?=\s|$)/i,
    ) ??
    segment.match(
      /\b(set-content|add-content|clear-content|new-item|set-item|clear-item|out-file|tee-object|export-csv|export-clixml)\b/i,
    );
  if (contentVerb?.[1]) {
    const verbName = contentVerb[1].toLowerCase();
    const tokens = tokenize(
      segment.slice((contentVerb.index ?? 0) + contentVerb[0].length),
    );
    const args = parsePsArgs(
      tokens,
      [
        "path",
        "literalpath",
        "filepath",
        "value",
        "itemtype",
        "target",
        "name",
        "encoding",
        "filter",
        "include",
        "exclude",
        "credential",
        "width",
        "inputobject",
        "delimiter",
        "quotefields",
        "usequotes",
        "depth",
      ],
      [
        "force",
        "passthru",
        "append",
        "nonewline",
        "notypeinformation",
        "noclobber",
        "useculture",
        "includetypeinformation",
      ],
    );
    if (args.unknown) {
      clearAllBindings(state);
      return true;
    }
    let target =
      args.named.get("path") ??
      args.named.get("literalpath") ??
      args.named.get("filepath") ??
      args.positional[0];
    const itemName = args.named.get("name");
    if (
      (verbName === "new-item" || verbName === "ni") &&
      target !== undefined &&
      itemName !== undefined &&
      !/[\\/]/.test(itemName)
    ) {
      target = target.replace(/[\\/]?$/, "/") + itemName;
    }
    if (target === undefined || target === "") {
      clearAllBindings(state);
      return true;
    }
    for (const item of splitComma([target])) {
      setBinding(state, item, null);
    }
    return true;
  }

  if (redirect?.[1] && !/^\d+$/.test(redirect[1])) {
    setBinding(state, redirect[1], null);
    // An echo that only writes a file installs nothing. A real command
    // with redirected output still runs, so fall through for it.
    if (isEcho) return true;
  }
  void lower;
  return false;
}

/** A PowerShell variable value derivable from a literal assignment. */
type PsHashValue = string | boolean | string[] | { scriptblock: string };
type PsVar =
  | { kind: "hash"; entries: Map<string, PsHashValue> }
  | { kind: "array"; items: string[] }
  | { kind: "string"; value: string }
  | { kind: "scriptblock"; body: string }
  | { kind: "type"; value: string }
  | { kind: "method"; typeKind: string; method: string }
  | { kind: "unknown" };

interface SegmentContext {
  /** Install failure would not fail the RUN, or install is conditional. */
  installUnproven: boolean;
  /** A file write here may never have run (conditional / `||` fallback). */
  writeUnproven: boolean;
  /**
   * Heredoc body: analyzed as commands for negation, classic
   * features and overwrites, but a heredoc install is never
   * positive evidence (the body may be text being written to a
   * file rather than commands that ran).
   */
  heredoc?: boolean;
  /** Shell whose variable syntax applies to this segment. */
  shell?: "cmd" | "powershell" | "other";
  /** Nesting depth of decoded -EncodedCommand payloads. */
  encodedDepth?: number;
  /**
   * PowerShell variables assigned literal values earlier in the same
   * process (one RUN chain, one -Command string, one heredoc body),
   * keyed by lower-cased name. A nested powershell process starts
   * with a fresh map: variables do not cross that boundary.
   */
  psVars?: Map<string, PsVar>;
  /** Functions defined earlier in the same process, by lower name. */
  psFunctions?: Map<string, PsFunction>;
  /**
   * Aliases defined earlier in the same process (Set-Alias/
   * New-Alias/sal/nal), by lower name; a null target cannot be
   * derived, so invoking that alias blocks a safe verdict.
   */
  psAliases?: Map<string, string | null>;
  /** Standard aliases removed earlier in the same process. */
  psRemovedAliases?: Set<string>;
  /**
   * Literal values piped into this segment, when the previous
   * pipeline segment named them (a quoted path, an array literal, a
   * Get-Item path); null when piped input cannot be derived.
   */
  pipelineValues?: string[] | null;
  /** Function/scriptblock invocation nesting, against recursion. */
  callDepth?: number;
  /**
   * Current location of this process after Set-Location / cd /
   * Push-Location: undefined is the stage WORKDIR, a string is
   * the derived location, null is a location that cannot be
   * derived. Shared across the segments of one process; a nested
   * powershell process starts again at the WORKDIR.
   */
  psLocation?: {
    value: string | null | undefined;
    stack: Array<string | null | undefined>;
  };
}

const PROVEN: SegmentContext = {
  installUnproven: false,
  writeUnproven: false,
};

/**
 * Process a command chain in order, tracking whether each segment's
 * failure is masked by what follows it. `wusa ... || exit 0`,
 * `wusa ... || true`, `wusa ... ; echo done` and a pipe all let the
 * build succeed whether or not the KB landed, so such an install is
 * unproven. An install gated on a preceding test (`Test-Path ... &&
 * wusa ...`) is conditional and likewise unproven.
 */
function processChain(
  state: StageState,
  body: string,
  inherited: SegmentContext,
): void {
  const { segments, ops } = splitCommandsWithOps(body);
  const psVars = inherited.psVars ?? new Map<string, PsVar>();
  const psFunctions = inherited.psFunctions ?? new Map<string, PsFunction>();
  const psAliases = inherited.psAliases ?? new Map<string, string | null>();
  const psRemovedAliases = inherited.psRemovedAliases ?? new Set<string>();
  const psLocation = inherited.psLocation ?? { value: undefined, stack: [] };
  segments.forEach((segment, idx) => {
    let orFallback = false;
    let separatorMask = false;
    for (let j = idx; j < ops.length; j++) {
      const op = ops[j] ?? "";
      if (op === "||") {
        const fallback = segments[j + 1] ?? "";
        // `|| exit 1` / `|| throw` still fails the build: not a mask.
        if (!/^\s*(exit(\s+\/b)?\s+[1-9]|throw\b|false\b)/i.test(fallback)) {
          orFallback = true;
        }
      } else if (op === ";" || op === "&" || op === "|") {
        separatorMask = true;
      }
    }
    const prev = segments[idx - 1] ?? "";
    const conditionalGate =
      idx > 0 &&
      ops[idx - 1] === "&&" &&
      /^\s*(if\b|test\b|\[\s|test-path\b|where(\.exe)?\b)/i.test(prev);
    processSegment(state, segment, {
      installUnproven:
        inherited.installUnproven ||
        orFallback ||
        separatorMask ||
        conditionalGate,
      writeUnproven: inherited.writeUnproven || orFallback || conditionalGate,
      heredoc: inherited.heredoc,
      shell: inherited.shell,
      encodedDepth: inherited.encodedDepth,
      psVars,
      psFunctions,
      psAliases,
      psRemovedAliases,
      callDepth: inherited.callDepth,
      psLocation,
      pipelineValues:
        idx > 0 && ops[idx - 1] === "|"
          ? pipelineLiteralValues(
              segments[idx - 1] ?? "",
              psVars,
              state.vars,
              psLocation.value === undefined
                ? state.workdirUnknown
                  ? undefined
                  : state.workdir || undefined
                : (psLocation.value ?? undefined),
            )
          : undefined,
    });
  });
}

/**
 * Payloads of every PowerShell -EncodedCommand in a segment,
 * including the -enc/-e/-ec abbreviations (PowerShell accepts any
 * unambiguous prefix of the parameter name) and the
 * -EncodedCommand:<payload> form. A flag with no payload yields
 * null: the command is opaque and must block a safe verdict.
 */
function findEncodedCommands(segment: string): Array<string | null> {
  const payloads: Array<string | null> = [];
  const invocation =
    /(?:^|[\s"'(;{&|])(?:[^\s"']*[\\/])?(?:powershell|pwsh)(\.exe)?\b/gi;
  while (invocation.exec(segment) !== null) {
    // Flatten quoted groups: Start-Process -ArgumentList '-enc <b64>'
    // carries the flag and payload inside one quoted token.
    const tokens = tokenize(segment.slice(invocation.lastIndex))
      .flatMap((t) => t.split(/[\s,]+/))
      .filter((t) => t !== "");
    for (let i = 0; i < tokens.length; i++) {
      const flag = (tokens[i] ?? "").match(/^-([A-Za-z]+)(?:[:=]([\s\S]*))?$/);
      if (!flag?.[1]) continue;
      const name = flag[1].toLowerCase();
      // -ec is a documented abbreviation although it is not a
      // prefix of the full parameter name.
      if (name !== "ec" && !"encodedcommand".startsWith(name)) continue;
      if (flag[2]) {
        payloads.push(flag[2]);
      } else {
        const next = tokens[i + 1];
        if (next && !next.startsWith("-")) {
          // A payload split by a Dockerfile line continuation joins
          // back together while it is not yet a whole base64 block.
          let payload = next;
          let j = i + 1;
          while (
            payload.replace(/\s+/g, "").length % 4 !== 0 &&
            /^[A-Za-z0-9+/=]+$/.test(tokens[j + 1] ?? "")
          ) {
            j += 1;
            payload += tokens[j] ?? "";
          }
          payloads.push(payload);
        } else {
          payloads.push(null);
        }
      }
      break;
    }
  }
  return payloads;
}

/**
 * Decode a -EncodedCommand payload: base64 of UTF-16LE text.
 * Anything else (missing payload, a variable that cannot be
 * derived, malformed base64, odd byte count, non-printable or
 * non-ASCII decoded text) returns null and the caller blocks a
 * safe verdict instead of guessing what would have run.
 */
function decodeEncodedCommand(payload: string | null): string | null {
  if (!payload) return null;
  const compact = payload.replace(/\s+/g, "");
  if (compact === "" || hasUnresolvedVar(compact)) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return null;
  const padded = compact + "=".repeat((4 - (compact.length % 4)) % 4);
  const bytes = Buffer.from(padded, "base64");
  if (bytes.length === 0 || bytes.length % 2 !== 0) return null;
  const text = bytes.toString("utf16le");
  if (!/^[\t\r\n\x20-\x7e\ufeff]*$/.test(text)) return null;
  const roundTrip = Buffer.from(text, "utf16le")
    .toString("base64")
    .replace(/=+$/, "");
  if (roundTrip !== compact.replace(/=+$/, "")) return null;
  return text.replace(/^\ufeff/, "");
}

/**
 * Parse a parenthesized call argument list starting at the opening
 * parenthesis: top-level comma-separated arguments, respecting
 * quotes and nesting. Null when the list never closes.
 */
function parseCallArgs(
  text: string,
  openIndex: number,
): { args: string[]; end: number } | null {
  const args: string[] = [];
  let current = "";
  let quote: string | null = null;
  let depth = 0;
  for (let i = openIndex; i < text.length; i++) {
    const ch = text[i] ?? "";
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "(" || ch === "{" || ch === "[") {
      depth += 1;
      if (depth > 1) current += ch;
      continue;
    }
    if (ch === ")" || ch === "}" || ch === "]") {
      depth -= 1;
      if (depth === 0) {
        if (current.trim() !== "" || args.length > 0) args.push(current.trim());
        return { args, end: i };
      }
      current += ch;
      continue;
    }
    if (ch === "," && depth === 1) {
      args.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  return null;
}

/** Literal string items of an @(...) array argument, or null. */
function arrayArgItems(arg: string): string[] | null {
  const wrap = arg.trim().match(/^@\(([\s\S]*)\)$/);
  if (!wrap) return null;
  const inner = (wrap[1] ?? "").trim();
  if (inner === "") return [];
  const items: string[] = [];
  for (const part of splitTopLevel(inner, ",")) {
    const literal = literalCallArg(part);
    if (literal === null) return null;
    items.push(literal);
  }
  return items;
}

/**
 * Builder cmdlets that return a path or a variable value, with
 * their standard PowerShell aliases: Resolve-Path (rvpa),
 * Get-Location (gl, pwd), Get-Item (gi), Get-ChildItem (gci),
 * Get-Variable (gv) and Get-Content (gc, cat, type). Every alias
 * derives exactly like the full name, or blocks a safe verdict
 * when the returned value cannot be derived.
 */
const BUILDER_VERBS =
  "resolve-path|rvpa|get-location|gl|pwd|get-item|gi|get-childitem|gci|get-variable|gv|get-content|gc|cat|type";
const BUILDER_HEAD_RE = new RegExp(
  "^(?:[A-Za-z][A-Za-z0-9]*(?:\\.[A-Za-z][A-Za-z0-9]*)+\\\\)?(" +
    BUILDER_VERBS +
    ")\\b([\\s\\S]*)$",
  "i",
);
const BUILDER_GATE_RE = new RegExp(
  "^(?:\\(\\s*)?(?:" + BUILDER_VERBS + ")\\b",
  "i",
);
const BUILDER_BARE_RE = new RegExp("^(?:" + BUILDER_VERBS + ")\\b", "i");

/** End index (exclusive) of the balanced (...) at text[0], or -1. */
function balancedParenEnd(text: string): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? "";
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "(" || ch === "{" || ch === "[") depth += 1;
    else if (ch === ")" || ch === "}" || ch === "]") {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
  }
  return -1;
}

/**
 * The inner text when the whole text is one quoted literal, or
 * null. A quoted literal followed by an operator ('update.txt'
 * -replace 'txt','msu', '{0}' -f 'update.msu') starts and ends
 * with a quote but is an expression, not a literal: the inner
 * text holds further unescaped quotes, so it derives through
 * the operator handling below, never as the raw text between
 * the outermost quotes. Doubled quotes and backtick escapes
 * inside the literal stay literal, as PowerShell reads them.
 */
function wholeQuotedInner(
  text: string,
): { quote: string; inner: string } | null {
  const trimmed = text.trim();
  const quote = trimmed[0] ?? "";
  if (
    (quote !== "'" && quote !== '"') ||
    trimmed.length < 2 ||
    trimmed[trimmed.length - 1] !== quote
  ) {
    return null;
  }
  const inner = trimmed.slice(1, -1);
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i] ?? "";
    if (quote === '"' && (ch === "`" || ch === "\\")) {
      i += 1;
      continue;
    }
    if (ch === quote) {
      if (inner[i + 1] === quote) {
        i += 1;
        continue;
      }
      return null;
    }
  }
  return { quote, inner };
}

/** A top-level PowerShell operator occurrence in an expression. */
interface OperatorMatch {
  op: string;
  index: number;
  length: number;
}

const OPERATOR_RE =
  /-(creplace|ireplace|replace|cmatch|imatch|match|cnotmatch|inotmatch|notmatch|clike|ilike|like|cnotlike|inotlike|notlike|ccontains|icontains|contains|cnotcontains|inotcontains|notcontains|notin|in|ceq|ieq|eq|cne|ine|ne|cgt|igt|gt|cge|ige|ge|clt|ilt|lt|cle|ile|le|join|split|f)(?=[\s'"$@([{]|$)/iy;

/**
 * Operators at the top level of an expression (outside quotes
 * and nesting): the string-building -replace/-creplace/
 * -ireplace, -f and -join forms, and the comparison family
 * whose result is not a path string. A cmdlet parameter such
 * as -Force or -Path is not an operator here.
 */
function topLevelOperators(text: string): OperatorMatch[] {
  const found: OperatorMatch[] = [];
  let quote: string | null = null;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? "";
    if (quote) {
      if (quote === '"' && ch === "`") i += 1;
      else if (ch === quote) {
        if (text[i + 1] === quote) i += 1;
        else quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "(" || ch === "{" || ch === "[") depth += 1;
    else if (ch === ")" || ch === "}" || ch === "]") {
      depth = Math.max(0, depth - 1);
    } else if (ch === "-" && depth === 0) {
      const before = text[i - 1] ?? "";
      if (i > 0 && !/[\s'"$@)\]}A-Za-z0-9_]/.test(before)) continue;
      OPERATOR_RE.lastIndex = i;
      const match = OPERATOR_RE.exec(text);
      if (match?.[1]) {
        found.push({
          op: match[1].toLowerCase(),
          index: i,
          length: match[0].length,
        });
        i += match[0].length - 1;
      }
    }
  }
  return found;
}

/**
 * Expand a double-quoted string the way PowerShell builds it:
 * $env:VAR, %VAR%, a known string variable, $PWD, and a
 * $(...) subexpression, which executes, so a builder inside
 * it ("$((Get-Content env:SystemDrive))\app\update.msu",
 * "$((Get-Variable a).Value)\app\update.msu",
 * "$((gl).Path)\update.msu") interpolates the value it
 * returns, exactly like the concatenation form. Null when any
 * part cannot be derived; never a guessed path.
 */
function expandDoubleQuoted(
  inner: string,
  psVars?: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string | null {
  let out = "";
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i] ?? "";
    if (ch === "`" && i + 1 < inner.length) {
      // A backtick escapes the next character in PowerShell.
      out += inner[i + 1] ?? "";
      i += 1;
      continue;
    }
    if (ch === "%") {
      const cmd = inner.slice(i).match(/^%([A-Za-z_][A-Za-z0-9_()]*)%/);
      if (cmd?.[1]) {
        const value = envValue(envVars, cmd[1]);
        if (value === null) return null;
        out += value;
        i += cmd[0].length - 1;
        continue;
      }
    }
    if (ch !== "$") {
      out += ch;
      continue;
    }
    const tail = inner.slice(i);
    if (tail.startsWith("$(")) {
      const end = balancedParenEnd(tail.slice(1));
      if (end < 0) return null;
      const expr = tail.slice(2, 1 + end - 1);
      const value =
        strictLiteralExpr(expr, psVars, envVars, workdir) ??
        deriveBuilderExpression(expr, psVars, envVars, workdir);
      if (value === null) return null;
      out += value;
      i += 1 + end - 1;
      continue;
    }
    const envRef = tail.match(
      /^\$\{env:([A-Za-z_][A-Za-z0-9_()]*)\}|^\$env:([A-Za-z_][A-Za-z0-9_()]*)/i,
    );
    if (envRef) {
      const value = envValue(envVars, envRef[1] ?? envRef[2] ?? "");
      if (value === null) return null;
      out += value;
      i += envRef[0].length - 1;
      continue;
    }
    const ref = tail.match(
      /^\$\{(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)\}|^\$(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)/i,
    );
    if (!ref) {
      out += ch;
      continue;
    }
    const name = ref[1] ?? ref[2] ?? "";
    if (/^(null|true|false)$/i.test(name)) {
      out += ref[0];
      i += ref[0].length - 1;
      continue;
    }
    if (/^pwd$/i.test(name)) {
      if (!workdir) return null;
      out += workdir;
      i += ref[0].length - 1;
      continue;
    }
    const known = psVars?.get(name.toLowerCase());
    if (known?.kind === "string") out += known.value;
    else if (known?.kind === "array") out += known.items.join(" ");
    else return null;
    i += ref[0].length - 1;
  }
  return out;
}

/**
 * A call argument derivable as one literal string: a quoted or bare
 * literal, a parenthesized literal, a known string variable, or a
 * Join-Path of literals. Null when it cannot be derived; the caller
 * treats a destructive or patch-state use as opaque instead of
 * guessing which file it names.
 */
function literalCallArg(
  arg: string,
  psVars?: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string | null {
  const trimmed = arg.trim().replace(/;$/, "");
  const quoted = wholeQuotedInner(trimmed);
  if (quoted) {
    if (quoted.quote !== '"') return quoted.inner;
    return expandDoubleQuoted(quoted.inner, psVars, envVars, workdir);
  }
  // An operator-built string ('update.txt' -replace
  // 'txt','msu', '{0}' -f 'app', @('a','b') -join '') names
  // the value the operator returns, in argument position
  // exactly as in a subexpression or an assignment; one that
  // cannot be derived names no proven path.
  const operatorValue = deriveOperatorExpr(trimmed, psVars, envVars, workdir);
  if (operatorValue !== undefined) return operatorValue;
  // A [string] cast and a .ToString() suffix name the string
  // form of the value they wrap, for every builder, prefix
  // variable and bound argument alike: ([string]$a +
  // '\app\update.msu'), ([string](gc env:SystemDrive) +
  // '\app\update.msu') and ((Get-Variable a).Value.ToString()
  // + '\app\update.msu') derive like the bare forms. The
  // [string]::Concat static builder is not a cast.
  const cast = trimmed.match(
    /^\[\s*(?:system\.)?string\s*\]\s*(?!::)([\s\S]+)$/i,
  );
  if (cast?.[1]) {
    return (
      strictLiteralExpr(cast[1], psVars, envVars, workdir) ??
      literalCallArg(cast[1], psVars, envVars, workdir)
    );
  }
  if (/\.\s*tostring\s*\(\s*\)$/i.test(trimmed)) {
    const base = trimmed.replace(/\.\s*tostring\s*\(\s*\)$/i, "");
    return (
      strictLiteralExpr(base, psVars, envVars, workdir) ??
      literalCallArg(base, psVars, envVars, workdir)
    );
  }
  // A $(...) subexpression in argument position executes and
  // names the value it returns, like the parenthesized form.
  const subExpr = trimmed.match(/^\$\(([\s\S]*)\)$/);
  if (
    subExpr?.[1] !== undefined &&
    balancedParenEnd(trimmed.slice(1)) === trimmed.length - 1
  ) {
    return (
      strictLiteralExpr(subExpr[1], psVars, envVars, workdir) ??
      deriveBuilderExpression(subExpr[1], psVars, envVars, workdir) ??
      literalCallArg(subExpr[1], psVars, envVars, workdir)
    );
  }
  // A builder expression in argument position (Resolve-Path,
  // (Get-Item env:SystemDrive).Value, (Get-Location).Path, $PWD)
  // derives to the path it returns, like a static builder does.
  // A bare short alias (gl, pwd, cat, type) in argument position
  // is a literal word, not a command, so those forms need the
  // parentheses or an env: argument that make them a builder.
  if (
    new RegExp(
      "^(?:\\(\\s*(?:" +
        BUILDER_VERBS +
        ")\\b|(?:resolve-path|rvpa|get-location|get-item|gi|get-childitem|gci|get-variable|gv|get-content|gc)(?:\\s|$)|(?:cat|type)\\s+env:)",
      "i",
    ).test(trimmed) ||
    /^\$(?:\{pwd\}?|pwd\b)/i.test(trimmed)
  ) {
    const derived = deriveBuilderExpression(trimmed, psVars, envVars, workdir);
    // A parenthesized builder inside a larger expression
    // (((gl).Path + '\update.msu')) derives through the
    // concatenation handling below, not as one builder call.
    if (derived !== null || !trimmed.startsWith("(")) return derived;
  }
  const paren = trimmed.match(/^\(([\s\S]*)\)$/);
  if (paren) return literalCallArg(paren[1] ?? "", psVars, envVars, workdir);
  // A concatenation of derivable parts ($env:SystemDrive +
  // '\app\update.msu', a GetFolderPath call + a suffix, a known
  // prefix variable + a suffix) is the joined literal, in every
  // argument position. Each part must derive strictly: a bare
  // word in expression position is a command invocation whose
  // output cannot be derived, not a string.
  const concatParts = splitTopLevel(trimmed, "+");
  if (concatParts.length > 1) {
    const values = concatParts.map((part) =>
      strictLiteralExpr(part, psVars, envVars, workdir),
    );
    return values.every((value) => value !== null) ? values.join("") : null;
  }
  // $env:VAR / %VAR% with a fixed Windows value, alone or with a
  // path suffix, derives like GetEnvironmentVariable does.
  const envRef = trimmed.match(
    /^(?:\$\{env:([A-Za-z_][A-Za-z0-9_()]*)\}|\$env:([A-Za-z_][A-Za-z0-9_()]*)|%([A-Za-z_][A-Za-z0-9_()]*)%)([\s\S]*)$/i,
  );
  if (envRef) {
    const value = envValue(envVars, envRef[1] ?? envRef[2] ?? envRef[3] ?? "");
    return value === null ? null : value + (envRef[4] ?? "");
  }
  // A .NET static builder or property argument folds to its
  // literal first ([Environment]::GetFolderPath('Windows'),
  // [Environment]::SystemDirectory and friends).
  if (trimmed.includes("::")) {
    const folded = normalizeStaticBuilders(trimmed, envVars, workdir);
    if (folded !== trimmed) {
      return literalCallArg(folded, psVars, envVars, workdir);
    }
  }
  const varRef = trimmed.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
  if (varRef?.[1]) {
    const known = psVars?.get(varRef[1].toLowerCase());
    return known?.kind === "string" ? known.value : null;
  }
  if (/^\$/.test(trimmed)) {
    return strictLiteralExpr(trimmed, psVars, envVars, workdir);
  }
  const joinPath = trimmed.match(
    /^(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?join-path\s+([\s\S]*)$/i,
  );
  if (joinPath?.[1]) {
    const tokens = tokenize(joinPath[1]);
    const parts: string[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i] ?? "";
      const flag = token.match(
        /^-(path|childpath|additionalchildpath)(?:[:=]([\s\S]*))?$/i,
      );
      if (flag) {
        const value = flag[2] || tokens[i + 1];
        if (!value) return null;
        if (!flag[2]) i += 1;
        parts.push(value);
      } else if (token.startsWith("-")) {
        return null;
      } else {
        parts.push(token);
      }
    }
    if (parts.length === 0) return null;
    const values: string[] = [];
    for (const part of parts) {
      const value = literalCallArg(part, psVars, envVars, workdir);
      if (value === null) {
        // A part written through a variable or expression that
        // cannot be derived names no proven path; a bare word is
        // a literal path segment in argument position.
        if (/[$([]/.test(part)) return null;
        values.push(part);
      } else {
        values.push(value);
      }
    }
    return combinePathParts(values);
  }
  if (/^-?\d+$/.test(trimmed)) return trimmed;
  if (/^[^\s$@{}()[\];|&,+'"]+$/.test(trimmed)) return trimmed;
  return null;
}

/**
 * Split a parenthesized expression with an optional member suffix:
 * (Get-Item env:SystemDrive).Value is core "Get-Item
 * env:SystemDrive" with member "Value". Null when the text is not
 * one parenthesized group with at most that suffix.
 */
function splitParenMember(
  expr: string,
): { core: string; member: string | null; end: number } | null {
  const trimmed = expr.trim();
  if (!trimmed.startsWith("(")) return null;
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i] ?? "";
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "(" || ch === "{" || ch === "[") depth += 1;
    else if (ch === ")" || ch === "}" || ch === "]") {
      depth -= 1;
      if (depth === 0) {
        const afterClose = trimmed.slice(i + 1);
        const rest = afterClose.trimStart();
        if (!rest.startsWith(".")) {
          return { core: trimmed.slice(1, i), member: null, end: i + 1 };
        }
        // A member chain ending in .ToString() names the
        // string form of that member, like the bare member:
        // (Get-Variable a).Value.ToString(), (gl).Path.ToString().
        const member = rest.match(
          /^((?:\s*\.\s*(?:value|path|providerpath|fullname|name|directoryname|extension)(?![A-Za-z0-9_]))+(?:\s*\.\s*tostring\s*\(\s*\))?|\s*\.\s*tostring\s*\(\s*\))/i,
        );
        if (!member?.[1]) return null;
        return {
          core: trimmed.slice(1, i),
          member: member[1]
            .toLowerCase()
            .replace(/[\s()]/g, "")
            .replace(/^\./, ""),
          end:
            i +
            1 +
            (afterClose.length - rest.length) +
            (member[0]?.length ?? 0),
        };
      }
    }
  }
  return null;
}

/** The one positional argument of a builder cmdlet, or null. */
function builderArg(rest: string): string | null {
  const tokens = splitArgTokens(rest);
  let positional: string | null = null;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i] ?? "";
    const flag = token.match(/^-(path|literalpath|name)(?:[:=]([\s\S]*))?$/i);
    if (flag) {
      const value = flag[2] || tokens[i + 1];
      if (!value || positional !== null) return null;
      if (!flag[2]) i += 1;
      positional = value;
    } else if (/^-(force|recurse|relative)$/i.test(token)) {
      if (/^-relative$/i.test(token)) return null;
    } else if (token.startsWith("-")) {
      return null;
    } else if (positional !== null) {
      return null;
    } else {
      positional = token;
    }
  }
  return positional;
}

/**
 * Derive a builder expression that returns a path: Resolve-Path
 * of a literal, (Get-Item env:NAME).Value and its Get-ChildItem
 * form, (Get-Item <path>).FullName and friends, (Get-Location)
 * / (Get-Location).Path and $PWD / $PWD.Path (the current
 * location when one is known), (Get-Variable a).Value for a
 * variable with a derivable value, and (Get-Content
 * env:NAME) for the fixed environment value. Standard aliases
 * (rvpa, gl, pwd, gi, gci, gv, gc, cat, type) derive exactly
 * like the full names. Null when the returned path cannot be
 * derived; the caller blocks a safe verdict when such a builder
 * sits in a segment touching the patch state.
 */
function deriveBuilderExpression(
  expr: string,
  psVars?: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string | null {
  const trimmed = expr.trim().replace(/;$/, "");
  const cast = trimmed.match(
    /^\[\s*(?:system\.)?string\s*\]\s*(?!::)([\s\S]+)$/i,
  );
  if (cast?.[1]) {
    return (
      deriveBuilderExpression(cast[1], psVars, envVars, workdir) ??
      strictLiteralExpr(cast[1], psVars, envVars, workdir)
    );
  }
  const pwd = trimmed.match(
    /^\$(?:\{pwd\}|pwd)(?:\s*\.\s*(?:path|providerpath)(?:\s*\.\s*tostring\s*\(\s*\))?|\s*\.\s*tostring\s*\(\s*\))?$/i,
  );
  if (pwd) return workdir ? workdir : null;
  const sub = trimmed.match(/^\$\(([\s\S]*)\)$/);
  if (sub && balancedParenEnd(trimmed.slice(1)) === trimmed.length - 1) {
    return (
      deriveBuilderExpression(sub[1] ?? "", psVars, envVars, workdir) ??
      strictLiteralExpr(sub[1] ?? "", psVars, envVars, workdir)
    );
  }
  const parenMember = splitParenMember(trimmed);
  if (parenMember && parenMember.end !== trimmed.length) return null;
  const core = (parenMember ? parenMember.core : trimmed).trim();
  // A trailing .ToString() in a member chain names the string
  // form of that member, so it derives like the bare member.
  const rawMember = parenMember?.member ?? null;
  const member =
    rawMember !== null && rawMember.endsWith(".tostring")
      ? rawMember.slice(0, -".tostring".length)
      : rawMember;
  const head = core.match(BUILDER_HEAD_RE);
  if (!head?.[1]) {
    // A parenthesized builder with a member, one level in:
    // ((Get-Item env:SystemDrive).Value).
    if (parenMember && member === null) {
      return deriveBuilderExpression(core, psVars, envVars, workdir);
    }
    return null;
  }
  const alias = head[1].toLowerCase();
  const verb =
    alias === "rvpa"
      ? "resolve-path"
      : alias === "gl" || alias === "pwd"
        ? "get-location"
        : alias === "gv"
          ? "get-variable"
          : alias === "gc" || alias === "cat" || alias === "type"
            ? "get-content"
            : alias;
  const rest = head[2] ?? "";
  if (verb === "get-location") {
    if (rest.trim() !== "") return null;
    return member === null ||
      member === "path" ||
      member === "providerpath" ||
      member === "tostring"
      ? workdir
        ? workdir
        : null
      : null;
  }
  if (verb === "get-variable") {
    // (Get-Variable a).Value and Get-Variable a -ValueOnly name
    // the value held in $a, however it was set: a plain
    // assignment, Set-Variable/sv positional or named, or
    // New-Variable/nv. A variable with no derivable value, a
    // dynamic name, or the bare PSVariable object derives
    // nothing; the caller blocks a safe verdict.
    const tokens = splitArgTokens(rest);
    let name: string | null = null;
    let valueOnly = false;
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i] ?? "";
      const flag = token.match(
        /^-(name|valueonly|scope|visibility)(?:[:=]([\s\S]*))?$/i,
      );
      if (flag?.[1]) {
        const param = flag[1].toLowerCase();
        if (param === "valueonly") {
          valueOnly = true;
          continue;
        }
        const value = flag[2] || tokens[i + 1];
        if (!value) return null;
        if (!flag[2]) i += 1;
        if (param === "name") {
          if (name !== null) return null;
          name = value;
        }
        continue;
      }
      if (token.startsWith("-") || name !== null) return null;
      name = token;
    }
    const bare = name === null ? null : stripQuotes(name.trim());
    if (!bare || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(bare)) return null;
    if (!valueOnly && member !== "value") return null;
    if (valueOnly && member !== null && member !== "tostring") return null;
    if (/^pwd$/i.test(bare)) return workdir ? workdir : null;
    const known = psVars?.get(bare.toLowerCase());
    return known?.kind === "string" ? known.value : null;
  }
  if (verb === "get-content") {
    // Get-Content over the env: drive returns the environment
    // value itself, exactly like $env:NAME. The content of a
    // file cannot be derived, so that form derives nothing.
    const tokens = splitArgTokens(rest);
    let arg: string | null = null;
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i] ?? "";
      const flag = token.match(
        /^-(path|literalpath|raw|totalcount|tail|head|encoding|delimiter)(?:[:=]([\s\S]*))?$/i,
      );
      if (flag?.[1]) {
        const param = flag[1].toLowerCase();
        if (param === "raw") continue;
        const value = flag[2] || tokens[i + 1];
        if (!value) return null;
        if (!flag[2]) i += 1;
        if (param === "path" || param === "literalpath") {
          if (arg !== null) return null;
          arg = value;
        }
        continue;
      }
      if (token.startsWith("-") || arg !== null) return null;
      arg = token;
    }
    if (arg === null) return null;
    const envArg = stripQuotes(arg.trim()).match(
      /^env:[\\/]?([A-Za-z_][A-Za-z0-9_()]*)$/i,
    );
    if (!envArg?.[1]) return null;
    return member === null || member === "tostring"
      ? envValue(envVars, envArg[1])
      : null;
  }
  const arg = builderArg(rest);
  if (arg === null) return null;
  if (verb === "resolve-path") {
    if (
      member !== null &&
      member !== "path" &&
      member !== "providerpath" &&
      member !== "tostring"
    ) {
      return null;
    }
    const value = literalCallArg(arg, psVars, envVars, workdir);
    if (value === null || /[*?]/.test(value)) return null;
    if (/^[a-z][a-z0-9]*:/i.test(value) && !/^[a-z]:[\\/]/i.test(value)) {
      // A provider path (env:SystemDrive) is not a file path.
      return null;
    }
    if (/^[a-z]:[\\/]/i.test(value) || /^\\\\/.test(value)) return value;
    if (/^[\\/]/.test(value)) {
      const drive = workdir?.match(/^[a-z]:/i)?.[0];
      return drive ? drive + value : null;
    }
    if (!workdir) return null;
    return value === "." || value === "./"
      ? workdir
      : combinePathParts([workdir, value]);
  }
  // Get-Item / Get-ChildItem over the env: drive returns the
  // environment entry; its .Value is the fixed Windows value,
  // exactly like $env:NAME.
  const envArg = stripQuotes(arg.trim()).match(
    /^env:[\\/]?([A-Za-z_][A-Za-z0-9_()]*)$/i,
  );
  if (envArg?.[1]) {
    return member === "value" ? envValue(envVars, envArg[1]) : null;
  }
  const value = literalCallArg(arg, psVars, envVars, workdir);
  if (value === null || /[*?]/.test(value)) return null;
  if (
    (verb === "get-childitem" || verb === "gci") &&
    !baseName(value).includes(".")
  ) {
    // Listing a directory returns its children, not the directory.
    return null;
  }
  if (
    member === null ||
    member === "fullname" ||
    member === "path" ||
    member === "providerpath" ||
    member === "tostring"
  ) {
    return value;
  }
  if (member === "name") return baseName(value);
  if (member === "directoryname") {
    const at = Math.max(value.lastIndexOf("\\"), value.lastIndexOf("/"));
    return at > 0 ? value.slice(0, at) : "";
  }
  if (member === "extension") {
    const name = baseName(value);
    const dot = name.lastIndexOf(".");
    return dot > 0 ? name.slice(dot) : "";
  }
  return null;
}

/**
 * A string built by a PowerShell operator expression, in every
 * position the equivalent literal can sit: -replace/-creplace/
 * -ireplace over a plain pattern ('update.txt' -replace
 * 'txt','msu'), the -f format operator ('C:\app\{0}' -f
 * 'update.msu', '{0}' -f 'app') and -join over literal items
 * (@('C:\app\','update.msu') -join ''), including the unary
 * -join form. Undefined when the expression carries no
 * top-level operator; null when it carries one whose value
 * cannot be derived (an unknown operand, a regex pattern, a
 * format spec, a comparison result, mixed operators), so the
 * caller blocks a safe verdict instead of guessing the path.
 * A chained operator of one family associates to the left,
 * exactly as PowerShell evaluates it.
 */
function deriveOperatorExpr(
  expr: string,
  psVars?: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string | null | undefined {
  const trimmed = expr.trim().replace(/;$/, "");
  const derivePart = (part: string): string | null =>
    strictLiteralExpr(part, psVars, envVars, workdir) ??
    deriveBuilderExpression(part, psVars, envVars, workdir);
  const unaryJoin = trimmed.match(/^-join\s+([\s\S]+)$/i);
  if (unaryJoin?.[1]) {
    const items =
      literalItems(unaryJoin[1], psVars ?? new Map(), envVars, workdir) ??
      (() => {
        const single = derivePart(unaryJoin[1] ?? "");
        return single === null ? null : [single];
      })();
    return items === null ? null : items.join("");
  }
  const operators = topLevelOperators(trimmed);
  if (operators.length === 0) return undefined;
  const family = (op: string): string =>
    op.endsWith("replace") ? "replace" : op;
  const families = new Set(operators.map((entry) => family(entry.op)));
  if (
    families.size !== 1 ||
    !["replace", "f", "join"].includes(family(operators[0]?.op ?? ""))
  ) {
    return null;
  }
  const operator = operators[operators.length - 1];
  if (!operator) return null;
  const lhs = trimmed.slice(0, operator.index).trim();
  const rhs = trimmed.slice(operator.index + operator.length).trim();
  if (lhs === "" || rhs === "") return null;
  if (family(operator.op) === "replace") {
    const value = derivePart(lhs);
    const parts = splitTopLevel(rhs, ",");
    if (value === null || parts.length < 1 || parts.length > 2) return null;
    const pattern = derivePart(parts[0] ?? "");
    const replacement = parts.length === 2 ? derivePart(parts[1] ?? "") : "";
    if (pattern === null || pattern === "" || replacement === null) {
      return null;
    }
    // The pattern is a .NET regex and the replacement carries
    // $ substitutions: only a plain pattern with a plain
    // replacement derives exactly; anything richer blocks a
    // safe verdict rather than approximating the regex.
    if (/[\\.^$|?*+()[\]{}]/.test(pattern) || replacement.includes("$")) {
      return null;
    }
    if (operator.op === "creplace") {
      return value.split(pattern).join(replacement);
    }
    const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return value.replace(new RegExp(escaped, "gi"), replacement);
  }
  if (operator.op === "f") {
    const format = derivePart(lhs);
    if (format === null) return null;
    const arrayItems = literalItems(rhs, psVars ?? new Map(), envVars, workdir);
    const items =
      arrayItems ?? splitTopLevel(rhs, ",").map((part) => derivePart(part));
    if (items.some((item) => item === null)) return null;
    let ok = true;
    const value = format
      .replace(/\{\{/g, "\ue010")
      .replace(/\}\}/g, "\ue011")
      .replace(
        /\{(\d+)(?:,(-?\d+))?(?::([^}]*))?\}/g,
        (_whole, n: string, align: string | undefined, spec: string) => {
          const item = items[Number(n)];
          if (item === undefined || item === null || spec !== undefined) {
            ok = false;
            return "";
          }
          if (align === undefined) return item;
          const width = Number(align);
          return width >= 0 ? item.padStart(width) : item.padEnd(-width);
        },
      )
      .replace(/\ue010/g, "{")
      .replace(/\ue011/g, "}");
    if (!ok || /[{}]/.test(value.replace(/\ue010|\ue011/g, ""))) {
      // A stray brace is a format error in PowerShell, not a
      // path; it derives nothing.
      if (/[{}]/.test(format.replace(/\{\{|\}\}|\{\d+(?:,-?\d+)?\}/g, ""))) {
        return null;
      }
    }
    return ok ? value : null;
  }
  // -join: literal items joined by a literal separator.
  const separator = derivePart(rhs);
  if (separator === null) return null;
  const lhsParen = lhs.match(/^\(([\s\S]*)\)$/);
  const items =
    literalItems(lhs, psVars ?? new Map(), envVars, workdir) ??
    (lhsParen
      ? literalItems(lhsParen[1] ?? "", psVars ?? new Map(), envVars, workdir)
      : null) ??
    (() => {
      const known = lhs.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/)?.[1];
      const held = known ? psVars?.get(known.toLowerCase()) : undefined;
      if (held?.kind === "array") return [...held.items];
      const single = derivePart(lhs);
      return single === null ? null : [single];
    })();
  return items === null ? null : items.join(separator);
}

/**
 * An expression derivable as one literal string in expression
 * position: a quoted literal, a known string variable, an $env:
 * reference, a concatenation of derivable parts (a prefix held in
 * a variable joins exactly like the inline form), a builder
 * expression, a .NET static builder, or Join-Path. A bare word
 * is a command invocation in expression position, so it derives
 * nothing; a bare path token keeps its literal reading.
 */
function strictLiteralExpr(
  expr: string,
  psVars?: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string | null {
  const trimmed = expr.trim().replace(/;$/, "");
  if (trimmed === "") return null;
  if (wholeQuotedInner(trimmed)) {
    return literalCallArg(trimmed, psVars, envVars, workdir);
  }
  // An operator-built string derives before concatenation
  // splits it: 'txt' + 'x' -replace 'txt','msu' replaces in
  // the joined string, exactly as PowerShell evaluates it.
  const operatorValue = deriveOperatorExpr(trimmed, psVars, envVars, workdir);
  if (operatorValue !== undefined) return operatorValue;
  // A [string] cast, a $(...) subexpression and a .ToString()
  // suffix name the string form of the value they wrap, for
  // every builder, prefix variable and bound argument alike.
  const cast = trimmed.match(
    /^\[\s*(?:system\.)?string\s*\]\s*(?!::)([\s\S]+)$/i,
  );
  if (cast?.[1]) {
    return (
      strictLiteralExpr(cast[1], psVars, envVars, workdir) ??
      literalCallArg(cast[1], psVars, envVars, workdir)
    );
  }
  const subExpr = trimmed.match(/^\$\(([\s\S]*)\)$/);
  if (
    subExpr?.[1] !== undefined &&
    balancedParenEnd(trimmed.slice(1)) === trimmed.length - 1
  ) {
    return (
      strictLiteralExpr(subExpr[1], psVars, envVars, workdir) ??
      deriveBuilderExpression(subExpr[1], psVars, envVars, workdir)
    );
  }
  if (/\.\s*tostring\s*\(\s*\)$/i.test(trimmed)) {
    const base = trimmed.replace(/\.\s*tostring\s*\(\s*\)$/i, "");
    const derived =
      strictLiteralExpr(base, psVars, envVars, workdir) ??
      deriveBuilderExpression(base, psVars, envVars, workdir);
    if (derived !== null) return derived;
    // A concatenation whose last part carries the suffix
    // derives through the concatenation handling below.
    if (splitTopLevel(trimmed, "+").length <= 1) return null;
  }
  const concatParts = splitTopLevel(trimmed, "+");
  if (concatParts.length > 1) {
    const values = concatParts.map((part) =>
      strictLiteralExpr(part, psVars, envVars, workdir),
    );
    return values.every((value) => value !== null) ? values.join("") : null;
  }
  if (BUILDER_GATE_RE.test(trimmed) || /^\$(?:\{pwd\}?|pwd\b)/i.test(trimmed)) {
    const derived = deriveBuilderExpression(trimmed, psVars, envVars, workdir);
    if (derived !== null || !trimmed.startsWith("(")) return derived;
  }
  const varRef = trimmed.match(
    /^\$(?:\{(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)\}|(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*))$/,
  );
  const varName = varRef?.[1] ?? varRef?.[2];
  if (varName) {
    if (/^pwd$/i.test(varName)) return workdir ? workdir : null;
    const known = psVars?.get(varName.toLowerCase());
    return known?.kind === "string" ? known.value : null;
  }
  const memberRef = trimmed.match(
    /^\$(?:\{(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)\}|(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*))\s*\.\s*(value|fullname|path|providerpath|name|directoryname|extension)$/i,
  );
  const memberVar = memberRef?.[1] ?? memberRef?.[2];
  if (memberVar && memberRef?.[3]) {
    if (/^pwd$/i.test(memberVar)) return workdir ? workdir : null;
    const known = psVars?.get(memberVar.toLowerCase());
    if (known?.kind !== "string") return null;
    const member = memberRef[3].toLowerCase();
    if (member === "name") return baseName(known.value);
    if (member === "directoryname") {
      const at = Math.max(
        known.value.lastIndexOf("\\"),
        known.value.lastIndexOf("/"),
      );
      return at > 0 ? known.value.slice(0, at) : "";
    }
    if (member === "extension") {
      const name = baseName(known.value);
      const dot = name.lastIndexOf(".");
      return dot > 0 ? name.slice(dot) : "";
    }
    return known.value;
  }
  if (/^\$\{?env:/i.test(trimmed) || /^%[A-Za-z_]/.test(trimmed)) {
    return literalCallArg(trimmed, psVars, envVars, workdir);
  }
  if (trimmed.includes("::")) {
    const folded = normalizeStaticBuilders(trimmed, envVars, workdir);
    if (folded !== trimmed) {
      return strictLiteralExpr(folded, psVars, envVars, workdir);
    }
    return null;
  }
  if (
    /^(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?join-path\b/i.test(
      trimmed,
    )
  ) {
    return literalCallArg(trimmed, psVars, envVars, workdir);
  }
  const parenMember = splitParenMember(trimmed);
  if (parenMember && parenMember.end !== trimmed.length) return null;
  if (parenMember) {
    if (parenMember.member === null) {
      return strictLiteralExpr(parenMember.core, psVars, envVars, workdir);
    }
    if (parenMember.member === "tostring") {
      return strictLiteralExpr(parenMember.core, psVars, envVars, workdir);
    }
    return null;
  }
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return trimmed;
  if (/^[^\s$@{}()[\];|&,+'"]+$/.test(trimmed) && /[\\/:.]/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

/** Path.Combine semantics over literal parts. */
function combinePathParts(parts: string[]): string {
  let out = "";
  for (const part of parts) {
    if (part === "") continue;
    if (/^[a-z]:[\\/]/i.test(part) || /^\\\\/.test(part)) {
      // A rooted later part discards everything before it.
      out = part;
    } else if (/^[\\/]/.test(part)) {
      const drive = out.match(/^[a-z]:/i)?.[0] ?? "";
      out = drive + part;
    } else if (out === "") {
      out = part;
    } else {
      out = out.replace(/[\\/]?$/, "\\") + part;
    }
  }
  return out;
}

/**
 * Resolve .NET static string/path builders over literal arguments
 * ([string]::Concat/Join/Format, [IO.Path]::Combine/GetFullPath
 * and friends, a literal string method, Join-Path) into the one
 * quoted literal they produce, so a path built that way lands in
 * the same position as a plain string. A builder whose arguments
 * cannot be derived is left in place; the caller blocks a safe
 * verdict when such a segment touches the patch state.
 */
function normalizeStaticBuilders(
  segment: string,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string {
  let out = segment;
  for (let round = 0; round < 20; round++) {
    // Path properties with a fixed value fold like the method
    // builders: [Environment]::SystemDirectory is
    // C:\Windows\System32, and [Environment]::CurrentDirectory
    // is the stage WORKDIR when one is known. An unknown current
    // directory stays in place for the caller's opaque check.
    const property =
      /\[\s*(?:system\.)?environment\s*\]\s*::\s*(systemdirectory|currentdirectory)\b(?!\s*\()/i;
    const propertyMatch = out.match(property);
    if (propertyMatch && propertyMatch.index !== undefined) {
      const name = (propertyMatch[1] ?? "").toLowerCase();
      const value =
        name === "systemdirectory"
          ? (envValue(envVars, "SystemRoot") ?? "C:\\Windows") + "\\System32"
          : workdir
            ? workdir
            : null;
      if (value !== null && !value.includes("'")) {
        out =
          out.slice(0, propertyMatch.index) +
          "'" +
          value +
          "'" +
          out.slice(propertyMatch.index + propertyMatch[0].length);
        continue;
      }
    }
    let replaced = false;
    const staticCall =
      /\[\s*(?:system\.)?(string|io\s*\.\s*path|io\s*\.\s*directory|environment)\s*\]\s*::\s*(concat|join|format|combine|getfullpath|getfilename|getdirectoryname|getpathroot|changeextension|getextension|getfilenamewithoutextension|getenvironmentvariable|expandenvironmentvariables|getfolderpath|gettemppath|getcurrentdirectory)\s*\(/gi;
    for (const match of out.matchAll(staticCall)) {
      const open = (match.index ?? 0) + match[0].length - 1;
      const call = parseCallArgs(out, open);
      if (!call) continue;
      const method = (match[2] ?? "").toLowerCase();
      const literals = call.args.map((arg) =>
        literalCallArg(arg, undefined, envVars),
      );
      let value: string | null = null;
      if (method === "concat" && literals.every((v) => v !== null)) {
        value = literals.join("");
      } else if (
        method === "join" &&
        !(match[1] ?? "").toLowerCase().includes("path") &&
        literals[0] !== null
      ) {
        const rest = call.args.slice(1);
        const items =
          rest.length === 1
            ? (arrayArgItems(rest[0] ?? "") ??
              (literals[1] !== null && literals[1] !== undefined
                ? [literals[1]]
                : null))
            : literals.slice(1).every((v) => v !== null)
              ? (literals.slice(1) as string[])
              : null;
        if (items !== null) value = items.join(literals[0] ?? "");
      } else if (
        method === "format" &&
        literals.length >= 1 &&
        literals.every((v) => v !== null)
      ) {
        const fmt = literals[0] ?? "";
        let ok = true;
        value = fmt
          .replace(/\{\{/g, "\ue010")
          .replace(/\}\}/g, "\ue011")
          .replace(/\{(\d+)(?:,[^}]*)?(?::[^}]*)?\}/g, (_w, n: string) => {
            const item = literals[Number(n) + 1];
            if (item === undefined || item === null) {
              ok = false;
              return "";
            }
            return item;
          })
          .replace(/\ue010/g, "{")
          .replace(/\ue011/g, "}");
        if (!ok) value = null;
      } else if (
        method === "combine" &&
        literals.length >= 1 &&
        literals.every((v) => v !== null)
      ) {
        value = combinePathParts(literals as string[]);
      } else if (method === "getfullpath" && literals[0] != null) {
        value = literals[0];
      } else if (method === "getfilename" && literals[0] != null) {
        value = (literals[0].split(/[\\/]/).pop() ?? literals[0]) as string;
      } else if (method === "getdirectoryname" && literals[0] != null) {
        const at = Math.max(
          literals[0].lastIndexOf("\\"),
          literals[0].lastIndexOf("/"),
        );
        value = at > 0 ? literals[0].slice(0, at) : "";
      } else if (method === "getpathroot" && literals[0] != null) {
        value = literals[0].match(/^[a-z]:[\\/]?/i)?.[0] ?? "";
      } else if (
        method === "join" &&
        (match[1] ?? "").toLowerCase().includes("path") &&
        literals.length >= 1 &&
        literals.every((v) => v !== null)
      ) {
        // [IO.Path]::Join combines path parts like Combine.
        value = combinePathParts(literals as string[]);
      } else if (method === "changeextension" && literals[0] != null) {
        const extArg = (call.args[1] ?? "").trim();
        const ext = /^\$null$/i.test(extArg) ? "" : literals[1];
        if (ext !== null && ext !== undefined) {
          const path = literals[0];
          const slash = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
          const dot = path.lastIndexOf(".");
          const base = dot > slash ? path.slice(0, dot) : path;
          value =
            ext === "" ? base : base + (ext.startsWith(".") ? ext : "." + ext);
        }
      } else if (method === "getextension" && literals[0] != null) {
        const path = literals[0];
        const slash = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
        const dot = path.lastIndexOf(".");
        value = dot > slash ? path.slice(dot) : "";
      } else if (
        method === "getfilenamewithoutextension" &&
        literals[0] != null
      ) {
        const name = literals[0].split(/[\\/]/).pop() ?? literals[0];
        const dot = name.lastIndexOf(".");
        value = dot > 0 ? name.slice(0, dot) : name;
      } else if (method === "getenvironmentvariable" && literals[0] != null) {
        value = envValue(envVars, literals[0]);
      } else if (
        method === "expandenvironmentvariables" &&
        literals[0] != null
      ) {
        let ok = true;
        value = literals[0].replace(
          /%([A-Za-z_][A-Za-z0-9_()]*)%/g,
          (whole, name: string) => {
            const resolved = envValue(envVars, name);
            if (resolved === null) ok = false;
            return resolved ?? whole;
          },
        );
        if (!ok) value = null;
      } else if (method === "getfolderpath") {
        // String, enum and numeric forms name the same folder:
        // GetFolderPath('Windows'),
        // GetFolderPath([Environment+SpecialFolder]::Windows)
        // and GetFolderPath(36) are all C:\Windows. A second
        // SpecialFolderOption argument does not change the path.
        const arg = (call.args[0] ?? "").trim();
        const enumName = arg.match(
          /\[\s*(?:system\.)?environment\s*[+.]\s*specialfolder\s*\]\s*::\s*([A-Za-z]+)/i,
        )?.[1];
        const folder = enumName ?? literals[0];
        value = folder != null ? specialFolderPath(envVars, folder) : null;
      } else if (method === "gettemppath") {
        // The temp path follows TMP/TEMP when the stage declares
        // one; otherwise it sits under an unknown user profile
        // and stays unresolved for the caller's opaque check.
        const declaredTmp = envVars
          ? (lookupVar(envVars, "TMP", true) ??
            lookupVar(envVars, "TEMP", true))
          : undefined;
        value = declaredTmp?.value ?? null;
      } else if (method === "getcurrentdirectory") {
        value = workdir ? workdir : null;
      }
      if (value === null || value.includes("'")) continue;
      out =
        out.slice(0, match.index ?? 0) +
        "'" +
        value +
        "'" +
        out.slice(call.end + 1);
      replaced = true;
      break;
    }
    if (replaced) continue;
    // A literal string method: ('C:\app\upd').Insert(10,'ate.msu'),
    // 'C:\app\evil.msu'.Replace('evil','update') and friends.
    const stringMethod =
      /(?:\(\s*(['"])([^'"]*)\1\s*\)|(['"])([^'"]*)\3)\s*\.\s*(replace|substring|insert|remove|trim|trimstart|trimend|toupper|tolower)\s*\(/i;
    const methodMatch = out.match(stringMethod);
    if (methodMatch && methodMatch.index !== undefined) {
      const receiver = methodMatch[2] ?? methodMatch[4] ?? "";
      const method = (methodMatch[5] ?? "").toLowerCase();
      const open = methodMatch.index + methodMatch[0].length - 1;
      const call = parseCallArgs(out, open);
      const literals = call ? call.args.map((arg) => literalCallArg(arg)) : [];
      let value: string | null = null;
      if (call && literals.every((v) => v !== null)) {
        if (method === "replace" && literals.length === 2) {
          value = receiver.split(literals[0] ?? "").join(literals[1] ?? "");
        } else if (method === "substring" && literals.length >= 1) {
          const start = Number(literals[0]);
          value = Number.isInteger(start)
            ? literals[1] !== undefined
              ? receiver.slice(start, start + Number(literals[1]))
              : receiver.slice(start)
            : null;
        } else if (method === "insert" && literals.length === 2) {
          const at = Number(literals[0]);
          value = Number.isInteger(at)
            ? receiver.slice(0, at) + (literals[1] ?? "") + receiver.slice(at)
            : null;
        } else if (method === "remove" && literals.length >= 1) {
          const at = Number(literals[0]);
          value = Number.isInteger(at)
            ? literals[1] !== undefined
              ? receiver.slice(0, at) + receiver.slice(at + Number(literals[1]))
              : receiver.slice(0, at)
            : null;
        } else if (method === "trim") value = receiver.trim();
        else if (method === "trimstart") value = receiver.trimStart();
        else if (method === "trimend") value = receiver.trimEnd();
        else if (method === "toupper") value = receiver.toUpperCase();
        else if (method === "tolower") value = receiver.toLowerCase();
      }
      if (call && value !== null && !value.includes("'")) {
        out =
          out.slice(0, methodMatch.index) +
          "'" +
          value +
          "'" +
          out.slice(call.end + 1);
        continue;
      }
    }
    // Join-Path of literals in argument position.
    const joinPath =
      /\(\s*(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?join-path\s+((?:['"][^'"]*['"]|[^\s()]+)(?:\s+(?:['"][^'"]*['"]|[^\s()]+))*)\s*\)/i;
    const joinMatch = out.match(joinPath);
    if (joinMatch && joinMatch.index !== undefined) {
      const value = literalCallArg(
        "Join-Path " + (joinMatch[1] ?? ""),
        undefined,
        envVars,
      );
      if (value !== null && !value.includes("'")) {
        out =
          out.slice(0, joinMatch.index) +
          "'" +
          value +
          "'" +
          out.slice(joinMatch.index + joinMatch[0].length);
        continue;
      }
    }
    break;
  }
  return out;
}

/**
 * Join quoted string concatenation ('wu' + 'sa.exe') into one
 * literal, repeatedly, so a verb, path or payload built by
 * concatenation is analyzed as the command it actually runs. A
 * parenthesized, subexpression or array literal argument
 * (('C:\app\upd' + 'ate.msu'), @('a','b')) unwraps to the literal
 * itself, so it lands in the same path position as a plain string.
 */
function normalizeStringConcat(
  segment: string,
  envVars?: Map<string, StageVar>,
  psVars?: Map<string, PsVar>,
  workdir?: string,
): string {
  let out = segment;
  // A type held in a variable ($t=[IO.File]; $t::Delete(...)) names
  // that type: substitute it so every later check sees the static
  // call that actually runs.
  if (psVars) {
    out = out.replace(
      /\$([A-Za-z_][A-Za-z0-9_]*)\s*::/g,
      (whole, name: string) => {
        const known = psVars.get(name.toLowerCase());
        return known?.kind === "type" ? "[" + known.value + "]::" : whole;
      },
    );
  }
  // A $('...') subexpression or ('...') group inside a
  // double-quoted string executes/interpolates there: unwrapping
  // it to a single-quoted literal would break the one path the
  // string names ("C:\app\$('update.msu')" would become
  // "C:\app\'update.msu'"). Leave those forms for the builder
  // fold, which derives every subexpression in the string, at
  // any position and in any number, or blocks a safe verdict.
  // An escaped \" is the inner string delimiter of a -Command
  // wrapper, not the end of the outer quoted text.
  const insideDoubleQuotes = (text: string, offset: number): boolean => {
    let quote: string | null = null;
    for (let i = 0; i < offset; i++) {
      const ch = text[i] ?? "";
      if (quote === '"') {
        if (ch === "`") i += 1;
        else if (ch === '"' && text[i - 1] !== "\\") quote = null;
      } else if (quote === "'") {
        if (ch === "'") {
          if (text[i + 1] === "'") i += 1;
          else quote = null;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      }
    }
    return quote === '"';
  };
  for (let i = 0; i < 10; i++) {
    out = normalizeStaticBuilders(out, envVars, workdir);
    // A [string] cast or a .ToString() suffix on a literal
    // names that literal, so the path lands in the same
    // position as the bare form once a builder, prefix
    // variable or bound argument has folded to a literal:
    // ([string]'C:' + '\app\update.msu'), 'C:\app\update.msu'
    // .ToString(). The [string]::Concat builder is not a cast.
    out = out.replace(
      /\[\s*(?:system\.)?string\s*\]\s*\(\s*(['"])([^'"]*)\1\s*\)/gi,
      (_whole, _q: string, a: string) => `'${a}'`,
    );
    out = out.replace(
      /\[\s*(?:system\.)?string\s*\]\s*(['"])([^'"]*)\1/gi,
      (_whole, q: string, a: string) => `${q}${a}${q}`,
    );
    out = out.replace(
      /(['"])([^'"]*)\1\s*\.\s*tostring\s*\(\s*\)/gi,
      (_whole, q: string, a: string) => `${q}${a}${q}`,
    );
    // Escaped double quotes inside a -Command string join the same
    // way: & (\"wu\" + \"sa.exe\") runs wusa.exe.
    let joined = out.replace(
      /\\"([^"]*?)\\"\s*\+\s*\\"([^"]*?)\\"/g,
      (_whole, a: string, b: string) => `'${a}${b}'`,
    );
    joined = joined.replace(
      /(['"])([^'"]*)\1\s*\+\s*(['"])([^'"]*)\3/g,
      (_whole, _q1: string, a: string, _q2: string, b: string) => `'${a}${b}'`,
    );
    // A quoted literal glued to a path suffix or prefix is one
    // path token: the $env:SystemDrive expansion 'C:' followed
    // by \app\update.msu, or -Path:'C:\app\update.msu'. The
    // quoted part must start at a token boundary and hold one
    // path, so two separate quoted strings in one wrapper
    // command ($a='C:'; ri ($a + '\app\update.msu')) never join
    // across the commands between them.
    joined = joined.replace(
      /(^|[\s(=,;|&+])'([^';|&()+]*)'([\\/][^\s'";|&()]*)/g,
      (_whole, boundary: string, a: string, suffix: string) =>
        `${boundary}'${a}${suffix}'`,
    );
    joined = joined.replace(
      /(^|[\s(=,;|&])([^\s'";|&()]*[\\/:])(['"])([^'";|&()]*)\3/g,
      (whole, boundary: string, prefix: string, _q: string, a: string) =>
        // A lone backslash before a quote is an escaped quote
        // inside a -Command string, not a path prefix.
        /^\\+$/.test(prefix) ? whole : `${boundary}${prefix}${a}`,
    );
    joined = joined.replace(
      /@\(\s*((?:['"][^'"]*['"]\s*,?\s*)+)\)/g,
      (_whole, inner: string) =>
        [...inner.matchAll(/['"]([^'"]*)['"]/g)]
          .map((m) => `'${m[1] ?? ""}'`)
          .join(","),
    );
    joined = joined.replace(
      /\$\(\s*(['"])([^'"]*)\1\s*\)/g,
      (whole, _q: string, a: string, offset: number, text: string) =>
        insideDoubleQuotes(text, offset) ? whole : `'${a}'`,
    );
    // A parenthesized literal argument unwraps, but a method-call
    // argument (FromBase64String('...')) keeps its parentheses.
    joined = joined.replace(
      /\(\s*(['"])([^'"]*)\1\s*\)/g,
      (whole, _q: string, a: string, offset: number, text: string) => {
        if (insideDoubleQuotes(text, offset)) return whole;
        const before = text.slice(0, offset);
        // A method-call argument keeps its parentheses, including
        // the spaced form [IO.File]::Delete ('path'); a cmdlet
        // argument ri ('path') unwraps to the literal itself.
        return /[A-Za-z0-9_\])]$/.test(before) ||
          /(?:\.|::)\s*(?:delete|create|createtext|copy|move|appendalltext|appendalllines|appendtext|writealltext|writeallbytes|writealllines|replace|openwrite|concat|join|format|combine|getfullpath|getfilename|getdirectoryname|changeextension|getextension|getfilenamewithoutextension|getenvironmentvariable|expandenvironmentvariables|invoke|invokereturnasis)\s*$/i.test(
            before,
          )
          ? whole
          : `'${a}'`;
      },
    );
    if (joined === out) break;
    out = joined;
  }
  return out;
}

/** Verbs that can change the patch state, full names and aliases. */
const KNOWN_PATCH_VERB =
  /\b(set-alias|new-alias|remove-alias|sal|nal|delete|remove-item|copy-item|move-item|rename-item|set-content|add-content|clear-content|new-item|set-item|clear-item|out-file|tee-object|export-csv|export-clixml|start-bitstransfer|invoke-webrequest|invoke-restmethod|expand-archive|invoke-command|invoke-expression|add-windowspackage|remove-windowspackage|install-windowsupdate|uninstall-windowsupdate|start-process|foreach-object|wusa|dism|bitsadmin|certutil|aria2c|ri|rd|rm|cpi|mi|rni|sc|ac|clc|ni|si|cli|tee|epcsv|iwr|irm|icm|iex|saps|del|erase|rmdir|ren|rename|copy|move|cp|mv|xcopy|robocopy|curl|wget|expand)\b/i;

/** Split on top-level separators, respecting quotes and nesting. */
function splitTopLevel(text: string, separators: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quote: string | null = null;
  let depth = 0;
  for (const ch of text) {
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "{" || ch === "(" || ch === "[") depth += 1;
    if (ch === "}" || ch === ")" || ch === "]") {
      depth = Math.max(0, depth - 1);
    }
    if (depth === 0 && separators.includes(ch)) {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts.map((part) => part.trim()).filter((part) => part !== "");
}

/** Extract a balanced {...} block starting at openIndex. */
function extractBraced(
  text: string,
  openIndex: number,
): { body: string; end: number } | null {
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIndex; i < text.length; i++) {
    const ch = text[i] ?? "";
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "{") depth += 1;
    if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        return { body: text.slice(openIndex + 1, i), end: i };
      }
    }
  }
  return null;
}

/** Top-level scriptblocks in a segment (not @{...} or ${...}). */
function bracedBlocks(
  text: string,
): Array<{ body: string; start: number; end: number }> {
  const blocks: Array<{ body: string; start: number; end: number }> = [];
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] ?? "";
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch !== "{") continue;
    const before = text[i - 1] ?? "";
    if (before === "@" || before === "$") continue;
    const block = extractBraced(text, i);
    if (!block) break;
    blocks.push({ body: block.body, start: i, end: block.end });
    i = block.end;
  }
  return blocks;
}

/**
 * A whole-text quoted or bare literal string, or null. A
 * double-quoted string carrying a $ reference or subexpression
 * is not a literal here: its value derives through
 * expandDoubleQuoted, never as the raw inner text.
 */
function literalString(text: string): string | null {
  const trimmed = text.trim();
  const quoted = wholeQuotedInner(trimmed);
  if (quoted) {
    if (quoted.quote === '"' && quoted.inner.includes("$")) return null;
    return quoted.inner;
  }
  if (/^[^\s$@{}()[\];|&]+$/.test(trimmed)) return trimmed;
  return null;
}

/** Literal string items of an array/comma literal, or null. */
function literalItems(
  text: string,
  psVars: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string[] | null {
  let inner = text.trim();
  const arrayWrap = inner.match(/^@\(([\s\S]*)\)$/);
  if (arrayWrap) inner = arrayWrap[1] ?? "";
  if (inner.trim() === "") return [];
  const items: string[] = [];
  for (const part of splitTopLevel(inner, ",")) {
    const literal = literalString(part);
    if (literal !== null) {
      items.push(literal);
      continue;
    }
    const varRef = part.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
    const known = varRef?.[1] ? psVars.get(varRef[1].toLowerCase()) : undefined;
    if (known?.kind === "string") items.push(known.value);
    else if (known?.kind === "array") items.push(...known.items);
    else {
      // A concatenation or builder item ($a + '\app\update.msu',
      // (Resolve-Path 'C:\app\update.msu')) derives like the
      // same expression in any other path position.
      const derived = strictLiteralExpr(part, psVars, envVars, workdir);
      if (derived === null) return null;
      items.push(derived);
    }
  }
  return items;
}

/** Parse a hashtable literal value; null when not derivable. */
function hashValue(
  text: string,
  psVars: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): PsHashValue | null {
  const trimmed = text.trim();
  if (/^\$true$/i.test(trimmed)) return true;
  if (/^\$false$/i.test(trimmed)) return false;
  if (trimmed.startsWith("{")) {
    const block = extractBraced(trimmed, 0);
    if (block && trimmed.slice(block.end + 1).trim() === "") {
      return { scriptblock: block.body };
    }
    return null;
  }
  const derived = strictLiteralExpr(trimmed, psVars, envVars, workdir);
  if (derived !== null) return derived;
  const items = literalItems(trimmed, psVars, envVars, workdir);
  if (items !== null) {
    return items.length === 1 ? (items[0] ?? "") : items;
  }
  const varRef = trimmed.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
  const known = varRef?.[1] ? psVars.get(varRef[1].toLowerCase()) : undefined;
  if (known?.kind === "string") return known.value;
  if (known?.kind === "array") return [...known.items];
  if (known?.kind === "scriptblock") return { scriptblock: known.body };
  return null;
}

/** Parse a @{...} hashtable literal into a splat variable. */
function parseHashLiteral(
  text: string,
  psVars: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): PsVar | null {
  const match = text.trim().match(/^(?:\[ordered\]\s*)?@\{([\s\S]*)\}$/i);
  if (!match) return null;
  const entries = new Map<string, PsHashValue>();
  for (const part of splitTopLevel(match[1] ?? "", ";\n")) {
    const entry = part.match(
      /^(?:(['"])([^'"]+)\1|([A-Za-z_][A-Za-z0-9_-]*))\s*=\s*([\s\S]*)$/,
    );
    if (!entry) return { kind: "unknown" };
    const key = entry[2] ?? entry[3] ?? "";
    const value = hashValue(entry[4] ?? "", psVars, envVars, workdir);
    if (value === null) return { kind: "unknown" };
    for (const existing of [...entries.keys()]) {
      if (existing.toLowerCase() === key.toLowerCase()) {
        entries.delete(existing);
      }
    }
    entries.set(key, value);
  }
  return { kind: "hash", entries };
}

/** Classify an assignment right-hand side as a literal variable. */
function literalVar(
  text: string,
  psVars: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): PsVar | null {
  const trimmed = text.trim();
  // $t = [IO.File] records the type, so $t::Delete(...) analyzes
  // as the static call it runs.
  const typeLiteral = trimmed.match(/^\[\s*([A-Za-z][A-Za-z0-9_. ]*)\]$/);
  if (typeLiteral?.[1]) {
    return { kind: "type", value: typeLiteral[1].replace(/\s+/g, "") };
  }
  // $m = [IO.File].GetMethod('Delete', ...) records the reflected
  // method, so $m.Invoke($null, @('...')) analyzes as that call.
  const methodLiteral = trimmed.match(
    /^\[\s*(?:system\.)?(io\s*\.\s*(file|directory)|microsoft\.visualbasic\.fileio\.filesystem)\s*\]\s*(?:::|\.)\s*getmethods?\s*\(\s*(['"])([A-Za-z]+)\3/i,
  );
  if (methodLiteral?.[4]) {
    return {
      kind: "method",
      typeKind: (methodLiteral[2] ?? "file").toLowerCase(),
      method: methodLiteral[4].toLowerCase(),
    };
  }
  // $sb = [scriptblock]::Create('ri C:\app\update.msu') records the
  // literal scriptblock, like $sb = { ... }.
  const created = trimmed.match(
    /^\[\s*(?:system\.management\.automation\.)?scriptblock\s*\]\s*::\s*create\s*\(([\s\S]*)\)$/i,
  );
  if (created) {
    const call = parseCallArgs(
      trimmed,
      trimmed.indexOf("(", created.index ?? 0),
    );
    const payload = call ? literalCallArg(call.args[0] ?? "", psVars) : null;
    return payload === null ? null : { kind: "scriptblock", body: payload };
  }
  // $f = Get-Item env:SystemDrive records the environment value,
  // so $f.Value in a later concat derives like $env:SystemDrive.
  const envItem = trimmed.match(
    /^(?:get-item|get-childitem|gi|gci)\s+(?:-(?:path|literalpath)\s+)?(['"]?)env:([A-Za-z_][A-Za-z0-9_()]*)\1$/i,
  );
  if (envItem?.[2]) {
    const value = envValue(envVars, envItem[2]);
    return value === null ? { kind: "unknown" } : { kind: "string", value };
  }
  // $f = Get-Item 'C:\app\update.msu' (or a FileInfo of that path)
  // records the path, so a later $f.Delete() names that file.
  const itemPath =
    trimmed.match(
      /^(?:get-item|get-childitem|gi|gci)\s+(?:-(?:path|literalpath)\s+)?(['"]?)([^\s'")]+)\1$/i,
    )?.[2] ??
    trimmed.match(
      /^\[\s*(?:system\.)?io\s*\.\s*(?:fileinfo|directoryinfo)\s*\]\s*::\s*new\s*\(\s*(['"])([^'"]+)\1\s*\)$/i,
    )?.[2] ??
    trimmed.match(
      /^new-object\s+(?:system\.)?io\s*\.\s*(?:fileinfo|directoryinfo)\s+(?:\(\s*)?(['"])([^'"]+)\1\s*\)?$/i,
    )?.[2];
  if (itemPath !== undefined) return { kind: "string", value: itemPath };
  const hash = parseHashLiteral(trimmed, psVars, envVars, workdir);
  if (hash) return hash;
  if (trimmed.startsWith("{")) {
    const block = extractBraced(trimmed, 0);
    if (block && trimmed.slice(block.end + 1).trim() === "") {
      return { kind: "scriptblock", body: block.body };
    }
    return null;
  }
  const varRef = trimmed.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
  if (varRef?.[1]) {
    const known = psVars.get(varRef[1].toLowerCase());
    return known ? { ...known } : { kind: "unknown" };
  }
  // A concatenation or builder right-hand side derives to its
  // literal ($b = $a + '\app\update.msu', $a = (Resolve-Path
  // 'C:\app\update.msu')). A bare word is a command invocation
  // whose output cannot be derived.
  const derived = strictLiteralExpr(trimmed, psVars, envVars, workdir);
  if (derived !== null) return { kind: "string", value: derived };
  if (/^[A-Za-z][A-Za-z0-9_-]*$/.test(trimmed)) return null;
  const items = literalItems(trimmed, psVars, envVars, workdir);
  if (items !== null) {
    // A single quoted/bare literal is a string; a comma or @() form
    // is an array even with one item.
    if (
      items.length === 1 &&
      !trimmed.startsWith("@(") &&
      !trimmed.includes(",")
    ) {
      return { kind: "string", value: items[0] ?? "" };
    }
    return { kind: "array", items };
  }
  if (
    /^\$(true|false|null)$/i.test(trimmed) ||
    /^-?\d+(\.\d+)?$/.test(trimmed)
  ) {
    return { kind: "string", value: trimmed.replace(/^\$/, "") };
  }
  return null;
}

/**
 * Record a PowerShell assignment ($p = @{...}, $a = @(...),
 * $p.Path = '...', $a += '...', $p.Add('Path','...')) in the
 * process variable map, so a later splat (@p) or scriptblock
 * invocation in the same process can be analyzed as the command
 * that actually runs. Returns the right-hand side when it is not a
 * literal, because that command still executes; null when the
 * segment was fully handled as an assignment, and undefined when
 * the segment is not an assignment at all.
 */
function recordPsAssignment(
  segment: string,
  psVars: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string | null | undefined {
  const method = segment.match(
    /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(add|remove|clear)\s*\(([\s\S]*)\)\s*$/i,
  );
  if (method?.[1] && method[2]) {
    const name = method[1].toLowerCase();
    const verb = method[2].toLowerCase();
    const args = splitTopLevel(method[3] ?? "", ",").map((arg) =>
      literalString(arg),
    );
    const known = psVars.get(name);
    if (verb === "clear" && known?.kind === "hash") known.entries.clear();
    else if (verb === "clear" && known?.kind === "array") known.items = [];
    else if (
      verb === "add" &&
      known?.kind === "hash" &&
      args.length === 2 &&
      args[0] != null &&
      args[1] != null
    ) {
      known.entries.set(args[0], args[1]);
    } else if (
      verb === "add" &&
      known?.kind === "array" &&
      args.length === 1 &&
      args[0] != null
    ) {
      known.items.push(args[0]);
    } else if (
      verb === "remove" &&
      known?.kind === "hash" &&
      args.length === 1 &&
      args[0] != null
    ) {
      for (const key of [...known.entries.keys()]) {
        if (key.toLowerCase() === (args[0] ?? "").toLowerCase()) {
          known.entries.delete(key);
        }
      }
    } else {
      psVars.set(name, { kind: "unknown" });
    }
    return null;
  }
  const member = segment.match(
    /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_-]*)|\[\s*(?:(['"])([^'"]+)\3|(\d+))\s*\])\s*(\+?=)\s*([\s\S]*)$/,
  );
  if (member?.[1]) {
    const name = member[1].toLowerCase();
    const key = member[2] ?? member[4] ?? null;
    const index = member[5] !== undefined ? Number(member[5]) : null;
    const value = hashValue(member[7] ?? "", psVars, envVars, workdir);
    const known = psVars.get(name);
    if (value !== null && member[6] === "=") {
      if (known?.kind === "hash" && key !== null) {
        for (const existing of [...known.entries.keys()]) {
          if (existing.toLowerCase() === key.toLowerCase()) {
            known.entries.delete(existing);
          }
        }
        known.entries.set(key, value);
        return null;
      }
      if (
        known?.kind === "array" &&
        index !== null &&
        typeof value === "string"
      ) {
        known.items[index] = value;
        return null;
      }
    }
    psVars.set(name, { kind: "unknown" });
    return value === null ? (member[7] ?? "") : null;
  }
  const plain = segment.match(
    /^\s*(?:\[[A-Za-z][A-Za-z0-9_.]*\]\s*)?\$(?:\{(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)\}|(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*))\s*(\+?=)\s*([\s\S]*)$/,
  );
  const plainName = plain?.[1] ?? plain?.[2];
  if (!plainName || /^(null|true|false|_|args|psitem)$/i.test(plainName)) {
    return undefined;
  }
  const name = plainName.toLowerCase();
  const rhs = plain?.[4] ?? "";
  const literal = literalVar(rhs, psVars, envVars, workdir);
  if (plain?.[3] === "+=") {
    const known = psVars.get(name);
    if (known?.kind === "array" && literal?.kind === "array") {
      known.items.push(...literal.items);
    } else if (known?.kind === "array" && literal?.kind === "string") {
      known.items.push(literal.value);
    } else if (known?.kind === "hash" && literal?.kind === "hash") {
      for (const [key, value] of literal.entries) {
        known.entries.set(key, value);
      }
    } else if (known?.kind === "string" && literal?.kind === "string") {
      known.value += literal.value;
    } else {
      psVars.set(name, { kind: "unknown" });
    }
    return literal === null ? rhs : null;
  }
  if (literal === null) {
    psVars.set(name, { kind: "unknown" });
    return rhs;
  }
  psVars.set(name, literal);
  return null;
}

/**
 * Expand PowerShell splatting (@p hashtable, @a array) from literal
 * assignments earlier in the same process, so ri @p, sc @p and
 * wusa.exe @a are analyzed as the named/positional command that
 * actually runs. A splat that cannot be resolved in a command that
 * touches the patch state is opaque and blocks a safe verdict; a
 * splat on a benign verb (Write-Host @p) is left alone.
 */
function expandSplats(
  segment: string,
  psVars: Map<string, PsVar>,
): { text: string; opaque: boolean } {
  const quote = (value: string): string =>
    "'" + value.replace(/'/g, "''") + "'";
  let out = "";
  let opaque = false;
  let quoteChar: string | null = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i] ?? "";
    if (quoteChar) {
      out += ch;
      if (ch === quoteChar) quoteChar = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quoteChar = ch;
      out += ch;
      continue;
    }
    const splat =
      ch === "@" && (i === 0 || /[\s({;|&]/.test(segment[i - 1] ?? ""))
        ? segment.slice(i).match(/^@([A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_.[])/)
        : null;
    if (!splat?.[1]) {
      out += ch;
      continue;
    }
    const known = psVars.get(splat[1].toLowerCase());
    if (known?.kind === "hash") {
      const parts: string[] = [];
      for (const [key, value] of known.entries) {
        if (value === true) parts.push("-" + key);
        else if (value === false) parts.push("-" + key + ":$false");
        else if (typeof value === "string") {
          parts.push("-" + key + " " + quote(value));
        } else if (Array.isArray(value)) {
          parts.push("-" + key + " " + value.map(quote).join(","));
        } else {
          parts.push("-" + key + " {" + value.scriptblock + "}");
        }
      }
      out += parts.join(" ");
    } else if (known?.kind === "array") {
      out += known.items.map(quote).join(" ");
    } else if (known?.kind === "string") {
      out += quote(known.value);
    } else {
      const touchesPatch =
        /\/uninstall\b|\/kb:|\.(msu|cab)\b|\bKB\d{7}\b/i.test(segment);
      if (KNOWN_PATCH_VERB.test(segment) || touchesPatch) opaque = true;
      out += splat[0];
    }
    i += splat[0].length - 1;
  }
  return { text: out, opaque };
}

/**
 * Literal values a pipeline segment feeds to the next segment: a
 * quoted path, a double-quoted string with a subexpression
 * ("C:\app\$('update.msu')", "$('C:\app\update.msu')"), an
 * operator-built string ('update.txt' -replace 'txt','msu',
 * '{0}' -f 'app'), an array/comma literal, an echo of a literal,
 * a Get-Item/Get-ChildItem path, or a known variable, each
 * deriving exactly like the same expression in argument
 * position. Anything else is null: the piped input cannot be
 * derived and blocks a safe verdict downstream.
 */
function pipelineLiteralValues(
  segmentRaw: string,
  psVars: Map<string, PsVar>,
  envVars?: Map<string, StageVar>,
  workdir?: string,
): string[] | null {
  let segment = normalizeStringConcat(
    segmentRaw.trim(),
    envVars,
    psVars,
    workdir,
  );
  const assignment = segment.match(
    /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]*)$/,
  );
  if (assignment?.[1]) {
    const known = psVars.get(assignment[1].toLowerCase());
    if (known?.kind === "array") return [...known.items];
    if (known?.kind === "string") return [known.value];
    segment = (assignment[2] ?? "").trim();
  }
  const varRef = segment.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
  if (varRef?.[1]) {
    const known = psVars.get(varRef[1].toLowerCase());
    if (known?.kind === "array") return [...known.items];
    if (known?.kind === "string") return [known.value];
    return null;
  }
  if (topLevelOperators(segment).length > 0 || /^-join\s/i.test(segment)) {
    const derived = strictLiteralExpr(segment, psVars, envVars, workdir);
    return derived === null ? null : [derived];
  }
  const items = literalItems(segment, psVars, envVars, workdir);
  if (items !== null && /^['"@]/.test(segment)) return items;
  if (/^['"@]/.test(segment)) return null;
  const echo = segment.match(
    /^\s*(?:echo|write-output|write-host|printf)\b\s*([\s\S]*)$/i,
  );
  if (echo?.[1] !== undefined) {
    const arg = echo[1].split(/\s>>?\s/)[0]?.trim() ?? "";
    const literal =
      literalCallArg(arg, psVars, envVars, workdir) ?? literalString(arg);
    if (literal !== null) return [literal];
    if (/[$()]/.test(arg) || topLevelOperators(arg).length > 0) return null;
    const tokens = tokenize(arg);
    return tokens.length > 0 ? [tokens.join(" ")] : null;
  }
  const getItem = segment.match(
    /^\s*(?:[&.]\s*)?(get-item|get-childitem|gi|gci|ls|dir)\b([\s\S]*)$/i,
  );
  if (getItem?.[2] !== undefined) {
    const tokens = tokenize(getItem[2]);
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i] ?? "";
      const flag = token.match(/^-(path|literalpath)(?:[:=]([\s\S]*))?$/i);
      if (flag) {
        const value = flag[2] || tokens[i + 1];
        return value && !/[*?]/.test(value) ? [value] : null;
      }
      if (!token.startsWith("-")) {
        return /[*?]/.test(token) ? null : [token];
      }
    }
    return null;
  }
  // A parenthesized, subexpression, concatenation or builder
  // pipeline source (('C:\app\update.msu'),
  // $('C:\app\update.msu'), (Resolve-Path 'C:\app\update.msu'))
  // derives like the same expression in argument position.
  const derived =
    strictLiteralExpr(segment, psVars, envVars, workdir) ??
    deriveBuilderExpression(segment, psVars, envVars, workdir);
  return derived === null ? null : [derived];
}

/**
 * Analyze a literal scriptblock invocation as the commands it runs:
 * Invoke-Command/icm/Start-Job -ScriptBlock { ... }, a pipeline
 * ForEach-Object { ... } (with $_ bound to the piped literals when
 * they are known), foreach ($f in ...) { ... }, the call operator
 * & { ... } / & $sb, a function defined earlier in the process, and
 * any other literal block carrying a patch-state verb. An
 * invocation whose scriptblock cannot be derived is opaque.
 * Returns true when the segment was handled here.
 */
/** A function or scriptblock defined in this process. */
interface PsFunction {
  body: string;
  params: Array<{
    name: string;
    defaultValue: string | null;
    hasDefault: boolean;
  }>;
}

/** Parse param declarations: param($p, [string]$q = 'x', ...). */
function parseParamDecls(
  decls: string[],
  psVars?: Map<string, PsVar>,
): PsFunction["params"] {
  const params: PsFunction["params"] = [];
  for (const decl of decls) {
    let depth = 0;
    let quote: string | null = null;
    let eq = -1;
    for (let i = 0; i < decl.length; i++) {
      const ch = decl[i] ?? "";
      if (quote) {
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'") quote = ch;
      else if (ch === "(" || ch === "{" || ch === "[") depth += 1;
      else if (ch === ")" || ch === "}" || ch === "]") depth -= 1;
      else if (ch === "=" && depth === 0) {
        eq = i;
        break;
      }
    }
    let left = (eq >= 0 ? decl.slice(0, eq) : decl).trim();
    // Strip [Parameter(...)] attributes and [string] type casts.
    while (left.startsWith("[")) {
      let bracketDepth = 0;
      let close = -1;
      for (let i = 0; i < left.length; i++) {
        if (left[i] === "[") bracketDepth += 1;
        if (left[i] === "]") {
          bracketDepth -= 1;
          if (bracketDepth === 0) {
            close = i;
            break;
          }
        }
      }
      if (close < 0) break;
      left = left.slice(close + 1).trim();
    }
    const name = left.match(/\$([A-Za-z_][A-Za-z0-9_]*)/)?.[1];
    if (!name) continue;
    params.push({
      name: name.toLowerCase(),
      defaultValue: eq >= 0 ? literalCallArg(decl.slice(eq + 1), psVars) : null,
      hasDefault: eq >= 0,
    });
  }
  return params;
}

/**
 * A function/scriptblock body with its param() declaration lifted
 * out, so a call can bind its arguments to those parameters:
 * function zap { param($p) ri $p }; zap C:\\app\\update.msu runs
 * ri on that path, exactly like the $args form.
 */
function extractPsFunction(
  body: string,
  parenDecls?: string[],
  psVars?: Map<string, PsVar>,
): PsFunction {
  if (parenDecls !== undefined) {
    return { body, params: parseParamDecls(parenDecls, psVars) };
  }
  const param = body.match(/^\s*param\s*\(/i);
  if (param) {
    const open = param[0].length - 1;
    const call = parseCallArgs(body, open);
    if (call) {
      return {
        body: body.slice(call.end + 1).replace(/^\s*;/, ""),
        params: parseParamDecls(call.args, psVars),
      };
    }
  }
  return { body, params: [] };
}

/** Split call arguments on top-level whitespace. */
function splitArgTokens(text: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: string | null = null;
  let depth = 0;
  for (const ch of text.trim()) {
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "(" || ch === "{" || ch === "[") depth += 1;
    if (ch === ")" || ch === "}" || ch === "]") {
      depth = Math.max(0, depth - 1);
    }
    if (/\s/.test(ch) && depth === 0) {
      if (current !== "") tokens.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  if (current !== "") tokens.push(current);
  return tokens;
}

/**
 * Bind call arguments to a function/scriptblock body: positional
 * arguments fill param() parameters in order, -name value binds
 * by name (or unambiguous prefix), a parameter default fills an
 * unbound parameter, and the rest is $args, including an indexed
 * or sliced $args[0] / $args[-1] / $args[0..1]. A literal
 * argument substitutes as that literal, so zap C:\\other\\x.msu
 * deletes elsewhere and keeps a bound file proven; inside a
 * double-quoted string the raw value interpolates, exactly as
 * PowerShell builds it, and inside single quotes nothing
 * substitutes. An argument that cannot be derived stays a
 * variable and is judged conservatively downstream.
 */
function bindPsFunction(
  fn: PsFunction,
  argTokens: string[],
  psVars?: Map<string, PsVar>,
): string {
  const bound = new Map<string, { rendered: string; raw: string | null }>();
  const positional: string[] = [];
  const render = (token: string): { rendered: string; raw: string | null } => {
    const literal = literalCallArg(token, psVars);
    if (literal !== null) {
      return {
        rendered: "'" + literal.replace(/'/g, "''") + "'",
        raw: literal,
      };
    }
    if (/^\$[A-Za-z_]/.test(token)) return { rendered: token, raw: null };
    return {
      rendered: "'" + token.replace(/'/g, "''") + "'",
      raw: token,
    };
  };
  for (let i = 0; i < argTokens.length; i++) {
    const token = argTokens[i] ?? "";
    const named = token.match(/^-([A-Za-z][A-Za-z0-9]*)(?:[:=]([\s\S]*))?$/);
    if (named?.[1]) {
      const wanted = named[1].toLowerCase();
      const matches = fn.params.filter((param) =>
        param.name.startsWith(wanted),
      );
      if (matches.length === 1 && matches[0]) {
        if (named[2] !== undefined && named[2] !== "") {
          bound.set(matches[0].name, render(named[2]));
        } else if (
          argTokens[i + 1] !== undefined &&
          !/^-[A-Za-z]/.test(argTokens[i + 1] ?? "")
        ) {
          bound.set(matches[0].name, render(argTokens[i + 1] ?? ""));
          i += 1;
        } else {
          bound.set(matches[0].name, { rendered: "'true'", raw: null });
        }
        continue;
      }
    }
    positional.push(token);
  }
  let nextPositional = 0;
  for (const param of fn.params) {
    let value = bound.get(param.name);
    if (value === undefined && nextPositional < positional.length) {
      value = render(positional[nextPositional] ?? "");
      nextPositional += 1;
    }
    if (
      value === undefined &&
      param.hasDefault &&
      param.defaultValue !== null
    ) {
      value = {
        rendered: "'" + param.defaultValue.replace(/'/g, "''") + "'",
        raw: param.defaultValue,
      };
    }
    if (value !== undefined) bound.set(param.name, value);
  }
  const rest = positional.slice(nextPositional).map(render);
  // The elements an $args index or slice selects, or null when
  // the index expression is not a standard integer, range or
  // comma list of those.
  const argsSelection = (
    indexText: string,
  ): Array<{ rendered: string; raw: string | null }> | null => {
    const picked: Array<{ rendered: string; raw: string | null }> = [];
    for (const part of indexText.split(",")) {
      const range = part.trim().match(/^(-?\d+)\s*\.\.\s*(-?\d+)$/);
      const single = part.trim().match(/^-?\d+$/);
      if (!range && !single) return null;
      const from = Number(range ? range[1] : part.trim());
      const to = Number(range ? range[2] : part.trim());
      const step = from <= to ? 1 : -1;
      for (let at = from; step > 0 ? at <= to : at >= to; at += step) {
        const index = at < 0 ? rest.length + at : at;
        const item = rest[index];
        if (item !== undefined) picked.push(item);
        if (picked.length > 64) return null;
      }
    }
    return picked;
  };
  const safeRaw = (raw: string | null): string | null =>
    raw !== null && !/["$`]/.test(raw) ? raw : null;
  // The raw value a bound form names inside a $(...)
  // subexpression in a double-quoted string: "$($args[0])"
  // indexes $args (unlike "$args[0]", where [0] is literal
  // text), and a [string] cast or .ToString() suffix names
  // the same string form. Undefined when the expression is
  // not a bound form at all, so a builder subexpression is
  // left for the builder folding downstream; null when a
  // bound form cannot be derived.
  const boundRawForExpr = (exprRaw: string): string | null | undefined => {
    const expr = exprRaw.trim();
    const cast = expr.match(
      /^\[\s*(?:system\.)?string\s*\]\s*(?!::)([\s\S]+)$/i,
    );
    if (cast?.[1]) return boundRawForExpr(cast[1]);
    if (/\.\s*tostring\s*\(\s*\)$/i.test(expr)) {
      return boundRawForExpr(expr.replace(/\.\s*tostring\s*\(\s*\)$/i, ""));
    }
    if (expr.startsWith("(") && balancedParenEnd(expr) === expr.length) {
      return boundRawForExpr(expr.slice(1, -1));
    }
    const concatParts = splitTopLevel(expr, "+");
    if (concatParts.length > 1) {
      const values: string[] = [];
      let anyBound = false;
      for (const part of concatParts) {
        const boundValue = boundRawForExpr(part);
        if (boundValue !== undefined) anyBound = true;
        const value =
          boundValue === undefined ? literalCallArg(part, psVars) : boundValue;
        if (value === null) return anyBound ? null : undefined;
        values.push(value);
      }
      return anyBound ? values.join("") : undefined;
    }
    const ref = expr.match(
      /^\$(?:\{(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)\}|(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*))(\s*\[[^\]]*\])?(?:\s*\.\s*(value|fullname|path|providerpath|name|directoryname|extension))?$/i,
    );
    if (!ref) return undefined;
    const name = (ref[1] ?? ref[2] ?? "").toLowerCase();
    const indexSuffix = ref[3] ?? "";
    const member = ref[4]?.toLowerCase();
    const memberValue = (raw: string): string => {
      if (member === "name") return baseName(raw);
      if (member === "directoryname") {
        const at = Math.max(raw.lastIndexOf("\\"), raw.lastIndexOf("/"));
        return at > 0 ? raw.slice(0, at) : "";
      }
      if (member === "extension") {
        return baseName(raw).match(/\.[^.]*$/)?.[0] ?? "";
      }
      return raw;
    };
    if (name === "args") {
      if (indexSuffix !== "") {
        const inner = indexSuffix.match(/\[\s*([^\]]*)\]/)?.[1] ?? "";
        const picked = argsSelection(inner);
        if (picked === null) return null;
        const raws = picked.map((item) => safeRaw(item.raw));
        return raws.every((raw) => raw !== null)
          ? memberValue(raws.join(" "))
          : null;
      }
      const raws = rest.map((item) => safeRaw(item.raw));
      return rest.length > 0 && raws.every((raw) => raw !== null)
        ? memberValue(raws.join(" "))
        : null;
    }
    const value = bound.get(name);
    if (value === undefined) return undefined;
    if (indexSuffix !== "") return null;
    const raw = safeRaw(value.raw);
    return raw === null ? null : memberValue(raw);
  };
  // Substitute bound parameters and $args, quote-aware: single
  // quotes are literal, a double-quoted string interpolates the
  // raw value (and "$args[0]" there is $args plus the literal
  // text [0], not an index), and everywhere else the quoted
  // literal stands in argument position. A member or index on a
  // parameter stays a variable for conservative handling.
  let body = "";
  let quote: string | null = null;
  for (let i = 0; i < fn.body.length; i++) {
    const ch = fn.body[i] ?? "";
    if (quote === "'") {
      body += ch;
      if (ch === "'") {
        if (fn.body[i + 1] === "'") {
          body += "'";
          i += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (ch === "'" && quote === null) {
      quote = "'";
      body += ch;
      continue;
    }
    if (ch === '"') {
      quote = quote === '"' ? null : '"';
      body += ch;
      continue;
    }
    if (ch !== "$") {
      body += ch;
      continue;
    }
    const tail = fn.body.slice(i);
    if (quote === '"' && tail.startsWith("$(")) {
      const end = balancedParenEnd(tail.slice(1));
      if (end > 0) {
        const raw = boundRawForExpr(tail.slice(2, 1 + end - 1));
        if (raw !== undefined && raw !== null) {
          body += raw;
          i += 1 + end - 1;
          continue;
        }
        if (raw === null) {
          // A bound form that cannot be derived stays in
          // place, so the segment blocks a safe verdict.
          body += tail.slice(0, 1 + end);
          i += 1 + end - 1;
          continue;
        }
      }
    }
    const braced = tail.match(
      /^\$\{(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)\}(\s*\[[^\]]*\])?/i,
    );
    const plain = braced
      ? null
      : tail.match(
          /^\$(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)(\s*\[[^\]]*\])?/i,
        );
    const ref = braced ?? plain;
    if (!ref?.[1]) {
      body += ch;
      continue;
    }
    const name = ref[1].toLowerCase();
    const indexSuffix = ref[2] ?? "";
    if (name === "args") {
      if (quote === '"') {
        // Interpolation joins the remaining arguments; a
        // following [0] is literal text in the string.
        const raws = rest.map((item) => safeRaw(item.raw));
        if (rest.length > 0 && raws.every((raw) => raw !== null)) {
          body += raws.join(" ");
          i += ref[0].length - indexSuffix.length - 1;
          continue;
        }
      } else if (indexSuffix !== "") {
        const inner = indexSuffix.match(/\[\s*([^\]]*)\]/)?.[1] ?? "";
        const picked = argsSelection(inner);
        if (picked !== null) {
          body +=
            picked.length > 0
              ? picked.map((item) => item.rendered).join(" ")
              : "$null";
          // $args[0].ToString() names the same string form.
          const toString = tail
            .slice(ref[0].length)
            .match(/^\s*\.\s*tostring\s*\(\s*\)/i);
          i += ref[0].length + (toString?.[0].length ?? 0) - 1;
          continue;
        }
      } else if (rest.length > 0) {
        body += rest.map((item) => item.rendered).join(" ");
        i += ref[0].length - 1;
        continue;
      }
      body += ch;
      continue;
    }
    const value = bound.get(name);
    if (value === undefined) {
      body += ch;
      continue;
    }
    if (quote === '"') {
      const raw = safeRaw(value.raw);
      if (raw === null) {
        body += ch;
        continue;
      }
      body += raw;
      i += ref[0].length - indexSuffix.length - 1;
      continue;
    }
    const toString = tail
      .slice(ref[0].length)
      .match(/^\s*\.\s*tostring\s*\(\s*\)/i);
    if (
      indexSuffix !== "" ||
      (/^\s*\./.test(tail.slice(ref[0].length)) && !toString)
    ) {
      body += ch;
      continue;
    }
    body += value.rendered;
    i += ref[0].length + (toString?.[0].length ?? 0) - 1;
  }
  return body;
}

function processScriptBlocks(
  state: StageState,
  segment: string,
  ctx: SegmentContext,
): boolean {
  const psVars = ctx.psVars ?? new Map<string, PsVar>();
  const runBody = (body: string, values?: string[] | null): void => {
    if ((ctx.callDepth ?? 0) >= 10) {
      markOpaque(state);
      return;
    }
    const innerCtx: SegmentContext = {
      ...ctx,
      callDepth: (ctx.callDepth ?? 0) + 1,
      pipelineValues: undefined,
    };
    const usesItem = /\$(_|psitem)\b/i.test(body);
    if (usesItem && values && values.length > 0) {
      for (const value of values) {
        const quoted = "'" + value.replace(/'/g, "''") + "'";
        const substituted = body
          .replace(/\$(_|psitem)\.(fullname|path)\b/gi, quoted)
          .replace(/\$(_|psitem)\b/gi, quoted);
        processChain(state, substituted, innerCtx);
      }
      return;
    }
    if (body.trim() !== "") {
      processChain(state, body, innerCtx);
    }
  };

  const foreachLoop = segment.match(/^\s*foreach\s*\(/i);
  if (foreachLoop) {
    const open = segment.indexOf("(", foreachLoop[0].length - 1);
    let depth = 0;
    let close = -1;
    let quoteChar: string | null = null;
    for (let i = open; i < segment.length; i++) {
      const ch = segment[i] ?? "";
      if (quoteChar) {
        if (ch === quoteChar) quoteChar = null;
        continue;
      }
      if (ch === '"' || ch === "'") quoteChar = ch;
      else if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0) {
          close = i;
          break;
        }
      }
    }
    const header = close > open ? segment.slice(open + 1, close) : "";
    const loopVar = header.match(
      /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([\s\S]*)$/i,
    );
    const blocks = bracedBlocks(segment.slice(close + 1));
    if (loopVar?.[1] && blocks.length > 0) {
      const collection = (loopVar[2] ?? "").trim();
      const varRef = collection.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
      const known = varRef?.[1]
        ? psVars.get(varRef[1].toLowerCase())
        : undefined;
      const values =
        known?.kind === "array"
          ? known.items
          : known?.kind === "string"
            ? [known.value]
            : literalItems(collection, psVars);
      const name = loopVar[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      for (const block of blocks) {
        if (values && values.length > 0) {
          for (const value of values) {
            const substituted = block.body.replace(
              new RegExp("\\$" + name + "\\b(?!\\s*[.\\[])", "gi"),
              "'" + value.replace(/'/g, "''") + "'",
            );
            processChain(state, substituted, {
              ...ctx,
              callDepth: (ctx.callDepth ?? 0) + 1,
              pipelineValues: undefined,
            });
          }
        } else {
          runBody(block.body, null);
        }
      }
      return true;
    }
  }

  const invokeVerb = segment.match(
    /(?:^|[\s({;|&=])(invoke-command|icm|start-job)\b/i,
  );
  if (invokeVerb) {
    const argumentList = segment.match(
      /-argumentlist(?:[:=]|\s+)\s*(@\([\s\S]*?\)|'[^']*'|"[^"]*"|\S+)/i,
    );
    const argTokens = argumentList?.[1]
      ? (arrayArgItems(argumentList[1])?.map((item) => "'" + item + "'") ??
        splitArgTokens(argumentList[1]))
      : [];
    const blocks = bracedBlocks(segment);
    if (blocks.length > 0) {
      for (const block of blocks) {
        runBody(
          bindPsFunction(
            extractPsFunction(block.body, undefined, psVars),
            argTokens,
            psVars,
          ),
          null,
        );
      }
      return true;
    }
    const varRef = segment.match(/\$([A-Za-z_][A-Za-z0-9_]*)/);
    const known = varRef?.[1] ? psVars.get(varRef[1].toLowerCase()) : undefined;
    if (known?.kind === "scriptblock") {
      runBody(
        bindPsFunction(
          extractPsFunction(known.body, undefined, psVars),
          argTokens,
          psVars,
        ),
        null,
      );
    } else {
      markOpaque(state);
    }
    return true;
  }

  const forEachVerb = segment.match(
    /^\s*(?:[&.]\s*)?(foreach-object|%)(?=\s|$)/i,
  );
  if (forEachVerb) {
    const blocks = bracedBlocks(segment);
    if (blocks.length > 0) {
      for (const block of blocks) runBody(block.body, ctx.pipelineValues);
      return true;
    }
    const varRef = segment.match(/\$([A-Za-z_][A-Za-z0-9_]*)/);
    const known = varRef?.[1] ? psVars.get(varRef[1].toLowerCase()) : undefined;
    if (known?.kind === "scriptblock") {
      runBody(
        bindPsFunction(
          extractPsFunction(known.body, undefined, psVars),
          [],
          psVars,
        ),
        ctx.pipelineValues,
      );
    } else if (KNOWN_PATCH_VERB.test(segment) || ctx.pipelineValues) {
      markOpaque(state);
    } else {
      return false;
    }
    return true;
  }

  const callOperator = segment.match(/^\s*[&.]\s*(\{|\$[A-Za-z_])/);
  if (callOperator) {
    const blocks = bracedBlocks(segment);
    if (callOperator[1] === "{" && blocks.length > 0) {
      const block = blocks[0];
      const trailing = block ? segment.slice(block.end + 1) : "";
      runBody(
        bindPsFunction(
          extractPsFunction(block?.body ?? "", undefined, psVars),
          splitArgTokens(trailing),
          psVars,
        ),
        ctx.pipelineValues,
      );
      return true;
    }
    const varRef = segment.match(
      /^\s*[&.]\s*\$([A-Za-z_][A-Za-z0-9_]*)([\s\S]*)$/,
    );
    if (varRef?.[1]) {
      const known = psVars.get(varRef[1].toLowerCase());
      if (known?.kind === "scriptblock") {
        runBody(
          bindPsFunction(
            extractPsFunction(known.body, undefined, psVars),
            splitArgTokens(varRef[2] ?? ""),
            psVars,
          ),
          ctx.pipelineValues,
        );
      } else if (known?.kind === "string") {
        processSegment(state, known.value + (varRef[2] ?? ""), {
          ...ctx,
          encodedDepth: (ctx.encodedDepth ?? 0) + 1,
        });
      } else {
        markOpaque(state);
      }
      return true;
    }
  }

  const varInvoke = segment.match(
    /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(invoke|invokereturnasis)\s*\(/i,
  );
  if (varInvoke?.[1]) {
    const known = psVars.get(varInvoke[1].toLowerCase());
    if (known?.kind === "scriptblock") {
      const open = (varInvoke.index ?? 0) + varInvoke[0].length - 1;
      const call = parseCallArgs(segment, open);
      runBody(
        bindPsFunction(
          extractPsFunction(known.body, undefined, psVars),
          call?.args ?? [],
          psVars,
        ),
        ctx.pipelineValues,
      );
    } else if (known?.kind === "string") {
      processChain(state, known.value, {
        ...ctx,
        pipelineValues: undefined,
      });
    } else {
      markOpaque(state);
    }
    return true;
  }

  const invocation = segment.match(
    /^\s*(?:[&.]\s*)?([A-Za-z%][A-Za-z0-9_-]*)([\s\S]*)$/,
  );
  const fn = invocation?.[1]
    ? ctx.psFunctions?.get(invocation[1].toLowerCase())
    : undefined;
  if (fn !== undefined) {
    runBody(
      bindPsFunction(fn, splitArgTokens(invocation?.[2] ?? ""), psVars),
      ctx.pipelineValues,
    );
    return true;
  }

  // Any other literal block carrying a patch-state verb (an if/try
  // block, a -Process block) runs those commands; analyze them.
  const blocks = bracedBlocks(segment);
  const patchBlocks = blocks.filter((block) =>
    KNOWN_PATCH_VERB.test(block.body),
  );
  if (patchBlocks.length > 0) {
    for (const block of patchBlocks) {
      runBody(
        bindPsFunction(
          extractPsFunction(block.body, undefined, psVars),
          [],
          psVars,
        ),
        ctx.pipelineValues,
      );
    }
    return true;
  }
  return false;
}

/** Strict base64 decode to printable ASCII text, or null. */
function decodeBase64Text(
  payload: string,
  encoding: "utf16le" | "utf8",
): string | null {
  if (encoding === "utf16le") return decodeEncodedCommand(payload);
  const compact = payload.replace(/\s+/g, "");
  if (compact === "" || hasUnresolvedVar(compact)) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return null;
  const padded = compact + "=".repeat((4 - (compact.length % 4)) % 4);
  const bytes = Buffer.from(padded, "base64");
  if (bytes.length === 0) return null;
  const text = bytes.toString("utf8");
  if (!/^[\t\r\n\x20-\x7e\ufeff]*$/.test(text)) return null;
  const roundTrip = Buffer.from(text, "utf8")
    .toString("base64")
    .replace(/=+$/, "");
  if (roundTrip !== compact.replace(/=+$/, "")) return null;
  return text.replace(/^\ufeff/, "");
}

function markOpaque(state: StageState): void {
  state.stage.opaqueUnproven = true;
  clearAllBindings(state);
}

/**
 * A FromBase64String payload that reaches execution (typically
 * iex ([Text.Encoding]::Unicode.GetString(
 * [Convert]::FromBase64String('...')))) is decoded and analyzed
 * as a normal PowerShell command, like -EncodedCommand. A payload
 * that is not a literal, cannot be decoded, or decodes ambiguously
 * is opaque and blocks a safe verdict instead of guessing.
 * Returns true when the segment carried such a payload.
 */
function processBase64Payloads(
  state: StageState,
  segment: string,
  ctx: SegmentContext,
): boolean {
  const occurrences = [...segment.matchAll(/frombase64string\s*\(/gi)];
  if (occurrences.length === 0) return false;
  const literals = [
    ...segment.matchAll(/frombase64string\s*\(\s*(['"])([^'"]*)\1\s*\)/gi),
  ];
  if (literals.length !== occurrences.length) {
    markOpaque(state);
    return true;
  }
  for (const literal of literals) {
    const payload = literal[2] ?? "";
    const before = segment.slice(0, literal.index ?? 0);
    const hint = [...before.matchAll(/(unicode|utf-?16|utf-?8|ascii)/gi)]
      .pop()?.[1]
      ?.toLowerCase();
    let decoded: string | null;
    if ((ctx.encodedDepth ?? 0) >= 5) {
      decoded = null;
    } else if (hint === "unicode" || hint?.startsWith("utf1")) {
      decoded = decodeBase64Text(payload, "utf16le");
    } else if (hint !== undefined) {
      decoded = decodeBase64Text(payload, "utf8");
    } else {
      const utf16 = decodeBase64Text(payload, "utf16le");
      const utf8 = decodeBase64Text(payload, "utf8");
      decoded =
        utf16 !== null && utf8 !== null && utf16 !== utf8
          ? null
          : (utf16 ?? utf8);
    }
    if (decoded === null) {
      markOpaque(state);
    } else if (decoded.trim() !== "") {
      processChain(state, decoded.replace(/\r?\n/g, " ; "), {
        ...ctx,
        shell: "powershell",
        encodedDepth: (ctx.encodedDepth ?? 0) + 1,
      });
    }
  }
  return true;
}

/**
 * Invoke-Expression / iex over a literal string or scriptblock is
 * analyzed as the command it runs. Over anything else (a variable,
 * downloaded content, a file read) the payload is opaque and blocks
 * a safe verdict. Returns true when the segment was an iex.
 */
function processInvokeExpression(
  state: StageState,
  segment: string,
  ctx: SegmentContext,
): boolean {
  const verb = segment.match(
    /(?:^|[\s({;|&=])(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(iex|invoke-expression)(?=[\s(]|$)/i,
  );
  if (!verb || verb.index === undefined) return false;
  const rest = segment.slice(verb.index + verb[0].length).trim();
  const literal =
    rest.match(/^(?:-command[:\s]\s*)?(['"])([\s\S]*)\1\s*$/i) ??
    rest.match(/^\((['"])([\s\S]*)\1\)\s*$/) ??
    rest.match(/^\{([\s\S]*)\}\s*$/);
  const inner = literal?.[2] ?? literal?.[1];
  if (inner === undefined || (ctx.encodedDepth ?? 0) >= 5) {
    markOpaque(state);
    return true;
  }
  if (inner.trim() !== "") {
    processChain(state, inner.replace(/\r?\n/g, " ; "), {
      ...ctx,
      shell: "powershell",
      encodedDepth: (ctx.encodedDepth ?? 0) + 1,
    });
  }
  return true;
}

/** Verbs an alias may point at that this analyzer already knows. */
const KNOWN_ALIAS_TARGETS = new Set([
  "remove-item",
  "copy-item",
  "move-item",
  "rename-item",
  "set-content",
  "add-content",
  "clear-content",
  "new-item",
  "set-item",
  "clear-item",
  "out-file",
  "tee-object",
  "export-csv",
  "export-clixml",
  "start-bitstransfer",
  "invoke-webrequest",
  "invoke-restmethod",
  "expand-archive",
  "invoke-command",
  "invoke-expression",
  "add-windowspackage",
  "remove-windowspackage",
  "install-windowsupdate",
  "uninstall-windowsupdate",
  "start-process",
  "foreach-object",
  "where-object",
  "measure-object",
  "get-item",
  "get-childitem",
  "get-content",
  "get-variable",
  "set-variable",
  "new-variable",
  "test-path",
  "write-host",
  "write-output",
  "echo",
  "printf",
  "select-string",
  "resolve-path",
  "split-path",
  "join-path",
  "get-location",
  "set-location",
  "push-location",
  "pop-location",
  "set-alias",
  "new-alias",
  "remove-alias",
  "get-alias",
  "start-sleep",
  "get-date",
  "wusa",
  "wusa.exe",
  "dism",
  "dism.exe",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "expand",
  "expand.exe",
  "robocopy",
  "robocopy.exe",
  "xcopy",
  "xcopy.exe",
  "certutil",
  "certutil.exe",
  "bitsadmin",
  "aria2c",
  "curl",
  "curl.exe",
  "wget",
  "wget.exe",
  "ri",
  "rd",
  "rm",
  "cpi",
  "mi",
  "rni",
  "sc",
  "ac",
  "clc",
  "ni",
  "si",
  "cli",
  "tee",
  "epcsv",
  "iwr",
  "irm",
  "icm",
  "iex",
  "saps",
  "sal",
  "nal",
  "ral",
  "gal",
  "gi",
  "gci",
  "gc",
  "gv",
  "sv",
  "set",
  "nv",
  "rvpa",
  "gl",
  "ls",
  "dir",
  "cat",
  "type",
  "cd",
  "sl",
  "chdir",
  "pushd",
  "popd",
  "pwd",
  "sleep",
  "del",
  "erase",
  "rmdir",
  "ren",
  "rename",
  "copy",
  "move",
  "cp",
  "mv",
  "%",
  "where",
]);

/**
 * Resolve an alias chain to the verb it ultimately runs, following
 * alias-of-alias definitions. Null when the chain cycles, points at
 * a target that cannot be derived, or points at a name this
 * analyzer does not know and that was not defined as a function in
 * the same process: invoking such an alias is opaque.
 */
function resolveAliasTarget(
  name: string,
  psAliases: Map<string, string | null>,
  psFunctions: Map<string, PsFunction>,
): string | null {
  const seen = new Set<string>();
  let current = name.toLowerCase();
  for (;;) {
    if (seen.has(current)) return null;
    seen.add(current);
    const target = psAliases.get(current);
    if (target === undefined) {
      return KNOWN_ALIAS_TARGETS.has(current) || psFunctions.has(current)
        ? current
        : null;
    }
    if (target === null) return null;
    current = target;
  }
}

/**
 * Record a Set-Alias/New-Alias/sal/nal definition (positional,
 * named -Name/-Value in any order, parameter-name prefixes,
 * quoted or concatenated names, a module-qualified value) or a
 * Remove-Alias, so a later invocation through the alias is
 * analyzed as the verb it runs, exactly like a splat or a function
 * defined earlier in the same process. Defining an alias runs
 * nothing by itself. Returns true when the segment was a
 * definition or removal.
 */
function processAliasDefinition(
  state: StageState,
  segment: string,
  ctx: SegmentContext,
): boolean {
  const psAliases = ctx.psAliases ?? new Map<string, string | null>();
  const psFunctions = ctx.psFunctions ?? new Map<string, PsFunction>();
  const verb = segment.match(
    /^\s*(?:[&.]\s*)?(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(set-alias|new-alias|sal|nal|remove-alias|ral)(?=\s|$)/i,
  );
  if (!verb?.[1]) return false;
  const verbName = verb[1].toLowerCase();
  const tokens = tokenize(segment.slice((verb.index ?? 0) + verb[0].length));
  const args = parsePsArgs(
    tokens,
    ["name", "value", "description", "option", "scope"],
    ["force", "passthru"],
  );
  const positional = [...args.positional];
  const name = args.named.get("name") ?? positional.shift() ?? null;
  if (verbName === "remove-alias" || verbName === "ral") {
    if (name !== null) {
      psAliases.delete(name.toLowerCase());
      ctx.psRemovedAliases?.add(name.toLowerCase());
    }
    return true;
  }
  const value = args.named.get("value") ?? positional.shift() ?? null;
  const target =
    value === null ? null : (value.split("\\").pop() ?? value).toLowerCase();
  if (name === null || !/^[A-Za-z%][A-Za-z0-9_-]*$/.test(name)) {
    // An alias whose name cannot be derived, pointing at a verb
    // that is not provably benign, may be invoked later under a
    // name this analyzer cannot track: block a safe verdict.
    if (
      target === null ||
      resolveAliasTarget(target, psAliases, psFunctions) === null ||
      KNOWN_PATCH_VERB.test(target)
    ) {
      markOpaque(state);
    }
    return true;
  }
  psAliases.set(name.toLowerCase(), target);
  ctx.psRemovedAliases?.delete(name.toLowerCase());
  return true;
}

/**
 * Record a Set-Variable / New-Variable definition (positional
 * Set-Variable a $env:SystemDrive, named -Name/-Value in any
 * order, parameter-name prefixes, and the sv / set / nv
 * aliases) in the process variable map, so a later
 * (Get-Variable a).Value or $a names that value exactly like a
 * plain assignment. A value that cannot be derived records an
 * unknown variable; a name that cannot be derived may set any
 * variable and blocks a safe verdict. Returns true when the
 * segment was a variable definition.
 */
function processVariableDefinition(
  state: StageState,
  segment: string,
  ctx: SegmentContext,
): boolean {
  const verb = segment.match(
    /^\s*(?:[&.]\s*)?(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(set-variable|new-variable|sv|nv|set)(?=\s|$)/i,
  );
  if (!verb?.[1]) return false;
  const verbName = verb[1].toLowerCase();
  // A user alias or a removed standard alias shadows sv/set/nv;
  // the alias handling downstream decides what runs.
  if (
    verbName !== "set-variable" &&
    verbName !== "new-variable" &&
    (ctx.psAliases?.has(verbName) || ctx.psRemovedAliases?.has(verbName))
  ) {
    return false;
  }
  if (/>>?/.test(segment)) return false;
  const psVars = ctx.psVars ?? new Map<string, PsVar>();
  const tokens = splitArgTokens(
    segment.slice((verb.index ?? 0) + verb[0].length),
  );
  const args = parsePsArgs(
    tokens,
    ["name", "value", "description", "option", "scope", "visibility"],
    ["force", "passthru"],
  );
  const positional = [...args.positional];
  const rawName = args.named.get("name") ?? positional.shift() ?? null;
  const rawValue = args.named.get("value") ?? positional.shift() ?? null;
  const name = rawName === null ? null : stripQuotes(rawName.trim());
  if (
    args.unknown ||
    positional.length > 0 ||
    name === null ||
    !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)
  ) {
    // The cmd form set NAME=value is not a PowerShell variable
    // definition; leave it to the cmd handling downstream.
    if (verbName === "set" && rawName !== null && rawName.includes("=")) {
      return false;
    }
    markOpaque(state);
    return true;
  }
  const workdir = state.workdirUnknown ? undefined : state.workdir || undefined;
  if (rawValue === null) {
    psVars.set(name.toLowerCase(), { kind: "string", value: "" });
    return true;
  }
  const literal = literalVar(rawValue, psVars, state.vars, workdir);
  psVars.set(name.toLowerCase(), literal ?? { kind: "unknown" });
  return true;
}

/**
 * Record a Set-Location / cd / sl / chdir / Push-Location /
 * pushd / Pop-Location / popd in this process, so a later
 * Get-Location/gl/pwd, $PWD, Resolve-Path of a relative path
 * or plain relative write resolves at the location the command
 * actually moved to, not the stage WORKDIR. A target that
 * cannot be derived makes the location unknown, which blocks a
 * safe verdict wherever the location is used. Returns true
 * when the segment was a location change.
 */
function processLocationChange(
  state: StageState,
  segment: string,
  ctx: SegmentContext,
  shell: "cmd" | "powershell" | "other",
): boolean {
  if (
    /\[\s*(?:system\.)?environment\s*\]\s*::\s*currentdirectory\s*=/i.test(
      segment,
    ) ||
    /\[\s*(?:system\.)?io\s*\.\s*directory\s*\]\s*::\s*setcurrentdirectory\s*\(/i.test(
      segment,
    )
  ) {
    // The process current directory moved under .NET relative
    // paths; which directory that is cannot be proven here.
    if (ctx.psLocation) ctx.psLocation.value = null;
    return false;
  }
  const verb = segment.match(
    /^\s*(?:[&.]\s*)?(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(set-location|push-location|pop-location|sl|cd|chdir|pushd|popd)(?=\s|$)/i,
  );
  if (!verb?.[1]) return false;
  const verbName = verb[1].toLowerCase();
  if (
    verbName !== "set-location" &&
    verbName !== "push-location" &&
    verbName !== "pop-location" &&
    (ctx.psAliases?.has(verbName) || ctx.psRemovedAliases?.has(verbName))
  ) {
    return false;
  }
  if (/>>?/.test(segment)) return false;
  const holder = ctx.psLocation;
  if (!holder) return true;
  if (verbName === "pop-location" || verbName === "popd") {
    if (holder.stack.length > 0) holder.value = holder.stack.pop();
    return true;
  }
  const tokens = splitArgTokens(
    segment.slice((verb.index ?? 0) + verb[0].length),
  );
  const args = parsePsArgs(
    tokens,
    ["path", "literalpath", "stackname"],
    ["passthru"],
  );
  const positional = [...args.positional].filter(
    (token) => !/^\/d$/i.test(token),
  );
  const rawTarget =
    args.named.get("path") ??
    args.named.get("literalpath") ??
    positional.shift() ??
    null;
  if (verbName === "push-location" || verbName === "pushd") {
    holder.stack.push(holder.value);
  }
  if (rawTarget === null) {
    // cd with no argument prints the directory under cmd and
    // goes home under PowerShell; neither is the WORKDIR.
    if (shell !== "cmd") holder.value = null;
    return true;
  }
  const workdir = state.workdirUnknown ? undefined : state.workdir || undefined;
  const target =
    args.unknown || positional.length > 0
      ? null
      : literalCallArg(rawTarget, ctx.psVars, state.vars, workdir);
  if (target === null || target === "" || target.startsWith("~")) {
    holder.value = null;
    return true;
  }
  if (/^[a-z]:[\\/]/i.test(target) || /^\\\\/.test(target)) {
    holder.value = target;
    return true;
  }
  if (/^[\\/]/.test(target)) {
    const drive = workdir?.match(/^[a-z]:/i)?.[0];
    holder.value = drive ? drive + target : null;
    return true;
  }
  if (/^[a-z]:/i.test(target) || !workdir) {
    holder.value = null;
    return true;
  }
  holder.value = combinePathParts([workdir, target]);
  return true;
}

/**
 * A [scriptblock]::Create(<literal>).Invoke() (or the same
 * scriptblock handed to Invoke-Command/iex, or called with &) is
 * analyzed as the commands it runs, like a literal { ... } block.
 * An invoked Create whose payload cannot be derived is opaque. A
 * Create that is never invoked runs nothing. Returns true when an
 * invoked Create was handled here.
 */
function processScriptBlockCreate(
  state: StageState,
  segment: string,
  ctx: SegmentContext,
): boolean {
  const occurrences = [
    ...segment.matchAll(
      /\[\s*(?:system\.management\.automation\.)?scriptblock\s*\]\s*::\s*create\s*\(/gi,
    ),
  ];
  if (occurrences.length === 0) return false;
  const handedToVerb =
    /(?:^|[\s({;|&=])(?:invoke-command|icm|invoke-expression|iex|foreach-object|start-job|start-threadjob)\b/i.test(
      segment,
    ) || /^\s*[&.]\s*\(/.test(segment);
  let handled = false;
  for (const match of occurrences) {
    const open = (match.index ?? 0) + match[0].length - 1;
    const call = parseCallArgs(segment, open);
    if (!call) {
      markOpaque(state);
      return true;
    }
    const after = segment.slice(call.end + 1);
    const invoked =
      handedToVerb ||
      /^\s*\)?\s*\.\s*(invoke|invokereturnasis)\s*\(/i.test(after);
    if (!invoked) continue;
    handled = true;
    const payload = literalCallArg(call.args[0] ?? "", ctx.psVars);
    if (payload === null || (ctx.encodedDepth ?? 0) >= 5) {
      markOpaque(state);
    } else if (payload.trim() !== "") {
      processChain(state, payload.replace(/\r?\n/g, " ; "), {
        ...ctx,
        shell: "powershell",
        encodedDepth: (ctx.encodedDepth ?? 0) + 1,
        pipelineValues: undefined,
      });
    }
  }
  return handled;
}

/**
 * A segment that only reads: [IO.File]::Exists / ReadAllText and
 * friends, Test-Path, or a bare Get-Item / Resolve-Path /
 * Get-Location listing, optionally assigned. An underivable
 * builder or variable inside such a segment writes nothing, so
 * it does not block a safe verdict.
 */
function isReadOnlySegment(segment: string): boolean {
  const trimmed = segment.trim();
  if (
    /^(\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?\[\s*(?:system\.)?io\s*\.\s*(?:file|directory)\s*\]\s*::\s*(?:exists|readalltext|readalllines|readallbytes|openread|opentext|getattributes|getlastwritetime|getcreationtime)\s*\(/i.test(
      trimmed,
    )
  ) {
    return true;
  }
  return /^(?:test-path|get-item|get-childitem|gi|gci|resolve-path|rvpa|get-location|gl|pwd|get-variable|gv|get-content|gc|cat|type|ls|dir)\b/i.test(
    trimmed,
  );
}

/**
 * A variable reference outside single quotes that substitution
 * could not derive (an unknown prefix variable, $PWD with no
 * known WORKDIR, a member of an underivable value). In a segment
 * touching the patch state such a reference may name any file.
 */
function hasUnknownPsVar(segment: string): boolean {
  let quote: string | null = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i] ?? "";
    if (quote === "'") {
      if (ch === "'") {
        if (segment[i + 1] === "'") i += 1;
        else quote = null;
      }
      continue;
    }
    if (ch === "'" && quote === null) {
      quote = "'";
      continue;
    }
    if (ch === '"') {
      quote = quote === '"' ? null : '"';
      continue;
    }
    if (ch !== "$") continue;
    const name = segment
      .slice(i)
      .match(/^\$\{?([A-Za-z_][A-Za-z0-9_]*)/)?.[1]
      ?.toLowerCase();
    if (!name) continue;
    if (name === "null" || name === "true" || name === "false") continue;
    return true;
  }
  return false;
}

/**
 * Substitute known PowerShell variables in a segment, quote-aware:
 * a double-quoted string interpolates the raw value
 * ("$a\app\update.msu" with $a='C:' names that path, in shell,
 * single-quote-outer and exec-form wrappers alike), single quotes
 * are literal, and everywhere else the quoted literal stands in
 * argument position. A member access ($f.Value, $f.FullName) and
 * an array index ($a[0]) derive from the recorded value. A
 * variable that cannot be derived stays in place, so the caller
 * blocks a safe verdict in a segment touching the patch state.
 */
function substitutePsVars(
  segment: string,
  psVars: Map<string, PsVar>,
  workdir?: string,
): string {
  const quoteLiteral = (value: string): string =>
    "'" + value.replace(/'/g, "''") + "'";
  const memberValue = (value: string, member: string): string => {
    const kind = member.toLowerCase();
    if (kind === "name") return baseName(value);
    if (kind === "directoryname") {
      const at = Math.max(value.lastIndexOf("\\"), value.lastIndexOf("/"));
      return at > 0 ? value.slice(0, at) : "";
    }
    if (kind === "extension") {
      return baseName(value).match(/\.[^.]*$/)?.[0] ?? "";
    }
    return value;
  };
  let out = "";
  let quote: string | null = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i] ?? "";
    if (quote === "'") {
      out += ch;
      if (ch === "'") {
        if (segment[i + 1] === "'") {
          out += "'";
          i += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (ch === "'" && quote === null) {
      quote = "'";
      out += ch;
      continue;
    }
    if (ch === '"') {
      quote = quote === '"' ? null : '"';
      out += ch;
      continue;
    }
    if (ch !== "$") {
      out += ch;
      continue;
    }
    const tail = segment.slice(i);
    // A $(...) subexpression inside a double-quoted string
    // executes: "$($a)\app\update.msu" interpolates $a, and
    // the cast / .ToString() forms name the same string.
    if (quote === '"' && tail.startsWith("$(")) {
      const end = balancedParenEnd(tail.slice(1));
      if (end > 0) {
        const value = strictLiteralExpr(
          tail.slice(2, 1 + end - 1),
          psVars,
          undefined,
          workdir,
        );
        if (value !== null && !/["$`]/.test(value)) {
          out += value;
          i += 1 + end - 1;
          continue;
        }
      }
    }
    const sub =
      quote === '"'
        ? tail.match(
            /^\$\(\s*\$(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*\.\s*(value|fullname|path|providerpath|name|directoryname|extension))?\s*\)/i,
          )
        : null;
    const ref =
      sub ??
      tail.match(
        /^\$(?:\{(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*)\}|(?:(?:script|global|local|private|variable):)?([A-Za-z_][A-Za-z0-9_]*))/i,
      );
    const name = (ref?.[1] ?? ref?.[2] ?? "").toLowerCase();
    if (!ref || name === "") {
      out += ch;
      continue;
    }
    if (name === "pwd" && workdir) {
      // $PWD and $PWD.Path name the current location; a member
      // suffix is consumed with the reference.
      const member = tail
        .slice(ref[0].length)
        .match(
          /^\s*\.\s*(?:(?:path|providerpath)(?:\s*\.\s*tostring\s*\(\s*\))?|tostring\s*\(\s*\))/i,
        );
      const consumed = ref[0].length + (sub ? 0 : (member?.[0].length ?? 0));
      out += quote === '"' ? workdir : quoteLiteral(workdir);
      i += consumed - 1;
      continue;
    }
    const known = psVars.get(name);
    if (quote === '"') {
      const raw =
        known?.kind === "string"
          ? sub?.[2]
            ? memberValue(known.value, sub[2])
            : known.value
          : known?.kind === "array" && !sub
            ? known.items.join(" ")
            : null;
      if (raw === null || /["$`]/.test(raw)) {
        out += ch;
        continue;
      }
      out += raw;
      i += ref[0].length - 1;
      continue;
    }
    const after = tail.slice(ref[0].length);
    const member = after.match(
      /^\s*\.\s*(value|fullname|path|providerpath|name|directoryname|extension)(?:\s*\.\s*tostring\s*\(\s*\))?\b/i,
    );
    if (member?.[1]) {
      if (known?.kind !== "string") {
        out += ch;
        continue;
      }
      out += quoteLiteral(memberValue(known.value, member[1]));
      i += ref[0].length + member[0].length - 1;
      continue;
    }
    // $a.ToString() names the string form of $a, like the
    // bare variable and every builder form.
    const toString = after.match(/^\s*\.\s*tostring\s*\(\s*\)/i);
    if (toString) {
      if (known?.kind !== "string") {
        out += ch;
        continue;
      }
      out += quoteLiteral(known.value);
      i += ref[0].length + toString[0].length - 1;
      continue;
    }
    const index = after.match(/^\s*\[\s*(-?\d+)\s*\]/);
    if (index?.[1] !== undefined) {
      const at = Number(index[1]);
      // Only an array index derives: a string index is one
      // character, and a one-item @(...) assignment records as a
      // string here, so $a[0] on a string stays underivable and
      // blocks a safe verdict instead of naming that character.
      const item =
        known?.kind === "array"
          ? known.items[at < 0 ? known.items.length + at : at]
          : undefined;
      if (item === undefined) {
        out += ch;
        continue;
      }
      out += quoteLiteral(item);
      const indexToString = after
        .slice(index[0].length)
        .match(/^\s*\.\s*tostring\s*\(\s*\)/i);
      i +=
        ref[0].length + index[0].length + (indexToString?.[0].length ?? 0) - 1;
      continue;
    }
    if (/^\s*[.:[]/.test(after)) {
      out += ch;
      continue;
    }
    if (known?.kind === "string") {
      out += quoteLiteral(known.value);
      i += ref[0].length - 1;
      continue;
    }
    if (known?.kind === "array") {
      out += known.items.map(quoteLiteral).join(",");
      i += ref[0].length - 1;
      continue;
    }
    out += ch;
  }
  return out;
}

/**
 * The value a function or scriptblock returns when invoked in
 * expression position: function p { 'C:\app\update.msu' } used as
 * ri (p) deletes that path, and the $env: form derives the same
 * way. Statements before the returned expression run for their
 * side effects in a cloned variable scope. Null when the return
 * value cannot be derived; the caller blocks a safe verdict in a
 * segment touching the patch state.
 */
function evaluateFunctionReturn(
  state: StageState,
  fn: PsFunction,
  argTokens: string[],
  ctx: SegmentContext,
): string | null {
  if ((ctx.callDepth ?? 0) >= 10) return null;
  const workdir = state.workdirUnknown ? undefined : state.workdir || undefined;
  const psVars = new Map(ctx.psVars ?? new Map<string, PsVar>());
  const body = bindPsFunction(fn, argTokens, psVars);
  const { segments } = splitCommandsWithOps(body);
  if (segments.length === 0) return null;
  const last = (segments[segments.length - 1] ?? "").trim();
  const returnMatch = last.match(/^return(?:\s+([\s\S]*))?$/i);
  const expr = returnMatch ? (returnMatch[1] ?? "") : last;
  const preceding = segments.slice(0, -1);
  if (preceding.length > 0) {
    processChain(state, preceding.join(" ; "), {
      ...ctx,
      psVars,
      callDepth: (ctx.callDepth ?? 0) + 1,
      pipelineValues: undefined,
    });
  }
  if (expr.trim() === "") return null;
  const innerCtx: SegmentContext = {
    ...ctx,
    psVars,
    callDepth: (ctx.callDepth ?? 0) + 1,
    pipelineValues: undefined,
  };
  const folded = foldBuilderExpressions(state, expr, innerCtx);
  if (folded.opaque) return null;
  const derived = strictLiteralExpr(folded.text, psVars, state.vars, workdir);
  if (derived !== null) return derived;
  // A bare call to another defined function returns its value.
  const call = folded.text
    .trim()
    .match(/^(?:[&.]\s*)?([A-Za-z][A-Za-z0-9_-]*)([\s\S]*)$/);
  const callee = call?.[1]
    ? ctx.psFunctions?.get(call[1].toLowerCase())
    : undefined;
  if (callee !== undefined) {
    return evaluateFunctionReturn(
      state,
      callee,
      splitArgTokens(call?.[2] ?? ""),
      innerCtx,
    );
  }
  return null;
}

/**
 * Fold builder expressions in a segment to the quoted literal
 * they return: (Resolve-Path 'C:\app\update.msu'),
 * ((Get-Item env:SystemDrive).Value + '\app\update.msu'),
 * ((Get-Location).Path + '\update.msu'), $PWD.Path, and a defined
 * function invoked in expression position, ri (p). A builder
 * whose value cannot be derived is left in place and reported
 * opaque; the caller blocks a safe verdict when the segment
 * touches the patch state, exactly as for an unresolved static
 * builder. Quoted text is left alone, except a $(...)
 * subexpression inside a double-quoted string, which executes.
 */
function foldBuilderExpressions(
  state: StageState,
  segment: string,
  ctx: SegmentContext,
): { text: string; opaque: boolean } {
  const psVars = ctx.psVars ?? new Map<string, PsVar>();
  const psFunctions = ctx.psFunctions ?? new Map<string, PsFunction>();
  const workdir = state.workdirUnknown ? undefined : state.workdir || undefined;
  let opaque = false;
  const quoteLiteral = (value: string): string =>
    "'" + value.replace(/'/g, "''") + "'";

  const evaluateInner = (inner: string): string | null | undefined => {
    // Undefined: not a builder expression at all. Null: a builder
    // whose returned value cannot be derived.
    const trimmed = inner.trim();
    const scriptBlock = trimmed.match(/^&\s*\{([\s\S]*)\}\s*([\s\S]*)$/);
    if (scriptBlock?.[1] !== undefined) {
      return evaluateFunctionReturn(
        state,
        extractPsFunction(scriptBlock[1], undefined, psVars),
        splitArgTokens(scriptBlock[2] ?? ""),
        ctx,
      );
    }
    // A [string] cast, a $(...) subexpression and a
    // .ToString() suffix name the string form of the builder
    // or variable they wrap, in every position.
    const cast = trimmed.match(
      /^\[\s*(?:system\.)?string\s*\]\s*(?!::)([\s\S]+)$/i,
    );
    if (cast?.[1]) {
      return (
        evaluateInner(cast[1]) ??
        strictLiteralExpr(cast[1], psVars, state.vars, workdir)
      );
    }
    const subExpr = trimmed.match(/^\$\(([\s\S]*)\)$/);
    if (
      subExpr?.[1] !== undefined &&
      balancedParenEnd(trimmed.slice(1)) === trimmed.length - 1
    ) {
      return (
        evaluateInner(subExpr[1]) ??
        strictLiteralExpr(subExpr[1], psVars, state.vars, workdir) ??
        deriveBuilderExpression(subExpr[1], psVars, state.vars, workdir)
      );
    }
    if (/\.\s*tostring\s*\(\s*\)$/i.test(trimmed)) {
      const base = trimmed.replace(/\.\s*tostring\s*\(\s*\)$/i, "");
      const value =
        evaluateInner(base) ??
        strictLiteralExpr(trimmed, psVars, state.vars, workdir) ??
        deriveBuilderExpression(trimmed, psVars, state.vars, workdir);
      if (value !== undefined) return value;
    }
    const call = trimmed.match(
      /^(?:[&.]\s*)?([A-Za-z][A-Za-z0-9_-]*)([\s\S]*)$/,
    );
    const fn = call?.[1] ? psFunctions.get(call[1].toLowerCase()) : undefined;
    if (fn !== undefined) {
      return evaluateFunctionReturn(
        state,
        fn,
        splitArgTokens(call?.[2] ?? ""),
        ctx,
      );
    }
    if (
      BUILDER_BARE_RE.test(trimmed) ||
      (BUILDER_GATE_RE.test(trimmed) &&
        (!trimmed.startsWith("(") ||
          splitParenMember(trimmed)?.end === trimmed.length)) ||
      /^\$(?:\{pwd\}?|pwd\b)/i.test(trimmed)
    ) {
      return deriveBuilderExpression(trimmed, psVars, state.vars, workdir);
    }
    // An operator-built string ('update.txt' -replace
    // 'txt','msu', '{0}' -f 'app') folds to the value the
    // operator returns, like a builder; one that cannot be
    // derived is opaque and blocks a safe verdict in a segment
    // touching the patch state.
    const operatorValue = deriveOperatorExpr(
      trimmed,
      psVars,
      state.vars,
      workdir,
    );
    if (operatorValue !== undefined) return operatorValue;
    if (trimmed.startsWith("(")) {
      // A parenthesized builder with a member chain, one
      // level in: ((Get-Variable a).Value.ToString()),
      // ((gl).Path). A builder that cannot be derived is
      // opaque; any other parenthesized expression is left
      // for the concatenation handling downstream.
      const derived =
        deriveBuilderExpression(trimmed, psVars, state.vars, workdir) ??
        strictLiteralExpr(trimmed, psVars, state.vars, workdir);
      if (derived !== null) return derived;
      return new RegExp("\\b(?:" + BUILDER_VERBS + ")\\b", "i").test(trimmed)
        ? null
        : undefined;
    }
    return undefined;
  };

  // An assignment whose right-hand side is a bare builder or
  // function call: $a = p, $a = Resolve-Path 'C:\app\update.msu',
  // $a = Get-Location. Folding it records the returned literal
  // as the variable value, like the parenthesized form.
  const assignment = segment.match(
    /^(\s*\$(?:\{[^}]+\}|(?:(?:script|global|local|private|variable):)?[A-Za-z_][A-Za-z0-9_]*)\s*\+?=\s*)([\s\S]+)$/i,
  );
  if (assignment?.[1] && assignment[2]) {
    const rhs = assignment[2].trim();
    if (!rhs.startsWith("(") && !rhs.startsWith("{") && !rhs.startsWith("@")) {
      const value = evaluateInner(rhs);
      if (value !== undefined) {
        if (value === null) {
          opaque = true;
        } else {
          return { text: assignment[1] + quoteLiteral(value), opaque };
        }
      }
    }
  }

  let out = "";
  let i = 0;
  while (i < segment.length) {
    const ch = segment[i] ?? "";
    if (ch === "'") {
      const end = segment.indexOf("'", i + 1);
      const stop = end < 0 ? segment.length : end + 1;
      out += segment.slice(i, stop);
      i = stop;
      continue;
    }
    if (ch === '"') {
      // Copy the double-quoted string, folding any $(...) builder
      // subexpression inside it to the value it returns.
      let j = i + 1;
      let copied = '"';
      while (j < segment.length && segment[j] !== '"') {
        if (segment.startsWith("$(", j)) {
          const end = balancedParenEnd(segment.slice(j + 1));
          if (end > 0) {
            const expr = segment.slice(j + 2, j + 1 + end - 1);
            const value =
              evaluateInner(expr) ??
              strictLiteralExpr(expr, psVars, state.vars, workdir) ??
              deriveBuilderExpression(expr, psVars, state.vars, workdir);
            if (value === null || value === undefined) {
              // A subexpression that cannot be derived may
              // name any file; it blocks a safe verdict in a
              // segment touching the patch state.
              opaque = true;
              copied += segment.slice(j, j + 1 + end);
            } else {
              copied += value;
            }
            j += 1 + end;
            continue;
          }
          opaque = true;
        }
        copied += segment[j] ?? "";
        j += 1;
      }
      copied += j < segment.length ? '"' : "";
      out += copied;
      i = j + 1;
      continue;
    }
    if (ch === "$" && /^\$(?:\{pwd\}|pwd\b)/i.test(segment.slice(i))) {
      const pwdMatch = segment
        .slice(i)
        .match(
          /^\$(?:\{pwd\}|pwd)(?:\s*\.\s*(?:(?:path|providerpath)(?:\s*\.\s*tostring\s*\(\s*\))?|tostring\s*\(\s*\)))?/i,
        );
      if (pwdMatch) {
        if (workdir) out += quoteLiteral(workdir);
        else {
          opaque = true;
          out += pwdMatch[0];
        }
        i += pwdMatch[0].length;
        continue;
      }
    }
    if (segment.startsWith("$(", i)) {
      const end = balancedParenEnd(segment.slice(i + 1));
      if (end > 0) {
        const expr = segment.slice(i + 2, i + 1 + end - 1);
        const value =
          evaluateInner(expr) ??
          strictLiteralExpr(expr, psVars, state.vars, workdir) ??
          deriveBuilderExpression(expr, psVars, state.vars, workdir);
        if (value !== null && value !== undefined) {
          out += quoteLiteral(value);
          i += 1 + end;
          continue;
        }
        if (
          new RegExp("\\b(?:" + BUILDER_VERBS + ")\\b", "i").test(expr) ||
          /\$[A-Za-z_]/.test(expr)
        ) {
          opaque = true;
          out += segment.slice(i, i + 1 + end);
          i += 1 + end;
          continue;
        }
      }
    }
    if (ch === "(") {
      const group = splitParenMember(segment.slice(i));
      if (group) {
        const whole = segment.slice(i, i + group.end);
        let value = evaluateInner(group.core);
        if (value !== undefined && group.member !== null) {
          // A member on a builder result: (Resolve-Path ...).Path
          // and (Get-Item env:X).Value derive through the builder
          // expression as a whole; a function return only keeps
          // its string form.
          const viaBuilder = deriveBuilderExpression(
            whole,
            psVars,
            state.vars,
            workdir,
          );
          value =
            viaBuilder !== null
              ? viaBuilder
              : group.member === "tostring"
                ? value
                : null;
        }
        if (value !== undefined) {
          if (value === null) {
            opaque = true;
            out += whole;
          } else if (
            group.member === null &&
            /[A-Za-z0-9_\]]$/.test(segment.slice(0, i).trimEnd())
          ) {
            // A method-call argument keeps its call parentheses:
            // [IO.File]::Delete(('...' -replace 'txt','msu'))
            // folds to Delete('...'), never Delete'...'. A
            // cmdlet argument ri ('...') keeps them too and
            // unwraps in the concatenation normalization after.
            out += "(" + quoteLiteral(value) + ")";
          } else {
            out += quoteLiteral(value);
          }
          i += whole.length;
          continue;
        }
      }
    }
    out += ch;
    i += 1;
  }
  return { text: out, opaque };
}

/**
 * Process one command segment against the stage net state, in order:
 * file writes update bindings, an uninstall negates an earlier install
 * of the same KB (or every install when its target is unidentifiable),
 * and only a net install verb bound to a KB or a still-bound package
 * file counts. Echo narration never installs and never negates.
 */
function processSegment(
  state: StageState,
  segmentRaw: string,
  ctx: SegmentContext = PROVEN,
): void {
  // A Set-Location / cd earlier in this process moves the
  // current location away from the stage WORKDIR: relative
  // paths, Get-Location/gl/pwd, $PWD and Resolve-Path of a
  // relative path all resolve there for this segment, and the
  // stage WORKDIR is restored afterwards so a later RUN or COPY
  // still resolves against it.
  const location = ctx.psLocation?.value;
  if (location === undefined) {
    processSegmentInner(state, segmentRaw, ctx);
    return;
  }
  const savedWorkdir = state.workdir;
  const savedUnknown = state.workdirUnknown;
  state.workdir = location ? normalizePath(location, "") : "";
  state.workdirUnknown = location === null;
  try {
    processSegmentInner(state, segmentRaw, ctx);
  } finally {
    state.workdir = savedWorkdir;
    state.workdirUnknown = savedUnknown;
  }
}

function processSegmentInner(
  state: StageState,
  segmentRaw: string,
  ctx: SegmentContext = PROVEN,
): void {
  let segment = segmentRaw.trim();
  if (segment === "") return;

  // PowerShell backtick escapes (wu`sa.exe, /un`install, r`ni) are
  // unescaped first, so the verb and arguments are analyzed as the
  // command that actually runs. A backtick form that cannot be
  // resolved in a segment touching the patch state is opaque and
  // blocks a safe verdict instead of passing unexamined.
  const unescaped = unescapeBackticks(segment);
  segment = unescaped.text;
  if (
    unescaped.unresolved &&
    /\/uninstall\b|\/kb:|\.(msu|cab)\b|\bKB\d{7}\b/i.test(segment) &&
    !/^\s*(echo|write-host|write-output|printf)\b/i.test(segment)
  ) {
    markOpaque(state);
    return;
  }

  // Shell-level variables (%VAR% under cmd, $env:VAR under
  // PowerShell) resolve from ARG/ENV literals, like Dockerfile
  // substitution already applied to the instruction.
  const shell = ctx.shell ?? (state.shellPowershell ? "powershell" : "cmd");
  // An escaped double quote inside a -Command string is the
  // quote the inner PowerShell process sees:
  // ri \"$env:SystemDrive\app\update.msu\" deletes that path.
  if (shell === "powershell") segment = segment.replace(/\\"/g, '"');
  segment = expandShellVars(state, segment, shell);
  segment = normalizeStringConcat(
    segment,
    state.vars,
    ctx.psVars,
    state.workdirUnknown ? undefined : state.workdir || undefined,
  );

  // Unwrap powershell/cmd wrappers so inner commands keep their order.
  const wrapper = segment.match(
    /^(?:[&.]\s*)?(?:powershell|pwsh)(\.exe)?\b[^"']*-(?:command|comman|comma|comm|com|co|c)\s+(.*)$/i,
  );
  const bareWrapper = wrapper
    ? null
    : segment.match(
        /^(?:[&.]\s*)?(?:powershell|pwsh)(\.exe)?(?:\s+-(?:noprofile|noninteractive|nologo|mta|sta|executionpolicy\s+\S+|windowstyle\s+\S+|version\s+\S+))*\s+(?![-])(.*)$/i,
      );
  const cmdWrapper = segment.match(
    /^(?:[&.]\s*)?cmd(\.exe)?\s+\/[ck]\s+(.*)$/i,
  );
  const inner = wrapper?.[2] ?? bareWrapper?.[2] ?? cmdWrapper?.[2];
  if (inner !== undefined) {
    // Escaped quotes inside the wrapper string are quotes for
    // the inner process, not the wrapper delimiters:
    // -Command "ri \"$env:SystemDrive\app\update.msu\"".
    const shielded = inner.replace(/\\"/g, "\ue020");
    const quoted =
      shielded.match(/^"([\s\S]*)"$/) ?? shielded.match(/^'([\s\S]*)'$/);
    const body = (quoted?.[1] ?? shielded).replace(/\ue020/g, '"');
    processChain(state, body, {
      ...ctx,
      shell: wrapper || bareWrapper ? "powershell" : "cmd",
      psVars: undefined,
      psFunctions: undefined,
      psAliases: undefined,
      psRemovedAliases: undefined,
      psLocation: ctx.psLocation
        ? { value: ctx.psLocation.value, stack: [] }
        : undefined,
      pipelineValues: undefined,
    });
    return;
  }

  // A conditional or error-swallowing segment (`if exist ... wusa`,
  // `if (Test-Path ...) { wusa }`, try/catch, SilentlyContinue) does
  // not prove its install ran or succeeded.
  if (
    /^\s*(if|try)\b/i.test(segment) ||
    /\bcatch\b/i.test(segment) ||
    /-erroraction\s+silentlycontinue/i.test(segment)
  ) {
    ctx = { ...ctx, installUnproven: true, writeUnproven: true };
  }

  if (CLASSIC_TOKEN.test(segment)) state.stage.installsClassic = true;

  // Echo narration: only its redirection side effect is real. An
  // echo verb inside a quoted literal (iex 'Write-Host hello') is
  // payload text, not narration, so only matches outside quotes
  // count; the same applies to a comment marker inside quotes.
  const outsideQuotes = (pattern: RegExp): number => {
    const global = new RegExp(pattern.source, pattern.flags + "g");
    for (const match of segment.matchAll(global)) {
      const at = match.index ?? 0;
      let quote: string | null = null;
      let depth = 0;
      for (let i = 0; i < at; i++) {
        const ch = segment[i] ?? "";
        if (quote) {
          if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === "{" || ch === "(" || ch === "[") {
          depth += 1;
        } else if (ch === "}" || ch === ")" || ch === "]") {
          depth = Math.max(0, depth - 1);
        }
      }
      if (quote === null && depth === 0) return at;
    }
    return -1;
  };
  const echoAt = outsideQuotes(ECHO_TOKEN);
  if (echoAt >= 0) {
    const beforeEcho = segment.slice(0, echoAt).trim();
    // Set-Alias zap Write-Host names the echo verb as its target;
    // that is a definition argument, not narration.
    const aliasTarget =
      /^(?:[&.]\s*)?(?:(?:[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+\\)?)?(set-alias|new-alias|sal|nal)\s+\S+$/i.test(
        beforeEcho,
      );
    if (aliasTarget) {
      // fall through with the whole segment
    } else if (beforeEcho === "") {
      processFileWrite(
        state,
        segment,
        ctx.writeUnproven,
        ctx.pipelineValues,
        ctx.psVars,
      );
      return;
    } else {
      segment = beforeEcho;
    }
  }
  const commentAt = outsideQuotes(/\s#/);
  if (commentAt >= 0) segment = segment.slice(0, commentAt);

  // A verb built by string concatenation (& ('wu'+'sa.exe') ...)
  // runs as the joined command; analyze it as such. A leading
  // parenthesized or quoted literal verb is the verb itself.
  segment = normalizeStringConcat(
    segment,
    state.vars,
    ctx.psVars,
    state.workdirUnknown ? undefined : state.workdir || undefined,
  );
  segment = segment.replace(
    /^\s*\(\s*(['"])([A-Za-z0-9_.\\/:~-]+)\1\s*\)(?=\s|$)/,
    "$2",
  );
  segment = segment.replace(/^\s*(['"])([A-Za-z0-9_.\\/:~-]+)\1(?=\s)/, "$2");

  segment = segment.replace(
    /^(\s*[&.]\s*)(['"])([A-Za-z0-9_.\\/:~-]+)\2(?=\s|$)/,
    "$1$3",
  );

  // PowerShell literal assignments and function definitions in this
  // process are recorded so a later splat (@p), scriptblock
  // invocation or function call is analyzed as the command that
  // actually runs. An assignment whose right-hand side is a command
  // still executes that command.
  const psVars = ctx.psVars ?? new Map<string, PsVar>();
  const psFunctions = ctx.psFunctions ?? new Map<string, PsFunction>();
  const psAliases = ctx.psAliases ?? new Map<string, string | null>();
  const psRemovedAliases = ctx.psRemovedAliases ?? new Set<string>();
  ctx = { ...ctx, psVars, psFunctions, psAliases, psRemovedAliases };
  const functionDef = segment.match(
    /^\s*function\s+([A-Za-z][A-Za-z0-9_-]*)\s*/i,
  );
  if (functionDef?.[1]) {
    let rest = segment.slice(functionDef[0].length);
    let parenDecls: string[] | undefined;
    if (rest.startsWith("(")) {
      const call = parseCallArgs(rest, 0);
      if (call) {
        parenDecls = call.args;
        rest = rest.slice(call.end + 1);
      }
    }
    const blocks = bracedBlocks(rest);
    if (blocks.length > 0 && rest.trimStart().startsWith("{")) {
      psFunctions.set(
        functionDef[1].toLowerCase(),
        extractPsFunction(blocks[0]?.body ?? "", parenDecls, psVars),
      );
      return;
    }
  }
  // Set-Item/New-Item function:zap { ... } and $function:zap = { ... }
  // define the same function in this process.
  const functionItem =
    segment.match(
      /^\s*(?:[&.]\s*)?(?:set-item|si|new-item|ni)\b[\s\S]*?\bfunction:([A-Za-z][A-Za-z0-9_-]*)/i,
    ) ?? segment.match(/^\s*\$function:([A-Za-z][A-Za-z0-9_-]*)\s*=/i);
  if (functionItem?.[1]) {
    const blocks = bracedBlocks(segment);
    if (blocks.length > 0) {
      psFunctions.set(
        functionItem[1].toLowerCase(),
        extractPsFunction(blocks[0]?.body ?? "", undefined, psVars),
      );
      return;
    }
  }
  // Builder expressions fold to the literal they return before
  // assignment recording and verb analysis: ri (Resolve-Path
  // 'C:\app\update.msu'), ri ((Get-Item env:SystemDrive).Value +
  // '\app\update.msu'), ri ((Get-Location).Path + '\update.msu')
  // and ri (p) for a defined function p all name that path. A
  // builder that cannot be derived blocks a safe verdict in a
  // segment touching the patch state; a read-only segment
  // ([IO.File]::Exists over an underivable builder) writes
  // nothing and does not.
  const foldedBuilders = foldBuilderExpressions(state, segment, ctx);
  segment = foldedBuilders.text;
  if (
    foldedBuilders.opaque &&
    !isReadOnlySegment(segment) &&
    (KNOWN_PATCH_VERB.test(segment) ||
      /\/uninstall\b|\/kb:|\.(msu|cab)\b|\bKB\d{7}\b/i.test(segment))
  ) {
    markOpaque(state);
    return;
  }
  segment = normalizeStringConcat(
    segment,
    state.vars,
    psVars,
    state.workdirUnknown ? undefined : state.workdir || undefined,
  );
  const assignment = recordPsAssignment(
    segment,
    psVars,
    state.vars,
    state.workdirUnknown ? undefined : state.workdir || undefined,
  );
  if (assignment === null) return;
  if (assignment !== undefined) {
    if ((ctx.encodedDepth ?? 0) >= 10) {
      markOpaque(state);
      return;
    }
    processSegment(state, assignment, {
      ...ctx,
      encodedDepth: (ctx.encodedDepth ?? 0) + 1,
      pipelineValues: undefined,
    });
    return;
  }
  // A known literal string/array variable names its value:
  // $p='C:\\other\\x.msu'; ri $p deletes elsewhere and keeps a
  // bound file proven, while ri "$a\\app\\update.msu" with
  // $a='C:' interpolates the prefix and deletes the bound file.
  // A member access ($f.Delete()) keeps the variable form for
  // the .NET receiver handling.
  segment = substitutePsVars(
    segment,
    psVars,
    state.workdirUnknown ? undefined : state.workdir || undefined,
  );
  const splat = expandSplats(segment, psVars);
  if (splat.opaque) {
    markOpaque(state);
    return;
  }
  segment = splat.text;
  // Substitution can complete a concatenation or a builder
  // argument (a prefix held in a variable, ri ($a +
  // '\app\update.msu') with $a='C:'), so fold and join again:
  // the derived path lands in the same position as the inline
  // form, in every path position.
  segment = normalizeStringConcat(
    segment,
    state.vars,
    psVars,
    state.workdirUnknown ? undefined : state.workdir || undefined,
  );
  const refoldedBuilders = foldBuilderExpressions(state, segment, ctx);
  segment = refoldedBuilders.text;
  if (
    refoldedBuilders.opaque &&
    !isReadOnlySegment(segment) &&
    (KNOWN_PATCH_VERB.test(segment) ||
      /\/uninstall\b|\/kb:|\.(msu|cab)\b|\bKB\d{7}\b/i.test(segment))
  ) {
    markOpaque(state);
    return;
  }
  segment = normalizeStringConcat(
    segment,
    state.vars,
    psVars,
    state.workdirUnknown ? undefined : state.workdir || undefined,
  );

  // An alias defined earlier in this process runs its target verb:
  // rewrite the invocation to that verb so every later check sees
  // the command that actually runs. An alias whose target cannot
  // be derived is opaque and blocks a safe verdict. A definition
  // itself runs nothing.
  if (processAliasDefinition(state, segment, ctx)) return;
  // Set-Variable/sv records the variable a later Get-Variable
  // reads, and Set-Location/cd moves the location a later
  // Get-Location/gl/pwd or relative path resolves at.
  if (processVariableDefinition(state, segment, ctx)) return;
  if (processLocationChange(state, segment, ctx, shell)) return;
  const aliasUse = segment.match(
    /^(\s*(?:[&.]\s*)?)([A-Za-z%][A-Za-z0-9_-]*)(?=[\s|;]|$)/,
  );
  if (
    aliasUse?.[2] &&
    !psAliases.has(aliasUse[2].toLowerCase()) &&
    psRemovedAliases.has(aliasUse[2].toLowerCase()) &&
    !/>>?/.test(segment)
  ) {
    // The alias was removed earlier in this process and not
    // redefined: the command is not found and runs nothing.
    return;
  }
  if (aliasUse?.[2] && psAliases.has(aliasUse[2].toLowerCase())) {
    const resolved = resolveAliasTarget(aliasUse[2], psAliases, psFunctions);
    if (resolved === null) {
      markOpaque(state);
      return;
    }
    segment =
      (aliasUse[1] ?? "") +
      resolved +
      segment.slice((aliasUse[1] ?? "").length + aliasUse[2].length);
  }

  // An unresolved .NET static string/path builder, path
  // property or environment reference in a segment touching the
  // patch state may name any file: opaque, never a silent pass.
  // A resolved builder or $env: reference was already folded to
  // its literal above; what remains cannot be derived (an
  // unknown environment name, a user-profile SpecialFolder,
  // GetTempPath or GetCurrentDirectory with no known value).
  if (
    (/\[\s*(?:system\.)?(?:string|io\s*\.\s*path|io\s*\.\s*directory|environment)\s*\]\s*::\s*(?:concat|join|format|combine|getfullpath|changeextension|getextension|getfilenamewithoutextension|getenvironmentvariable|expandenvironmentvariables|getfolderpath|gettemppath|getcurrentdirectory|gettempfilename)\s*\(/i.test(
      segment,
    ) ||
      /\[\s*(?:system\.)?environment\s*\]\s*::\s*(?:systemdirectory|currentdirectory)\b/i.test(
        segment,
      ) ||
      /\$\{?env:[A-Za-z_]/i.test(segment) ||
      /%[A-Za-z_][A-Za-z0-9_()]*%/.test(segment)) &&
    !isReadOnlySegment(segment) &&
    (KNOWN_PATCH_VERB.test(segment) ||
      /\/uninstall\b|\/kb:|\.(msu|cab)\b|\bKB\d{7}\b/i.test(segment))
  ) {
    markOpaque(state);
    return;
  }
  if (processScriptBlockCreate(state, segment, ctx)) return;

  // Base64 payloads reaching execution and Invoke-Expression are
  // decoded/analyzed or block a safe verdict; they never pass
  // silently as an unexamined command.
  if (processBase64Payloads(state, segment, ctx)) return;
  if (processInvokeExpression(state, segment, ctx)) return;
  if (processScriptBlocks(state, segment, ctx)) return;

  // A variable that could not be derived in a segment touching
  // the patch state may name any file (an unknown prefix held in
  // a variable, ri ($a + '\app\update.msu') with $a underivable):
  // opaque, never a silent pass. A read-only segment writes
  // nothing and does not block a safe verdict.
  if (
    !isReadOnlySegment(segment) &&
    hasUnknownPsVar(segment) &&
    (KNOWN_PATCH_VERB.test(segment) ||
      /\/uninstall\b|\/kb:|\.(msu|cab)\b|\bKB\d{7}\b/i.test(segment))
  ) {
    markOpaque(state);
    return;
  }

  // A command invoked through a variable, a parenthesized
  // expression that did not resolve to a literal verb, or a
  // -join/format-built string in a segment that touches the patch
  // state cannot be proven benign: it blocks a safe verdict.
  const variableCommand =
    (/^\s*\$[A-Za-z_][A-Za-z0-9_]*(?::[A-Za-z_][A-Za-z0-9_]*)?\s+(?!=)/.test(
      segment,
    ) &&
      !/^\s*\$(null|true|false)\b/i.test(segment)) ||
    /^\s*%[A-Za-z_][A-Za-z0-9_]*%\s+/.test(segment);
  const touchesPatch = /\/uninstall\b|\/kb:|\.(msu|cab)\b|\bKB\d{7}\b/i.test(
    segment,
  );
  if (
    variableCommand ||
    (/^\s*(?:[&.]\s*)?\([\s\S]*?\)\s+(?:\/|[^\s]*\.(?:msu|cab)\b)/i.test(
      segment,
    ) &&
      touchesPatch) ||
    ((/-join\b/i.test(segment) || /\{\d+\}[^'"]*['"]\s*-f\s/i.test(segment)) &&
      touchesPatch)
  ) {
    markOpaque(state);
    return;
  }

  // PowerShell -EncodedCommand (and -enc/-e/-ec): decode the
  // base64 UTF-16LE payload and analyze it as a normal PowerShell
  // command, so an encoded uninstall negates, an encoded overwrite
  // clears bindings and an encoded classic feature counts. A
  // payload that cannot be decoded is opaque: it blocks a safe
  // verdict, like an unanalyzable heredoc.
  const encoded = findEncodedCommands(segment);
  if (encoded.length > 0) {
    for (const payload of encoded) {
      const decoded =
        (ctx.encodedDepth ?? 0) >= 5 ? null : decodeEncodedCommand(payload);
      if (decoded === null) {
        state.stage.opaqueUnproven = true;
        clearAllBindings(state);
      } else if (decoded.trim() !== "") {
        processChain(state, decoded.replace(/\r?\n/g, " ; "), {
          ...ctx,
          shell: "powershell",
          encodedDepth: (ctx.encodedDepth ?? 0) + 1,
          psVars: undefined,
          psFunctions: undefined,
          psAliases: undefined,
          psRemovedAliases: undefined,
          psLocation: ctx.psLocation
            ? { value: ctx.psLocation.value, stack: [] }
            : undefined,
          pipelineValues: undefined,
        });
      }
    }
    // Plain-text verbs outside the payload still run; only return
    // early when the encoded command is the whole segment.
    let stripped = segment;
    for (const payload of encoded) {
      if (payload) stripped = stripped.replace(payload, "");
    }
    if (!UNINSTALL_TOKEN.test(stripped) && !INSTALL_VERB.test(stripped)) {
      return;
    }
  }

  if (
    processFileWrite(
      state,
      segment,
      ctx.writeUnproven,
      ctx.pipelineValues,
      ctx.psVars,
    )
  ) {
    return;
  }

  if (UNINSTALL_TOKEN.test(segment)) {
    const explicit = [...segment.matchAll(/\bKB(\d{7})\b/gi)].map(
      (m) => "KB" + m[1],
    );
    const kbFlag = segment.match(/\/kb:?\s*(\d{7})\b/i);
    if (kbFlag?.[1]) explicit.push("KB" + kbFlag[1]);
    const articleFlag = segment.match(
      /-kbarticleid[:\s]\s*["']?(?:KB)?(\d{7})\b/i,
    );
    if (articleFlag?.[1]) explicit.push("KB" + articleFlag[1]);
    const boundTargets = packageFilesIn(segment)
      .map((file) => lookupBinding(state, file))
      .filter((kb): kb is string => kb !== undefined);
    const targets = [...new Set([...explicit, ...boundTargets])];
    if (targets.length > 0) {
      for (const kb of targets) removeInstall(state, kb);
    } else {
      // Unidentifiable uninstall target: it may remove the very KB
      // that was installed or baked into the fixed base tag, so no
      // install in this stage stays proven.
      for (const kb of [
        ...state.stage.kbInstalls,
        ...state.stage.unrecognizedKbs,
        ...state.stage.bakedInKbs,
      ]) {
        removeInstall(state, kb);
      }
    }
    return;
  }
  // msiexec /x removes an MSI product, never a KB package; it also
  // never installs one.
  if (/\bmsiexec(\.exe)?\s+\/x\b/i.test(segment)) return;

  const verb = segment.match(INSTALL_VERB);
  if (!verb || verb.index === undefined) return;
  if (/^(start-process|saps)$/i.test(verb[0])) {
    if (!/\bwusa(\.exe)?\b/i.test(segment) && !/\.(msu|cab)\b/i.test(segment)) {
      return;
    }
  }
  const afterVerb = segment.slice(verb.index);
  const kbs: string[] = [];
  for (const m of afterVerb.matchAll(/\bKB(\d{7})\b/gi)) {
    // A KB named inside a path through a variable that cannot be
    // derived proves nothing: that file may not be the KB package,
    // and its binding was already cleared conservatively.
    const at = m.index ?? 0;
    const tokenStart =
      Math.max(
        afterVerb.lastIndexOf(" ", at),
        afterVerb.lastIndexOf('"', at),
        afterVerb.lastIndexOf("'", at),
        afterVerb.lastIndexOf(";", at),
      ) + 1;
    const tokenEndMatch = afterVerb.slice(at).search(/[\s"';]/);
    const token = afterVerb.slice(
      tokenStart,
      tokenEndMatch < 0 ? undefined : at + tokenEndMatch,
    );
    if (hasUnresolvedVar(token)) continue;
    kbs.push("KB" + m[1]);
  }
  const article = afterVerb.match(/-kbarticleid\s+["']?(?:KB)?(\d{7})\b/i);
  if (article?.[1]) kbs.push("KB" + article[1]);
  for (const file of packageFilesIn(afterVerb)) {
    const kb = lookupBinding(state, file);
    if (kb) kbs.push(kb);
  }
  for (const kb of [...new Set(kbs)]) {
    if (ctx.installUnproven || ctx.heredoc) {
      // Error-masked or conditional install: the build can succeed
      // without the KB landing, so it is not positive evidence and
      // does not clear an earlier uninstall negation.
      if (!state.stage.unprovenKbs.includes(kb)) {
        state.stage.unprovenKbs.push(kb);
      }
    } else {
      addInstall(state, kb);
    }
  }
}

function processCopy(
  state: StageState,
  body: string,
  instruction = "COPY",
): void {
  let tokens: string[];
  const trimmed = body.trim();
  if (trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!Array.isArray(parsed)) {
        clearAllBindings(state);
        return;
      }
      tokens = parsed.filter((t): t is string => typeof t === "string");
    } catch {
      // An unparseable COPY destination may be anywhere.
      clearAllBindings(state);
      return;
    }
  } else {
    tokens = tokenize(body);
  }
  let fromStage = false;
  const args: string[] = [];
  for (const token of tokens) {
    if (/^--from=/i.test(token)) fromStage = true;
    else if (token.startsWith("--")) continue;
    else args.push(token);
  }
  if (args.length < 2) {
    clearAllBindings(state);
    return;
  }
  const dest = args[args.length - 1] ?? "";
  if (
    hasUnresolvedVar(dest) ||
    (state.workdirUnknown && isRelativePath(dest))
  ) {
    // Destination through a variable that cannot be derived (or
    // relative to an unknown WORKDIR) may overwrite any bound file.
    clearAllBindings(state);
    return;
  }
  const sources = args.slice(0, -1);
  for (const src of sources) {
    const srcIsDir =
      src === "." ||
      src === "./" ||
      src === ".." ||
      src === "../" ||
      src === "/" ||
      /[\\/]$/.test(src) ||
      /[*?][\\/]?$/.test(src) ||
      // ADD extracts a local tar/zip archive into the destination.
      (instruction === "ADD" &&
        /\.(tar|tgz|tar\.gz|tar\.bz2|tar\.xz|zip)$/i.test(src)) ||
      // An extensionless source into a non-package destination may
      // be a directory; treat it as one, conservatively.
      (!baseName(src).includes(".") && !/\.(msu|cab)$/i.test(dest));
    if (srcIsDir) {
      // Copying a directory (or a whole tree, or an archive) can
      // overwrite any bound package file under the destination
      // directory, and its contents are unproven: every binding
      // under the destination is gone, no new binding is created.
      clearBindingsUnder(state, dest);
      continue;
    }
    if (/[*?]/.test(src)) {
      // A wildcard file copy can land on any bound file under the
      // destination directory.
      clearBindingsUnder(state, dest);
      continue;
    }
    const isDirDest = /[\\/]$/.test(dest) || sources.length > 1;
    const target = isDirDest
      ? dest.replace(/[\\/]?$/, "/") + baseName(src)
      : dest;
    if (fromStage) {
      // Content from another stage is unproven here.
      setBinding(state, target, null);
    } else {
      setBinding(state, target, kbInText(src));
    }
  }
}

/**
 * Record an ARG or ENV declaration. Only literal values (after
 * expanding earlier literals) are derivable; a value through an
 * unknown variable, or an ARG with no default that no global ARG
 * supplies, is unknown and any destination through it is treated
 * conservatively. ENV supports both `ENV name=value ...` and the
 * legacy `ENV name value with spaces` form. When ENV and ARG share
 * a name in a stage, the ENV value wins for every later
 * substitution regardless of declaration order (Dockerfile
 * semantics): an ARG declared after the ENV does not overwrite it,
 * and an ENV declared after the ARG replaces it. Names are matched
 * case-insensitively for precedence, as Windows environment names
 * are, so a case variant cannot smuggle the ARG value back in.
 */
function recordVarDeclaration(
  vars: Map<string, StageVar>,
  globalVars: Map<string, StageVar>,
  instruction: string,
  body: string,
): void {
  const isEnv = instruction === "ENV";
  const store = (name: string, rawValue: string | null): void => {
    if (!isEnv) {
      // ENV wins over ARG of the same name, whatever the order: an
      // ARG declared after the ENV (with or without a default, and
      // including one redeclared from a global ARG or inherited
      // through a stage alias) never overwrites the ENV value.
      for (const [key, entry] of vars) {
        if (entry.env && key.toLowerCase() === name.toLowerCase()) return;
      }
    } else {
      // A new ENV replaces any ARG (or earlier ENV) of the same
      // name, including a case variant of it.
      for (const key of [...vars.keys()]) {
        if (key !== name && key.toLowerCase() === name.toLowerCase()) {
          vars.delete(key);
        }
      }
    }
    if (rawValue === null) {
      // ARG without a default inherits the global ARG value when
      // one exists; otherwise the build may supply anything.
      const global = globalVars.get(name);
      vars.set(name, {
        value: global ? global.value : null,
        env: isEnv,
      });
      return;
    }
    const unquoted = stripQuotes(rawValue.trim());
    const expanded = expandDockerVars(vars, unquoted);
    vars.set(name, {
      value: hasUnresolvedVar(expanded) ? null : expanded,
      env: isEnv,
    });
  };
  if (isEnv) {
    const firstToken = body.trim().split(/\s+/)[0] ?? "";
    if (!firstToken.includes("=")) {
      const legacy = body
        .trim()
        .match(/^([A-Za-z_][A-Za-z0-9_]*)\s+([\s\S]*)$/);
      if (legacy?.[1]) store(legacy[1], legacy[2] ?? "");
      return;
    }
  }
  for (const token of tokenize(body)) {
    const eq = token.indexOf("=");
    if (eq > 0) {
      store(token.slice(0, eq), token.slice(eq + 1));
    } else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(token)) {
      store(token, null);
    }
  }
}

/**
 * Analyze a RUN heredoc body as commands: uninstalls negate,
 * classic features count, overwrites clear bindings. An install in
 * the body is unproven, never positive evidence. A heredoc run by
 * an interpreter other than a shell, or one that never terminates,
 * cannot be analyzed and marks the stage heredocUnproven.
 */
function processRunHeredocs(
  state: StageState,
  instructionBody: string,
  heredocs: Heredoc[],
): void {
  const beforeMarker = instructionBody.split("<<")[0]?.trim() ?? "";
  const interpreter = (
    beforeMarker.split(/\s+/).find((t) => t !== "" && !t.startsWith("--")) ?? ""
  ).toLowerCase();
  const shell: "cmd" | "powershell" | "other" =
    interpreter === "" || /^(cmd|command)(\.exe)?$/.test(interpreter)
      ? state.shellPowershell && interpreter === ""
        ? "powershell"
        : "cmd"
      : /^(powershell|pwsh)(\.exe)?$/.test(interpreter)
        ? "powershell"
        : "other";
  for (const heredoc of heredocs) {
    if (!heredoc.terminated || shell === "other") {
      state.stage.heredocUnproven = true;
      clearAllBindings(state);
    }
    // One heredoc body is one process: literal assignments and
    // function definitions carry across its lines.
    const psVars = new Map<string, PsVar>();
    const psFunctions = new Map<string, PsFunction>();
    const psAliases = new Map<string, string | null>();
    const psRemovedAliases = new Set<string>();
    const psLocation: SegmentContext["psLocation"] = {
      value: undefined,
      stack: [],
    };
    for (const rawLine of heredoc.body) {
      const line = rawLine.trim();
      if (line === "") continue;
      const expanded = heredoc.quoted
        ? line
        : expandDockerVars(state.vars, line);
      processChain(state, expanded, {
        installUnproven: false,
        writeUnproven: false,
        heredoc: true,
        shell,
        psVars,
        psFunctions,
        psAliases,
        psRemovedAliases,
        psLocation,
      });
    }
  }
}

/**
 * A COPY/ADD heredoc writes its body to the destination: that
 * overwrites a bound file there, or every binding under a
 * destination directory. An unparseable or variable destination
 * clears every binding.
 */
function processCopyHeredoc(
  state: StageState,
  body: string,
  heredocCount: number,
): void {
  const tokens = tokenize(body).filter(
    (t) => !t.startsWith("--") && !t.startsWith("<<"),
  );
  const dest = tokens[tokens.length - 1] ?? "";
  if (
    dest === "" ||
    hasUnresolvedVar(dest) ||
    (state.workdirUnknown && isRelativePath(dest))
  ) {
    clearAllBindings(state);
    return;
  }
  if (heredocCount > 1 || /[\\/]$/.test(dest) || dest === ".") {
    clearBindingsUnder(state, dest);
  } else {
    setBinding(state, dest, null);
  }
}

/**
 * Analyze a RUN exec-form JSON array as the one process it runs.
 * Joining the array with spaces would lose the argument boundary
 * around a -Command script, so a definition and its use in that
 * script (Set-Alias zap Remove-Item; zap ..., function zap
 * { ... }; zap ..., & ([scriptblock]::Create(...))) would split
 * across segments and the definition would be lost. The script
 * argument is therefore analyzed as one PowerShell process,
 * exactly like the shell-form quoted -Command string, and a
 * cmd /c argument as one cmd chain. Any other argv is joined
 * with each argument quoted as one token.
 */
function processExecForm(state: StageState, argv: string[]): void {
  const quoteArg = (arg: string): string =>
    /^[^\s;|&<>(){}[\]"']+$/.test(arg)
      ? arg
      : !arg.includes("'")
        ? "'" + arg + "'"
        : '"' + arg + '"';
  const program = baseName(argv[0] ?? "");
  if (/^(powershell|pwsh)(\.exe)?$/.test(program)) {
    for (let i = 1; i < argv.length; i++) {
      const token = argv[i] ?? "";
      const commandFlag = token.match(
        /^-(?:command|comman|comma|comm|com|co|c)(?:[:=]([\s\S]*))?$/i,
      );
      if (commandFlag) {
        const script = [
          ...(commandFlag[1] ? [commandFlag[1]] : []),
          ...argv.slice(i + 1),
        ].join(" ");
        processChain(state, script, {
          installUnproven: false,
          writeUnproven: false,
          shell: "powershell",
        });
        return;
      }
      if (/^-(?:encodedcommand|enc|ec|e)(?:[:=]|$)/i.test(token)) {
        processChain(state, argv.map(quoteArg).join(" "), {
          installUnproven: false,
          writeUnproven: false,
          shell: "powershell",
        });
        return;
      }
      if (/^-(?:file|f)(?:[:=]|$)/i.test(token)) {
        // A script file whose content is not in the Dockerfile
        // may run anything: opaque, never a silent pass.
        markOpaque(state);
        return;
      }
      if (
        /^-(?:executionpolicy|windowstyle|version|inputformat|outputformat)$/i.test(
          token,
        )
      ) {
        i += 1;
        continue;
      }
      if (/^-[A-Za-z]/.test(token)) continue;
      // A bare script argument runs as PowerShell commands.
      processChain(state, argv.slice(i).join(" "), {
        installUnproven: false,
        writeUnproven: false,
        shell: "powershell",
      });
      return;
    }
    return;
  }
  if (/^cmd(\.exe)?$/.test(program)) {
    const at = argv.findIndex((token) => /^\/[ck]$/i.test(token));
    if (at >= 0) {
      processChain(state, argv.slice(at + 1).join(" "), {
        installUnproven: false,
        writeUnproven: false,
        shell: "cmd",
      });
      return;
    }
  }
  processChain(state, argv.map(quoteArg).join(" "), PROVEN);
}

/**
 * Parse a Dockerfile into stages with net state. Commands apply in
 * order within a stage: an uninstall negates an earlier install, an
 * overwrite deletes a package binding. Only the final stage ships, so
 * only it is judged; a final FROM <alias> inherits that stage state
 * (installs, bindings, classic features) and then applies its own
 * commands on top, so an uninstall there negates the inherited KB.
 */
export function dockerfileStages(content: string): DockerfileStage[] {
  const states: StageState[] = [];
  let state: StageState | null = null;
  // ARG declared before the first FROM: usable in FROM lines, and
  // inside a stage only when redeclared there.
  const globalVars = new Map<string, StageVar>();
  for (const { text, line, heredocs } of logicalLines(content)) {
    const from = text.match(
      /^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i,
    );
    if (from?.[1]) {
      const image = expandDockerVars(globalVars, from[1]);
      const stage: DockerfileStage = {
        image,
        effectiveImage: image,
        line,
        alias: from[2]?.toLowerCase() ?? null,
        kbInstalls: [],
        unrecognizedKbs: [],
        installsClassic: false,
        negatedKbs: [],
        overwrittenKbs: [],
        bakedInKbs: fixedTagKbs(image),
        unprovenKbs: [],
        heredocUnproven: false,
        opaqueUnproven: false,
      };
      state = {
        stage,
        fileKbs: new Map(),
        workdir: "",
        workdirUnknown: false,
        vars: new Map(),
        shellPowershell: false,
        links: new Map(),
      };
      const parent = [...states]
        .reverse()
        .find((s) => s.stage.alias === image.toLowerCase());
      if (parent) {
        stage.effectiveImage = parent.stage.effectiveImage;
        stage.kbInstalls = [...parent.stage.kbInstalls];
        stage.unrecognizedKbs = [...parent.stage.unrecognizedKbs];
        stage.installsClassic = parent.stage.installsClassic;
        stage.negatedKbs = [...parent.stage.negatedKbs];
        stage.overwrittenKbs = [...parent.stage.overwrittenKbs];
        // Inherit the parent net state as-is: a baked-in fix the
        // parent already uninstalled does not come back.
        stage.bakedInKbs = [...parent.stage.bakedInKbs];
        stage.unprovenKbs = [...parent.stage.unprovenKbs];
        stage.heredocUnproven = parent.stage.heredocUnproven;
        stage.opaqueUnproven = parent.stage.opaqueUnproven;
        state.fileKbs = new Map(parent.fileKbs);
        state.workdir = parent.workdir;
        state.workdirUnknown = parent.workdirUnknown;
        state.shellPowershell = parent.shellPowershell;
        state.links = new Map(parent.links);
        // ENV persists into the inheriting stage; ARG does not.
        for (const [name, entry] of parent.vars) {
          if (entry.env) state.vars.set(name, { ...entry });
        }
      }
      states.push(state);
      continue;
    }
    const declaration = text.match(/^(ARG|ENV)\s+(.*)$/i);
    if (declaration?.[1] && declaration[2]) {
      const instruction = declaration[1].toUpperCase();
      if (state) {
        recordVarDeclaration(
          state.vars,
          globalVars,
          instruction,
          declaration[2],
        );
      } else if (instruction === "ARG") {
        recordVarDeclaration(
          globalVars,
          globalVars,
          instruction,
          declaration[2],
        );
      }
      continue;
    }
    if (!state) continue;
    const shellInstruction = text.match(/^SHELL\s+(.*)$/i);
    if (shellInstruction?.[1]) {
      state.shellPowershell = /powershell|pwsh/i.test(shellInstruction[1]);
      continue;
    }
    const workdir = text.match(/^WORKDIR\s+(\S+)/i);
    if (workdir?.[1]) {
      const expanded = expandDockerVars(state.vars, workdir[1]);
      if (hasUnresolvedVar(expanded)) {
        // Relative destinations from here may land anywhere.
        clearAllBindings(state);
        state.workdirUnknown = true;
      } else {
        state.workdir = normalizePath(
          expanded,
          state.workdirUnknown ? "" : state.workdir,
        );
        state.workdirUnknown =
          !/^[a-z]:\//i.test(expanded.replace(/\\/g, "/")) &&
          state.workdirUnknown;
        if (/^[a-z]:\//i.test(expanded.replace(/\\/g, "/"))) {
          state.workdirUnknown = false;
        }
      }
      continue;
    }
    const copy = text.match(/^(COPY|ADD)\s+(.*)$/i);
    if (copy?.[2]) {
      if (CLASSIC_TOKEN.test(text)) state.stage.installsClassic = true;
      const body = expandDockerVars(state.vars, copy[2]);
      if (heredocs.length > 0) {
        processCopyHeredoc(state, body, heredocs.length);
        if (heredocs.some((h) => !h.terminated)) {
          state.stage.heredocUnproven = true;
        }
      } else {
        processCopy(state, body, (copy[1] ?? "COPY").toUpperCase());
      }
      continue;
    }
    const run = text.match(/^RUN\s+(.*)$/i);
    if (!run?.[1]) continue;
    const body = expandDockerVars(state.vars, run[1].trim());
    if (heredocs.length > 0) {
      const beforeMarker = body.split("<<")[0]?.trim() ?? "";
      if (
        beforeMarker !== "" &&
        !/^(powershell|pwsh|cmd)(\.exe)?(\s+-(command|c))?$/i.test(
          beforeMarker,
        ) &&
        !/^--\S+(\s+--\S+)*$/.test(beforeMarker)
      ) {
        processChain(state, beforeMarker, {
          installUnproven: false,
          writeUnproven: false,
          heredoc: true,
        });
      }
      processRunHeredocs(state, body, heredocs);
      continue;
    }
    const execBody = body.replace(/^(?:--\S+\s+)+(?=\[)/, "");
    if (execBody.startsWith("[")) {
      try {
        const parsed: unknown = JSON.parse(execBody);
        if (Array.isArray(parsed)) {
          if (
            parsed.length > 0 &&
            parsed.every((t): t is string => typeof t === "string")
          ) {
            processExecForm(state, parsed);
            continue;
          }
          // An exec-form array that is not plain strings cannot be
          // analyzed as the process it runs.
          markOpaque(state);
          continue;
        }
      } catch {
        // Keep the raw body; verb matching still applies.
      }
    }
    processChain(state, body, PROVEN);
  }
  return states.map((s) => s.stage);
}

/** The stage that ships: the last FROM in the file, if any. */
export function dockerfileFinalStage(content: string): DockerfileStage | null {
  const stages = dockerfileStages(content);
  return stages[stages.length - 1] ?? null;
}

/**
 * Known CVE KBs net-installed in the final stage of a Dockerfile.
 * Comments, echoes, uninstalls (including install-then-uninstall),
 * overwritten package files, mentions and KB numbers outside the
 * verified CVE table never count.
 */
export function dockerfileKbInstalls(content: string): string[] {
  return dockerfileFinalStage(content)?.kbInstalls ?? [];
}

export interface JudgeImageOptions {
  installsClassic?: boolean;
  negatedKbs?: string[];
  overwrittenKbs?: string[];
  bakedInKbs?: string[];
  unprovenKbs?: string[];
  heredocUnproven?: boolean;
  opaqueUnproven?: boolean;
}

/** Exact KBs for the OS/framework combo derivable from an image tag. */
function comboKbs(lowerImage: string): {
  exactKbs: string[] | null;
  label: string;
} {
  const ltsc = lowerImage.match(/ltsc(2016|2019|2022|2025)/)?.[1] ?? "";
  let framework = "";
  if (lowerImage.startsWith("mcr.microsoft.com/dotnet/framework/aspnet")) {
    const tag = lowerImage.split(":")[1] ?? "";
    framework = tag.match(/^([0-9]+\.[0-9]+(?:\.[0-9]+)?)/)?.[1] ?? "";
  }
  if (!ltsc && !framework) return { exactKbs: null, label: "" };
  const rows = SERVER_KB_TABLE.filter(
    (row) =>
      (!ltsc || row.os.includes(ltsc)) &&
      (!framework || row.covers.includes(framework)),
  );
  const label = [
    framework ? `.NET Framework ${framework}` : "",
    ltsc ? `Windows Server ${ltsc}` : "",
  ]
    .filter((part) => part !== "")
    .join(" on ");
  return { exactKbs: rows.map((r) => r.kb), label };
}

function isValidFixedTagDate(date: string): boolean {
  if (!/^\d{8}$/.test(date) || date < "20261208") return false;
  const year = Number(date.slice(0, 4));
  const month = Number(date.slice(4, 6));
  const day = Number(date.slice(6, 8));
  const parsed = new Date(Date.UTC(year, month - 1, day));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day
  ) {
    return false;
  }
  const today = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  return date <= today;
}

/**
 * Exact KBs baked into a fixed framework/aspnet base tag, or [] when
 * the tag is not a proven fixed tag. Fixed tags exist only for 4.8
 * on ltsc2016/ltsc2019 and 4.8.1 on ltsc2022/ltsc2025, dated
 * 20261208 or later (a real, current calendar date).
 */
function fixedTagKbs(image: string): string[] {
  const lower = image.toLowerCase();
  if (!lower.startsWith("mcr.microsoft.com/dotnet/framework/aspnet")) {
    return [];
  }
  const tag = lower.split(":")[1] ?? "";
  const version = tag.match(/^([0-9]+\.[0-9]+(?:\.[0-9]+)?)/)?.[1] ?? "";
  const ltsc = tag.match(/ltsc(\d{4})/)?.[1] ?? "";
  const date = tag.match(/(\d{8})/)?.[1] ?? "";
  const fixedCombo =
    (version === "4.8" && (ltsc === "2016" || ltsc === "2019")) ||
    (version === "4.8.1" && (ltsc === "2022" || ltsc === "2025"));
  if (!fixedCombo || !isValidFixedTagDate(date)) return [];
  return comboKbs(lower).exactKbs ?? [];
}

export function judgeImage(
  image: string,
  kbInstalls: string[],
  unrecognizedKbs: string[] = [],
  options: JudgeImageOptions = {},
): ImageJudgment {
  const judgment = judgeImageInner(image, kbInstalls, unrecognizedKbs, options);
  if (
    (options.heredocUnproven || options.opaqueUnproven) &&
    (judgment.verdict === "PATCHED" || judgment.verdict === "NOT-AFFECTED")
  ) {
    // A heredoc or encoded command that could not be analyzed may
    // have removed the fix or added classic ASP.NET; safe is
    // unproven.
    const opaque = options.opaqueUnproven
      ? "an opaque PowerShell command that could not be decoded or analyzed"
      : "a heredoc that could not be analyzed (unterminated, or run by a non-shell interpreter)";
    return {
      verdict: "AT-RISK",
      reason:
        `The final stage contains ${opaque}, so it may have changed the patch state. ` +
        judgment.reason,
      action:
        "Rewrite it as plain RUN/COPY lines iisgate can judge, or supply host evidence for the shipped image.",
    };
  }
  return judgment;
}

function judgeImageInner(
  image: string,
  kbInstalls: string[],
  unrecognizedKbs: string[] = [],
  options: JudgeImageOptions = {},
): ImageJudgment {
  const lower = image.toLowerCase();
  // Only a KB from the verified CVE table, matching the OS/framework
  // combo derivable from the tag, is positive evidence. A known CVE KB
  // for the wrong combo proves nothing for this image.
  const knownKbs = kbInstalls.filter((kb) => KNOWN_CVE_KBS.has(kb));
  const { exactKbs, label } = comboKbs(lower);
  const matchingKbs =
    exactKbs === null
      ? knownKbs
      : knownKbs.filter((kb) => exactKbs.includes(kb));
  const mismatchedKbs = knownKbs.filter((kb) => !matchingKbs.includes(kb));
  const unknownKbs = [
    ...new Set([
      ...unrecognizedKbs,
      ...kbInstalls.filter((kb) => !KNOWN_CVE_KBS.has(kb)),
    ]),
  ];
  const exactNote =
    exactKbs !== null && exactKbs.length > 0
      ? `The exact KB for ${label} is ${exactKbs.join(" or ")}. `
      : "";
  const mismatchNote =
    mismatchedKbs.length > 0
      ? `The Dockerfile installs ${mismatchedKbs.join(", ")}, a known ${CVE} KB but not for ${label || "this image combo"}, so it is not positive evidence for this image. ${exactNote}`
      : "";
  const unknownNote =
    unknownKbs.length > 0
      ? `The Dockerfile installs ${unknownKbs.join(", ")}, which is not a known ${CVE} KB in the verified Server table, so it is not positive evidence for this CVE. `
      : "";
  const negated = (options.negatedKbs ?? []).filter(
    (kb) => !matchingKbs.includes(kb),
  );
  const negatedNote =
    negated.length > 0
      ? `${negated.join(", ")} was uninstalled in the final stage, so the shipped image is not patched by it. `
      : "";
  const overwritten = (options.overwrittenKbs ?? []).filter(
    (kb) => !matchingKbs.includes(kb),
  );
  const overwrittenNote =
    overwritten.length > 0
      ? `The package file carrying ${overwritten.join(", ")} was overwritten before install, so that install proves nothing. `
      : "";
  const unproven = (options.unprovenKbs ?? []).filter(
    (kb) => !matchingKbs.includes(kb),
  );
  const unprovenNote =
    unproven.length > 0
      ? `The ${unproven.join(", ")} install is error-masked or conditional (for example followed by || exit 0, or gated on a file test), so the build can succeed without it landing; it is not positive evidence. `
      : "";
  const notes =
    mismatchNote + unknownNote + negatedNote + overwrittenNote + unprovenNote;
  const guide = `Take the exact KB from the Microsoft Security Update Guide (${MSRC_GUIDE}) and install it in the Dockerfile, or move to a fixed base image.`;
  const exactAction =
    exactKbs !== null && exactKbs.length > 0
      ? `Install ${exactKbs.join(" or ")} (${label}) in the final stage and rebuild, or move to a fixed base image. Exact KBs are listed in the Microsoft Security Update Guide (${MSRC_GUIDE}).`
      : guide;

  if (/^mcr\.microsoft\.com\/dotnet\/(aspnet|runtime|sdk):/.test(lower)) {
    if (options.installsClassic) {
      if (matchingKbs.length > 0) {
        return {
          verdict: "PATCHED",
          reason: `ASP.NET Core base image with classic ASP.NET features installed in the final stage, and the Dockerfile net-installs ${matchingKbs.join(", ")}, a known ${CVE} KB${label ? ` for ${label}` : ""}.`,
          action:
            "Rebuild and redeploy the image, then hunt per the checklist.",
        };
      }
      return {
        verdict: "AT-RISK",
        reason:
          notes +
          "ASP.NET Core base image, but the final stage installs classic ASP.NET features (Web-Asp-Net/aspnet_regiis/System.Web), so this is not a Core-only stack and classic ASP.NET patch state is unproven.",
        action: exactAction,
      };
    }
    return {
      verdict: "NOT-AFFECTED",
      reason:
        "ASP.NET Core / .NET 5+ base image; classic ASP.NET (System.Web) is not present in this image line.",
      action: "No action for this CVE on this image.",
    };
  }

  if (lower.startsWith("mcr.microsoft.com/dotnet/framework/aspnet")) {
    const tag = lower.split(":")[1] ?? "";
    const versionMatch = tag.match(/^([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);
    const version = versionMatch?.[1] ?? "";
    const ltsc = tag.match(/ltsc(\d{4})/)?.[1] ?? "";
    const date = tag.match(/(\d{8})/)?.[1] ?? "";
    if (matchingKbs.length > 0) {
      return {
        verdict: "PATCHED",
        reason: `Dockerfile RUN in the final stage net-installs ${matchingKbs.join(", ")}, a known ${CVE} KB${label ? ` for ${label}` : ""}, on top of the classic ASP.NET base image.`,
        action:
          "Rebuild and redeploy the image, then hunt per the checklist; a patched image does not prove older containers were clean.",
      };
    }
    const fixedCombo =
      (version === "4.8" && (ltsc === "2016" || ltsc === "2019")) ||
      (version === "4.8.1" && (ltsc === "2022" || ltsc === "2025"));
    const noFixedCombo =
      version === "3.5" ||
      version.startsWith("4.6") ||
      version.startsWith("4.7") ||
      (version === "4.8" && ltsc === "2022") ||
      (version === "4.8" && ltsc === "2025") ||
      (version === "4.8.1" && (ltsc === "2016" || ltsc === "2019"));
    if (fixedCombo && isValidFixedTagDate(date)) {
      // The baked-in fix is net state, not a tag claim: uninstalling
      // the exact KB of this combo in the shipped stage (directly or
      // through an inherited alias) ships unpatched again. Removing
      // a different KB does not negate it, and a reinstall of the
      // exact KB already returned PATCHED above via matchingKbs.
      const bakedRemoved = negated.filter((kb) =>
        (exactKbs ?? []).includes(kb),
      );
      const bakedGone =
        options.bakedInKbs !== undefined &&
        !(exactKbs ?? []).some((kb) => (options.bakedInKbs ?? []).includes(kb));
      if (bakedRemoved.length > 0 || bakedGone) {
        const removedKb =
          bakedRemoved.length > 0
            ? bakedRemoved.join(", ")
            : (exactKbs ?? []).join(" or ");
        return {
          verdict: "AT-RISK",
          reason:
            notes +
            `Base image tag dated ${date} is a fixed tag for .NET Framework ${version} on ltsc${ltsc}, but ${removedKb} was uninstalled in the final stage, so the shipped image no longer carries the baked-in fix.`,
          action: exactAction,
        };
      }
      return {
        verdict: "PATCHED",
        reason: `Base image tag dated ${date} is a fixed tag for .NET Framework ${version} on ltsc${ltsc} (fixed tags start 20261208).`,
        action:
          "Rebuild and redeploy so running containers pick up the fixed base.",
      };
    }
    if (noFixedCombo) {
      return {
        verdict: "AT-RISK",
        reason:
          notes +
          `No fixed tag exists for .NET Framework ${version || "unknown"} on ltsc${ltsc || "unknown"}; the base image cannot be fixed by retagging alone.`,
        action: exactAction,
      };
    }
    if (fixedCombo && date && date < "20261208") {
      return {
        verdict: "AT-RISK",
        reason:
          notes +
          `Base image tag dated ${date} predates the 20261208 fixed tags for .NET Framework ${version} on ltsc${ltsc}.`,
        action: `Retag to a ${version} ltsc${ltsc} image dated 20261208 or later, rebuild and redeploy.`,
      };
    }
    if (fixedCombo && date && !isValidFixedTagDate(date)) {
      return {
        verdict: "AT-RISK",
        reason:
          notes +
          `Base image tag date ${date} is not a real, current calendar date, so it does not prove a fixed tag for .NET Framework ${version} on ltsc${ltsc}.`,
        action: `Pin a fixed tag dated 20261208 or later where one exists. ${guide}`,
      };
    }
    return {
      verdict: "AT-RISK",
      reason:
        notes +
        "Classic ASP.NET base image, but the tag does not prove a fixed date/combination (floating or undated tag).",
      action:
        mismatchedKbs.length > 0
          ? exactAction
          : `Pin a fixed tag dated 20261208 or later where one exists. ${guide}`,
    };
  }

  if (
    lower.includes("windows/servercore") ||
    lower.includes("servercore/iis")
  ) {
    if (matchingKbs.length > 0) {
      return {
        verdict: "PATCHED",
        reason: `Dockerfile RUN in the final stage net-installs ${matchingKbs.join(", ")}, a known ${CVE} KB${label ? ` for ${label}` : ""}; servercore images do not include the fix at any date, so the explicit install is the positive evidence.`,
        action: "Rebuild and redeploy the image.",
      };
    }
    return {
      verdict: "AT-RISK",
      reason:
        notes +
        "windows/servercore and servercore/iis images do not include the fix at any tag date; classic ASP.NET added on top would be unpatched.",
      action: exactAction,
    };
  }

  return {
    verdict: "UNKNOWN",
    reason: `Base image ${image} is not a recognized .NET image line; its classic ASP.NET patch state cannot be judged from the tag.`,
    action:
      "Confirm whether the image contains classic ASP.NET (System.Web); if it does, supply host evidence or a fixed base image.",
  };
}

/* ---------------- host evidence ---------------- */

export interface HostEvidence {
  iisgateEvidence?: number;
  hostname?: string;
  osCaption?: string;
  osBuild?: string;
  collectedAt?: string;
  frameworkReleaseDword?: number;
  frameworkVersion?: string;
  dotNet35Installed?: boolean;
  systemWebFileBuild?: string;
  systemWeb35FileBuild?: string;
  installedKBs?: string[];
  pendingReboot?: boolean;
  appPools?: Array<{ name?: string; managedRuntimeVersion?: string }>;
  bindings?: string[];
  classicAspNetPresent?: boolean;
  vbPagesReachable?: boolean;
}

export function isEvidenceObject(value: unknown): value is HostEvidence {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    v["iisgateEvidence"] === 1 ||
    (typeof v["osCaption"] === "string" &&
      ("frameworkReleaseDword" in v || "installedKBs" in v))
  );
}

/** Only a bare KB id counts; free text mentioning a KB proves nothing. */
function normalizeKb(kb: string): string | null {
  const m = kb
    .trim()
    .toUpperCase()
    .match(/^KB(\d{7})$/);
  return m ? "KB" + m[1] : null;
}

export function judgeEvidence(ev: HostEvidence, source: string): Finding {
  const finding = judgeEvidenceInner(ev, source);
  // Surface when the evidence was collected on every verdict, so a
  // stale or hand-edited file is visible instead of silently trusted.
  // A collectedAt that is missing, does not parse, predates the
  // 2026-12-08 patch release, or sits in the future cannot prove a
  // December KB or fixed build, so it blocks PATCHED like any type
  // confusion. The collector always emits collectedAt and
  // pendingReboot; a file missing either was not collected as-is,
  // and an unknown reboot state cannot prove the fix is live.
  const downgrade = (note: string): void => {
    finding.reason += note;
    if (finding.verdict === "PATCHED") {
      finding.verdict = "AT-RISK";
      finding.action =
        "Re-collect evidence with the collect-script output; missing or malformed collectedAt/pendingReboot means the file cannot be trusted as-is.";
    }
  };
  if (typeof ev.collectedAt === "string" && ev.collectedAt.trim() !== "") {
    finding.collectedAt = ev.collectedAt;
    const parsed = Date.parse(ev.collectedAt);
    if (Number.isNaN(parsed)) {
      downgrade(
        ` Evidence collectedAt: ${ev.collectedAt} (not a parseable date).`,
      );
    } else if (parsed < Date.parse("2026-12-08T00:00:00.000Z")) {
      downgrade(
        ` Evidence collectedAt: ${ev.collectedAt} (predates the 2026-12-08 patch release, so it cannot prove this fix).`,
      );
    } else if (parsed > Date.now() + 24 * 60 * 60 * 1000) {
      downgrade(` Evidence collectedAt: ${ev.collectedAt} (in the future).`);
    } else {
      finding.reason += ` Evidence collectedAt: ${ev.collectedAt}.`;
    }
  } else if ("collectedAt" in ev && ev.collectedAt !== undefined) {
    downgrade(" Evidence collectedAt is present but is not a date string.");
  } else {
    downgrade(
      " Evidence collectedAt: not supplied (the collector always emits it), so the evidence cannot be dated.",
    );
  }
  if (ev.pendingReboot === undefined) {
    downgrade(
      " Evidence pendingReboot: not supplied (the collector always emits it), so whether the fix is live is unknown.",
    );
  }
  return finding;
}

function judgeEvidenceInner(ev: HostEvidence, source: string): Finding {
  const subject =
    typeof ev.hostname === "string" && ev.hostname !== ""
      ? `host ${ev.hostname}`
      : "host evidence";
  const caption = typeof ev.osCaption === "string" ? ev.osCaption : "";
  const guideAction = `Take the exact KB from the Microsoft Security Update Guide (${MSRC_GUIDE}), install it and restart.`;

  // The init scaffold is a template, never evidence for a real host.
  if (
    typeof ev.hostname === "string" &&
    ev.hostname.trim().toUpperCase() === "EXAMPLE-HOST"
  ) {
    return {
      verdict: "UNKNOWN",
      subject,
      source: `${source} field hostname`,
      reason:
        "Hostname EXAMPLE-HOST marks this file as the init example template, not evidence collected from a real host; it proves nothing either way.",
      action:
        "Run collect-script on the real Windows host, save its JSON output, and scan that instead.",
    };
  }

  // Contradictory or malformed fields block PATCHED: evidence that
  // disagrees with itself is not positive evidence.
  const contradictions: string[] = [];
  for (const field of [
    "pendingReboot",
    "dotNet35Installed",
    "classicAspNetPresent",
    "vbPagesReachable",
  ] as const) {
    if (
      field in ev &&
      ev[field] !== undefined &&
      typeof ev[field] !== "boolean"
    ) {
      contradictions.push(
        `${field} is ${JSON.stringify(ev[field])}, not a boolean`,
      );
    }
  }
  const rawKbs: unknown = ev.installedKBs;
  if (
    rawKbs !== undefined &&
    (!Array.isArray(rawKbs) || rawKbs.some((k) => typeof k !== "string"))
  ) {
    contradictions.push("installedKBs is not an array of KB strings");
  }
  const kbs: string[] = [];
  for (const entry of Array.isArray(rawKbs) ? rawKbs : []) {
    if (typeof entry !== "string") continue;
    const normalized = normalizeKb(entry);
    if (normalized === null) {
      contradictions.push(
        `installedKBs entry ${JSON.stringify(entry)} is not a bare KB id`,
      );
    } else {
      kbs.push(normalized);
    }
  }
  // Type confusion in any verdict-bearing field blocks PATCHED: a
  // string DWORD would silently drop the 4.x branch, a string appPools
  // would hide a v2.0 pool, and so on.
  if (
    ev.frameworkReleaseDword !== undefined &&
    (typeof ev.frameworkReleaseDword !== "number" ||
      !Number.isInteger(ev.frameworkReleaseDword) ||
      ev.frameworkReleaseDword < 0)
  ) {
    contradictions.push(
      `frameworkReleaseDword is ${JSON.stringify(ev.frameworkReleaseDword)}, not a non-negative integer`,
    );
  }
  if (
    ev.frameworkVersion !== undefined &&
    (typeof ev.frameworkVersion !== "string" ||
      ev.frameworkVersion.trim() === "" ||
      ev.frameworkVersion.trim() !== ev.frameworkVersion)
  ) {
    contradictions.push(
      `frameworkVersion is ${JSON.stringify(ev.frameworkVersion)}, not a clean version string`,
    );
  }
  for (const field of ["osCaption", "hostname"] as const) {
    if (ev[field] !== undefined && typeof ev[field] !== "string") {
      contradictions.push(`${field} is not a string`);
    }
  }
  // osBuild must agree with a Server caption: caption Server 2022
  // with build 17763 (Server 2019) means the file mixes two hosts
  // or was hand-edited, so its KB claim is not positive evidence.
  if (ev.osBuild !== undefined) {
    if (
      typeof ev.osBuild !== "string" ||
      !/^\d+(\.\d+)?$/.test(ev.osBuild.trim())
    ) {
      contradictions.push(
        `osBuild is ${JSON.stringify(ev.osBuild)}, not a build number string`,
      );
    } else {
      const serverBuilds: Record<string, string> = {
        "2012": "9200",
        "2016": "14393",
        "2019": "17763",
        "2022": "20348",
        "2025": "26100",
      };
      const captionYear = caption.match(
        /server\s+(2012|2016|2019|2022|2025)/i,
      )?.[1];
      const expectedBuild = captionYear
        ? /server\s+2012\s*r2/i.test(caption)
          ? "9600"
          : serverBuilds[captionYear]
        : undefined;
      const actualBuild = ev.osBuild.trim().split(".")[0] ?? "";
      if (expectedBuild && actualBuild !== expectedBuild) {
        contradictions.push(
          `osBuild ${ev.osBuild} contradicts osCaption ${JSON.stringify(caption)} (expected build ${expectedBuild})`,
        );
      }
    }
  }
  for (const field of ["systemWebFileBuild", "systemWeb35FileBuild"] as const) {
    const value: unknown = ev[field];
    if (
      value !== undefined &&
      (typeof value !== "string" || !/^\d+(\.\d+)+$/.test(value))
    ) {
      contradictions.push(
        `${field} is ${JSON.stringify(value)}, not a file build string`,
      );
    }
  }
  if (ev.appPools !== undefined && !Array.isArray(ev.appPools)) {
    contradictions.push("appPools is not an array of pool objects");
  }
  if (Array.isArray(ev.appPools)) {
    for (const pool of ev.appPools) {
      if (typeof pool !== "object" || pool === null || Array.isArray(pool)) {
        contradictions.push("appPools entry is not a pool object");
        continue;
      }
      const runtime: unknown = pool.managedRuntimeVersion;
      if (
        runtime !== undefined &&
        (typeof runtime !== "string" || !/^v\d+(\.\d+)?$/i.test(runtime))
      ) {
        contradictions.push(
          `appPools managedRuntimeVersion is ${JSON.stringify(runtime)}, not a clean runtime version`,
        );
      }
      if (pool.name !== undefined && typeof pool.name !== "string") {
        contradictions.push("appPools name is not a string");
      }
    }
  }
  if (
    ev.bindings !== undefined &&
    (!Array.isArray(ev.bindings) ||
      ev.bindings.some((b) => typeof b !== "string"))
  ) {
    contradictions.push("bindings is not an array of strings");
  }
  const pools = (Array.isArray(ev.appPools) ? ev.appPools : []).filter(
    (pool) => typeof pool === "object" && pool !== null,
  );
  const classicPool = pools.some((pool) =>
    /^v[24]\.0$/i.test(pool.managedRuntimeVersion ?? ""),
  );
  const pool35 = pools.some((pool) =>
    /^v2\.0$/i.test(pool.managedRuntimeVersion ?? ""),
  );
  const dwordFramework =
    typeof ev.frameworkReleaseDword === "number"
      ? frameworkFromReleaseDword(ev.frameworkReleaseDword)
      : null;
  const framework =
    typeof ev.frameworkVersion === "string" && ev.frameworkVersion !== ""
      ? ev.frameworkVersion
      : dwordFramework;
  if (
    typeof ev.frameworkVersion === "string" &&
    dwordFramework !== null &&
    ev.frameworkVersion !== dwordFramework
  ) {
    contradictions.push(
      `frameworkVersion ${ev.frameworkVersion} disagrees with frameworkReleaseDword, which maps to ${dwordFramework}`,
    );
  }
  // A v2.0 pool or a 3.5 System.Web build is 3.5 evidence even when
  // dotNet35Installed says false; that branch is never skipped.
  const has35 =
    ev.dotNet35Installed === true ||
    pool35 ||
    typeof ev.systemWeb35FileBuild === "string";
  const classicPresent =
    ev.classicAspNetPresent === true ||
    classicPool ||
    typeof ev.systemWebFileBuild === "string" ||
    typeof ev.systemWeb35FileBuild === "string" ||
    framework !== null ||
    has35;

  // Windows Server 2012 / 2012 R2: reported affected, no fix listed.
  if (/server 2012/i.test(caption)) {
    if (classicPresent) {
      return {
        verdict: "NO-FIX",
        subject,
        source: `${source} field osCaption`,
        reason: `${caption} with classic ASP.NET evidence. Server 2012/2012 R2 is reported affected and no fix is listed by Microsoft (ESU ended 2026-10-13); it can never be judged PATCHED for ${CVE}.`,
        action:
          "Isolate the host from untrusted networks and plan migration to a supported OS; do not wait for a patch.",
      };
    }
    return {
      verdict: "UNKNOWN",
      subject,
      source: `${source} field osCaption`,
      reason: `${caption} but no classic ASP.NET evidence in the file; absence of evidence is not proof the host is unaffected.`,
      action:
        "Re-collect evidence including app pools and System.Web presence, or isolate the host.",
    };
  }

  if (!caption && !framework && !has35 && kbs.length === 0) {
    return {
      verdict: "UNKNOWN",
      subject,
      source,
      reason:
        "Evidence file carries no OS caption, framework version or installed KBs; nothing can be judged.",
      action: "Re-collect with the collect-script output and scan again.",
    };
  }

  // Positive patch evidence, branch by branch.
  const branches: string[] = [];
  if (framework) branches.push(framework);
  if (has35) branches.push("3.5");
  let patchedBranches = 0;
  let ambiguous35 = false;
  const patchNotes: string[] = [];

  const validBuild = (build: unknown): build is string =>
    typeof build === "string" && /^\d+(\.\d+)+$/.test(build);
  for (const branch of branches) {
    const row = caption ? kbForOsFramework(caption, branch) : null;
    if (row && kbs.includes(row.kb)) {
      // A correct KB contradicted by a System.Web build below the
      // fixed build is not PATCHED: the file on disk wins.
      if (branch === "3.5" && ev.systemWeb35FileBuild !== undefined) {
        const osRow = FIXED_BUILDS_35.find((r) => r.osMatch.test(caption));
        const fixed35 = osRow?.build ?? FIXED_35_MAX;
        if (
          !validBuild(ev.systemWeb35FileBuild) ||
          compareBuilds(ev.systemWeb35FileBuild, fixed35) < 0
        ) {
          contradictions.push(
            `${row.kb} is listed as installed but 3.5 System.Web build ${String(ev.systemWeb35FileBuild)} is below the fixed build ${fixed35}`,
          );
        }
      }
      if (branch !== "3.5" && ev.systemWebFileBuild !== undefined) {
        const fixed =
          branch === "4.8.1" && /26h2/i.test(caption)
            ? FIXED_BUILD_481_WIN11_26H2
            : FIXED_BUILDS[branch];
        if (
          fixed &&
          (!validBuild(ev.systemWebFileBuild) ||
            compareBuilds(ev.systemWebFileBuild, fixed) < 0)
        ) {
          contradictions.push(
            `${row.kb} is listed as installed but System.Web build ${String(ev.systemWebFileBuild)} is below the fixed build ${fixed} for ${branch}`,
          );
        }
      }
      patchedBranches += 1;
      patchNotes.push(`${row.kb} installed covers ${branch} on ${row.os}`);
      continue;
    }
    if (branch === "3.5") {
      const build = ev.systemWeb35FileBuild;
      if (validBuild(build)) {
        const osRow = FIXED_BUILDS_35.find((r) => r.osMatch.test(caption));
        if (osRow && compareBuilds(build, osRow.build) >= 0) {
          patchedBranches += 1;
          patchNotes.push(
            `3.5 System.Web build ${build} >= fixed ${osRow.build}`,
          );
          continue;
        }
        if (!osRow && compareBuilds(build, FIXED_35_MAX) >= 0) {
          patchedBranches += 1;
          patchNotes.push(
            `3.5 System.Web build ${build} >= highest fixed ${FIXED_35_MAX}`,
          );
          continue;
        }
        if (
          compareBuilds(build, FIXED_35_MIN) >= 0 &&
          compareBuilds(build, FIXED_35_MAX) < 0
        ) {
          ambiguous35 = true;
        }
      }
    } else {
      const build = ev.systemWebFileBuild;
      const fixed =
        branch === "4.8.1" && /26h2/i.test(caption)
          ? FIXED_BUILD_481_WIN11_26H2
          : FIXED_BUILDS[branch];
      if (validBuild(build) && fixed && compareBuilds(build, fixed) >= 0) {
        patchedBranches += 1;
        patchNotes.push(
          `System.Web build ${build} >= fixed ${fixed} for ${branch}`,
        );
        continue;
      }
    }
  }

  const allBranchesPatched =
    branches.length > 0 && patchedBranches === branches.length;

  const contradictionNote =
    contradictions.length > 0
      ? ` Contradictory evidence: ${contradictions.join("; ")}.`
      : "";
  if (allBranchesPatched && contradictions.length > 0) {
    return {
      verdict: "AT-RISK",
      subject,
      source: `${source} fields installedKBs/systemWebFileBuild`,
      reason:
        `Patch evidence present (${patchNotes.join("; ")}) but the evidence contradicts itself, so it is not called PATCHED.` +
        contradictionNote,
      action:
        "Re-collect evidence from the host after confirming the update is installed and the host has restarted, then re-scan. " +
        guideAction,
    };
  }
  if (allBranchesPatched) {
    if (ev.pendingReboot === true) {
      return {
        verdict: "AT-RISK",
        subject,
        source: `${source} field pendingReboot`,
        reason: `Patch evidence present (${patchNotes.join("; ")}) but a reboot is pending, so the fix is not live yet.`,
        action: "Restart the host, then re-collect evidence and re-scan.",
      };
    }
    return {
      verdict: "PATCHED",
      subject,
      source: `${source} fields installedKBs/systemWebFileBuild`,
      reason: patchNotes.join("; ") + ".",
      action:
        "Patch evidence is positive. Still run the hunt checklist: patching does not prove the host was never compromised.",
    };
  }

  if (ambiguous35 && branches.length === 1) {
    return {
      verdict: "AT-RISK",
      subject,
      source: `${source} field systemWeb35FileBuild`,
      reason: `3.5 System.Web build ${ev.systemWeb35FileBuild} sits between fixed builds ${FIXED_35_MIN} and ${FIXED_35_MAX} without OS context that settles which branch applies; not enough to call PATCHED.`,
      action:
        "Supply the OS caption in evidence, or install the exact KB for the OS from the Microsoft Security Update Guide and restart.",
    };
  }

  if (branches.length === 0) {
    if (contradictions.length > 0) {
      return {
        verdict: "AT-RISK",
        subject,
        source,
        reason:
          "Evidence contradicts itself or carries malformed fields, so no branch can be called PATCHED." +
          contradictionNote,
        action:
          "Re-collect evidence with the collect-script output and scan again. " +
          guideAction,
      };
    }
    if (classicPresent) {
      return {
        verdict: "AT-RISK",
        subject,
        source,
        reason:
          "Classic ASP.NET evidence is present but the framework branch is unknown, so no exact KB or fixed build can be checked.",
        action: guideAction,
      };
    }
    return {
      verdict: "UNKNOWN",
      subject,
      source,
      reason:
        "No framework branch and no classic ASP.NET evidence; insufficient evidence to judge.",
      action: "Re-collect evidence with the collect-script output.",
    };
  }

  // Affected branch present without positive patch evidence.
  const unpatched = branches.filter(
    (b) => AFFECTED_4X.includes(b) || b === "3.5",
  );
  const exactKb = caption
    ? unpatched.map((b) => kbForOsFramework(caption, b)).find((r) => r !== null)
    : null;
  const action = exactKb
    ? `Install ${exactKb.kb} (${exactKb.os}, covers ${exactKb.covers.join(" + ")}) and restart, then hunt per the checklist.`
    : guideAction;
  if (ev.vbPagesReachable === true) {
    return {
      verdict: "EXPOSED",
      subject,
      source: `${source} fields framework/vbPagesReachable`,
      reason:
        `Affected framework (${unpatched.join(", ")}) with VB/default-language classic ASP.NET pages reachable and no positive patch evidence.` +
        contradictionNote,
      action,
    };
  }
  return {
    verdict: "AT-RISK",
    subject,
    source: `${source} field frameworkReleaseDword`,
    reason:
      `Affected framework (${unpatched.join(", ")}) with no positive patch evidence; page reachability is not proven either way, so this is not called safe.` +
      contradictionNote,
    action,
  };
}

/* ---------------- tree scan ---------------- */

interface Artifacts {
  pages: Array<{ path: string; rel: string; lang: PageLanguage; line: number }>;
  webConfigs: Array<{
    rel: string;
    target: string | null;
    line: number;
    systemWeb: boolean;
  }>;
  appHost: Array<{ rel: string; pools: string[]; bindings: string[] }>;
  dockerfiles: Array<{
    rel: string;
    dir: string;
    finalStage: DockerfileStage | null;
  }>;
  projects: Array<{ rel: string; frameworks: string[]; systemWeb: boolean }>;
  evidence: Array<{ rel: string; ev: HostEvidence }>;
  badEvidence: string[];
  count: number;
}

function walk(dir: string, ignore: Set<string>, out: string[]): void {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry) || ignore.has(entry)) continue;
    const full = join(dir, entry);
    let st;
    try {
      st = statSync(full);
    } catch {
      continue;
    }
    if (st.isDirectory()) walk(full, ignore, out);
    else if (st.isFile()) out.push(full);
  }
}

function lineOf(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

function collectArtifacts(root: string, ignore: Set<string>): Artifacts {
  const files: string[] = [];
  const rootStat = statSync(root);
  if (rootStat.isFile()) files.push(root);
  else walk(root, ignore, files);
  const base = rootStat.isFile() ? dirname(root) : root;
  const art: Artifacts = {
    pages: [],
    webConfigs: [],
    appHost: [],
    dockerfiles: [],
    projects: [],
    evidence: [],
    badEvidence: [],
    count: 0,
  };
  for (const file of files) {
    const name = basename(file);
    const lower = name.toLowerCase();
    const rel = relative(base, file) || name;
    const isDockerfile =
      lower === "dockerfile" ||
      lower.startsWith("dockerfile.") ||
      lower.endsWith(".dockerfile");
    const isPage = PAGE_EXTS.some((e) => lower.endsWith(e));
    const isProject = /\.(csproj|vbproj|fsproj)$/.test(lower);
    const relevant =
      isDockerfile ||
      isPage ||
      isProject ||
      lower === "web.config" ||
      lower === "applicationhost.config" ||
      lower.endsWith(".json");
    if (!relevant) continue;
    let content: string;
    try {
      content = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    if (isPage) {
      art.count += 1;
      art.pages.push({
        path: file,
        rel,
        lang: pageLanguage(content),
        line: 1,
      });
    } else if (lower === "web.config") {
      art.count += 1;
      const m = content.match(
        /<(?:compilation|httpRuntime)[^>]*targetFramework\s*=\s*"([0-9.]+)"/i,
      );
      art.webConfigs.push({
        rel,
        target: m?.[1] ?? null,
        line: m ? lineOf(content, m.index ?? 0) : 1,
        systemWeb: /system\.web/i.test(content),
      });
    } else if (lower === "applicationhost.config") {
      art.count += 1;
      const pools = [
        ...content.matchAll(/managedRuntimeVersion\s*=\s*"(v[0-9.]+)"/gi),
      ].map((m) => m[1] ?? "");
      const bindings = [
        ...content.matchAll(/bindingInformation\s*=\s*"([^"]+)"/gi),
      ].map((m) => m[1] ?? "");
      art.appHost.push({ rel, pools, bindings });
    } else if (isDockerfile) {
      art.count += 1;
      art.dockerfiles.push({
        rel,
        dir: dirname(rel),
        finalStage: dockerfileFinalStage(content),
      });
    } else if (isProject) {
      art.count += 1;
      const frameworks = [
        ...content.matchAll(
          /<TargetFrameworks?>([^<]+)<\/TargetFrameworks?>/gi,
        ),
      ].flatMap((m) => (m[1] ?? "").split(";").map((s) => s.trim()));
      art.projects.push({
        rel,
        frameworks,
        systemWeb: /System\.Web/i.test(content),
      });
    } else if (lower.endsWith(".json")) {
      if (
        lower === "iisgate.config.json" ||
        lower === "package.json" ||
        lower === "package-lock.json" ||
        lower === "tsconfig.json"
      ) {
        continue;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(content);
      } catch {
        if (/evidence/i.test(lower)) {
          art.count += 1;
          art.badEvidence.push(rel);
        }
        continue;
      }
      if (isEvidenceObject(parsed)) {
        art.count += 1;
        art.evidence.push({ rel, ev: parsed });
      } else if (/evidence/i.test(lower)) {
        art.count += 1;
        art.badEvidence.push(rel);
      }
    }
  }
  return art;
}

export function scanTree(root: string, ignoreDirs: string[] = []): ScanResult {
  const art = collectArtifacts(root, new Set(ignoreDirs));
  const findings: Finding[] = [];

  for (const bad of art.badEvidence) {
    findings.push({
      verdict: "UNKNOWN",
      subject: "host evidence",
      source: bad,
      reason:
        "Evidence file is not valid iisgate evidence JSON; it proves nothing either way.",
      action: "Re-collect with the collect-script output and scan again.",
    });
  }
  for (const { rel, ev } of art.evidence) {
    findings.push(judgeEvidence(ev, rel));
  }

  // Container findings. Only the final stage of a Dockerfile ships,
  // so only it is judged, with the KB installs scoped to that stage
  // (plus any stage it inherits from through FROM <alias>).
  const fixedDirs = new Set<string>();
  for (const df of art.dockerfiles) {
    const stage = df.finalStage;
    if (!stage) {
      findings.push({
        verdict: "UNKNOWN",
        subject: "Dockerfile",
        source: df.rel,
        reason: "Dockerfile has no FROM line; nothing can be judged.",
        action: "Add a pinned base image or remove the empty Dockerfile.",
      });
      continue;
    }
    const j = judgeImage(
      stage.effectiveImage,
      stage.kbInstalls,
      stage.unrecognizedKbs,
      {
        installsClassic: stage.installsClassic,
        negatedKbs: stage.negatedKbs,
        overwrittenKbs: stage.overwrittenKbs,
        bakedInKbs: stage.bakedInKbs,
        unprovenKbs: stage.unprovenKbs,
        heredocUnproven: stage.heredocUnproven,
        opaqueUnproven: stage.opaqueUnproven,
      },
    );
    let verdict = j.verdict;
    let reason = j.reason;
    if (
      verdict === "UNKNOWN" &&
      stage.installsClassic &&
      stage.kbInstalls.length === 0
    ) {
      verdict = "AT-RISK";
      reason =
        "Dockerfile final stage installs classic ASP.NET features on an unrecognized base image with no known CVE KB install; patch state is unproven.";
    }
    if (verdict === "PATCHED") fixedDirs.add(df.dir);
    findings.push({
      verdict,
      subject: `image ${stage.effectiveImage}`,
      source: `${df.rel}:${stage.line}`,
      reason,
      action: j.action,
    });
  }

  const vbPages = art.pages.filter(
    (p) => p.lang === "VB" || p.lang === "default-VB",
  );
  const csPages = art.pages.filter((p) => p.lang === "C#");
  const classicTargets = art.webConfigs.filter(
    (w) => w.target !== null && /^4\./.test(w.target),
  );
  const classicProjects = art.projects.filter(
    (p) =>
      p.systemWeb ||
      p.frameworks.some((f) => /^net4[0-9]*$/.test(f) || f === "net35"),
  );
  const classicPools = art.appHost.filter((a) =>
    a.pools.some((p) => /^v[24]\.0$/i.test(p)),
  );
  const hasClassic =
    art.pages.length > 0 ||
    classicTargets.length > 0 ||
    classicProjects.length > 0 ||
    classicPools.length > 0 ||
    art.webConfigs.some((w) => w.systemWeb);
  const coreProjects = art.projects.filter((p) =>
    p.frameworks.some(
      (f) =>
        /^net([5-9]|[0-9]{2,})(\.[0-9]+)?$/.test(f) || /^netcoreapp/.test(f),
    ),
  );
  const patchedEvidence = findings.some((f) => f.verdict === "PATCHED");
  const pageDirCovered =
    vbPages.length > 0 &&
    vbPages.every((p) => {
      let d = dirname(p.rel);
      for (;;) {
        if (fixedDirs.has(d)) return true;
        const parent = dirname(d);
        if (parent === d) return false;
        d = parent;
      }
    });

  if (hasClassic) {
    const firstVb = vbPages[0];
    const targetNote =
      classicTargets.length > 0
        ? ` App target evidence: ${classicTargets[0]?.rel}:${classicTargets[0]?.line} targetFramework ${classicTargets[0]?.target} (what the app targets, not proof of the installed host framework).`
        : "";
    if (pageDirCovered) {
      findings.push({
        verdict: "PATCHED",
        subject: "classic ASP.NET app",
        source: firstVb ? `${firstVb.rel}:${firstVb.line}` : "app tree",
        reason:
          "VB/default-language classic pages ship in a directory whose Dockerfile base image is fixed for this CVE." +
          targetNote,
        action:
          "Rebuild and redeploy; hunt per the checklist for older containers.",
      });
    } else if (firstVb && patchedEvidence) {
      findings.push({
        verdict: "AT-RISK",
        subject: "classic ASP.NET app",
        source: `${firstVb.rel}:${firstVb.line}`,
        reason:
          "VB/default-language classic page present. Patched evidence exists in this tree, but iisgate cannot prove it belongs to this app's host, so the app is not called safe." +
          targetNote,
        action:
          "Scan the app together with evidence collected from its actual host, or keep the verdict until that link is proven.",
      });
    } else if (firstVb) {
      findings.push({
        verdict: "EXPOSED",
        subject: "classic ASP.NET app",
        source: `${firstVb.rel}:${firstVb.line}`,
        reason:
          `Classic ASP.NET page compiled as ${firstVb.lang === "VB" ? "VB.NET" : "VB.NET by default (no language declared)"} is reachable in this tree and no positive patch evidence was found. Host patch state is not in these artifacts.` +
          targetNote,
        action:
          "Patch the hosting server or image with the exact KB for its OS and framework, restart, then hunt per the checklist. Supply host evidence to prove PATCHED.",
      });
    } else if (csPages.length > 0) {
      findings.push({
        verdict: "AT-RISK",
        subject: "classic ASP.NET app",
        source: `${csPages[0]?.rel}:${csPages[0]?.line}`,
        reason:
          "Only C# classic pages found. That lowers reachability for this CVE but does not prove safety: default-language pages elsewhere on the host would still compile as VB.NET." +
          targetNote,
        action:
          "Patch the host or image anyway; supply host evidence to prove PATCHED.",
      });
    } else {
      const src =
        classicPools[0]?.rel ??
        classicTargets[0]?.rel ??
        classicProjects[0]?.rel ??
        art.webConfigs[0]?.rel ??
        "app tree";
      const bindingHint = art.appHost.some((a) =>
        a.bindings.some((b) => b.startsWith("*:80") || b.startsWith("*:443")),
      );
      findings.push({
        verdict: "AT-RISK",
        subject: "classic ASP.NET app",
        source: src,
        reason:
          "Classic ASP.NET artifacts present with no positive patch evidence; page reachability is unclear." +
          (bindingHint
            ? " A *:80/*:443 binding is a hint the site may be broadly reachable, not proof of internet exposure."
            : "") +
          targetNote,
        action:
          "Patch the host or image with the exact KB for its OS and framework, restart, then supply host evidence to prove PATCHED.",
      });
    }
  } else if (
    coreProjects.length > 0 &&
    art.evidence.length === 0 &&
    art.dockerfiles.length === 0
  ) {
    findings.push({
      verdict: "NOT-AFFECTED",
      subject: "ASP.NET Core app",
      source: coreProjects[0]?.rel ?? "project file",
      reason: `Project targets ${coreProjects[0]?.frameworks.join(", ")} with no classic ASP.NET (System.Web) artifacts. ASP.NET Core / .NET 5+ is not affected by ${CVE}.`,
      action: "No action for this CVE. Re-scan if classic artifacts are added.",
    });
  }

  if (findings.length === 0) {
    findings.push({
      verdict: "UNKNOWN",
      subject: "scan tree",
      source: root,
      reason:
        art.count === 0
          ? "No IIS, classic ASP.NET, container or evidence artifacts found. An empty tree is never judged safe."
          : "Artifacts were seen but none could be judged; insufficient evidence.",
      action:
        "Point scan at an app tree, a Dockerfile, or a directory of host-evidence JSON from collect-script.",
    });
  }

  const overall = overallVerdict(findings);
  return {
    root,
    findings,
    overall,
    exitCode: exitCodeFor(overall),
    artifactsSeen: art.count,
  };
}

export { SERVER_KB_TABLE };
