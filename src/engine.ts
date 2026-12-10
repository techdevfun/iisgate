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

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "bin", "obj"]);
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
  /\b(wusa(\.exe)?|dism(\.exe)?\b[^&|;]*\/add-package|add-windowspackage|start-process)\b/i;
const ECHO_TOKEN = /\b(echo|write-host|write-output|printf)\b/i;
const UNINSTALL_TOKEN =
  /(\buninstall\b|\/uninstall\b|\/remove-package\b|remove-windowspackage|\bmsiexec(\.exe)?\s+\/x\b)/i;

export interface DockerfileStage {
  image: string;
  /** Image after resolving a FROM <stage-alias> chain. */
  effectiveImage: string;
  line: number;
  alias: string | null;
  /** Known CVE KBs actually installed by RUN lines in this stage. */
  kbInstalls: string[];
  /** KBs actually installed that are not known CVE KBs. */
  unrecognizedKbs: string[];
  installsClassic: boolean;
}

function logicalLines(content: string): Array<{ text: string; line: number }> {
  const out: Array<{ text: string; line: number }> = [];
  let current = "";
  let startLine = 1;
  content.split(/\r?\n/).forEach((raw, idx) => {
    const line = raw.trim();
    if (line.startsWith("#")) return;
    if (current === "") startLine = idx + 1;
    if (line.endsWith("\\") || line.endsWith("`")) {
      current += line.slice(0, -1) + " ";
    } else {
      current += line;
      if (current !== "") out.push({ text: current, line: startLine });
      current = "";
    }
  });
  if (current !== "") out.push({ text: current, line: startLine });
  return out;
}

/** Split a RUN body into commands on &&, ||, ; and | outside quotes. */
function splitCommands(body: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quote: string | null = null;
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
    const two = body.slice(i, i + 2);
    if (two === "&&" || two === "||") {
      parts.push(current);
      current = "";
      i += 1;
      continue;
    }
    if (ch === ";" || ch === "|") {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts.map((p) => p.trim()).filter((p) => p !== "");
}

function baseName(path: string): string {
  return (path.split(/[\\/]/).pop() ?? path).toLowerCase();
}

/**
 * If a command downloads a KB package to a named file, remember which
 * file carries which KB, so a later install of that exact file counts.
 * A download on its own never counts as an install.
 */
function recordDownload(segment: string, fileKbs: Map<string, string>): void {
  const kb = segment.match(/\bKB(\d{7})\b/i);
  if (!kb?.[1]) return;
  const out = segment.match(
    /(?:-outfile|--output|-o|>\s*)\s*["']?([^\s"';]+)/i,
  );
  if (out?.[1]) fileKbs.set(baseName(out[1]), "KB" + kb[1]);
}

/**
 * KB ids one command segment actually installs. The install verb must
 * be bound to the KB in the same command: an echo, a mention after
 * `&& echo`, an uninstall, or a KB named only in another command
 * (other than a download of the exact file being installed) never
 * counts. msiexec is not an install verb here: KB updates ship as
 * .msu/.cab packages, so an msiexec line proves nothing about a KB.
 */
function segmentInstalledKbs(
  segment: string,
  fileKbs: Map<string, string>,
): string[] {
  // Everything from an echo-style token or a comment marker onward is
  // narration, not installation; cut it before looking for a verb.
  let effective = segment;
  const echoAt = effective.search(ECHO_TOKEN);
  if (echoAt >= 0) effective = effective.slice(0, echoAt);
  const commentAt = effective.search(/\s#/);
  if (commentAt >= 0) effective = effective.slice(0, commentAt);
  if (UNINSTALL_TOKEN.test(effective)) return [];
  const verb = effective.match(INSTALL_VERB);
  if (!verb || verb.index === undefined) return [];
  if (/^start-process$/i.test(verb[0])) {
    // Start-Process only counts when it launches wusa or a KB package.
    if (
      !/\bwusa(\.exe)?\b/i.test(effective) &&
      !/\.(msu|cab)\b/i.test(effective)
    ) {
      return [];
    }
  }
  const afterVerb = effective.slice(verb.index);
  const kbs: string[] = [];
  for (const m of afterVerb.matchAll(/\bKB(\d{7})\b/gi)) {
    kbs.push("KB" + m[1]);
  }
  // Installing a file downloaded earlier (or in this same command)
  // under a name that carries no KB id still counts, bound by file.
  const localFiles = new Map(fileKbs);
  recordDownload(segment, localFiles);
  for (const m of afterVerb.matchAll(/[^\s"';]+\.(?:msu|cab)\b/gi)) {
    const kb = localFiles.get(baseName(m[0]));
    if (kb) kbs.push(kb);
  }
  return kbs;
}

/**
 * Parse a Dockerfile into stages. KB installs are scoped to the stage
 * whose RUN line performs them: a KB installed in a build stage does
 * not patch the final image. Only the final stage ships, so only it
 * is judged; a final FROM <alias> inherits that stage, installs and
 * all, because that is what the image really contains.
 */
export function dockerfileStages(content: string): DockerfileStage[] {
  const stages: DockerfileStage[] = [];
  let stage: DockerfileStage | null = null;
  let fileKbs = new Map<string, string>();
  for (const { text, line } of logicalLines(content)) {
    const from = text.match(
      /^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i,
    );
    if (from?.[1]) {
      stage = {
        image: from[1],
        effectiveImage: from[1],
        line,
        alias: from[2]?.toLowerCase() ?? null,
        kbInstalls: [],
        unrecognizedKbs: [],
        installsClassic: false,
      };
      stages.push(stage);
      fileKbs = new Map<string, string>();
      continue;
    }
    if (!stage) continue;
    if (/Web-Asp-Net|aspnet_regiis|System\.Web/i.test(text)) {
      stage.installsClassic = true;
    }
    const copy = text.match(/^(?:COPY|ADD)\s+(?:--\S+\s+)*(\S+)\s+(\S+)/i);
    if (copy?.[1] && copy[2]) {
      const kb = copy[1].match(/\bKB(\d{7})\b/i);
      if (kb?.[1]) fileKbs.set(baseName(copy[2]), "KB" + kb[1]);
      continue;
    }
    const run = text.match(/^RUN\s+(.*)$/i);
    if (!run?.[1]) continue;
    for (const segment of splitCommands(run[1])) {
      for (const kb of segmentInstalledKbs(segment, fileKbs)) {
        const list = KNOWN_CVE_KBS.has(kb)
          ? stage.kbInstalls
          : stage.unrecognizedKbs;
        if (!list.includes(kb)) list.push(kb);
      }
      recordDownload(segment, fileKbs);
    }
  }
  // Resolve FROM <alias> inheritance for every stage.
  const byAlias = new Map<string, DockerfileStage>();
  for (const s of stages) {
    const parent = byAlias.get(s.image.toLowerCase());
    if (parent && parent !== s) {
      s.effectiveImage = parent.effectiveImage;
      for (const kb of parent.kbInstalls) {
        if (!s.kbInstalls.includes(kb)) s.kbInstalls.push(kb);
      }
      for (const kb of parent.unrecognizedKbs) {
        if (!s.unrecognizedKbs.includes(kb)) s.unrecognizedKbs.push(kb);
      }
      s.installsClassic = s.installsClassic || parent.installsClassic;
    }
    if (s.alias) byAlias.set(s.alias, s);
  }
  return stages;
}

/** The stage that ships: the last FROM in the file, if any. */
export function dockerfileFinalStage(content: string): DockerfileStage | null {
  const stages = dockerfileStages(content);
  return stages[stages.length - 1] ?? null;
}

/**
 * Known CVE KBs actually installed in the final stage of a Dockerfile.
 * Comment lines, echoes, uninstalls, mentions and KB numbers that are
 * not in the verified CVE table never count.
 */
export function dockerfileKbInstalls(content: string): string[] {
  return dockerfileFinalStage(content)?.kbInstalls ?? [];
}

export function judgeImage(
  image: string,
  kbInstalls: string[],
  unrecognizedKbs: string[] = [],
): ImageJudgment {
  const lower = image.toLowerCase();
  // Only a KB from the verified CVE table is positive evidence. Any
  // other KB number installed in the Dockerfile proves nothing here.
  const knownKbs = kbInstalls.filter((kb) => KNOWN_CVE_KBS.has(kb));
  const unknownKbs = [
    ...new Set([
      ...unrecognizedKbs,
      ...kbInstalls.filter((kb) => !KNOWN_CVE_KBS.has(kb)),
    ]),
  ];
  const unknownNote =
    unknownKbs.length > 0
      ? `The Dockerfile installs ${unknownKbs.join(", ")}, which is not a known ${CVE} KB in the verified Server table, so it is not positive evidence for this CVE. `
      : "";
  const guide = `Take the exact KB from the Microsoft Security Update Guide (${MSRC_GUIDE}) and install it in the Dockerfile, or move to a fixed base image.`;

  if (/^mcr\.microsoft\.com\/dotnet\/(aspnet|runtime|sdk):/.test(lower)) {
    return {
      verdict: "NOT-AFFECTED",
      reason:
        "ASP.NET Core / .NET 5+ base image; classic ASP.NET (System.Web) is not present in this image line.",
      action: "No action for this CVE on this image.",
    };
  }

  const aspnet = lower.match(
    /^mcr\.microsoft\.com\/dotnet\/framework\/aspnet:([0-9.]+)[^:]*?(ltsc\d{4})?[^:]*?(\d{8})?$/,
  );
  if (lower.startsWith("mcr.microsoft.com/dotnet/framework/aspnet")) {
    const tag = lower.split(":")[1] ?? "";
    const versionMatch = tag.match(/^([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);
    const version = versionMatch?.[1] ?? "";
    const ltsc = tag.match(/ltsc(\d{4})/)?.[1] ?? "";
    const date = tag.match(/(\d{8})/)?.[1] ?? "";
    void aspnet;
    if (knownKbs.length > 0) {
      return {
        verdict: "PATCHED",
        reason: `Dockerfile RUN in the final stage installs ${knownKbs.join(", ")}, a known ${CVE} KB, on top of the classic ASP.NET base image.`,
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
    if (fixedCombo && date >= "20261208") {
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
          unknownNote +
          `No fixed tag exists for .NET Framework ${version || "unknown"} on ltsc${ltsc || "unknown"}; the base image cannot be fixed by retagging alone.`,
        action: guide,
      };
    }
    if (fixedCombo && date && date < "20261208") {
      return {
        verdict: "AT-RISK",
        reason:
          unknownNote +
          `Base image tag dated ${date} predates the 20261208 fixed tags for .NET Framework ${version} on ltsc${ltsc}.`,
        action: `Retag to a ${version} ltsc${ltsc} image dated 20261208 or later, rebuild and redeploy.`,
      };
    }
    return {
      verdict: "AT-RISK",
      reason:
        unknownNote +
        "Classic ASP.NET base image, but the tag does not prove a fixed date/combination (floating or undated tag).",
      action: `Pin a fixed tag dated 20261208 or later where one exists. ${guide}`,
    };
  }

  if (
    lower.includes("windows/servercore") ||
    lower.includes("servercore/iis")
  ) {
    if (knownKbs.length > 0) {
      return {
        verdict: "PATCHED",
        reason: `Dockerfile RUN in the final stage installs ${knownKbs.join(", ")}, a known ${CVE} KB; servercore images do not include the fix at any date, so the explicit install is the positive evidence.`,
        action: "Rebuild and redeploy the image.",
      };
    }
    return {
      verdict: "AT-RISK",
      reason:
        unknownNote +
        "windows/servercore and servercore/iis images do not include the fix at any tag date; classic ASP.NET added on top would be unpatched.",
      action: guide,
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

function normalizeKb(kb: string): string {
  const m = kb.toUpperCase().match(/KB?\s*(\d{7})/);
  return m ? "KB" + m[1] : kb.toUpperCase();
}

export function judgeEvidence(ev: HostEvidence, source: string): Finding {
  const finding = judgeEvidenceInner(ev, source);
  // Surface when the evidence was collected on every verdict, so a
  // stale or hand-edited file is visible instead of silently trusted.
  if (typeof ev.collectedAt === "string" && ev.collectedAt !== "") {
    finding.collectedAt = ev.collectedAt;
    finding.reason += ` Evidence collectedAt: ${ev.collectedAt}.`;
  } else if ("collectedAt" in ev && ev.collectedAt !== undefined) {
    finding.reason += " Evidence collectedAt is present but is not a string.";
    if (finding.verdict === "PATCHED") {
      finding.verdict = "AT-RISK";
      finding.action =
        "Re-collect evidence with the collect-script output; a malformed collectedAt means the file cannot be trusted as-is.";
    }
  } else {
    finding.reason += " Evidence collectedAt: not supplied.";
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
  const kbs = (Array.isArray(rawKbs) ? rawKbs : [])
    .filter((k): k is string => typeof k === "string")
    .map(normalizeKb);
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
