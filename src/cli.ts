#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  CHECKED_DATE,
  CVE,
  FIXED_BUILDS,
  HUNT_CHECKLIST,
  HONEST_LIMITS,
  MSRC_GUIDE,
  SERVER_KB_TABLE,
} from "./data.js";
import { scanTree, type ScanResult } from "./engine.js";
import { COLLECT_SCRIPT } from "./collect.js";

const VERSION = "0.1.0";

const HELP = `iisgate ${VERSION} - offline verdict gate for ${CVE} (NemesIIS)

Usage:
  iisgate scan [path] [--json]     Judge a tree (app, Dockerfile, evidence)
  iisgate check [path] [--json]    Same engine, CI gate exit codes
  iisgate explain [--json]         CVE facts, verdicts, KB table, checklist
  iisgate collect-script [--json]  Print the read-only PowerShell collector
  iisgate init [path] [--json]     Scaffold config + example template
  iisgate --help | --version

Exit codes (scan/check): 0 = PATCHED or NOT-AFFECTED with positive
evidence, 1 = EXPOSED, NO-FIX or AT-RISK present, 2 = UNKNOWN
(insufficient evidence; an empty tree is never safe).
`;

function printScan(result: ScanResult, json: boolean): void {
  if (json) {
    console.log(
      JSON.stringify(
        {
          tool: "iisgate",
          version: VERSION,
          cve: CVE,
          root: result.root,
          overall: result.overall,
          exitCode: result.exitCode,
          artifactsSeen: result.artifactsSeen,
          findings: result.findings,
        },
        null,
        2,
      ),
    );
    return;
  }
  console.log(`iisgate scan: ${result.root}`);
  for (const f of result.findings) {
    console.log(`[${f.verdict}] ${f.subject} (${f.source})`);
    console.log(`  why: ${f.reason}`);
    console.log(`  do:  ${f.action}`);
  }
  console.log(
    `overall: ${result.overall} (exit ${result.exitCode}, ${result.artifactsSeen} artifact(s) seen)`,
  );
}

function explainData(): Record<string, unknown> {
  return {
    tool: "iisgate",
    version: VERSION,
    cve: CVE,
    name: "NemesIIS",
    cvss: 9.8,
    patched: "2026-12-08",
    kevAdded: "2026-12-09",
    kevFederalDue: "2026-12-12",
    checkedDate: CHECKED_DATE,
    affected:
      "Classic ASP.NET (System.Web) on .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8, 4.8.1 under IIS where ASP.NET runtime compilation is reachable.",
    notAffected: "ASP.NET Core / .NET Core / .NET 5+.",
    reachability:
      "Exploitation requires a reachable .aspx compiled as VB.NET, including pages with no language declared (VB is the default), per Zscaler. C#-only pages lower reachability but do not prove safety.",
    verdicts: {
      EXPOSED:
        "Affected framework plus VB/default-language page reachable, no positive patch evidence.",
      "NO-FIX":
        "Server 2012/2012 R2 with classic ASP.NET: reported affected, no fix listed by Microsoft.",
      "AT-RISK":
        "Affected or unproven state that is not called safe: C#-only pages, pending reboot, ambiguous build, no-fixed-tag image.",
      PATCHED:
        "Positive evidence only: fixed KB for the OS+framework combo, fixed file build, fixed container tag, or a Dockerfile RUN in the final stage that net-installs the exact KB for the combo derivable from the tag. Echoes, wrong or wrong-combo KB numbers, KB installs in earlier build stages, install-then-uninstall in the shipped stage (including uninstalling the exact KB baked into a fixed base tag), overwritten package files (including a directory COPY/ADD over the bound file), and error-masked or conditional installs (for example followed by || exit 0) never count.",
      "NOT-AFFECTED":
        "Positive evidence of Core-only stack with no classic artifacts. A Core base image that installs classic features is AT-RISK, not NOT-AFFECTED.",
      UNKNOWN: "Insufficient evidence. Absence of evidence is never PATCHED.",
    },
    fixedBuilds: {
      ...FIXED_BUILDS,
      "4.8.1 (Windows 11 26H2)": "4.8.10011.0",
      "3.5 (Win10 21H2+/Server 2022/2025)": "2.0.50727.9192",
      "3.5 (1809/Server 2019)": "2.0.50727.9077",
      "3.5 (1607/Server 2016)": "2.0.50727.8990",
    },
    serverKbTable: SERVER_KB_TABLE.map((r) => ({
      os: r.os,
      covers: r.covers,
      kb: r.kb,
    })),
    kbTableScope:
      "Windows Server rows verified 2026-12-10. Client rows exist in the Microsoft guide and are not reproduced here.",
    containers:
      "dotnet/framework/aspnet tags dated 20261208 or later are fixed only for 4.8 (ltsc2016/ltsc2019) and 4.8.1 (ltsc2022/ltsc2025). 3.5/4.6.2/4.7.x and 4.8-on-ltsc2022 have no fixed tag. windows/servercore and servercore/iis do not include the fix at any date. A Dockerfile KB install is checked against the exact OS/framework combo derivable from the tag, net of any later uninstall or package overwrite in the shipped stage; uninstalling the exact KB baked into a fixed tag makes the shipped image AT-RISK again, and an error-masked or conditional install is not positive evidence.",
    huntChecklist: HUNT_CHECKLIST,
    honestLimits: HONEST_LIMITS,
    sources: [
      "Microsoft Security Update Guide, CVE-2026-142748 (patch, KB and build tables)",
      "Unit 42 reporting 2026-12-09/10 (exploitation, >1.2M exposed ASP.NET instances on ~869k IPs, >90% IIS; researcher claim)",
      "Rapid7 and Qualys reporting 2026-12-09 (active exploitation; Qualys QID 92532)",
      "CISA Known Exploited Vulnerabilities catalog (added 2026-12-09, federal due 2026-12-12)",
      "Zscaler (VB.NET compilation reachability)",
    ],
    guide: MSRC_GUIDE,
  };
}

function printExplain(json: boolean): void {
  const data = explainData();
  if (json) {
    console.log(JSON.stringify(data, null, 2));
    return;
  }
  console.log(
    `${CVE} (NemesIIS), CVSS 9.8, patched 2026-12-08, CISA KEV 2026-12-09 (federal due 2026-12-12).`,
  );
  console.log(`Affected: ${String(data["affected"])}`);
  console.log(`Not affected: ${String(data["notAffected"])}`);
  console.log(String(data["reachability"]));
  console.log("\nVerdicts:");
  for (const [k, v] of Object.entries(
    data["verdicts"] as Record<string, string>,
  )) {
    console.log(`  ${k}: ${v}`);
  }
  console.log("\nFixed System.Web builds:");
  for (const [k, v] of Object.entries(
    data["fixedBuilds"] as Record<string, string>,
  )) {
    console.log(`  ${k} -> ${v}`);
  }
  console.log(
    "\nServer KB table (verified 2026-12-10; client rows in the Microsoft guide):",
  );
  for (const row of SERVER_KB_TABLE) {
    console.log(`  ${row.os}: covers ${row.covers.join(" + ")} -> ${row.kb}`);
  }
  console.log(`\nContainers: ${String(data["containers"])}`);
  console.log("\nHunt checklist (patching is not the finish line):");
  HUNT_CHECKLIST.forEach((item, i) => console.log(`  ${i + 1}. ${item}`));
  console.log("\nHonest limits:");
  for (const item of HONEST_LIMITS) console.log(`  - ${item}`);
  console.log("\nSources (checked 2026-12-10):");
  for (const s of data["sources"] as string[]) console.log(`  - ${s}`);
  console.log(`Guide: ${MSRC_GUIDE}`);
}

const EXAMPLE_EVIDENCE = {
  iisgateEvidence: 1,
  hostname: "EXAMPLE-HOST",
  osCaption: "Microsoft Windows Server 2022 Standard",
  osBuild: "20348",
  collectedAt: "2026-12-10T00:00:00.000Z",
  frameworkReleaseDword: 528040,
  dotNet35Installed: true,
  systemWebFileBuild: "4.8.4813.0",
  systemWeb35FileBuild: "2.0.50727.9192",
  installedKBs: ["KB5137287"],
  pendingReboot: false,
  appPools: [{ name: "DefaultAppPool", managedRuntimeVersion: "v4.0" }],
};

function runInit(dir: string, json: boolean): number {
  try {
    // Create the target directory (including parents) when missing;
    // a path that exists as a file is a clean error, not a stack trace.
    mkdirSync(dir, { recursive: true });
  } catch {
    const msg = `cannot create init directory: ${dir}`;
    if (json) console.log(JSON.stringify({ error: msg }, null, 2));
    else console.error(msg);
    return 2;
  }
  const configPath = join(dir, "iisgate.config.json");
  const evidencePath = join(dir, "example-evidence.json.example");
  const written: string[] = [];
  const skipped: string[] = [];
  try {
    if (existsSync(configPath)) skipped.push(configPath);
    else {
      writeFileSync(
        configPath,
        JSON.stringify({ ignoreDirs: [] }, null, 2) + "\n",
      );
      written.push(configPath);
    }
    if (existsSync(evidencePath)) skipped.push(evidencePath);
    else {
      writeFileSync(
        evidencePath,
        JSON.stringify(EXAMPLE_EVIDENCE, null, 2) + "\n",
      );
      written.push(evidencePath);
    }
  } catch {
    const msg = `cannot write init files in: ${dir}`;
    if (json) console.log(JSON.stringify({ error: msg }, null, 2));
    else console.error(msg);
    return 2;
  }
  const note =
    "example-evidence.json.example is a template, not evidence: scan ignores .example files and an EXAMPLE-HOST file is never judged PATCHED. Run collect-script on each Windows host, save the real JSON, then iisgate scan <folder>.";
  if (json) {
    console.log(JSON.stringify({ written, skipped, note }, null, 2));
  } else {
    for (const w of written) console.log(`wrote ${w}`);
    for (const s of skipped) console.log(`kept existing ${s}`);
    console.log(note);
  }
  return 0;
}

function loadIgnoreDirs(root: string): string[] {
  try {
    const raw = readFileSync(join(root, "iisgate.config.json"), "utf8");
    const parsed = JSON.parse(raw) as { ignoreDirs?: unknown };
    if (Array.isArray(parsed.ignoreDirs)) {
      return parsed.ignoreDirs.filter(
        (d): d is string => typeof d === "string",
      );
    }
  } catch {
    // No config is fine; defaults apply.
  }
  return [];
}

export function main(argv: string[]): number {
  const json = argv.includes("--json");
  const args = argv.filter((a) => a !== "--json");
  const command = args[0] ?? "help";
  const target = args[1] ?? ".";
  switch (command) {
    case "scan":
    case "check": {
      if (!existsSync(target)) {
        const msg = `path not found: ${target}`;
        if (json)
          console.log(
            JSON.stringify({ error: msg, overall: "UNKNOWN", exitCode: 2 }),
          );
        else console.error(msg);
        return 2;
      }
      const result = scanTree(target, loadIgnoreDirs(target));
      printScan(result, json);
      return result.exitCode;
    }
    case "explain":
      printExplain(json);
      return 0;
    case "collect-script":
      if (json) {
        console.log(
          JSON.stringify(
            { language: "powershell", script: COLLECT_SCRIPT },
            null,
            2,
          ),
        );
      } else {
        process.stdout.write(COLLECT_SCRIPT);
      }
      return 0;
    case "init":
      return runInit(target, json);
    case "--version":
    case "version":
      console.log(json ? JSON.stringify({ version: VERSION }) : VERSION);
      return 0;
    case "--help":
    case "help":
      console.log(
        json ? JSON.stringify({ help: HELP, version: VERSION }) : HELP,
      );
      return 0;
    default:
      console.error(`unknown command: ${command}\n\n${HELP}`);
      return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
