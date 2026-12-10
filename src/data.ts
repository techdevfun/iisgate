/**
 * Verified reference data for CVE-2026-142748 (NemesIIS).
 * Sources checked 2026-12-10: Microsoft Security Update Guide entry for
 * CVE-2026-142748 (patch and KB tables), Unit 42 and Rapid7 reporting
 * (exploitation, exposure counts), Qualys (QID 92532), CISA KEV
 * (added 2026-12-09, federal due date 2026-12-12), Zscaler (VB.NET
 * compilation reachability). Researcher claims are labelled as such in
 * user-facing text; Microsoft statements are the KB/build tables.
 */

export const CVE = "CVE-2026-142748";
export const MSRC_GUIDE = "https://msrc.microsoft.com/update-guide";
export const CHECKED_DATE = "2026-12-10";

export type Verdict =
  "EXPOSED" | "NO-FIX" | "AT-RISK" | "PATCHED" | "NOT-AFFECTED" | "UNKNOWN";

/** Worst-first ordering for the overall verdict. */
export const VERDICT_RANK: Record<Verdict, number> = {
  EXPOSED: 5,
  "NO-FIX": 5,
  "AT-RISK": 4,
  UNKNOWN: 3,
  PATCHED: 1,
  "NOT-AFFECTED": 0,
};

export interface Finding {
  verdict: Verdict;
  subject: string;
  source: string;
  reason: string;
  action: string;
  /** Evidence collection time, surfaced so stale evidence is visible. */
  collectedAt?: string;
}

/** .NET Framework 4.x Release DWORD thresholds (Microsoft documented). */
export const RELEASE_THRESHOLDS: Array<{ min: number; version: string }> = [
  { min: 533320, version: "4.8.1" },
  { min: 528040, version: "4.8" },
  { min: 461808, version: "4.7.2" },
  { min: 461308, version: "4.7.1" },
  { min: 460798, version: "4.7" },
  { min: 394802, version: "4.6.2" },
];

export function frameworkFromReleaseDword(dword: number): string | null {
  for (const row of RELEASE_THRESHOLDS) {
    if (dword >= row.min) return row.version;
  }
  return null;
}

/** Fixed System.Web file builds per framework branch. */
export const FIXED_BUILDS: Record<string, string> = {
  "4.8.1": "4.8.9366.0",
  "4.8": "4.8.4813.0",
  "4.7.2": "4.7.4152.0",
  "4.7.1": "4.7.4152.0",
  "4.7": "4.7.4152.0",
  "4.6.2": "4.7.4152.0",
};

/** Windows 11 26H2 needs a higher 4.8.1 fixed build. */
export const FIXED_BUILD_481_WIN11_26H2 = "4.8.10011.0";

/** Fixed 3.5 builds depend on the OS servicing branch. */
export const FIXED_BUILDS_35: Array<{ osMatch: RegExp; build: string }> = [
  {
    osMatch: /server 2025|server 2022|windows 10.*(21h2|22h2)|windows 11/i,
    build: "2.0.50727.9192",
  },
  { osMatch: /server 2019|windows 10.*1809/i, build: "2.0.50727.9077" },
  { osMatch: /server 2016|windows 10.*1607/i, build: "2.0.50727.8990" },
];
export const FIXED_35_MIN = "2.0.50727.8990";
export const FIXED_35_MAX = "2.0.50727.9192";

export interface KbRow {
  os: string;
  osMatch: RegExp;
  /** Frameworks this single KB covers, e.g. ["3.5", "4.8"]. */
  covers: string[];
  kb: string;
}

/**
 * Server KB table verified 2026-12-10. Scope is Windows Server only;
 * client (Windows 10/11) rows exist in the Microsoft guide but are not
 * reproduced here because they were not verified row by row. For client
 * hosts iisgate falls back to file-build evidence or the guide link.
 */
export const SERVER_KB_TABLE: KbRow[] = [
  {
    os: "Windows Server 2016",
    osMatch: /server 2016/i,
    covers: ["3.5", "4.6.2", "4.7", "4.7.1", "4.7.2"],
    kb: "KB5134786",
  },
  {
    os: "Windows Server 2016",
    osMatch: /server 2016/i,
    covers: ["4.8"],
    kb: "KB5137295",
  },
  {
    os: "Windows Server 2019",
    osMatch: /server 2019/i,
    covers: ["3.5", "4.6.2", "4.7", "4.7.1", "4.7.2"],
    kb: "KB5137290",
  },
  {
    os: "Windows Server 2019",
    osMatch: /server 2019/i,
    covers: ["3.5", "4.8"],
    kb: "KB5137289",
  },
  {
    os: "Windows Server 2022",
    osMatch: /server 2022/i,
    covers: ["3.5", "4.8"],
    kb: "KB5137287",
  },
  {
    os: "Windows Server 2022",
    osMatch: /server 2022/i,
    covers: ["3.5", "4.8.1"],
    kb: "KB5137284",
  },
  {
    os: "Windows Server 2025",
    osMatch: /server 2025/i,
    covers: ["3.5", "4.8.1"],
    kb: "KB5137282",
  },
];

/**
 * Every KB id in the verified Server table above. A Dockerfile install
 * only counts as positive evidence for this CVE when the KB it installs
 * is in this set; any other KB number proves nothing about this CVE.
 */
export const KNOWN_CVE_KBS: ReadonlySet<string> = new Set(
  SERVER_KB_TABLE.map((r) => r.kb),
);

export function kbForOsFramework(
  osCaption: string,
  framework: string,
): KbRow | null {
  for (const row of SERVER_KB_TABLE) {
    if (row.osMatch.test(osCaption) && row.covers.includes(framework)) {
      return row;
    }
  }
  return null;
}

export function compareBuilds(a: string, b: string): number {
  const pa = a.split(".").map((n) => parseInt(n, 10));
  const pb = b.split(".").map((n) => parseInt(n, 10));
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const da = pa[i] ?? 0;
    const db = pb[i] ?? 0;
    if (Number.isNaN(da) || Number.isNaN(db)) return NaN;
    if (da !== db) return da < db ? -1 : 1;
  }
  return 0;
}

export const HUNT_CHECKLIST: string[] = [
  "Install the December 2026 .NET Framework update for the exact OS and framework combination, then restart the host.",
  "Hunt for web shells and other persistence before closing the ticket: responders report shells surviving the patch.",
  "If compromise is suspected, rotate ASP.NET machine keys: stolen machine keys are reported to survive patching.",
  "Review IIS logs from 2026-12-08 onward for suspicious requests to classic ASP.NET applications.",
  "Isolate Windows Server 2012 and 2012 R2 hosts: no fix is listed for them, so they should not stay reachable while you plan the exit.",
];

export const HONEST_LIMITS: string[] = [
  "Offline artifact judgment only: iisgate never probes a network, a port or a live IIS instance.",
  "Without a host-evidence file it cannot see live host state: installed updates, running app pools or restart status.",
  "It cannot prove a host is clean. PATCHED means positive patch evidence was found, not that no compromise happened.",
  "WAF rules, legacy-path settings and other edge mitigations are not visible from artifacts and are never counted as a fix.",
  "web.config targetFramework is what an app targets, not proof of the framework installed on its host.",
  "Evidence files are only as trustworthy as their collection; collectedAt is surfaced on every finding, and a missing, malformed, pre-patch or future collectedAt, a missing pendingReboot, or an osBuild contradicting the osCaption blocks PATCHED.",
  "The built-in KB table covers Windows Server rows verified on 2026-12-10; client rows are taken from the Microsoft guide.",
];
