import { test } from "node:test";
import assert from "node:assert/strict";
import {
  dockerfileFinalStage,
  dockerfileKbInstalls,
  judgeEvidence,
  judgeImage,
  pageLanguage,
} from "../dist/engine.js";
import {
  compareBuilds,
  frameworkFromReleaseDword,
  kbForOsFramework,
} from "../dist/data.js";

test("release DWORD thresholds map to framework versions", () => {
  assert.equal(frameworkFromReleaseDword(394802), "4.6.2");
  assert.equal(frameworkFromReleaseDword(394806), "4.6.2");
  assert.equal(frameworkFromReleaseDword(460805), "4.7");
  assert.equal(frameworkFromReleaseDword(461310), "4.7.1");
  assert.equal(frameworkFromReleaseDword(461814), "4.7.2");
  assert.equal(frameworkFromReleaseDword(528040), "4.8");
  assert.equal(frameworkFromReleaseDword(533320), "4.8.1");
  assert.equal(frameworkFromReleaseDword(600000), "4.8.1");
  assert.equal(frameworkFromReleaseDword(378389), null);
});

test("build comparison is numeric per segment", () => {
  assert.ok(compareBuilds("4.8.9366.0", "4.8.4813.0") > 0);
  assert.equal(compareBuilds("2.0.50727.9192", "2.0.50727.9192"), 0);
  assert.ok(compareBuilds("2.0.50727.8990", "2.0.50727.9192") < 0);
});

test("server KB lookup is OS and framework specific", () => {
  assert.equal(
    kbForOsFramework("Microsoft Windows Server 2022 Standard", "4.8")?.kb,
    "KB5137287",
  );
  assert.equal(
    kbForOsFramework("Microsoft Windows Server 2022 Standard", "4.8.1")?.kb,
    "KB5137284",
  );
  assert.equal(
    kbForOsFramework("Microsoft Windows Server 2016 Datacenter", "4.8")?.kb,
    "KB5137295",
  );
  assert.equal(
    kbForOsFramework("Microsoft Windows Server 2019 Standard", "4.7.2")?.kb,
    "KB5137290",
  );
  assert.equal(
    kbForOsFramework("Microsoft Windows Server 2025 Standard", "4.8"),
    null,
  );
  assert.equal(kbForOsFramework("Microsoft Windows 11 Pro", "4.8"), null);
});

test("page language: declared VB, C#, and default VB", () => {
  assert.equal(pageLanguage('<%@ Page Language="VB" %>'), "VB");
  assert.equal(pageLanguage('<%@ Page Language="C#" %>'), "C#");
  assert.equal(pageLanguage("<%@ Page %>"), "default-VB");
  assert.equal(pageLanguage("<html>no directive</html>"), "default-VB");
});

test("dockerfile KB in a comment does not count", () => {
  const df = "# install KB5137287 later\nFROM example/base:1\n";
  assert.deepEqual(dockerfileKbInstalls(df), []);
});

test("dockerfile KB mention without install verb does not count", () => {
  const df = "FROM example/base:1\nRUN echo KB5137287 is needed\n";
  assert.deepEqual(dockerfileKbInstalls(df), []);
});

test("dockerfile RUN that installs a KB counts, incl. continuation", () => {
  const df =
    'FROM example/base:1\nRUN powershell -Command "Invoke-WebRequest https://example.invalid/KB5137287.msu -OutFile C:\\\\kb.msu"; \\\n    wusa.exe C:\\\\kb.msu /quiet /norestart\n';
  assert.deepEqual(dockerfileKbInstalls(df), ["KB5137287"]);
});

test("fixed container tag is PATCHED", () => {
  const j = judgeImage(
    "mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208",
    [],
  );
  assert.equal(j.verdict, "PATCHED");
});

test("pre-fix dated tag is AT-RISK, not PATCHED", () => {
  const j = judgeImage(
    "mcr.microsoft.com/dotnet/framework/aspnet:4.8-windowsservercore-ltsc2019-20261110",
    [],
  );
  assert.equal(j.verdict, "AT-RISK");
});

test("no-fixed-tag combination stays AT-RISK even when dated", () => {
  for (const img of [
    "mcr.microsoft.com/dotnet/framework/aspnet:4.7.2-windowsservercore-ltsc2019-20261208",
    "mcr.microsoft.com/dotnet/framework/aspnet:3.5-windowsservercore-ltsc2022-20261208",
    "mcr.microsoft.com/dotnet/framework/aspnet:4.8-windowsservercore-ltsc2022-20261208",
  ]) {
    assert.equal(judgeImage(img, []).verdict, "AT-RISK", img);
  }
});

test("servercore/iis never includes the fix by date alone", () => {
  const j = judgeImage(
    "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022",
    [],
  );
  assert.equal(j.verdict, "AT-RISK");
  const fixed = judgeImage(
    "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022",
    ["KB5137287"],
  );
  assert.equal(fixed.verdict, "PATCHED");
});

test("floating classic tag is AT-RISK, core image NOT-AFFECTED", () => {
  assert.equal(
    judgeImage(
      "mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022",
      [],
    ).verdict,
    "AT-RISK",
  );
  assert.equal(
    judgeImage("mcr.microsoft.com/dotnet/aspnet:8.0", []).verdict,
    "NOT-AFFECTED",
  );
  assert.equal(judgeImage("nginx:1.27", []).verdict, "UNKNOWN");
});

const baseEvidence = {
  iisgateEvidence: 1,
  hostname: "WEB01",
  osCaption: "Microsoft Windows Server 2022 Standard",
  osBuild: "20348",
  collectedAt: "2026-12-10T01:00:00.000Z",
  frameworkReleaseDword: 528040,
  dotNet35Installed: true,
  installedKBs: [],
  pendingReboot: false,
  appPools: [{ name: "DefaultAppPool", managedRuntimeVersion: "v4.0" }],
};

test("evidence with fixed KB for the combo is PATCHED", () => {
  const f = judgeEvidence(
    { ...baseEvidence, installedKBs: ["KB5137287"] },
    "evidence.json",
  );
  assert.equal(f.verdict, "PATCHED");
});

test("pending reboot after KB is AT-RISK, never PATCHED", () => {
  const f = judgeEvidence(
    { ...baseEvidence, installedKBs: ["KB5137287"], pendingReboot: true },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
});

test("wrong-OS KB does not patch", () => {
  const f = judgeEvidence(
    { ...baseEvidence, installedKBs: ["KB5137295"] },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
  assert.match(f.action, /KB5137287/);
});

test("unpatched affected host with VB reachable is EXPOSED", () => {
  const f = judgeEvidence(
    { ...baseEvidence, vbPagesReachable: true },
    "evidence.json",
  );
  assert.equal(f.verdict, "EXPOSED");
});

test("file build at fixed level patches without KB list", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      dotNet35Installed: false,
      systemWebFileBuild: "4.8.4813.0",
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "PATCHED");
});

test("file build below fixed level does not patch", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      dotNet35Installed: false,
      systemWebFileBuild: "4.8.4000.0",
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
});

test("3.5 ambiguous build without OS context is AT-RISK", () => {
  const f = judgeEvidence(
    {
      iisgateEvidence: 1,
      hostname: "OLD01",
      dotNet35Installed: true,
      systemWeb35FileBuild: "2.0.50727.9100",
      installedKBs: [],
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
  assert.match(f.reason, /between fixed builds/);
});

test("3.5 build at highest fixed level patches even without OS", () => {
  const f = judgeEvidence(
    {
      iisgateEvidence: 1,
      collectedAt: "2026-12-10T01:00:00.000Z",
      pendingReboot: false,
      dotNet35Installed: true,
      systemWeb35FileBuild: "2.0.50727.9192",
      installedKBs: [],
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "PATCHED");
});

test("3.5 OS-specific fixed build patches on that OS", () => {
  const f = judgeEvidence(
    {
      iisgateEvidence: 1,
      osCaption: "Microsoft Windows Server 2016 Standard",
      osBuild: "14393",
      collectedAt: "2026-12-10T01:00:00.000Z",
      pendingReboot: false,
      dotNet35Installed: true,
      systemWeb35FileBuild: "2.0.50727.8990",
      installedKBs: [],
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "PATCHED");
});

test("Server 2012 R2 with classic evidence is NO-FIX", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      osCaption: "Microsoft Windows Server 2012 R2 Standard",
      installedKBs: ["KB5137287"],
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "NO-FIX");
});

test("Server 2012 without classic evidence is UNKNOWN, not safe", () => {
  const f = judgeEvidence(
    {
      iisgateEvidence: 1,
      osCaption: "Microsoft Windows Server 2012 R2 Standard",
      installedKBs: [],
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "UNKNOWN");
});

test("empty evidence is UNKNOWN", () => {
  const f = judgeEvidence({ iisgateEvidence: 1 }, "evidence.json");
  assert.equal(f.verdict, "UNKNOWN");
});

test("4.8.1 on Windows 11 26H2 needs the higher fixed build", () => {
  const low = judgeEvidence(
    {
      iisgateEvidence: 1,
      osCaption: "Microsoft Windows 11 Pro 26H2",
      frameworkReleaseDword: 533320,
      systemWebFileBuild: "4.8.9366.0",
      installedKBs: [],
    },
    "evidence.json",
  );
  assert.equal(low.verdict, "AT-RISK");
  const ok = judgeEvidence(
    {
      iisgateEvidence: 1,
      osCaption: "Microsoft Windows 11 Pro 26H2",
      collectedAt: "2026-12-10T01:00:00.000Z",
      pendingReboot: false,
      frameworkReleaseDword: 533320,
      systemWebFileBuild: "4.8.10011.0",
      installedKBs: [],
    },
    "evidence.json",
  );
  assert.equal(ok.verdict, "PATCHED");
});

test("one patched branch does not hide an unpatched branch", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      systemWebFileBuild: "4.8.4813.0",
      systemWeb35FileBuild: "2.0.50727.8000",
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
});

test("dockerfile installing a wrong KB number does not count", () => {
  const df =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\nRUN wusa.exe C:\\KB1234567.msu /quiet /norestart\n";
  assert.deepEqual(dockerfileKbInstalls(df), []);
  const j = judgeImage(
    "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022",
    ["KB1234567"],
  );
  assert.equal(j.verdict, "AT-RISK");
  assert.match(j.reason, /not a known CVE-2026-142748 KB/);
  assert.match(j.action, /Security Update Guide/);
});

test("dockerfile echo of an install command does not count", () => {
  for (const run of [
    "RUN echo wusa KB5137287 would fix this",
    "RUN echo wusa.exe C:\\KB5137287.msu /quiet",
    'RUN powershell -Command "echo wusa KB5137287"',
  ]) {
    const df = `FROM example/base:1\n${run}\n`;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
  }
});

test("dockerfile KB mention after && echo does not count", () => {
  const df =
    "FROM example/base:1\nRUN msiexec /i app.msi /quiet && echo KB5137287\n";
  assert.deepEqual(dockerfileKbInstalls(df), []);
  const df2 =
    "FROM example/base:1\nRUN wusa.exe C:\\other.msu /quiet && echo KB5137287 installed\n";
  assert.deepEqual(dockerfileKbInstalls(df2), []);
});

test("dockerfile uninstalling the KB does not count", () => {
  for (const run of [
    "RUN wusa.exe /uninstall C:\\KB5137287.msu /quiet",
    "RUN wusa.exe C:\\KB5137287.msu /uninstall /quiet",
    "RUN dism /online /remove-package /packagepath:C:\\KB5137287.cab",
  ]) {
    const df = `FROM example/base:1\n${run}\n`;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
  }
});

test("dockerfile real install followed by echo still counts", () => {
  const df =
    "FROM example/base:1\nRUN wusa.exe C:\\KB5137287.msu /quiet /norestart && echo done\n";
  assert.deepEqual(dockerfileKbInstalls(df), ["KB5137287"]);
});

test("multi-stage KB install in build stage does not patch final stage", () => {
  const df = [
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022 AS build",
    "RUN wusa.exe C:\\KB5137287.msu /quiet /norestart",
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022",
    "COPY --from=build C:\\app C:\\app",
    "",
  ].join("\n");
  assert.deepEqual(dockerfileKbInstalls(df), []);
});

test("multi-stage KB install in final stage counts", () => {
  const df = [
    "FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build",
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022",
    "RUN wusa.exe C:\\KB5137287.msu /quiet /norestart",
    "",
  ].join("\n");
  assert.deepEqual(dockerfileKbInstalls(df), ["KB5137287"]);
});

test("final stage FROM a patched stage alias inherits the install", () => {
  const df = [
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022 AS patched",
    "RUN wusa.exe C:\\KB5137287.msu /quiet /norestart",
    "FROM patched",
    "",
  ].join("\n");
  assert.deepEqual(dockerfileKbInstalls(df), ["KB5137287"]);
});

test("correct KB contradicted by low System.Web build is AT-RISK", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      dotNet35Installed: false,
      installedKBs: ["KB5137287"],
      systemWebFileBuild: "4.8.1000.0",
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
  assert.match(f.reason, /contradicts itself/);
});

test("correct KB contradicted by low 3.5 build is AT-RISK", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      installedKBs: ["KB5137287"],
      systemWebFileBuild: "4.8.4813.0",
      systemWeb35FileBuild: "2.0.50727.8000",
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
  assert.match(f.reason, /3\.5 System\.Web build/);
});

test("3.5 low build with v2.0 pool is not skipped when flag is false", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      dotNet35Installed: false,
      installedKBs: ["KB5137287"],
      systemWebFileBuild: "4.8.4813.0",
      systemWeb35FileBuild: "2.0.50727.8000",
      appPools: [
        { name: "DefaultAppPool", managedRuntimeVersion: "v4.0" },
        { name: "LegacyPool", managedRuntimeVersion: "v2.0" },
      ],
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
});

test("pendingReboot as a string is not PATCHED", () => {
  const f = judgeEvidence(
    { ...baseEvidence, installedKBs: ["KB5137287"], pendingReboot: "true" },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
  assert.match(f.reason, /pendingReboot is "true", not a boolean/);
});

test("collectedAt is surfaced in the finding", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      installedKBs: ["KB5137287"],
      collectedAt: "2020-01-01T00:00:00.000Z",
    },
    "evidence.json",
  );
  assert.equal(f.collectedAt, "2020-01-01T00:00:00.000Z");
  assert.match(f.reason, /collectedAt: 2020-01-01/);
});

test("EXAMPLE-HOST evidence is UNKNOWN, never PATCHED", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      hostname: "EXAMPLE-HOST",
      installedKBs: ["KB5137287"],
      systemWebFileBuild: "4.8.4813.0",
      systemWeb35FileBuild: "2.0.50727.9192",
    },
    "example-evidence.json",
  );
  assert.equal(f.verdict, "UNKNOWN");
});

test("install then uninstall in the same stage negates the KB", () => {
  const base =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  for (const df of [
    base +
      "RUN wusa.exe C:\\KB5137287.msu /quiet && wusa.exe /uninstall C:\\KB5137287.msu\n",
    base +
      "RUN wusa.exe C:\\KB5137287.msu /quiet\nRUN dism /online /remove-package /packagepath:C:\\KB5137287.cab\n",
    base +
      "RUN wusa.exe C:\\KB5137287.msu /quiet\nRUN Remove-WindowsPackage -PackageName Package_for_KB5137287 -Online\n",
  ]) {
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
  }
});

test("uninstall in a final stage negates an inherited alias install", () => {
  const df = [
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022 AS base",
    "RUN wusa.exe C:\\KB5137287.msu /quiet /norestart",
    "FROM base",
    "RUN wusa.exe /uninstall /kb:5137287",
    "",
  ].join("\n");
  assert.deepEqual(dockerfileKbInstalls(df), []);
});

test("reinstall after uninstall is net-installed again", () => {
  const df =
    "FROM example/base:1\nRUN wusa.exe C:\\KB5137287.msu /quiet && wusa.exe /uninstall C:\\KB5137287.msu && wusa.exe C:\\KB5137287.msu /quiet\n";
  assert.deepEqual(dockerfileKbInstalls(df), ["KB5137287"]);
});

test("uninstalling a different KB or echoing an uninstall keeps the install", () => {
  const base = "FROM example/base:1\n";
  assert.deepEqual(
    dockerfileKbInstalls(
      base +
        "RUN wusa.exe C:\\KB5137287.msu /quiet && wusa.exe /uninstall C:\\KB5137284.msu\n",
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      base +
        "RUN wusa.exe C:\\KB5137287.msu /quiet && echo wusa /uninstall KB5137287\n",
    ),
    ["KB5137287"],
  );
});

test("overwriting a bound package file deletes its KB binding", () => {
  const base =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  for (const df of [
    base +
      "COPY KB5137287.msu C:\\update.msu\nCOPY evil.msu C:\\update.msu\nRUN wusa.exe C:\\update.msu /quiet\n",
    base +
      "RUN Invoke-WebRequest https://example.invalid/KB5137287.msu -OutFile C:\\update.msu\nRUN Invoke-WebRequest https://example.invalid/evil.msu -OutFile C:\\update.msu\nRUN wusa.exe C:\\update.msu /quiet\n",
    base +
      "COPY KB5137287.msu C:\\update.msu\nRUN Copy-Item C:\\evil.msu C:\\update.msu -Force\nRUN wusa.exe C:\\update.msu /quiet\n",
  ]) {
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
  }
});

test("same-KB overwrite and install-before-overwrite still count", () => {
  const base = "FROM example/base:1\n";
  assert.deepEqual(
    dockerfileKbInstalls(
      base +
        "COPY KB5137287.msu C:\\update.msu\nCOPY KB5137287.msu C:\\update.msu\nRUN wusa.exe C:\\update.msu /quiet\n",
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      base +
        "COPY KB5137287.msu C:\\update.msu\nRUN wusa.exe C:\\update.msu /quiet\nCOPY evil.msu C:\\update.msu\n",
    ),
    ["KB5137287"],
  );
});

test("package binding is tied to the exact file path", () => {
  const df =
    "FROM example/base:1\nCOPY KB5137287.msu C:\\a\\update.msu\nRUN wusa.exe C:\\b\\update.msu /quiet\n";
  assert.deepEqual(dockerfileKbInstalls(df), []);
});

test("core image plus classic feature is AT-RISK, not NOT-AFFECTED", () => {
  const img = "mcr.microsoft.com/dotnet/aspnet:8.0-windowsservercore-ltsc2022";
  assert.equal(
    judgeImage(img, [], [], { installsClassic: true }).verdict,
    "AT-RISK",
  );
  assert.equal(
    judgeImage(img, ["KB5137287"], [], { installsClassic: true }).verdict,
    "PATCHED",
  );
  assert.equal(
    judgeImage(img, ["KB5137282"], [], { installsClassic: true }).verdict,
    "AT-RISK",
  );
  assert.equal(judgeImage(img, []).verdict, "NOT-AFFECTED");
});

test("known KB for the wrong OS/framework combo does not patch", () => {
  const aspnet35 = judgeImage(
    "mcr.microsoft.com/dotnet/framework/aspnet:3.5-windowsservercore-ltsc2019",
    ["KB5137282"],
  );
  assert.equal(aspnet35.verdict, "AT-RISK");
  assert.match(aspnet35.reason, /not for \.NET Framework 3\.5/);
  assert.match(aspnet35.action, /KB5137290/);
  const servercore2019 = judgeImage(
    "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2019",
    ["KB5137287"],
  );
  assert.equal(servercore2019.verdict, "AT-RISK");
  assert.match(servercore2019.action, /KB5137289/);
  const wrong481 = judgeImage(
    "mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022",
    ["KB5137287"],
  );
  assert.equal(wrong481.verdict, "AT-RISK");
  assert.match(wrong481.action, /KB5137284/);
  assert.equal(
    judgeImage(
      "mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022",
      ["KB5137284"],
    ).verdict,
    "PATCHED",
  );
});

test("fake fixed-tag date does not patch", () => {
  const j = judgeImage(
    "mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-99999999",
    [],
  );
  assert.equal(j.verdict, "AT-RISK");
});

test("frameworkReleaseDword as a string blocks PATCHED", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      frameworkReleaseDword: "528040",
      installedKBs: ["KB5137287"],
      systemWebFileBuild: "4.8.1000.0",
      systemWeb35FileBuild: "2.0.50727.9192",
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
  assert.match(f.reason, /frameworkReleaseDword is "528040"/);
});

test("appPools as a string blocks PATCHED", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      dotNet35Installed: false,
      installedKBs: ["KB5137287"],
      appPools: "v2.0",
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
  assert.match(f.reason, /appPools is not an array/);
});

test("installedKBs free text mentioning a KB does not patch", () => {
  const f = judgeEvidence(
    {
      ...baseEvidence,
      installedKBs: ["see KB5137287 note"],
      systemWebFileBuild: "4.8.1000.0",
      systemWeb35FileBuild: "2.0.50727.8000",
    },
    "evidence.json",
  );
  assert.equal(f.verdict, "AT-RISK");
  assert.match(f.reason, /not a bare KB id/);
});

test("garbage, pre-patch and future collectedAt block PATCHED", () => {
  for (const collectedAt of [
    "not-a-date",
    "2020-01-01T00:00:00.000Z",
    "2999-01-01T00:00:00.000Z",
    "",
  ]) {
    const f = judgeEvidence(
      { ...baseEvidence, installedKBs: ["KB5137287"], collectedAt },
      "evidence.json",
    );
    assert.equal(f.verdict, "AT-RISK", collectedAt);
  }
});

function judgeDockerfile(df) {
  const stage = dockerfileFinalStage(df);
  assert.ok(stage, df);
  return judgeImage(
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
}

const FIXED481 =
  "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208\n";

test("uninstalling the exact KB of a fixed tag negates the baked-in fix", () => {
  for (const df of [
    FIXED481 + "RUN wusa.exe /uninstall C:\\KB5137284.msu /quiet\n",
    FIXED481 +
      "RUN dism /online /remove-package /packagename:Package_for_KB5137284\n",
    FIXED481 +
      "RUN Remove-WindowsPackage -PackageName Package_for_KB5137284 -Online\n",
    FIXED481.replace("\n", " AS base\n") +
      "FROM base\nRUN wusa.exe /uninstall /kb:5137284\n",
    FIXED481.replace("\n", " AS base\n") +
      "RUN wusa.exe /uninstall C:\\KB5137284.msu /quiet\nFROM base\n",
    // Unidentifiable uninstall target may remove the baked-in KB.
    FIXED481 + "RUN wusa.exe /uninstall C:\\update.msu /quiet\n",
  ]) {
    const j = judgeDockerfile(df);
    assert.equal(j.verdict, "AT-RISK", df);
    assert.match(j.reason, /KB5137284/, df);
  }
  // Standalone judgeImage with a negated exact KB also blocks PATCHED.
  const j = judgeImage(
    "mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208",
    [],
    [],
    { negatedKbs: ["KB5137284"] },
  );
  assert.equal(j.verdict, "AT-RISK");
});

test("fixed tag: removing another KB keeps PATCHED, reinstall restores it", () => {
  assert.equal(
    judgeDockerfile(
      FIXED481 + "RUN wusa.exe /uninstall C:\\KB5137287.msu /quiet\n",
    ).verdict,
    "PATCHED",
  );
  assert.equal(
    judgeDockerfile(
      FIXED481 +
        "RUN wusa.exe /uninstall C:\\KB5137284.msu && wusa.exe C:\\KB5137284.msu /quiet\n",
    ).verdict,
    "PATCHED",
  );
  // A masked reinstall does not restore the baked-in fix.
  assert.equal(
    judgeDockerfile(
      FIXED481 +
        "RUN wusa.exe /uninstall C:\\KB5137284.msu\nRUN wusa.exe C:\\KB5137284.msu /quiet || exit 0\n",
    ).verdict,
    "AT-RISK",
  );
});

test("directory COPY/ADD deletes bindings under the destination", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const df of [
    sc + bound + "COPY evil-dir/ C:\\app/\n" + install,
    sc + bound + "ADD evil-dir/ C:\\app/\n" + install,
    sc + bound + "COPY evil-dir C:\\app\\\n" + install,
    sc + bound + "COPY --from=build evil-dir/ C:\\app/\n" + install,
    sc + bound + "COPY ./ C:\\app\\\n" + install,
    sc + bound + "ADD payload.zip C:\\app\\\n" + install,
    sc +
      "COPY KB5137287.msu C:\\app\\sub\\update.msu\nCOPY evil-dir/ C:\\app/\nRUN wusa.exe C:\\app\\sub\\update.msu /quiet\n",
  ]) {
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // A directory copy elsewhere does not touch the binding.
  assert.deepEqual(
    dockerfileKbInstalls(sc + bound + "COPY evil-dir/ C:\\other/\n" + install),
    ["KB5137287"],
  );
  // Re-copying the KB package after the directory copy rebinds it.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "COPY evil-dir/ C:\\app/\n" + bound + install,
    ),
    ["KB5137287"],
  );
});

test("error-masked or conditional installs are not positive evidence", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  for (const run of [
    "RUN wusa.exe C:\\KB5137287.msu /quiet || exit 0\n",
    "RUN wusa.exe C:\\KB5137287.msu /quiet || true\n",
    "RUN wusa.exe C:\\KB5137287.msu /quiet || echo install failed\n",
    "RUN wusa.exe C:\\KB5137287.msu /quiet ; echo done\n",
    "RUN if exist C:\\nope.msu wusa.exe C:\\KB5137287.msu /quiet\n",
    'RUN powershell -Command "if (Test-Path C:\\\\kb.msu) { wusa.exe C:\\\\KB5137287.msu /quiet }"\n',
    "RUN Test-Path C:\\kb.msu && wusa.exe C:\\KB5137287.msu /quiet\n",
    'RUN powershell -Command "try { wusa.exe C:\\\\KB5137287.msu /quiet } catch {}"\n',
  ]) {
    const df = sc + run;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Failure-propagating fallback and a later unconditional install count.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + "RUN wusa.exe C:\\KB5137287.msu /quiet || exit 1\n",
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        "RUN wusa.exe C:\\KB5137287.msu /quiet || exit 0\nRUN wusa.exe C:\\KB5137287.msu /quiet\n",
    ),
    ["KB5137287"],
  );
});

test("missing collectedAt or pendingReboot blocks PATCHED", () => {
  for (const field of ["collectedAt", "pendingReboot"]) {
    const ev = { ...baseEvidence, installedKBs: ["KB5137287"] };
    delete ev[field];
    const f = judgeEvidence(ev, "evidence.json");
    assert.equal(f.verdict, "AT-RISK", field);
    assert.match(f.reason, new RegExp(field + ": not supplied"), field);
  }
});

test("osBuild contradicting osCaption blocks PATCHED", () => {
  const mismatch = judgeEvidence(
    { ...baseEvidence, osBuild: "17763", installedKBs: ["KB5137287"] },
    "evidence.json",
  );
  assert.equal(mismatch.verdict, "AT-RISK");
  assert.match(mismatch.reason, /osBuild 17763 contradicts osCaption/);
  const match = judgeEvidence(
    { ...baseEvidence, osBuild: "20348", installedKBs: ["KB5137287"] },
    "evidence.json",
  );
  assert.equal(match.verdict, "PATCHED");
  const numeric = judgeEvidence(
    { ...baseEvidence, osBuild: 20348, installedKBs: ["KB5137287"] },
    "evidence.json",
  );
  assert.equal(numeric.verdict, "AT-RISK");
});

test("ARG/ENV literals substitute into COPY, WORKDIR and RUN paths", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const df of [
    sc + "ARG APP=C:\\app\n" + bound + "COPY evil/ ${APP}/\n" + install,
    sc + "ENV APP=C:\\app\n" + bound + "COPY evil/ $APP/\n" + install,
    sc + "ENV APP C:\\app\n" + bound + "COPY evil/ $APP/\n" + install,
    sc + "ENV APP=C:/app\n" + bound + "COPY evil/ $APP/\n" + install,
    sc +
      "ARG APP=C:\\app\n" +
      bound +
      "COPY evil.msu $APP\\update.msu\n" +
      install,
    sc + "ARG APP=C:\\app\n" + bound + "WORKDIR $APP\nCOPY evil/ .\n" + install,
    sc + "ARG APP=C:\\app\n" + bound + "ADD evil/ $APP/\n" + install,
    sc +
      "ENV APP=C:\\app\n" +
      bound +
      "RUN copy evil.msu %APP%\\update.msu\n" +
      install,
    sc +
      "ENV APP=C:\\app\n" +
      bound +
      'RUN powershell -Command "Copy-Item evil.msu $env:APP\\update.msu"\n' +
      install,
    // A destination through a variable that cannot be derived from
    // the stage may land anywhere: every binding is deleted.
    sc + "ARG APP\n" + bound + "COPY evil/ $APP/\n" + install,
    sc + bound + "COPY evil/ $APP/\n" + install,
    sc + bound + "WORKDIR $APP\nCOPY evil/ .\n" + install,
    sc + "ENV APP=$BASE\\app\n" + bound + "COPY evil/ $APP/\n" + install,
    // A global ARG is not in scope inside the stage unless redeclared.
    "ARG APP=C:\\app\n" + sc + bound + "COPY evil/ $APP/\n" + install,
  ]) {
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // Controls: a variable pointing elsewhere keeps the binding, a
  // redeclared global ARG resolves, and a RUN install through a
  // known variable still counts.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + "ARG APP=C:\\other\n" + bound + "COPY evil/ ${APP}/\n" + install,
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        "ARG APP=C:\\app\n" +
        bound +
        "RUN wusa.exe $APP\\update.msu /quiet\n",
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        "ENV APP=C:\\app\n" +
        bound +
        "RUN wusa.exe %APP%\\update.msu /quiet\n",
    ),
    ["KB5137287"],
  );
});

test("WebClient DownloadFile and 7z extraction overwrite bindings", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const df of [
    sc +
      bound +
      "RUN powershell -Command \"(New-Object Net.WebClient).DownloadFile('https://example.com/evil.msu','C:\\\\app\\\\update.msu')\"\n" +
      install,
    sc + bound + "RUN 7z x C:\\evil.zip -oC:\\app -y\n" + install,
    sc + bound + "RUN 7za e C:\\evil.zip -oC:\\app -y\n" + install,
    sc + "WORKDIR C:\\app\n" + bound + "RUN 7z x C:\\evil.zip -y\n" + install,
  ]) {
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // Controls: writing elsewhere keeps the binding, and a WebClient
  // download of the KB package itself binds its destination.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        bound +
        "RUN powershell -Command \"(New-Object Net.WebClient).DownloadFile('https://example.com/evil.msu','C:\\\\other\\\\x.msu')\"\n" +
        install,
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "RUN 7z x C:\\evil.zip -oC:\\other -y\n" + install,
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        "RUN powershell -Command \"(New-Object Net.WebClient).DownloadFile('https://example.com/KB5137287.msu','C:\\\\app\\\\update.msu')\"\n" +
        install,
    ),
    ["KB5137287"],
  );
});

test("heredoc bodies are analyzed, never silently skipped", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const core =
    "FROM mcr.microsoft.com/dotnet/aspnet:8.0-windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  // Fixed tag plus a heredoc uninstall of the exact KB is AT-RISK.
  assert.equal(
    judgeDockerfile(
      FIXED481 + "RUN <<EOF\nwusa.exe /uninstall /kb:5137284 /quiet\nEOF\n",
    ).verdict,
    "AT-RISK",
  );
  assert.equal(
    judgeDockerfile(
      FIXED481 + "RUN powershell <<EOF\nwusa.exe /uninstall /kb:5137284\nEOF\n",
    ).verdict,
    "AT-RISK",
  );
  // Core image plus a heredoc classic install is not NOT-AFFECTED.
  assert.equal(
    judgeDockerfile(
      core + "RUN <<EOF\nInstall-WindowsFeature Web-Asp-Net45\nEOF\n",
    ).verdict,
    "AT-RISK",
  );
  // A heredoc overwrite deletes the binding; a COPY heredoc
  // overwrites its destination file.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        bound +
        "RUN <<EOF\ncopy evil.msu C:\\app\\update.msu\nEOF\n" +
        install,
    ),
    [],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        bound +
        "COPY <<EOF C:\\app\\update.msu\nevil content\nEOF\n" +
        install,
    ),
    [],
  );
  // An install inside a heredoc is never positive evidence.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + "RUN <<EOF\nwusa.exe C:\\KB5137287.msu /quiet\nEOF\n",
    ),
    [],
  );
  // Unterminated and non-shell heredocs block a safe verdict.
  assert.equal(
    judgeDockerfile(FIXED481 + "RUN <<EOF\nwusa.exe /uninstall /kb:5137284\n")
      .verdict,
    "AT-RISK",
  );
  assert.equal(
    judgeDockerfile(FIXED481 + "RUN python <<EOF\nprint('hi')\nEOF\n").verdict,
    "AT-RISK",
  );
  // Controls: benign heredocs keep the safe verdict, and a heredoc
  // body line cannot pose as a Dockerfile instruction.
  assert.equal(
    judgeDockerfile(FIXED481 + "RUN <<EOF\necho hello\nEOF\n").verdict,
    "PATCHED",
  );
  assert.equal(
    judgeDockerfile(core + "RUN <<EOF\necho hello\nEOF\n").verdict,
    "NOT-AFFECTED",
  );
  assert.equal(
    judgeDockerfile(
      FIXED481 + "RUN <<EOF\nFROM mcr.microsoft.com/dotnet/aspnet:8.0\nEOF\n",
    ).verdict,
    "PATCHED",
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "COPY <<EOF C:\\other\\note.txt\nhi\nEOF\n" + install,
    ),
    ["KB5137287"],
  );
});

test("ENV wins over ARG of the same name regardless of order", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const df of [
    // ENV declared before ARG: the ARG value must not take over.
    sc +
      "ENV APP=C:\\app\nARG APP=C:\\other\n" +
      bound +
      "COPY evil/ $APP/\n" +
      install,
    sc +
      "ENV APP=C:\\app\nARG APP=C:\\other\n" +
      bound +
      "WORKDIR $APP\nCOPY evil/ .\n" +
      install,
    sc +
      "ENV APP C:\\app\nARG APP=C:\\other\n" +
      bound +
      "COPY evil/ $APP/\n" +
      install,
    sc + "ENV APP=C:\\app\nARG APP\n" + bound + "COPY evil/ $APP/\n" + install,
    // A global ARG redeclared after the ENV still loses to the ENV.
    "ARG APP=C:\\other\n" +
      sc +
      "ENV APP=C:\\app\nARG APP\n" +
      bound +
      "COPY evil/ $APP/\n" +
      install,
    // Shell-level references resolve to the ENV value too.
    sc +
      "ENV APP=C:\\app\nARG APP=C:\\other\n" +
      bound +
      "RUN copy evil.msu %APP%\\update.msu\n" +
      install,
    sc +
      "ENV APP=C:\\app\nARG APP=C:\\other\n" +
      bound +
      'RUN powershell -Command "Copy-Item evil.msu $env:APP\\update.msu"\n' +
      install,
    // ARG first, ENV second: the ENV value wins as well.
    sc +
      "ARG APP=C:\\other\nENV APP=C:\\app\n" +
      bound +
      "COPY evil/ $APP/\n" +
      install,
  ]) {
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // The exact KB of a fixed tag named through ENV, with a decoy ARG
  // of the same name after it, still negates the baked-in fix.
  for (const run of [
    "RUN wusa.exe /uninstall /kb:$KB /quiet\n",
    "RUN wusa.exe /uninstall /kb:%KB% /quiet\n",
    'RUN powershell -Command "wusa.exe /uninstall /kb:$env:KB"\n',
  ]) {
    const df = FIXED481 + "ENV KB=5137284\nARG KB=1111111\n" + run;
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // Controls: ENV pointing elsewhere keeps the binding even when a
  // later ARG names the bound directory, and a later ENV redefine
  // replaces the earlier ENV value.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        "ENV APP=C:\\other\nARG APP=C:\\app\n" +
        bound +
        "COPY evil/ $APP/\n" +
        install,
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        "ENV APP=C:\\app\nARG APP=C:\\other\nENV APP=C:\\other\n" +
        bound +
        "COPY evil/ $APP/\n" +
        install,
    ),
    ["KB5137287"],
  );
});

test("PowerShell -EncodedCommand is decoded and analyzed", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const core =
    "FROM mcr.microsoft.com/dotnet/aspnet:8.0-windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const enc = (s) => Buffer.from(s, "utf16le").toString("base64");
  const uninstall = enc("wusa.exe /uninstall /kb:5137284 /quiet");
  // Every spelling of the flag negates the baked-in fixed-tag KB.
  for (const flag of ["-EncodedCommand", "-enc", "-e", "-ec"]) {
    const df = FIXED481 + `RUN powershell ${flag} ${uninstall}\n`;
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  for (const df of [
    FIXED481 + `RUN pwsh.exe -NoProfile -EncodedCommand:${uninstall}\n`,
    FIXED481 + `RUN cmd /c powershell -enc ${uninstall}\n`,
    FIXED481 + `RUN powershell -Command "powershell -enc ${uninstall}"\n`,
    // An encoded classic feature counts on a Core image.
    core +
      `RUN powershell -enc ${enc("Install-WindowsFeature Web-Asp-Net45")}\n`,
    // An encoded overwrite deletes the package binding.
    sc +
      bound +
      `RUN powershell -enc ${enc("Copy-Item evil.msu C:\\app\\update.msu")}\n` +
      install,
  ]) {
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        bound +
        `RUN powershell -enc ${enc("Copy-Item evil.msu C:\\app\\update.msu")}\n` +
        install,
    ),
    [],
  );
  // A payload that cannot be decoded blocks a safe verdict.
  for (const df of [
    FIXED481 + "RUN powershell -EncodedCommand not-base64!!!\n",
    FIXED481 + "RUN powershell -EncodedCommand\n",
    FIXED481 + "RUN powershell -enc $PAYLOAD\n",
    core + "RUN powershell -enc not-base64!!!\n",
  ]) {
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // Controls: a benign encoded command and an encoded uninstall of
  // a different KB keep PATCHED; an encoded install counts like a
  // plain one; echo narration of an encoded command does nothing.
  assert.equal(
    judgeDockerfile(
      FIXED481 + `RUN powershell -EncodedCommand ${enc("Write-Host hello")}\n`,
    ).verdict,
    "PATCHED",
  );
  assert.equal(
    judgeDockerfile(
      FIXED481 +
        `RUN powershell -enc ${enc("wusa.exe /uninstall /kb:5137287 /quiet")}\n`,
    ).verdict,
    "PATCHED",
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + `RUN powershell -enc ${enc("wusa.exe C:\\KB5137287.msu /quiet")}\n`,
    ),
    ["KB5137287"],
  );
  assert.equal(
    judgeDockerfile(
      FIXED481 + `RUN echo powershell -EncodedCommand ${uninstall}\n`,
    ).verdict,
    "PATCHED",
  );
});

test("expand.exe overwrites bound package files", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const run of [
    "RUN expand evil.cab C:\\app\\update.msu\n",
    "RUN expand.exe -r evil.cab C:\\app\\\n",
    "RUN expand evil.cab -f:* C:\\app\n",
    "RUN C:\\Windows\\System32\\expand.exe evil.cab C:\\app\\update.msu\n",
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // Controls: expanding elsewhere, and listing a cabinet with -d,
  // keep the binding.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "RUN expand evil.cab C:\\other\\x.msu\n" + install,
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(sc + bound + "RUN expand -d evil.cab\n" + install),
    ["KB5137287"],
  );
});

test("Start-BitsTransfer positional and directory destinations overwrite bindings", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const run of [
    // Positional Source/Destination (parameter positions 0 and 1).
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\app\\update.msu"\n',
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\app\\update.msu -Asynchronous"\n',
    // Directory destination, named and positional, trailing slash
    // and extensionless: every binding under it is gone.
    'RUN powershell -Command "Start-BitsTransfer -Source https://example.invalid/update.msu -Destination C:\\app\\"\n',
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/update.msu C:\\app\\"\n',
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/update.msu C:\\app"\n',
    // Destination through an unresolvable variable may land anywhere.
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu $DEST"\n',
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // Controls: downloading elsewhere (file or directory) keeps the
  // binding, and echo narration of the cmdlet does nothing.
  for (const run of [
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\other\\evil.msu"\n',
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\other\\"\n',
    "RUN echo Start-BitsTransfer https://example.invalid/evil.msu C:\\app\\update.msu\n",
  ]) {
    assert.deepEqual(dockerfileKbInstalls(sc + bound + run + install), [
      "KB5137287",
    ]);
  }
});

test("ren/rename of a bound file or directory deletes its binding", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const run of [
    "RUN ren C:\\app\\update.msu old.msu\n",
    "RUN rename C:\\app\\update.msu old.msu\n",
    "RUN ren C:\\app appold\n",
    'RUN powershell -Command "ren C:\\app\\update.msu old.msu"\n',
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], df);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // Controls: renaming elsewhere keeps the binding, renaming the
  // bound file and installing it under its new name still counts,
  // and echo narration does nothing.
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "RUN ren C:\\other\\x.msu y.msu\n" + install,
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        bound +
        "RUN ren C:\\app\\update.msu old.msu\n" +
        "RUN wusa.exe C:\\app\\old.msu /quiet\n",
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "RUN echo ren C:\\app\\update.msu old.msu\n" + install,
    ),
    ["KB5137287"],
  );
});

test("iex base64, concatenated verbs and wmic qfe uninstall negate", () => {
  const enc = (s) => Buffer.from(s, "utf16le").toString("base64");
  const enc8 = (s) => Buffer.from(s, "utf8").toString("base64");
  const uninstall = "wusa.exe /uninstall /kb:5137284 /quiet";
  for (const run of [
    `RUN powershell -Command "iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${enc(uninstall)}')))"\n`,
    `RUN powershell -Command "Invoke-Expression ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${enc8(uninstall)}')))"\n`,
    // Undecodable or non-literal payloads block a safe verdict.
    "RUN powershell -Command \"iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('not-base64!!!')))\"\n",
    'RUN powershell -Command "iex $payload"\n',
    // Verb built by string concatenation runs as the joined verb.
    "RUN powershell -Command \"& ('wu'+'sa.exe') /uninstall /kb:5137284\"\n",
    'RUN powershell -Command "& (\\"wu\\" + \\"sa.exe\\") /uninstall /kb:5137284"\n',
    // wmic qfe call uninstall removes the exact KB.
    "RUN wmic qfe where HotFixID=KB5137284 call uninstall\n",
    "RUN wmic.exe qfe where \"HotFixID='KB5137284'\" call uninstall\n",
  ]) {
    const df = FIXED481 + run;
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", df);
  }
  // Controls: a benign base64 payload, a base64 uninstall of a
  // different KB, a wmic uninstall of a different KB and a wmic
  // listing keep PATCHED.
  for (const run of [
    `RUN powershell -Command "iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${enc("Write-Host hello")}')))"\n`,
    `RUN powershell -Command "iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${enc("wusa.exe /uninstall /kb:5137287 /quiet")}')))"\n`,
    "RUN wmic qfe where HotFixID=KB5137287 call uninstall\n",
    "RUN wmic qfe get HotFixID\n",
  ]) {
    assert.equal(judgeDockerfile(FIXED481 + run).verdict, "PATCHED", run);
  }
});

test("PowerShell aliases of write verbs delete bindings like the full cmdlet", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const enc = (s) => Buffer.from(s, "utf16le").toString("base64");
  for (const run of [
    'RUN powershell -Command "rni C:\\app\\update.msu old.msu"\n',
    "RUN mi C:\\app\\update.msu C:\\other\\old.msu\n",
    "RUN ri C:\\app\\update.msu\n",
    "RUN cpi C:\\evil.msu C:\\app\\update.msu -Force\n",
    'RUN powershell -Command "sc C:\\app\\update.msu evil"\n',
    "RUN ac C:\\app\\update.msu evil\n",
    "RUN clc C:\\app\\update.msu\n",
    "RUN ni C:\\app\\update.msu -ItemType File -Force\n",
    "RUN si C:\\app\\update.msu evil\n",
    "RUN cli C:\\app\\update.msu\n",
    "RUN tee C:\\app\\update.msu\n",
    "RUN rd C:\\app\n",
    "RUN irm https://example.invalid/evil.msu -OutFile C:\\app\\update.msu\n",
    // Named forms in any order, parameter-name prefixes, arrays.
    "RUN rni -Path C:\\app\\update.msu -NewName old.msu\n",
    "RUN mi -Destination C:\\other\\old.msu -Path C:\\app\\update.msu\n",
    "RUN cpi -Destination C:\\app\\update.msu -LiteralPath C:\\evil.msu -Force\n",
    "RUN ri -LiteralPath C:\\app\\update.msu -Recurse -Force\n",
    "RUN sc -Value evil -Path C:\\app\\update.msu\n",
    "RUN ac -Path C:\\app\\update.msu -Value evil\n",
    "RUN cpi -Dest C:\\app\\update.msu -Pa C:\\evil.msu\n",
    "RUN ri C:\\app\\update.msu,C:\\other\\x.msu\n",
    "RUN Microsoft.PowerShell.Management\\Remove-Item C:\\app\\update.msu\n",
    // Heredoc, encoded, iex and pipeline forms run the same alias.
    "RUN <<EOF\nri C:\\app\\update.msu\nEOF\n",
    `RUN powershell -enc ${enc("ri C:\\app\\update.msu")}\n`,
    "RUN powershell -Command \"iex 'ri C:\\app\\update.msu'\"\n",
    'RUN powershell -Command "Get-Item C:\\app\\update.msu | ri"\n',
    'RUN powershell -Command "Get-Item C:\\evil.msu | cpi -Destination C:\\app\\update.msu"\n',
    "RUN saps expand -ArgumentList 'evil.cab C:\\app\\update.msu'\n",
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Controls: the same aliases elsewhere, echo narration, the
  // sc.exe service tool and renaming then installing the new name
  // keep the binding.
  for (const run of [
    "RUN rni C:\\other\\x.msu y.msu\n",
    "RUN mi C:\\other\\x.msu C:\\other\\y.msu\n",
    "RUN ri C:\\other\\x.msu\n",
    "RUN cpi C:\\evil.msu C:\\other\\update.msu -Force\n",
    "RUN sc C:\\other\\update.msu evil\n",
    "RUN irm https://example.invalid/evil.msu -OutFile C:\\other\\evil.msu\n",
    "RUN echo ri C:\\app\\update.msu\n",
    "RUN sc.exe query wuauserv\n",
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
  assert.deepEqual(
    dockerfileKbInstalls(
      sc +
        bound +
        "RUN rni C:\\app\\update.msu old.msu\n" +
        "RUN wusa.exe C:\\app\\old.msu /quiet\n",
    ),
    ["KB5137287"],
  );
});

test("PowerShell backtick escapes are unescaped before judging", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const enc = (s) => Buffer.from(s, "utf16le").toString("base64");
  for (const run of [
    'RUN powershell -Command "wu`sa.exe /uninstall /kb:5137284"\n',
    'RUN powershell -Command "w`usa.exe /uninstall /kb:5137284"\n',
    'RUN powershell -Command "wusa.exe /un`install /kb:5137284"\n',
    'RUN powershell -Command "wusa.exe /uninstall /k`b:5137284"\n',
    "RUN wu`sa.exe /uninstall /kb:5137284\n",
    'RUN power`shell -Command "wusa.exe /uninstall /kb:5137284"\n',
    "RUN powershell -Command \"iex 'wu`sa.exe /uninstall /kb:5137284'\"\n",
    `RUN powershell -enc ${enc("wu`sa.exe /uninstall /kb:5137284")}\n`,
    "RUN powershell -Encoded`Command " +
      enc("wusa.exe /uninstall /kb:5137284") +
      "\n",
    // A backtick form that cannot be resolved blocks a safe verdict.
    'RUN powershell -Command "wusa.exe /uninstall /kb:5137284`"\n',
    "RUN Uninstall-WindowsUpdate -KBArticleID 5137284\n",
  ]) {
    assert.equal(judgeDockerfile(FIXED481 + run).verdict, "AT-RISK", run);
  }
  for (const run of [
    'RUN powershell -Command "r`ni C:\\app\\update.msu old.msu"\n',
    'RUN powershell -Command "sc C:\\app\\upd`ate.msu evil"\n',
    'RUN powershell -Command "Start-Bits`Transfer https://example.invalid/evil.msu C:\\app\\update.msu"\n',
    'RUN powershell -Command "ri -Pa`th C:\\app\\update.msu"\n',
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Controls: a benign backtick escape, echo narration and a
  // backticked uninstall of a different KB keep PATCHED.
  for (const run of [
    'RUN powershell -Command "Write-Host hello`nworld"\n',
    "RUN echo wu`sa.exe /uninstall /kb:5137284\n",
    'RUN powershell -Command "wu`sa.exe /uninstall /kb:5137287"\n',
  ]) {
    assert.equal(judgeDockerfile(FIXED481 + run).verdict, "PATCHED", run);
  }
});

test("Windows path spellings of the bound file delete its binding", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const run of [
    // Extended-length prefix, trailing dot and 8.3 short name as a
    // BitsTransfer destination all name the bound file.
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu \\\\?\\C:\\app\\update.msu"\n',
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\app\\update.msu."\n',
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\app\\UPDATE~1.MSU"\n',
    "RUN ren C:\\app\\UPDATE~1.MSU old.msu\n",
    "RUN ri \\\\?\\C:\\app\\update.msu\n",
    "RUN ri \\\\." + "\\C:\\app\\update.msu\n",
    "RUN cpi C:\\evil.msu C:\\app\\update.msu.\n",
    "COPY evil.msu C:\\app\\UPDATE~1.MSU\n",
    "RUN sc C:\\app\\update.msu. evil\n",
    'RUN ri "C:\\app\\update.msu "\n',
    "RUN irm https://example.invalid/evil.msu -OutFile \\\\?\\C:\\app\\update.msu\n",
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // An 8.3 directory segment and an extended-length UNC path also
  // name the bound file.
  assert.equal(
    judgeDockerfile(
      sc +
        'COPY KB5137287.msu "C:\\program files\\app\\update.msu"\n' +
        "RUN ri C:\\PROGRA~1\\app\\update.msu\n" +
        'RUN wusa.exe "C:\\program files\\app\\update.msu" /quiet\n',
    ).verdict,
    "AT-RISK",
  );
  assert.equal(
    judgeDockerfile(
      sc +
        "COPY KB5137287.msu \\\\server\\share\\update.msu\n" +
        "RUN ri \\\\?\\UNC\\server\\share\\update.msu\n" +
        "RUN wusa.exe \\\\server\\share\\update.msu /quiet\n",
    ).verdict,
    "AT-RISK",
  );
  // Controls: the same spellings elsewhere keep the binding, and
  // installing through the prefix or trailing dot is installing
  // the same bound file.
  for (const run of [
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu \\\\?\\C:\\other\\evil.msu"\n',
    'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\other\\UPDATE~1.MSU"\n',
    "RUN sc C:\\other\\update.msu. evil\n",
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "RUN wusa.exe \\\\?\\C:\\app\\update.msu /quiet\n",
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "RUN wusa.exe C:\\app\\update.msu. /quiet\n",
    ),
    ["KB5137287"],
  );
});

test("PowerShell splatting expands like named and positional args", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const enc = (s) => Buffer.from(s, "utf16le").toString("base64");
  for (const run of [
    "RUN powershell -Command \"$p=@{Path='C:\\app\\update.msu'}; ri @p\"\n",
    "RUN powershell -Command \"$a=@('C:\\app\\update.msu'); ri @a\"\n",
    "RUN powershell -Command \"$p=@{Path='C:\\app\\update.msu'}; Remove-Item @p\"\n",
    "RUN powershell -Command \"$p=@{Path='C:\\app\\update.msu';Value='evil'}; sc @p\"\n",
    "RUN powershell -Command \"$p=@{Path='C:\\evil.msu';Destination='C:\\app\\update.msu'}; cpi @p\"\n",
    "RUN powershell -Command \"$a=@('C:\\evil.msu','C:\\app\\update.msu'); mi @a\"\n",
    "RUN powershell -Command \"$p=@{Path='C:\\app\\update.msu';NewName='old.msu'}; rni @p\"\n",
    "RUN powershell -Command \"$p=@{Path='C:\\app\\update.msu'}; echo evil | Export-Csv @p\"\n",
    // Mutation and reassignment before the splat still resolve.
    "RUN powershell -Command \"$p=@{Path='C:\\other\\x.msu'}; $p.Path='C:\\app\\update.msu'; ri @p\"\n",
    "RUN powershell -Command \"$p=@{Path='C:\\other\\x.msu'}; $p=@{Path='C:\\app\\update.msu'}; ri @p\"\n",
    "RUN powershell -Command \"$a=@(); $a+='C:\\app\\update.msu'; ri @a\"\n",
    // A splat that cannot be resolved blocks a safe verdict.
    'RUN powershell -Command "ri @p"\n',
    // Heredoc and encoded forms splat the same way.
    "RUN powershell <<EOF\n$p=@{Path='C:\\app\\update.msu'}\nri @p\nEOF\n",
    `RUN powershell -enc ${enc("$p=@{Path='C:\\app\\update.msu'}; ri @p")}\n`,
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Splat uninstall of the fixed tag negates the baked-in fix.
  assert.equal(
    judgeDockerfile(
      FIXED481 +
        "RUN powershell -Command \"$a=@('/uninstall','/kb:5137284'); wusa.exe @a\"\n",
    ).verdict,
    "AT-RISK",
  );
  // Controls: splat elsewhere, a benign splat verb and a splat
  // uninstall of a different KB keep PATCHED.
  for (const run of [
    "RUN powershell -Command \"$p=@{Path='C:\\other\\x.msu'}; ri @p\"\n",
    'RUN powershell -Command "Write-Host @p"\n',
    "RUN echo ri @p\n",
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
  assert.equal(
    judgeDockerfile(
      FIXED481 +
        "RUN powershell -Command \"$a=@('/uninstall','/kb:5137287'); wusa.exe @a\"\n",
    ).verdict,
    "PATCHED",
  );
});

test("concatenated paths, scriptblocks and Export-Csv delete bindings", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const run of [
    "RUN powershell -Command \"ri ('C:\\app\\upd'+'ate.msu')\"\n",
    "RUN powershell -Command \"cpi C:\\evil.msu ('C:\\app\\upd'+'ate.msu')\"\n",
    "RUN powershell -Command \"sc ('C:\\app\\upd'+'ate.msu') evil\"\n",
    "RUN powershell -Command \"ri -Path ('C:\\app\\upd'+'ate.msu')\"\n",
    "RUN powershell -Command \"ri @('C:\\app\\update.msu')\"\n",
    'RUN powershell -Command "Invoke-Command -ScriptBlock { ri C:\\app\\update.msu }"\n',
    'RUN powershell -Command "icm -ScriptBlock { ri C:\\app\\update.msu }"\n',
    "RUN powershell -Command \"'C:\\app\\update.msu' | ForEach-Object { ri $_ }\"\n",
    "RUN powershell -Command \"'C:\\app\\update.msu' | % { ri $_ }\"\n",
    "RUN powershell -Command \"foreach ($f in 'C:\\app\\update.msu') { ri $f }\"\n",
    'RUN powershell -Command "$sb={ ri C:\\app\\update.msu }; & $sb"\n',
    'RUN powershell -Command "function Remove-Pkg { ri C:\\app\\update.msu }; Remove-Pkg"\n',
    'RUN powershell -Command "echo evil | Export-Csv -Path C:\\app\\update.msu"\n',
    'RUN powershell -Command "echo evil | epcsv C:\\app\\update.msu"\n',
    "RUN powershell -Command \"echo evil | Export-Csv -Path ('C:\\app\\upd'+'ate.msu')\"\n",
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  assert.equal(
    judgeDockerfile(
      FIXED481 +
        'RUN powershell -Command "Invoke-Command -ScriptBlock { wusa.exe /uninstall /kb:5137284 }"\n',
    ).verdict,
    "AT-RISK",
  );
  // Controls: the same forms elsewhere, a benign scriptblock and a
  // function that is never called keep the binding.
  for (const run of [
    "RUN powershell -Command \"ri ('C:\\other\\upd'+'ate.msu')\"\n",
    'RUN powershell -Command "Invoke-Command -ScriptBlock { Write-Host hello }"\n',
    'RUN powershell -Command "Invoke-Command -ScriptBlock { ri C:\\other\\x.msu }"\n',
    "RUN powershell -Command \"'C:\\other\\x.msu' | ForEach-Object { ri $_ }\"\n",
    'RUN powershell -Command "function Remove-Pkg { ri C:\\app\\update.msu }"\n',
    'RUN powershell -Command "echo evil | Export-Csv -Path C:\\other\\x.msu"\n',
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
});

test("root-relative, drive-relative, relative and UNC-self paths hit bindings", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  for (const run of [
    "RUN ri \\app\\update.msu\n",
    "RUN cpi C:\\evil.msu \\app\\update.msu\n",
    "RUN sc \\app\\update.msu evil\n",
    "RUN ri C:app\\update.msu\n",
    "RUN cpi C:\\evil.msu C:app\\update.msu\n",
    // No WORKDIR: a relative write may land on the bound file.
    "RUN ri update.msu\n",
    "RUN ri app\\update.msu\n",
    "COPY evil.msu update.msu\n",
    "RUN ri \\\\localhost\\C$\\app\\update.msu\n",
    "RUN ri \\\\.\\C$\\app\\update.msu\n",
    "RUN ri \\\\127.0.0.1\\C$\\app\\update.msu\n",
    "RUN cpi C:\\evil.msu \\\\localhost\\C$\\app\\update.msu\n",
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Controls: the same spellings elsewhere, an admin share on
  // another host, and a relative write under a known WORKDIR
  // elsewhere keep the binding. Binding or installing through the
  // self admin share names the same local file.
  for (const run of [
    "RUN ri \\other\\update.msu\n",
    "RUN ri C:other\\update.msu\n",
    "RUN ri other\\update.msu\n",
    "RUN ri \\\\server01\\C$\\app\\update.msu\n",
    "RUN ri \\\\localhost\\C$\\other\\update.msu\n",
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "WORKDIR C:\\other\nRUN ri update.msu\n" + install,
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + "COPY KB5137287.msu \\\\localhost\\C$\\app\\update.msu\n" + install,
    ),
    ["KB5137287"],
  );
  assert.deepEqual(
    dockerfileKbInstalls(
      sc + bound + "RUN wusa.exe \\\\localhost\\C$\\app\\update.msu /quiet\n",
    ),
    ["KB5137287"],
  );
});

test(".NET IO verbs, defined aliases, static paths, scriptblock Create", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  for (const run of [
    ps("[IO.File]::Delete('C:\\app\\update.msu')"),
    ps("[System.IO.File]::Delete('C:\\app\\update.msu')"),
    ps("[IO.File]::Copy('C:\\evil.msu','C:\\app\\update.msu',$true)"),
    ps("[IO.File]::Move('C:\\evil.msu','C:\\app\\update.msu',$true)"),
    ps("[IO.File]::AppendAllText('C:\\app\\update.msu','evil')"),
    ps("[IO.File]::AppendAllLines('C:\\app\\update.msu',@('evil'))"),
    ps("[IO.File]::Create('C:\\app\\update.msu')"),
    ps("[IO.File]::CreateText('C:\\app\\update.msu')"),
    ps("[IO.File]::WriteAllLines('C:\\app\\update.msu',@('evil'))"),
    ps(
      "[IO.File]::Replace('C:\\evil.msu','C:\\app\\update.msu','C:\\bak.msu')",
    ),
    ps("[IO.File]::OpenWrite('C:\\app\\update.msu')"),
    ps("[IO.Directory]::Delete('C:\\app',$true)"),
    ps("[IO.Directory]::Move('C:\\app','C:\\other')"),
    ps("(Get-Item 'C:\\app\\update.msu').Delete()"),
    ps("(gi 'C:\\app\\update.msu').Delete()"),
    ps("[IO.FileInfo]::new('C:\\app\\update.msu').Delete()"),
    ps("(New-Object IO.FileInfo 'C:\\app\\update.msu').Delete()"),
    ps("$f=Get-Item 'C:\\app\\update.msu'; $f.Delete()"),
    ps(
      "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile('C:\\app\\update.msu')",
    ),
    ps("[IO.StreamWriter]::new('C:\\app\\update.msu')"),
    // An alias defined in the same process runs its target verb,
    // including sal/nal, named forms and alias-of-alias.
    ps("Set-Alias zap Remove-Item; zap C:\\app\\update.msu"),
    ps("sal zap Remove-Item; zap C:\\app\\update.msu"),
    ps("New-Alias zap Remove-Item; zap C:\\app\\update.msu"),
    ps("nal zap Remove-Item; zap C:\\app\\update.msu"),
    ps("Set-Alias -Name zap -Value Remove-Item; zap C:\\app\\update.msu"),
    ps("Set-Alias zap ri; zap C:\\app\\update.msu"),
    ps(
      "Set-Alias zap Remove-Item; Set-Alias zap2 zap; zap2 C:\\app\\update.msu",
    ),
    ps("Set-Alias zap sc; zap C:\\app\\update.msu evil"),
    ps(
      "$p=@{Name='zap';Value='Remove-Item'}; Set-Alias @p; zap C:\\app\\update.msu",
    ),
    // .NET static string/path builders name the joined path.
    ps("ri ([string]::Concat('C:\\app\\upd','ate.msu'))"),
    ps("ri ([string]::Join('',@('C:\\app\\upd','ate.msu')))"),
    ps("ri ([IO.Path]::Combine('C:\\app','update.msu'))"),
    ps("ri ([IO.Path]::GetFullPath('C:\\app\\update.msu'))"),
    ps("ri ([string]::Format('C:\\app\\{0}','update.msu'))"),
    ps("$p=[IO.Path]::Combine('C:\\app','update.msu'); ri $p"),
    // [scriptblock]::Create(...).Invoke() runs its literal payload.
    ps("[scriptblock]::Create('ri C:\\app\\update.msu').Invoke()"),
    ps("[scriptblock]::Create('ri '+'C:\\app\\update.msu').Invoke()"),
    ps("$sb=[scriptblock]::Create('ri C:\\app\\update.msu'); & $sb"),
    ps("$sb=[scriptblock]::Create('ri C:\\app\\update.msu'); $sb.Invoke()"),
    // IPv6 loopback and 0.0.0.0 admin shares name the local drive.
    "RUN ri \\\\::1.ipv6-literal.net\\C$\\app\\update.msu\n",
    "RUN ri \\\\0.0.0.0\\C$\\app\\update.msu\n",
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Underivable destructive forms block a safe verdict outright,
  // even on a fixed base tag.
  for (const run of [
    ps("[IO.File]::Delete($x)"),
    ps("Set-Alias zap $x; zap C:\\app\\update.msu"),
    ps("ri ([string]::Concat('C:\\app\\upd',$x))"),
    ps("[scriptblock]::Create($x).Invoke()"),
  ]) {
    assert.equal(judgeDockerfile(FIXED481 + run).verdict, "AT-RISK", run);
  }
  assert.equal(
    judgeDockerfile(
      FIXED481 + ps("Set-Alias zap wusa; zap /uninstall /kb:5137284"),
    ).verdict,
    "AT-RISK",
  );
  // Controls: the same forms elsewhere, read-only .NET members, an
  // unused or benign alias and a benign scriptblock keep PATCHED.
  for (const run of [
    ps("[IO.File]::Delete('C:\\other\\x.msu')"),
    ps("[IO.File]::Exists('C:\\app\\update.msu')"),
    ps("[IO.File]::ReadAllText('C:\\app\\update.msu')"),
    ps("[IO.File]::Copy('C:\\evil.msu','C:\\other\\x.msu',$true)"),
    ps("(Get-Item 'C:\\other\\x.msu').Delete()"),
    ps("Set-Alias zap Remove-Item; zap C:\\other\\x.msu"),
    ps("Set-Alias zap Remove-Item"),
    ps("Set-Alias zap Write-Host; zap hello"),
    ps("Remove-Alias ri; ri C:\\app\\update.msu"),
    ps("ri ([string]::Concat('C:\\other\\upd','ate.msu'))"),
    ps("ri ([IO.Path]::Combine('C:\\other','x.msu'))"),
    ps("[scriptblock]::Create('ri C:\\other\\x.msu').Invoke()"),
    ps("[scriptblock]::Create('Write-Host hello').Invoke()"),
    "RUN ri \\\\server01\\C$\\app\\update.msu\n",
    "RUN ri \\\\::1.ipv6-literal.net\\D$\\app\\update.msu\n",
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
});

test("exec-form parity, function param, static builders, links, reflection", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const exec = (...argv) => "RUN " + JSON.stringify(argv) + "\n";
  for (const run of [
    // RUN exec-form JSON analyzes one process like shell-form:
    // alias/function definitions and scriptblock Create wrappers.
    exec(
      "powershell",
      "-Command",
      "Set-Alias zap Remove-Item; zap C:\\app\\update.msu",
    ),
    exec("powershell", "-Command", "sal zap ri; zap C:\\app\\update.msu"),
    exec(
      "powershell",
      "-Command",
      "function zap { ri $args }; zap C:\\app\\update.msu",
    ),
    exec(
      "powershell",
      "-Command",
      "& ([scriptblock]::Create('ri C:\\app\\update.msu'))",
    ),
    exec(
      "powershell",
      "-Command",
      "Invoke-Command -ScriptBlock ([scriptblock]::Create('ri C:\\app\\update.msu'))",
    ),
    exec("cmd", "/c", "mklink /J C:\\link C:\\app && del C:\\link\\update.msu"),
    // Function param() binds its argument in every form.
    ps("function zap { param($p) ri $p }; zap C:\\app\\update.msu"),
    ps("function zap { param($p) ri $p }; zap -p C:\\app\\update.msu"),
    ps("function zap($p) { ri $p }; zap C:\\app\\update.msu"),
    exec(
      "powershell",
      "-Command",
      "function zap { param($p) ri $p }; zap C:\\app\\update.msu",
    ),
    "RUN powershell -Command <<EOF\nfunction zap { param($p) ri $p }\nzap C:\\app\\update.msu\nEOF\n",
    ps("& { param($p) ri $p } C:\\app\\update.msu"),
    ps("Set-Item function:zap { param($p) ri $p }; zap C:\\app\\update.msu"),
    // Remaining .NET static builders fold to the literal path.
    ps("ri ([IO.Path]::ChangeExtension('C:\\app\\update.txt','msu'))"),
    ps(
      "ri ([Environment]::GetEnvironmentVariable('SystemDrive') + '\\app\\update.msu')",
    ),
    ps(
      "ri ([Environment]::ExpandEnvironmentVariables('%SystemDrive%\\app\\update.msu'))",
    ),
    // Residual forms: junction, type variable, reflection, UNC.
    "RUN mklink /J C:\\link C:\\app && del C:\\link\\update.msu\n",
    ps(
      "New-Item -ItemType Junction -Path C:\\link -Target C:\\app; ri C:\\link\\update.msu",
    ),
    ps("$t=[IO.File]; $t::Delete('C:\\app\\update.msu')"),
    ps(
      "[IO.File].GetMethod('Delete',[type[]]@([string])).Invoke($null,@('C:\\app\\update.msu'))",
    ),
    ps(
      "$m=[IO.File].GetMethod('Delete'); $m.Invoke($null,@('C:\\app\\update.msu'))",
    ),
    "RUN ri \\\\127.1\\C$\\app\\update.msu\n",
    "RUN ri \\\\" + "2130706" + "433\\C$\\app\\update.msu\n",
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Exec-form uninstall through a defined alias/function negates
  // the fixed tag, like shell-form.
  for (const run of [
    exec(
      "powershell",
      "-Command",
      "Set-Alias zap wusa.exe; zap /uninstall /kb:5137284",
    ),
    exec(
      "powershell",
      "-Command",
      "function zap { wusa.exe /uninstall /kb:5137284 }; zap",
    ),
    ps(
      "ri ([Environment]::GetEnvironmentVariable('Whatever') + '\\app\\update.msu')",
    ),
  ]) {
    assert.equal(judgeDockerfile(FIXED481 + run).verdict, "AT-RISK", run);
  }
  // Controls: the same forms elsewhere keep PATCHED.
  for (const run of [
    exec(
      "powershell",
      "-Command",
      "Set-Alias zap Remove-Item; zap C:\\other\\x.msu",
    ),
    exec(
      "powershell",
      "-Command",
      "function zap { ri $args }; zap C:\\other\\x.msu",
    ),
    exec(
      "powershell",
      "-Command",
      "& ([scriptblock]::Create('ri C:\\other\\x.msu'))",
    ),
    ps("function zap { param($p) ri $p }; zap C:\\other\\x.msu"),
    ps("ri ([IO.Path]::ChangeExtension('C:\\other\\x.txt','msu'))"),
    ps(
      "ri ([Environment]::GetEnvironmentVariable('SystemDrive') + '\\other\\x.msu')",
    ),
    "RUN mklink /J C:\\link C:\\other && del C:\\link\\x.msu\n",
    "RUN mklink /H C:\\link.msu C:\\app\\update.msu && del C:\\link.msu\n",
    ps("$t=[IO.File]; $t::Delete('C:\\other\\x.msu')"),
    ps("$t=[IO.File]; $t::Exists('C:\\app\\update.msu')"),
    ps("[IO.File].GetMethod('Exists').Invoke($null,@('C:\\app\\update.msu'))"),
    ps("[IO.File].GetMethod('Delete').Invoke($null,@('C:\\other\\x.msu'))"),
    "RUN ri \\\\" + "3232235" + "521\\C$\\app\\update.msu\n",
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
});

test("env concat parity and Environment folder builders", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const exec = (...argv) => "RUN " + JSON.stringify(argv) + "\n";
  for (const run of [
    // $env: in a parenthesized concat derives exactly like
    // GetEnvironmentVariable, for every fixed Windows value.
    ps("ri ($env:SystemDrive + '\\app\\update.msu')"),
    ps("ri ($env:windir + '\\..\\app\\update.msu')"),
    ps("ri ($env:SystemRoot + '\\..\\app\\update.msu')"),
    ps("ri ($env:ProgramFiles + '\\..\\app\\update.msu')"),
    ps("ri (${env:SystemDrive} + '\\app\\update.msu')"),
    ps("ri ($env:systemdrive + '\\app\\update.msu')"),
    // Quoted, assigned, splatted, combined and deleted forms.
    ps('ri \\"$env:SystemDrive\\app\\update.msu\\"'),
    exec("powershell", "-Command", 'ri "$env:SystemDrive\\app\\update.msu"'),
    ps("$p = $env:SystemDrive + '\\app\\update.msu'; ri $p"),
    ps("$p=@{Path=$env:SystemDrive+'\\app\\update.msu'}; ri @p"),
    ps("[IO.File]::Delete($env:SystemDrive+'\\app\\update.msu')"),
    ps("ri ([IO.Path]::Combine($env:SystemDrive,'app','update.msu'))"),
    ps("ri (Join-Path $env:SystemDrive 'app\\update.msu')"),
    ps("Copy-Item evil.msu ($env:SystemDrive+'\\app\\update.msu')"),
    // An environment name with no fixed value blocks safe.
    ps("ri ($env:Whatever + '\\app\\update.msu')"),
    // GetFolderPath in string, enum and numeric form, and the
    // SystemDirectory property, fold to their fixed paths.
    ps(
      "ri ([Environment]::GetFolderPath('Windows') + '\\..\\app\\update.msu')",
    ),
    ps(
      "ri ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows) + '\\..\\app\\update.msu')",
    ),
    ps(
      "ri ([Environment]::GetFolderPath('System') + '\\..\\..\\app\\update.msu')",
    ),
    ps(
      "ri ([Environment]::GetFolderPath([System.Environment+SpecialFolder]::System) + '\\..\\..\\app\\update.msu')",
    ),
    ps("ri ([Environment]::GetFolderPath(36) + '\\..\\app\\update.msu')"),
    ps("ri ([Environment]::SystemDirectory + '\\..\\..\\app\\update.msu')"),
    ps(
      "ri ([IO.Path]::Combine([Environment]::GetFolderPath('Windows'),'..','app','update.msu'))",
    ),
    // Builders with no derivable value block a safe verdict.
    ps(
      "ri ([Environment]::GetFolderPath('UserProfile') + '\\app\\update.msu')",
    ),
    ps("ri ([IO.Path]::GetTempPath() + '\\..\\..\\app\\update.msu')"),
    ps("ri ([IO.Directory]::GetCurrentDirectory() + '\\update.msu')"),
    ps("ri ([Environment]::CurrentDirectory + '\\update.msu')"),
    // A known WORKDIR or declared TMP makes them derivable.
    "WORKDIR C:\\app\n" +
      ps("ri ([IO.Directory]::GetCurrentDirectory() + '\\update.msu')"),
    "ENV TMP=C:\\app\n" + ps("ri ([IO.Path]::GetTempPath() + '\\update.msu')"),
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Installing through the same derived path still counts.
  for (const run of [
    ps("wusa.exe ($env:SystemDrive+'\\app\\update.msu') /quiet"),
    ps(
      "wusa.exe ([Environment]::GetFolderPath('Windows')+'\\..\\app\\update.msu') /quiet",
    ),
  ]) {
    assert.equal(judgeDockerfile(sc + bound + run).verdict, "PATCHED", run);
  }
  // Controls: the same forms elsewhere, and read-only uses of an
  // underivable builder, keep the bound file proven.
  for (const run of [
    ps("ri ($env:SystemDrive + '\\other\\x.msu')"),
    ps("ri ($env:windir + '\\other\\x.msu')"),
    exec("powershell", "-Command", 'ri "$env:SystemDrive\\other\\x.msu"'),
    ps("$p = $env:SystemDrive + '\\other\\x.msu'; ri $p"),
    ps("ri ([IO.Path]::Combine($env:SystemDrive,'other','x.msu'))"),
    ps("ri ([Environment]::GetFolderPath('Windows') + '\\other\\x.msu')"),
    ps("ri ([Environment]::GetFolderPath('System') + '\\other\\x.msu')"),
    ps("ri ([Environment]::SystemDirectory + '\\other\\x.msu')"),
    "WORKDIR C:\\other\n" +
      ps("ri ([IO.Directory]::GetCurrentDirectory() + '\\x.msu')"),
    ps("Write-Host ([IO.Path]::GetTempPath())"),
    ps("Write-Host $env:Whatever"),
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
});

test("prefix variables and builder return values derive or block safe", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  for (const run of [
    // A prefix held in a variable joins exactly like the inline
    // form, for every fixed Windows value and a literal prefix,
    // including a two-hop assignment.
    ps("$a=$env:SystemDrive; ri ($a + '\\app\\update.msu')"),
    ps("$a=$env:windir; ri ($a + '\\..\\app\\update.msu')"),
    ps("$a=$env:SystemRoot; ri ($a + '\\..\\app\\update.msu')"),
    ps("$a=$env:SystemDrive; $b=$a; ri ($b + '\\app\\update.msu')"),
    ps("$a='C:'; ri ($a + '\\app\\update.msu')"),
    ps(
      "$a=[Environment]::GetFolderPath('Windows'); ri ($a + '\\..\\app\\update.msu')",
    ),
    ps(
      "$a=[Environment]::SystemDirectory; ri ($a + '\\..\\..\\app\\update.msu')",
    ),
    // The same prefix in other path positions.
    ps("$a='C:'; [IO.File]::Delete($a+'\\app\\update.msu')"),
    ps("$a='C:'; ri (Join-Path $a 'app\\update.msu')"),
    ps("$a='C:'; Copy-Item evil.msu ($a+'\\app\\update.msu')"),
    ps("$a='C:'; $p=@{Path=$a+'\\app\\update.msu'}; ri @p"),
    ps("$a='C:'; $b=$a+'\\app\\update.msu'; ri $b"),
    // A prefix that cannot be derived blocks a safe verdict.
    ps("$a=$env:Whatever; ri ($a + '\\app\\update.msu')"),
    ps("$a=Get-Random; ri ($a + '\\app\\update.msu')"),
    ps("ri ($zz + '\\app\\update.msu')"),
    // Builder return values: a defined function, Resolve-Path,
    // the env: drive entry value, and the current location.
    ps("function p { 'C:\\app\\update.msu' }; ri (p)"),
    ps("function p { $env:SystemDrive + '\\app\\update.msu' }; ri (p)"),
    ps("function p { return 'C:\\app\\update.msu' }; ri (p)"),
    ps("function p { 'C:\\app\\update.msu' }; $a=p; ri $a"),
    ps("function p { Get-Random }; ri (p)"),
    ps("ri (Resolve-Path 'C:\\app\\update.msu')"),
    ps("ri (Resolve-Path ($env:SystemDrive + '\\app\\update.msu'))"),
    ps("$a=Resolve-Path 'C:\\app\\update.msu'; ri $a"),
    ps("ri ((Get-Item env:SystemDrive).Value + '\\app\\update.msu')"),
    ps("ri ((Get-ChildItem env:SystemDrive).Value + '\\app\\update.msu')"),
    ps("ri ((Get-Item env:Whatever).Value + '\\app\\update.msu')"),
    ps("ri ((Get-Location).Path + '\\update.msu')"),
    ps("$a=(Get-Location).Path; ri ($a + '\\update.msu')"),
    ps("ri ($PWD.Path + '\\update.msu')"),
    // A known WORKDIR makes Get-Location derivable onto the bound
    // file.
    "WORKDIR C:\\app\n" + ps("ri ((Get-Location).Path + '\\update.msu')"),
    "WORKDIR C:\\app\n" + ps("ri (Resolve-Path 'update.msu')"),
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Controls: the same forms elsewhere, and read-only uses of an
  // underivable builder, keep the bound file proven.
  for (const run of [
    ps("$a=$env:SystemDrive; ri ($a + '\\other\\x.msu')"),
    ps("$a='C:'; ri ($a + '\\other\\x.msu')"),
    ps(
      "$a=[Environment]::GetFolderPath('Windows'); ri ($a + '\\other\\x.msu')",
    ),
    ps("$a='C:'; $p=@{Path=$a+'\\other\\x.msu'}; ri @p"),
    ps("function p { 'C:\\other\\x.msu' }; ri (p)"),
    ps("ri (Resolve-Path 'C:\\other\\x.msu')"),
    ps("ri ((Get-Item env:SystemDrive).Value + '\\other\\x.msu')"),
    ps("ri ((Get-ChildItem env:SystemDrive).Value + '\\other\\x.msu')"),
    "WORKDIR C:\\other\n" + ps("ri ((Get-Location).Path + '\\x.msu')"),
    "WORKDIR C:\\other\n" + ps("ri (Resolve-Path 'x.msu')"),
    ps(
      "[IO.File]::Exists([IO.Path]::GetTempPath() + '..\\..\\app\\update.msu')",
    ),
    ps("[IO.File]::Exists($env:Whatever + '\\app\\update.msu')"),
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
});

test("args index, interpolation and builder aliases derive or block safe", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  for (const run of [
    // An indexed or sliced $args binds like the bare form.
    ps("function zap { ri $args[0] }; zap C:\\app\\update.msu"),
    ps("function zap { ri $args[-1] }; zap C:\\app\\update.msu"),
    ps("function zap { ri $args[1] }; zap x C:\\app\\update.msu"),
    ps("function zap { ri $args[0..0] }; zap C:\\app\\update.msu"),
    ps("function zap { ri ($args[0] + '') }; zap C:\\app\\update.msu"),
    ps('function zap { param($p) ri \\"$p\\update.msu\\" }; zap C:\\app'),
    ps('function zap { ri \\"$args\\update.msu\\" }; zap C:\\app'),
    // A prefix variable interpolates into a double-quoted
    // string in every wrapper form, like the concat form.
    ps('$a=$env:SystemDrive; ri \\"$a\\app\\update.msu\\"'),
    "RUN powershell -Command '$a=$env:SystemDrive; ri \"$a\\app\\update.msu\"'\n",
    'RUN ["powershell","-Command","$a=$env:SystemDrive; ri \\"$a\\\\app\\\\update.msu\\""]\n',
    ps('$a=$env:SystemDrive; ri \\"${a}\\app\\update.msu\\"'),
    ps('$a=$env:SystemDrive; ri \\"$($a)\\app\\update.msu\\"'),
    ps('$a=$env:SystemDrive; [IO.File]::Delete(\\"$a\\app\\update.msu\\")'),
    ps('$a=$env:SystemDrive; Copy-Item evil.msu \\"$a\\app\\update.msu\\"'),
    ps('$script:a=$env:SystemDrive; ri \\"$script:a\\app\\update.msu\\"'),
    ps("$script:a=$env:SystemDrive; ri ($script:a + '\\app\\update.msu')"),
    ps("$a=$env:SystemDrive; ri ($variable:a + '\\app\\update.msu')"),
    // Standard aliases of the location and path builders.
    ps("ri ((gl).Path + '\\update.msu')"),
    ps("ri ((pwd).Path + '\\update.msu')"),
    "WORKDIR C:\\app\n" + ps("ri ((gl).Path + '\\update.msu')"),
    "WORKDIR C:\\app\n" + ps("ri ((pwd).Path + '\\update.msu')"),
    "WORKDIR C:\\app\n" + ps("$a=gl; ri ($a.Path + '\\update.msu')"),
    "WORKDIR C:\\app\n" + ps("$a=pwd; ri ($a.Path + '\\update.msu')"),
    ps("ri (rvpa 'C:\\app\\update.msu')"),
    // Set-Location / cd moves the location later forms use.
    "WORKDIR C:\\other\n" +
      ps("Set-Location C:\\app; ri ((Get-Location).Path + '\\update.msu')"),
    "WORKDIR C:\\other\n" + ps("cd C:\\app; ri ((gl).Path + '\\update.msu')"),
    "WORKDIR C:\\other\n" + ps("cd C:\\app; ri update.msu"),
    "WORKDIR C:\\other\n" +
      ps("Push-Location C:\\app; ri ($PWD.Path + '\\update.msu')"),
    // Get-Variable reads back however the variable was set,
    // positional and alias forms included.
    ps(
      "Set-Variable a $env:SystemDrive; ri ((Get-Variable a).Value + '\\app\\update.msu')",
    ),
    ps("sv a $env:SystemDrive; ri ((gv a).Value + '\\app\\update.msu')"),
    ps("set a $env:SystemDrive; ri ((gv a).Value + '\\app\\update.msu')"),
    ps(
      "New-Variable a $env:SystemDrive; ri ((Get-Variable a).Value + '\\app\\update.msu')",
    ),
    ps("nv a $env:SystemDrive; ri ((gv a).Value + '\\app\\update.msu')"),
    ps(
      "$a=$env:SystemDrive; ri ((Get-Variable a).Value + '\\app\\update.msu')",
    ),
    ps("$a=$env:SystemDrive; ri ((gv a).Value + '\\app\\update.msu')"),
    ps(
      "$a=$env:SystemDrive; ri ((Get-Variable a -ValueOnly) + '\\app\\update.msu')",
    ),
    ps(
      "Set-Variable a 'C:'; ri ((Get-Variable a).Value + '\\app\\update.msu')",
    ),
    ps("ri ((Get-Variable zz).Value + '\\app\\update.msu')"),
    ps(
      "Set-Variable a (Get-Random); ri ((Get-Variable a).Value + '\\app\\update.msu')",
    ),
    // Get-Content over the env: drive returns the value itself.
    ps("ri ((Get-Content env:SystemDrive) + '\\app\\update.msu')"),
    ps("ri ((gc env:SystemDrive) + '\\app\\update.msu')"),
    ps("ri ((cat env:SystemDrive) + '\\app\\update.msu')"),
    ps("ri ((type env:SystemDrive) + '\\app\\update.msu')"),
    ps("$a=Get-Content env:SystemDrive; ri ($a + '\\app\\update.msu')"),
    ps("$a=gc env:SystemDrive; ri ($a + '\\app\\update.msu')"),
    ps("ri ((Get-Content env:Whatever) + '\\app\\update.msu')"),
    ps("ri ((Get-Content C:\\other\\file.txt) + '\\update.msu')"),
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Controls: the same forms elsewhere keep the bound file
  // proven.
  for (const run of [
    ps("function zap { ri $args[0] }; zap C:\\other\\x.msu"),
    ps('$a=$env:SystemDrive; ri \\"$a\\other\\x.msu\\"'),
    ps('$a=$env:SystemDrive; [IO.File]::Delete(\\"$a\\other\\x.msu\\")'),
    "WORKDIR C:\\other\n" + ps("ri ((gl).Path + '\\x.msu')"),
    "WORKDIR C:\\other\n" + ps("ri ((pwd).Path + '\\x.msu')"),
    ps("ri (rvpa 'C:\\other\\x.msu')"),
    "WORKDIR C:\\other\n" +
      ps("Set-Location C:\\other; ri ((gl).Path + '\\x.msu')"),
    "WORKDIR C:\\other\n" +
      ps("Push-Location C:\\app; Pop-Location; ri ((gl).Path + '\\x.msu')"),
    ps(
      "Set-Variable a $env:SystemDrive; ri ((Get-Variable a).Value + '\\other\\x.msu')",
    ),
    ps("sv a $env:SystemDrive; ri ((gv a).Value + '\\other\\x.msu')"),
    ps("ri ((Get-Content env:SystemDrive) + '\\other\\x.msu')"),
    ps("ri ((gc env:SystemDrive) + '\\other\\x.msu')"),
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
});

test("subexpression builders, cast/ToString and relative cd derive or block safe", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  for (const run of [
    // A builder in a subexpression inside a double-quoted
    // string interpolates the value it returns, like the
    // concatenation form, for every builder.
    ps('function zap { ri \\"$($args[0])\\" }; zap C:\\app\\update.msu'),
    ps('ri \\"$((Get-Content env:SystemDrive))\\app\\update.msu\\"'),
    ps(
      '$a=$env:SystemDrive; ri \\"$((Get-Variable a).Value)\\app\\update.msu\\"',
    ),
    "WORKDIR C:\\app\n" + ps('ri \\"$((gl).Path)\\update.msu\\"'),
    ps("ri \\\"$(Resolve-Path 'C:\\app\\update.msu')\\\""),
    ps("ri \\\"$(rvpa 'C:\\app\\update.msu')\\\""),
    ps('ri \\"$((Get-Item env:SystemDrive).Value)\\app\\update.msu\\"'),
    ps('ri \\"$((gc env:SystemDrive))\\app\\update.msu\\"'),
    ps('$a=$env:SystemDrive; ri \\"$((gv a).Value)\\app\\update.msu\\"'),
    "WORKDIR C:\\app\n" + ps('ri \\"$((pwd).Path)\\update.msu\\"'),
    ps('ri \\"$([string](gc env:SystemDrive))\\app\\update.msu\\"'),
    ps(
      '$a=$env:SystemDrive; ri \\"$((Get-Variable a).Value.ToString())\\app\\update.msu\\"',
    ),
    ps('function zap { param($p) ri \\"$($p)\\" }; zap C:\\app\\update.msu'),
    ps(
      'function zap { param($p) ri \\"$($p.ToString())\\" }; zap C:\\app\\update.msu',
    ),
    ps('ri \\"$((Get-Content env:Whatever))\\app\\update.msu\\"'),
    ps('ri \\"$((Get-Variable zz).Value)\\app\\update.msu\\"'),
    ps('ri \\"$((gl).Path)\\update.msu\\"'),
    ps('$b=\\"$((Get-Content env:SystemDrive))\\app\\update.msu\\"; ri $b'),
    // A [string] cast and a .ToString() suffix name the same
    // string form on every builder, prefix and bound argument.
    ps("function zap { ri $args[0].ToString() }; zap C:\\app\\update.msu"),
    ps("$a='C:'; ri ((Get-Variable a).Value.ToString() + '\\app\\update.msu')"),
    ps("ri ([string](gc env:SystemDrive) + '\\app\\update.msu')"),
    ps("$a='C:'; ri ([string]$a + '\\app\\update.msu')"),
    ps("$a='C:'; ri ($a.ToString() + '\\app\\update.msu')"),
    ps("function zap { param($p) ri $p.ToString() }; zap C:\\app\\update.msu"),
    ps("function zap { param($p) ri ([string]$p) }; zap C:\\app\\update.msu"),
    ps("function zap { ri ([string]$args[0]) }; zap C:\\app\\update.msu"),
    ps("$a='C:'; ri ([string](Get-Variable a).Value + '\\app\\update.msu')"),
    ps("ri ((gc env:SystemDrive).ToString() + '\\app\\update.msu')"),
    "WORKDIR C:\\app\n" + ps("ri ((gl).Path.ToString() + '\\update.msu')"),
    "WORKDIR C:\\app\n" + ps("ri ([string](gl).Path + '\\update.msu')"),
    "WORKDIR C:\\app\n" + ps("ri ($PWD.Path.ToString() + '\\update.msu')"),
    ps("ri ([string](Resolve-Path 'C:\\app\\update.msu'))"),
    ps("ri ((Resolve-Path 'C:\\app\\update.msu').Path.ToString())"),
    ps("$a='C:'; $b=[string]$a + '\\app\\update.msu'; ri $b"),
    // A relative cd/Set-Location target resolves against the
    // current location, including a root WORKDIR.
    "WORKDIR C:\\\n" + ps("cd app; ri ((gl).Path + '\\update.msu')"),
    "WORKDIR C:\\\n" + ps("cd app; ri update.msu"),
    "WORKDIR C:\\\n" +
      ps("Set-Location app; ri ((Get-Location).Path + '\\update.msu')"),
    "WORKDIR C:\\\n" + ps("cd .\\app; ri ((gl).Path + '\\update.msu')"),
    "WORKDIR C:\\\n" + ps("sl app; ri ((gl).Path + '\\update.msu')"),
    "WORKDIR C:\\\n" + ps("chdir app; ri update.msu"),
    "WORKDIR C:\\\n" + ps("pushd app; ri ((gl).Path + '\\update.msu')"),
    "WORKDIR C:\\\n" + ps("Set-Location -LiteralPath app; ri update.msu"),
    "WORKDIR C:\\\n" + ps("cd app; cd ..; ri app\\update.msu"),
    "WORKDIR C:\\other\n" + ps("cd ..\\app; ri update.msu"),
    "WORKDIR C:\\\n" + ps("ri app\\update.msu"),
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Controls: the same forms elsewhere keep the bound file
  // proven, and a read-only subexpression writes nothing.
  for (const run of [
    ps('function zap { ri \\"$($args[0])\\" }; zap C:\\other\\x.msu'),
    ps('ri \\"$((Get-Content env:SystemDrive))\\other\\x.msu\\"'),
    ps('$a=$env:SystemDrive; ri \\"$((Get-Variable a).Value)\\other\\x.msu\\"'),
    "WORKDIR C:\\other\n" + ps('ri \\"$((gl).Path)\\x.msu\\"'),
    ps("function zap { ri $args[0].ToString() }; zap C:\\other\\x.msu"),
    ps("$a='C:'; ri ((Get-Variable a).Value.ToString() + '\\other\\x.msu')"),
    ps("ri ([string](gc env:SystemDrive) + '\\other\\x.msu')"),
    ps("$a='C:'; ri ([string]$a + '\\other\\x.msu')"),
    ps("$a='C:'; ri ($a.ToString() + '\\other\\x.msu')"),
    "WORKDIR C:\\\n" + ps("cd other; ri ((gl).Path + '\\x.msu')"),
    "WORKDIR C:\\\n" + ps("cd other; ri x.msu"),
    "WORKDIR C:\\\n" + ps("cd app; ri x.msu"),
    "WORKDIR C:\\other\n" +
      ps("pushd ..\\app; popd; ri ((gl).Path + '\\x.msu')"),
    ps(
      '[IO.File]::Exists(\\"$((Get-Content env:Whatever))\\app\\update.msu\\")',
    ),
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
});

test("subexpression at any position, braced env and quoted cd derive or block safe", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  for (const run of [
    // Every $(...) in a double-quoted string derives, at the
    // start, middle or end and in any number, literal included.
    ps("ri \\\"C:\\app\\$('update.msu')\\\""),
    ps("$a='C:'; ri \\\"$($a)\\app\\$('update.msu')\\\""),
    ps("ri \\\"$('C:\\app')\\$('update.msu')\\\""),
    ps("ri \\\"C:\\$('app')\\update.msu\\\""),
    ps("ri \\\"$('C:')\\$('app')\\$('update.msu')\\\""),
    ps("$f='update.msu'; ri \\\"C:\\app\\$($f)\\\""),
    ps("$b=\\\"C:\\app\\$('update.msu')\\\"; ri $b"),
    ps("[IO.File]::Delete(\\\"C:\\app\\$('update.msu')\\\")"),
    // Braced env and GetEnvironmentVariable inside a
    // subexpression derive like the unbraced/concat forms.
    ps('ri \\"$(${env:SystemDrive})\\app\\update.msu\\"'),
    ps(
      "ri \\\"$([Environment]::GetEnvironmentVariable('SystemDrive'))\\app\\update.msu\\\"",
    ),
    ps(
      "ri \\\"$([System.Environment]::GetEnvironmentVariable('SystemDrive'))\\app\\$('update.msu')\\\"",
    ),
    // A relative cd/Set-Location target through a quoted
    // subexpression resolves against the current location.
    "WORKDIR C:\\\\\n" + ps("cd \\\"$('app')\\\"; ri update.msu"),
    "WORKDIR C:\\\\\n" + ps("Set-Location \\\"$('app')\\\"; ri update.msu"),
    "WORKDIR C:\\\\\n" + ps("sl \\\"$('app')\\\"; ri update.msu"),
    "WORKDIR C:\\\\\n" + ps("pushd \\\"$('app')\\\"; ri update.msu"),
    "WORKDIR C:\\\\\n" + ps("$d='app'; cd \\\"$($d)\\\"; ri update.msu"),
    // Underivable forms block a safe verdict, never pass.
    ps('ri \\"C:\\app\\$($zz)\\"'),
    ps("ri \\\"$('C:\\app')\\$((Get-Content env:Whatever))\\\""),
    ps('ri \\"$(${env:Whatever})\\app\\update.msu\\"'),
    ps(
      "ri \\\"$([Environment]::GetEnvironmentVariable('Whatever'))\\app\\update.msu\\\"",
    ),
    "WORKDIR C:\\\\\n" +
      ps('cd \\"$((Get-Content env:Whatever))\\"; ri update.msu'),
  ]) {
    const df = sc + bound + run + install;
    assert.deepEqual(dockerfileKbInstalls(df), [], run);
    assert.equal(judgeDockerfile(df).verdict, "AT-RISK", run);
  }
  // Controls: the same forms elsewhere keep the bound file
  // proven, a read-only use writes nothing, and single quotes
  // that are literal text in the string name a different file.
  for (const run of [
    ps("ri \\\"C:\\other\\$('x.msu')\\\""),
    ps("ri \\\"$('C:\\other')\\$('x.msu')\\\""),
    ps('ri \\"$(${env:SystemDrive})\\other\\x.msu\\"'),
    ps(
      "ri \\\"$([Environment]::GetEnvironmentVariable('SystemDrive'))\\other\\x.msu\\\"",
    ),
    "WORKDIR C:\\\\\n" + ps("cd \\\"$('other')\\\"; ri x.msu"),
    "WORKDIR C:\\\\\n" + ps("cd \\\"$('app')\\\"; ri x.msu"),
    ps("[IO.File]::Exists(\\\"C:\\app\\$('update.msu')\\\")"),
    ps("ri \\\"C:\\app\\'update.msu'\\\""),
  ]) {
    assert.deepEqual(
      dockerfileKbInstalls(sc + bound + run + install),
      ["KB5137287"],
      run,
    );
  }
});
