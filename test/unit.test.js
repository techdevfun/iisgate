import { test } from "node:test";
import assert from "node:assert/strict";
import {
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
