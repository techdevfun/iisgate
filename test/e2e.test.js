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

test("init scaffolds config and example evidence, idempotent", () => {
  const dir = mkdtempSync(join(tmpdir(), "iisgate-init-"));
  const first = run(["init", dir, "--json"]);
  assert.equal(first.code, 0);
  assert.ok(existsSync(join(dir, "iisgate.config.json")));
  assert.ok(existsSync(join(dir, "example-evidence.json")));
  const second = run(["init", dir, "--json"]);
  assert.equal(JSON.parse(second.stdout).written.length, 0);
  const scan = run(["scan", dir, "--json"]);
  assert.equal(JSON.parse(scan.stdout).overall, "PATCHED");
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
