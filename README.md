# iisgate

Offline verdict gate for CVE-2026-142748 (NemesIIS), the actively exploited
classic ASP.NET flaw on IIS. Point it at an app tree, a Dockerfile, IIS
config or host-evidence JSON and get a per-subject verdict with the exact
next action. Zero dependencies, read-only, no network probing.

![iisgate demo](demo/iisgate-demo.gif)

## Why

Microsoft patched CVE-2026-142748 on 2026-12-08 (CVSS 9.8, classic
ASP.NET / System.Web on .NET Framework 3.5 and 4.6.2 to 4.8.1 under IIS).
CISA added it to the Known Exploited Vulnerabilities catalog on
2026-12-09 with a federal due date of 2026-12-12, and exploitation was
reported within hours of disclosure. Unit 42 counted more than 1.2
million internet-exposed ASP.NET instances on about 869,000 IPs in the
week before the patch, over 90% of them IIS (researcher claim, checked
2026-12-10).

The hard part is inventory: legacy ASP.NET hides in third-party apps,
forgotten servers and container base images, and the exact fix differs
per OS and framework combination. ASP.NET Core and .NET 5+ are not
affected, so scanning the wrong stack wastes the window.

## Install (from source)

iisgate is not published to npm yet. Build it from source:

```bash
git clone https://github.com/techdevfun/iisgate.git
cd iisgate
npm ci
npm run build
node dist/cli.js --help
```

Requires Node.js 20 or newer. There are no runtime dependencies.

## Use

```bash
# Judge an app tree, a Dockerfile folder, or host evidence
node dist/cli.js scan path/to/app
node dist/cli.js scan path/to/evidence-folder --json

# CI gate: same engine, exit code is the contract
node dist/cli.js check path/to/app

# Print the read-only PowerShell collector for a Windows host
node dist/cli.js collect-script

# CVE facts, verdict definitions, KB table, hunt checklist
node dist/cli.js explain

# Scaffold a config and an example evidence template (.example)
node dist/cli.js init path/to/folder
```

Exit codes for `scan` and `check`: `0` only when everything found is
PATCHED or NOT-AFFECTED with positive evidence, `1` when EXPOSED,
NO-FIX or AT-RISK is present, `2` when the worst verdict is UNKNOWN
(insufficient evidence). An empty directory is UNKNOWN, never safe.

## Verdicts

| Verdict | Meaning |
|---|---|
| EXPOSED | Affected framework plus a VB or default-language classic page reachable, with no positive patch evidence |
| NO-FIX | Windows Server 2012/2012 R2 with classic ASP.NET: reported affected, no fix listed by Microsoft |
| AT-RISK | Affected or unproven state that is not called safe: C#-only pages, pending reboot, ambiguous 3.5 build, no-fixed-tag image |
| PATCHED | Positive evidence only (see below) |
| NOT-AFFECTED | Positive evidence of a Core-only stack with no classic artifacts |
| UNKNOWN | Insufficient evidence. Absence of evidence is never PATCHED |

PATCHED requires one of: the fixed KB installed for that exact OS and
framework combination, a System.Web file build at or above the fixed
build for the branch, a fixed container base-image tag, or a Dockerfile
`RUN` line in the final stage that net-installs the exact KB for the
OS/framework combination derivable from the image tag. A comment or
echo mentioning a KB, a wrong KB number, a known KB for the wrong
combination, and a KB installed only in an earlier build stage never
count. Installing a KB and then uninstalling it in the same stage
(including a final stage that inherits a patched stage and then
removes the KB) ships unpatched and is AT-RISK. The same applies to
the fix baked into a fixed base-image tag: uninstalling the exact KB
of that tag combination in the shipped stage (directly or through an
inherited stage alias) is AT-RISK, while removing a different KB
does not negate it and reinstalling the exact KB restores PATCHED. A
downloaded or copied package file only counts while it is still bound
to that KB: if a later COPY, download (including a .NET WebClient
`DownloadFile` and `Start-BitsTransfer` in named or positional form,
including a directory destination), archive extraction (including
`7z x -o<dest>`), `expand.exe` decompression, or a `ren`/`rename` of
the file or its directory overwrites or moves the file, the binding
is gone, and a directory COPY or ADD deletes every binding under its
destination directory. The standard PowerShell aliases of those
write verbs (`rni`, `mi`, `ri`, `cpi`, `sc`, `ac`, `irm`, `epcsv`
and the rest) are treated as the full cmdlet, in named, positional,
heredoc, encoded and pipeline form, and `Export-Csv` writing its
`-Path` file deletes a binding there exactly like `Out-File`. The
.NET IO equivalents (`[IO.File]::Delete`/`Copy`/`Move`/
`AppendAllText`/`Create`/`WriteAllText`, `[IO.Directory]::Delete`,
`(Get-Item <path>).Delete()`) delete or overwrite a binding the
same way, including through a type variable
(`$t=[IO.File]; $t::Delete(...)`) and by reflection
(`[IO.File].GetMethod('Delete').Invoke(...)`), while read-only
members such as `[IO.File]::Exists` do not; a destructive .NET
call whose target cannot be derived blocks a safe verdict. An alias defined in the same command
(`Set-Alias zap Remove-Item; zap C:\app\update.msu`, including
`sal`/`New-Alias`, named forms and alias-of-alias) runs its target
verb and is judged as that verb; an alias whose target cannot be
derived blocks a safe verdict when invoked. A function defined in
the same command binds its arguments the same way, in `$args` form
including an indexed or sliced `$args[0]`, `$args[-1]` or
`$args[0..1]` (`function zap { ri $args[0] }; zap
C:\app\update.msu`) and in `param($p)` form (`function zap {
param($p) ri $p }; zap C:\app\update.msu`), including a bound
argument interpolated into a double-quoted string, in a
subexpression (`function zap { ri "$($args[0])" }; zap
C:\app\update.msu`), and through a `[string]` cast or a
`.ToString()` suffix on the bound argument. RUN exec-form JSON
(`RUN ["powershell","-Command","Set-Alias zap Remove-Item; zap
C:\\app\\update.msu"]`) is analyzed as the one process it runs,
exactly like the shell-form quoted `-Command` string, including a
`[scriptblock]::Create(...)` handed to `&` or
`Invoke-Command -ScriptBlock` and an uninstall through a defined
alias or function on a fixed base tag.
PowerShell splatting from a literal assignment in the same command
(`$p=@{Path='C:\app\update.msu'}; ri @p`, `$a=@('/uninstall',
'/kb:5137284'); wusa.exe @a`) is expanded like the named or
positional arguments it stands for, for every verb above; a splat
that cannot be resolved in a command touching the patch state
blocks a safe verdict. A literal scriptblock invocation
(`Invoke-Command -ScriptBlock { ri C:\app\update.msu }`, a pipeline
`ForEach-Object { ri $_ }`, `foreach ($f in ...) { ri $f }`,
`[scriptblock]::Create('ri C:\app\update.msu').Invoke()`) is
analyzed as the commands it runs, and a path built by string
concatenation (`ri ('C:\app\upd'+'ate.msu')`) or by a .NET static
builder (`ri ([string]::Concat('C:\app\upd','ate.msu'))`,
`ri ([IO.Path]::Combine('C:\app','update.msu'))`,
`ri ([IO.Path]::ChangeExtension('C:\app\update.txt','msu'))`,
`ri ([Environment]::GetEnvironmentVariable('SystemDrive') +
'\app\update.msu')`, where `SystemDrive` is `C:`) names the
joined path. The same fixed Windows values derive in every
spelling and path position: `$env:SystemDrive`, `$env:windir`,
`$env:SystemRoot` and `$env:ProgramFiles` in a parenthesized
concatenation (`ri ($env:SystemDrive + '\app\update.msu')`) or a
quoted string, `%SystemDrive%` under cmd,
`[Environment]::GetFolderPath('Windows')` and its enum form
`[Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)`,
`[Environment]::GetFolderPath('System')` and
`[Environment]::SystemDirectory`. A prefix held in a variable
joins exactly like the inline form (`$a=$env:SystemDrive; ri
($a + '\app\update.msu')`, `$a='C:'; ri ($a +
'\app\update.msu')`, including a two-hop assignment), and
interpolates into a double-quoted string the same way
(`$a=$env:SystemDrive; ri "$a\app\update.msu"`, in shell-form,
single-quote-outer and exec-form wrappers alike), and a
builder that returns a path names that path: a defined function
return value (`function p { 'C:\app\update.msu' }; ri (p)`),
`ri (Resolve-Path 'C:\app\update.msu')`, the env: drive entry
value (`ri ((Get-Item env:SystemDrive).Value +
'\app\update.msu')`, including the `Get-ChildItem` form), a
variable read back through `Get-Variable` however it was set
(`Set-Variable a $env:SystemDrive; ri ((Get-Variable a).Value +
'\app\update.msu')`, including the positional and `sv`/`gv`
alias forms and `-ValueOnly`), the env: drive content
(`ri ((Get-Content env:SystemDrive) + '\app\update.msu')`,
including the `gc` alias form), and
`ri ((Get-Location).Path + '\update.msu')` when a WORKDIR is
known. A builder inside a subexpression in a double-quoted
string interpolates the value it returns, exactly like the
concatenation form (`ri "$((Get-Content
env:SystemDrive))\app\update.msu"`, `$a=$env:SystemDrive; ri
"$((Get-Variable a).Value)\app\update.msu"`, and
`ri "$((gl).Path)\update.msu"` under a known WORKDIR). Every
subexpression in the string derives, at the start, middle or
end and in any number, a literal included
(`ri "C:\app\$('update.msu')"`,
`ri "$('C:\app')\$('update.msu')"`), and the braced env and
`GetEnvironmentVariable` forms derive inside a subexpression
like the unbraced and concatenation forms
(`ri "$(${env:SystemDrive})\app\update.msu"`,
`ri "$([Environment]::GetEnvironmentVariable('SystemDrive'))\app\update.msu"`),
and a
`[string]` cast or a `.ToString()` suffix on any builder,
prefix variable or bound argument names the same string form
(`ri ([string](gc env:SystemDrive) + '\app\update.msu')`,
`$a='C:'; ri ([string]$a + '\app\update.msu')`,
`$a='C:'; ri ((Get-Variable a).Value.ToString() +
'\app\update.msu')`). The standard aliases of every builder
derive exactly like the full names (`rvpa`, `gl` and `pwd`
for the current location, `gi`, `gci`, `gv`, `gc`), and a
`Set-Location` or `cd` earlier in the same command moves the
location those forms and plain relative paths resolve at,
including a relative target resolved against the current
location (`WORKDIR C:\` then `cd app; ri update.msu`, and
the `sl`, `chdir` and `pushd` alias forms), and a relative
target through a quoted subexpression (`cd "$('app')";
ri update.msu`). A string built by a PowerShell operator
derives in every one of those positions, at the start, middle
or end of a double-quoted string, in an assignment, in
exec-form, as a `cd`/`Set-Location` target, in a concatenation
and in direct parenthesized form: `-replace`, `-creplace` and
`-ireplace` over a plain pattern
(`ri "C:\app\$('update.txt' -replace 'txt','msu')"`,
`cd "$('axp' -replace 'x','p')"; ri update.msu`), the `-f`
format operator (`ri "C:\app\$('{0}' -f 'update.msu')"`,
`cd "$('{0}' -f 'app')"; ri update.msu`,
`ri (('C:\app\{0}' -f 'update.msu'))`), and `-join` over
literal items. A piped string derives the same way as a piped
literal, variable or `Get-Item` path
(`"C:\app\$('update.msu')" | ri`,
`"$('C:\app\update.msu')" | ri`). An operator expression
whose operands cannot be derived, a regex `-replace` pattern
or a `-f` format spec blocks a safe verdict instead of
guessing the path. A builder or scriptblock
payload that cannot be derived blocks a safe verdict, including
an environment name with no fixed value, a user-profile
SpecialFolder, `[IO.Path]::GetTempPath()` with no declared
TMP/TEMP, `[IO.Directory]::GetCurrentDirectory()` or
`[Environment]::CurrentDirectory` with no known WORKDIR, a
function return value or prefix variable that cannot be
derived, a `Get-Variable` value or `Get-Content` file content
that cannot be derived, a subexpression in a double-quoted
string that cannot be derived, and `(Get-Location).Path` or
its `gl`/`pwd` alias forms with no known WORKDIR. A
read-only use such as `[IO.File]::Exists` over an underivable
builder writes nothing and does not block a safe verdict. A PowerShell backtick
escape inside a verb or argument is unescaped before judging, so
an escaped uninstall verb still negates; a backtick form that
cannot be resolved in a command touching the patch state blocks a
safe verdict. Windows path spellings that name the same file, an
extended-length prefix, a trailing dot or space, or an admin share
on this same machine (`\\localhost\C$\app\update.msu`,
`\\.\C$\...`, `\\127.0.0.1\C$\...`, `\\127.1\C$\...`,
the single-number decimal form of `127.0.0.1`,
`\\::1.ipv6-literal.net\C$\...`), are normalized before
bindings are compared, and writing through an 8.3 short name (for
example `UPDATE~1.MSU`) deletes a same-directory binding it may
name. A root-relative (`\app\update.msu`), drive-relative
(`C:app\update.msu`) or plain relative (`update.msu` with no known
WORKDIR) write does not prove which file it names, so it deletes
any binding it may land on instead of posing as an unrelated
path. A directory link created in the stage (`mklink /J C:\link
C:\app`, a junction or symbolic link) aliases its target, so a
later delete, copy or install through `C:\link\update.msu` names
`C:\app\update.msu`. Uninstalling through `wmic qfe ... call
uninstall` negates the exact KB, like `wusa /uninstall`. ARG and ENV literals declared in the stage
are substituted when a COPY/ADD destination, WORKDIR or RUN path is
judged, so `COPY evil/ ${APP}/` with `ARG APP=C:\app` deletes the
bindings under `C:\app`; when ENV and ARG share a name the ENV value
wins regardless of declaration order, and a destination written
through a variable that cannot be derived from the stage deletes
every binding, because it may land anywhere. Heredoc bodies
(`RUN <<EOF`) are analyzed as commands for uninstalls, classic
features and overwrites, a COPY heredoc overwrites its destination,
and a heredoc that cannot be analyzed (unterminated, or run by a
non-shell interpreter) blocks a safe verdict; an install inside a
heredoc is never positive evidence. A PowerShell `-EncodedCommand`
(including `-enc`, `-e` and `-ec`) is decoded from base64 UTF-16LE
and analyzed as a normal command, as is an `iex`/`Invoke-Expression`
over a `FromBase64String` payload or a literal string, and a verb
built by string concatenation (for example `& ('wu'+'sa.exe')`) runs
as the joined command. A payload that cannot be decoded, or an
opaque command invoked through a variable, blocks a safe verdict. An
error-masked install (for example `wusa ... || exit 0`) or a
conditional install (for example gated on
`if exist`) is not positive evidence, because the build can succeed
without the KB landing. A pending reboot after the KB is AT-RISK,
because the fix is not live yet. Evidence that contradicts itself or
carries malformed fields (for example the right KB listed next to a
System.Web build below the fixed build, a non-boolean
`pendingReboot`, a string `frameworkReleaseDword` or `appPools`, an
`installedKBs` entry that is not a bare KB id, or an `osBuild` that
contradicts the `osCaption`) is AT-RISK, never PATCHED. Every
evidence finding surfaces its `collectedAt`; a `collectedAt` that is
missing, does not parse, predates the 2026-12-08 patch release, or
sits in the future also blocks PATCHED, as does a missing
`pendingReboot` (the collector always emits both fields).

Reachability note: exploitation requires a reachable `.aspx` compiled as
VB.NET, including pages with no language declared, because VB is the
default (per Zscaler). C#-only pages lower reachability but do not prove
safety, so they are AT-RISK, not safe.

## What it reads

- App trees: `.aspx`/`.ascx`/`.asax` page language, `web.config`
  targetFramework (app-target evidence, not proof of the installed host
  framework), project files (`net8.0` versus `net48`/System.Web).
- `applicationHost.config`: app-pool runtime versions and bindings. A
  `*:80`/`*:443` binding is reported as a hint, not proof of internet
  exposure.
- Dockerfiles: the final stage base-image tag and its KB installs
  (a multi-stage build is judged on the stage that ships). Tags of
  `mcr.microsoft.com/dotnet/framework/aspnet` dated 20261208 or later are
  fixed only for 4.8 (ltsc2016/ltsc2019) and 4.8.1 (ltsc2022/ltsc2025).
  3.5, 4.6.2, 4.7.x and 4.8-on-ltsc2022 have no fixed tag.
  `windows/servercore` and `servercore/iis` do not include the fix at any
  date; the update must be installed in the Dockerfile. An ASP.NET Core
  base image whose final stage installs classic features
  (Web-Asp-Net, aspnet_regiis, System.Web) is AT-RISK, not
  NOT-AFFECTED, unless the exact KB is net-installed there.
- Host-evidence JSON (schema below), collected by `collect-script`.

## Host evidence schema

Run `iisgate collect-script` on a Windows host, review the printed
PowerShell (it only reads registry, file versions, hotfixes and app
pools), save its JSON output, then scan the folder offline:

```json
{
  "iisgateEvidence": 1,
  "hostname": "WEB01",
  "osCaption": "Microsoft Windows Server 2022 Standard",
  "osBuild": "20348",
  "collectedAt": "2026-12-10T01:00:00.000Z",
  "frameworkReleaseDword": 528040,
  "dotNet35Installed": true,
  "systemWebFileBuild": "4.8.4813.0",
  "systemWeb35FileBuild": "2.0.50727.9192",
  "installedKBs": ["KB5137287"],
  "pendingReboot": false,
  "appPools": [{ "name": "DefaultAppPool", "managedRuntimeVersion": "v4.0" }]
}
```

Optional fields: `frameworkVersion`, `bindings`, `classicAspNetPresent`,
`vbPagesReachable`. The Release DWORD maps with greater-or-equal
thresholds (394802 = 4.6.2, 460798 = 4.7, 461308 = 4.7.1, 461808 =
4.7.2, 528040 = 4.8, 533320 = 4.8.1).

## Server KB table

Verified 2026-12-10 against the Microsoft Security Update Guide. Scope
is Windows Server; client rows exist in the guide and are not reproduced
here, so client hosts fall back to file-build evidence or the guide.

| OS | Covers | KB |
|---|---|---|
| Windows Server 2016 | 3.5 + 4.6.2 to 4.7.2 | KB5134786 |
| Windows Server 2016 | 4.8 | KB5137295 |
| Windows Server 2019 | 3.5 + 4.6.2 to 4.7.2 | KB5137290 |
| Windows Server 2019 | 3.5 + 4.8 | KB5137289 |
| Windows Server 2022 | 3.5 + 4.8 | KB5137287 |
| Windows Server 2022 | 3.5 + 4.8.1 | KB5137284 |
| Windows Server 2025 | 3.5 + 4.8.1 | KB5137282 |

Fixed System.Web builds: 4.8.1 to 4.8.9366.0 (Windows 11 26H2 to
4.8.10011.0), 4.8 to 4.8.4813.0, 4.6.2 to 4.7.2 to 4.7.4152.0, 3.5 to
2.0.50727.9192 (Win10 21H2+/Server 2022/2025), 2.0.50727.9077
(1809/Server 2019) or 2.0.50727.8990 (1607/Server 2016). A 3.5 build
between 8990 and 9191 without OS context is AT-RISK, not PATCHED.

## Hunt checklist

Patching is not the finish line; responders report web shells and stolen
machine keys surviving the patch.

1. Install the December 2026 .NET Framework update for the exact OS and
   framework combination, then restart the host.
2. Hunt for web shells and other persistence before closing the ticket.
3. If compromise is suspected, rotate ASP.NET machine keys.
4. Review IIS logs from 2026-12-08 onward for suspicious requests to
   classic ASP.NET applications.
5. Isolate Windows Server 2012 and 2012 R2 hosts: no fix is listed for
   them, so they should not stay reachable while you plan the exit.

## How it compares

Checked 2026-12-10. Sources: Qualys blog on NemesIIS (QID 92532),
Microsoft Security Update Guide, Unit 42 and Rapid7 reporting.

| Option | What it does | Where iisgate differs |
|---|---|---|
| Qualys VMDR (QID 92532) | Agent/authenticated detection of the December .NET update across a fleet, with remediation deployment | Needs license, agent or credentials and network reach; does not judge a repo or Dockerfile in CI before deploy |
| Tenable / Rapid7 authenticated scanning | Credentialed host checks and continuous monitoring | Same license and reach cost; blind to source trees and image tags that have not shipped yet |
| Microsoft Security Update Guide / Windows Update | Authoritative KB table; actually installs the fix | A reference and an installer, not a judge over your app tree, image tag or evidence file |
| WAF virtual patching | Blocks known request patterns at the edge | Temporary cover; encoded variants can miss, and it proves nothing about patch state |

### Where rivals beat us

Authenticated fleet scanners see real installed state across thousands
of hosts, monitor continuously, and can deploy remediation. iisgate sees
only the artifacts you hand it and cannot prove a host is clean. It is a
pre-deploy and evidence gate, not a fleet scanner replacement.

## Honest limits

- Offline artifact judgment only: iisgate never probes a network, a port
  or a live IIS instance, and contains no exploit content.
- Without a host-evidence file it cannot see live host state: installed
  updates, running app pools or restart status.
- It cannot prove a host is clean. PATCHED means positive patch evidence
  was found, not that no compromise happened.
- WAF rules, legacy-path settings and other edge mitigations are not
  visible from artifacts and are never counted as a fix.
- `web.config` targetFramework is what an app targets, not proof of the
  framework installed on its host.
- Evidence files are only as trustworthy as their collection; every
  evidence finding surfaces `collectedAt` so stale evidence is visible,
  and a missing, malformed, pre-patch or future `collectedAt`, a
  missing `pendingReboot`, or an `osBuild` contradicting the
  `osCaption` blocks PATCHED.
  The `init` example is written as `example-evidence.json.example`, a
  template that scan ignores; an `EXAMPLE-HOST` file is never PATCHED.
- The built-in KB table covers Windows Server rows verified on
  2026-12-10; take client KBs from the Microsoft Security Update Guide:
  https://msrc.microsoft.com/update-guide

## Examples

`examples/exposed-app` (EXPOSED), `examples/patched-host` (PATCHED),
`examples/core-app` (NOT-AFFECTED), and `examples/container/` with
fixed, servercore and no-fixed-tag Dockerfile cases.

## Roadmap

- SARIF output for code-scanning dashboards.
- Client KB rows once verified row by row against the guide.
- A GitHub Action wrapper around `check`.

## Sources

Checked 2026-12-10: Microsoft Security Update Guide entry for
CVE-2026-142748 (patch, KB and build tables); Unit 42 reporting
(exploitation and exposure counts, researcher claims); Rapid7 and
Qualys reporting (active exploitation; Qualys QID 92532,
https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now);
CISA Known Exploited Vulnerabilities catalog (added 2026-12-09, federal
due 2026-12-12); Zscaler (VB.NET compilation reachability).

## License

MIT. See [LICENSE](LICENSE).
