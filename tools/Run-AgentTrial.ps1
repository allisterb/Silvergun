<#
.SYNOPSIS
    Runs the S6 agent evaluation (docs/agent/tasks/mcp-server.md S6): headless Claude Code sessions whose only tool
    server is the Silvergun MCP server, from a directory outside the repository.

.DESCRIPTION
    Run it from your own terminal with `powershell -File`, not from inside a Claude Code session, so the evaluator
    inherits nothing from one (the environment changes below then die with the child PowerShell).

    Layout under -RunsRoot:
      server\     the Release CLI, copied by -Setup.
      packages\   the corpus (tools\Build-AgentTrialCorpus.ps1) and manifest.tsv.
      runs\<utc>\ trial.json, runs.tsv and one opaque numbered folder per run (package copy, server cache and log,
                  mcp.json, transcript.jsonl, stderr.log).
      eval\       the evaluator's working directory and nothing else: CLAUDE.md, .claude\settings.json, findings\.

    -Setup copies the Release CLI (src\Silvergun.CLI\bin\Release\net10.0) and the evaluator files from tools\agent-trial.

    Per run: its own --root holding only its package, its own cache, a shuffled number with no group letter, and a
    report path findings\<utc>-<n>.json under eval\. The report must not exist before the run, must be written during
    it, and must be the only new file anywhere under findings\; otherwise the run is flagged and logged with no report.

    Every CLAUDE*, ANTHROPIC* and MCP_* variable is removed, and auto memory is disabled, before launching. After each
    run the script checks the init message (permission mode dontAsk, only allowlisted tools, silvergun connected or
    used), that no granted tool was denied, that stderr reports no ignored settings, that debug.log reports no
    withheld instruction file (eval\CLAUDE.md), and that no auto-memory file appeared; a failure stops the trial. A run that did not time out, made no silvergun
    call and ended in an error is logged `infra`; three in a row stop the trial.

    -Resume <utc> continues a stopped or finished trial with its recorded seed and parameters (the pre-registered
    rule): completed runs are kept, unrun numbers are run, and each `infra` or `setup-failed` run is repeated once under
    a fresh number after the plan (runs.tsv `repeatOf` names the original). A repeat that fails again is a missing
    report; there is no third attempt. Resume refuses if a hashed file changed or the re-derived order disagrees with
    runs.tsv.
#>
param(
    [string]$RunsRoot = 'C:\Projects\SilvergunRuns',
    [string[]]$Groups = @('a', 'b', 'c'),
    [string]$Filter = '*',
    [ValidateRange(1, 10)][int]$Runs = 3,
    [string]$Model = 'sonnet',
    [ValidateRange(1, 120)][int]$TimeoutMin = 20,
    [ValidateRange(1, 500)][int]$MaxTurns = 80,
    [int]$Seed = 0,
    [string]$Resume = '',
    [switch]$Setup
)

$ErrorActionPreference = 'Stop'
$sessionStart = (Get-Date).ToUniversalTime()
$repo = Split-Path -Parent $PSScriptRoot
$claude = Join-Path $repo 'bin\claude\node_modules\@anthropic-ai\claude-code-win32-x64\claude.exe'
$server = Join-Path $RunsRoot 'server\Silvergun.CLI.exe'
$evalDir = Join-Path $RunsRoot 'eval'
$findings = Join-Path $evalDir 'findings'
$utf8 = New-Object System.Text.UTF8Encoding($false)
# The only tools the evaluator may be offered (init.tools); anything else stops the trial.
$allowedTools = 'Edit', 'Write', 'ToolSearch', 'ListMcpResourcesTool', 'ReadMcpResourceDirTool', 'ReadMcpResourceTool'
# Granted only on the command line: an untrusted workspace ignores project allow rules (its deny rules still apply),
# so settings.json holds denies only and any "Ignoring ... settings" line on stderr is a setup failure.
$grant = 'mcp__silvergun,Edit(findings/**)'
# Read is withheld with --tools, never a settings deny: in 2.1.309 a bare Read deny from settings also blocks every
# Write and withholds eval\CLAUDE.md; a --tools (toolsNarrowing) deny does neither. MCP tools are exempt from --tools.
# CLAUDE.md files above eval\ would load into the evaluator.
$ancestorConfig = @((Join-Path $RunsRoot 'CLAUDE.md'), (Join-Path $RunsRoot '.claude'), (Join-Path (Split-Path -Parent $RunsRoot) 'CLAUDE.md'),
    ((Split-Path -Qualifier $RunsRoot) + '\CLAUDE.md'))

function ConvertTo-Argument([string]$value) {
    $escaped = [regex]::Replace($value, '(\\*)"', { param($m) $m.Groups[1].Value * 2 + '\"' })
    '"' + [regex]::Replace($escaped, '(\\+)$', { param($m) $m.Groups[1].Value * 2 }) + '"'
}
function Get-Sha([string]$path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant() }
function Get-MemoryFiles { @(Get-ChildItem -Path (Join-Path $env:USERPROFILE '.claude\projects') -Directory -Filter '*SilvergunRuns*' -ErrorAction SilentlyContinue |
    ForEach-Object { Get-ChildItem -LiteralPath (Join-Path $_.FullName 'memory') -File -Recurse -Force -ErrorAction SilentlyContinue }) }
function Get-FindingFiles { @(Get-ChildItem -LiteralPath $findings -File -Recurse -Force | ForEach-Object { $_.FullName.Substring($findings.Length + 1) }) }
function Assert-NoAncestorConfig { foreach ($p in $ancestorConfig) { if (Test-Path -LiteralPath $p) { throw "$p exists and would load into the evaluator; remove it." } } }

if ($Setup) {
    Assert-NoAncestorConfig
    $build = Join-Path $repo 'src\Silvergun.CLI\bin\Release\net10.0'
    if (-not (Test-Path -LiteralPath (Join-Path $build 'Silvergun.CLI.exe'))) { throw "No Release build at $build" }
    foreach ($d in 'server', 'runs', 'eval\findings', 'eval\.claude') { New-Item -ItemType Directory -Force -Path (Join-Path $RunsRoot $d) | Out-Null }
    Get-ChildItem -LiteralPath (Join-Path $RunsRoot 'server') | Remove-Item -Recurse -Force
    Copy-Item -Path (Join-Path $build '*') -Destination (Join-Path $RunsRoot 'server') -Recurse -Force -Exclude '*.log'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'agent-trial\evaluator.CLAUDE.md') -Destination (Join-Path $evalDir 'CLAUDE.md') -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'agent-trial\settings.json') -Destination (Join-Path $evalDir '.claude\settings.json') -Force
    Write-Host "Set up $RunsRoot (server, eval\CLAUDE.md, eval\.claude\settings.json, eval\findings)."
    return
}

Assert-NoAncestorConfig
# The prompt command's arguments split at whitespace (JavaScript \s, which includes U+FEFF); every run's package path
# lies under -RunsRoot, and its report name under -Resume's stamp.
$whitespace = '[\s' + [char]0xFEFF + ']'
if ($RunsRoot -match $whitespace -or $Resume -match $whitespace) { throw "-RunsRoot or -Resume holds whitespace; the review_package prompt cannot carry it." }
foreach ($p in $claude, $server, (Join-Path $evalDir 'CLAUDE.md'), (Join-Path $evalDir '.claude\settings.json'), $findings, (Join-Path $RunsRoot 'packages\manifest.tsv')) {
    if (-not (Test-Path -LiteralPath $p)) { throw "Missing $p - run -Setup and tools\Build-AgentTrialCorpus.ps1 first." }
}
if ((Get-MemoryFiles).Count -gt 0) { throw 'Auto-memory files already exist for a SilvergunRuns project under ~\.claude\projects; remove them before a trial.' }

Get-ChildItem Env: | Where-Object { $_.Name -match '^(CLAUDE|ANTHROPIC|MCP_)' } | ForEach-Object { Remove-Item -LiteralPath "Env:$($_.Name)" }
$env:CLAUDE_CODE_DISABLE_AUTO_MEMORY = '1'

$done = @{}
if ($Resume) {
    $stamp = $Resume
    $trialDir = Join-Path $RunsRoot "runs\$stamp"
    $recorded = Get-Content -Raw -LiteralPath (Join-Path $trialDir 'trial.json') | ConvertFrom-Json
    $Groups = @($recorded.groups); $Filter = $recorded.filter; $Runs = $recorded.runsPerPackage; $Model = $recorded.model
    $Seed = $recorded.seed; $MaxTurns = $recorded.maxTurns; $TimeoutMin = $recorded.timeoutMin
    foreach ($h in 'serverCliSha256', 'serverMcpSha256', 'claudeMdSha256', 'settingsSha256', 'manifestSha256') {
        $path = @{ serverCliSha256 = 'server\Silvergun.CLI.dll'; serverMcpSha256 = 'server\Silvergun.MCPServer.dll'
            claudeMdSha256 = 'eval\CLAUDE.md'; settingsSha256 = 'eval\.claude\settings.json'; manifestSha256 = 'packages\manifest.tsv' }[$h]
        if ((Get-Sha (Join-Path $RunsRoot $path)) -ne $recorded.$h) { throw "$path changed since trial $stamp started; it cannot be resumed." }
    }
    Import-Csv -Delimiter "`t" -LiteralPath (Join-Path $trialDir 'runs.tsv') | ForEach-Object { $done[$_.n] = $_ }
} else {
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'")
    $trialDir = Join-Path $RunsRoot "runs\$stamp"
    New-Item -ItemType Directory -Force -Path $trialDir | Out-Null
}
$Groups = @($Groups | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$empty = Join-Path $trialDir 'stdin.empty'
[IO.File]::WriteAllBytes($empty, [byte[]]@())

$rows = @(Import-Csv -Delimiter "`t" -LiteralPath (Join-Path $RunsRoot 'packages\manifest.tsv') |
    Where-Object { $Groups -contains $_.group -and (Split-Path -Leaf $_.file) -like $Filter })
if ($rows.Count -eq 0) { throw 'No package matches -Groups/-Filter.' }
$spaced = @($rows | Where-Object { (Split-Path -Leaf $_.file) -match $whitespace })
if ($spaced.Count -gt 0) { throw "Package file name(s) hold whitespace: $(($spaced | ForEach-Object { $_.file }) -join ', ')" }
$plan = @(foreach ($r in $rows) { foreach ($k in 1..$Runs) { [pscustomobject]@{ Row = $r; K = $k } } })
if ($Seed -eq 0) { $Seed = Get-Random -Minimum 1 -Maximum 2147483647 }
$plan = @($plan | Get-Random -Count $plan.Count -SetSeed $Seed)

$log = Join-Path $trialDir 'runs.tsv'
if (-not $Resume) {
    [ordered]@{
        stamp = $stamp; model = $Model; runsPerPackage = $Runs; groups = $Groups; filter = $Filter; seed = $Seed
        maxTurns = $MaxTurns; timeoutMin = $TimeoutMin; claudeVersion = ((& $claude --version) -join ' ')
        gitHead = ((& git -C $repo rev-parse HEAD) -join ''); gitDirtyEntries = @(& git -C $repo status --porcelain).Count
        serverCliSha256 = (Get-Sha (Join-Path $RunsRoot 'server\Silvergun.CLI.dll'))
        serverMcpSha256 = (Get-Sha (Join-Path $RunsRoot 'server\Silvergun.MCPServer.dll'))
        claudeMdSha256 = (Get-Sha (Join-Path $evalDir 'CLAUDE.md'))
        settingsSha256 = (Get-Sha (Join-Path $evalDir '.claude\settings.json'))
        manifestSha256 = (Get-Sha (Join-Path $RunsRoot 'packages\manifest.tsv'))
        psVersion = "$($PSVersionTable.PSVersion)"
    } | ConvertTo-Json | ForEach-Object { [IO.File]::WriteAllText((Join-Path $trialDir 'trial.json'), $_, $utf8) }
    [IO.File]::WriteAllText($log, "n`trepeatOf`tgroup`tid`tversion`trun`tstatus`tflags`texit`tseconds`tsilvergunCalls`tunparsedLines`treport`n", $utf8)
}

function Invoke-Run([string]$n, $item, [int]$index, [string]$repeatOf) {
    $r = $item.Row
    $runDir = Join-Path $trialDir $n
    $pkgDir = Join-Path $runDir 'pkg'
    foreach ($d in $pkgDir, (Join-Path $runDir 'cache'), (Join-Path $runDir 'logs')) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    $pkg = Join-Path $pkgDir (Split-Path -Leaf $r.file)
    Copy-Item -LiteralPath (Join-Path $RunsRoot "packages\$($r.file)") -Destination $pkg
    if ((Get-Sha $pkg) -ne $r.sha256) { throw "Hash mismatch for $($r.file)" }

    $mcp = Join-Path $runDir 'mcp.json'
    $mcpJson = @{ mcpServers = @{ silvergun = @{ type = 'stdio'; command = $server
        args = @('mcp', '--root', $pkgDir, '--cache-dir', (Join-Path $runDir 'cache'), '--log-dir', (Join-Path $runDir 'logs')) } } } |
        ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText($mcp, $mcpJson, $utf8)

    $reportName = "$stamp-$n.json"
    $reportPath = Join-Path $findings $reportName
    if (Test-Path -LiteralPath $reportPath) { throw "Report $reportPath exists before run $n - findings\ was tampered with; trial stopped." }
    $before = Get-FindingFiles

    # S8 section 8.3 D-a: the review_package MCP prompt, invoked as a user would. Claude Code splits its arguments at
    # whitespace, so no path may hold any (checked before the trial starts).
    $prompt = "/mcp__silvergun__review_package $($pkg.Replace('\', '/')) findings/$reportName"
    $argList = @('-p', $prompt, '--model', $Model, '--output-format', 'stream-json', '--verbose', '--setting-sources', 'project',
        '--strict-mcp-config', '--mcp-config', $mcp, '--no-session-persistence', '--permission-mode', 'dontAsk', '--allowedTools', $grant, '--tools', ($allowedTools -join ','),
        '--debug-file', (Join-Path $runDir 'debug.log'), '--max-turns', "$MaxTurns")
    $transcript = Join-Path $runDir 'transcript.jsonl'

    Write-Host ("[{0}/{1}] {2}{3} started {4:u}" -f $index, $plan.Count, $n, $(if ($repeatOf) { " (repeat of $repeatOf)" } else { '' }), (Get-Date).ToUniversalTime())
    $started = (Get-Date).ToUniversalTime()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $proc = Start-Process -FilePath $claude -ArgumentList (($argList | ForEach-Object { ConvertTo-Argument $_ }) -join ' ') `
        -WorkingDirectory $evalDir -NoNewWindow -PassThru -RedirectStandardInput $empty `
        -RedirectStandardOutput $transcript -RedirectStandardError (Join-Path $runDir 'stderr.log')
    $null = $proc.Handle  # keeps a handle open so ExitCode is readable after exit (PowerShell 5.1)
    $status = 'done'
    if (-not $proc.WaitForExit($TimeoutMin * 60000)) {
        & taskkill /T /F /PID $proc.Id | Out-Null
        $status = 'timeout'
    }
    $proc.WaitForExit()
    $clock.Stop()

    $t = Read-Transcript $transcript
    $unparsed = $t.Unparsed; $calls = $t.Calls; $result = $t.Result

    $flags = @()
    $extra = @(Get-FindingFiles | Where-Object { $before -notcontains $_ -and $_ -ne $reportName })
    if ($extra.Count -gt 0) { $flags += "extra-files:$($extra -join ',')" }
    $written = (Test-Path -LiteralPath $reportPath) -and (Get-Item -LiteralPath $reportPath).LastWriteTimeUtc -ge $started
    if ((Test-Path -LiteralPath $reportPath) -and -not $written) { $flags += 'stale-report' }
    $hasReport = $written -and $flags.Count -eq 0
    $flags += Get-DenialNotes $t  # informational; does not void the report
    $infra = $status -ne 'timeout' -and $calls -eq 0 -and $unparsed -eq 0 -and (-not $result -or $result.is_error -or $result.subtype -ne 'success')
    if ($infra) { $status = 'infra' }

    # Setup checks run before the row is written: a run that fails one is logged setup-failed, never scored.
    $problems = @(Get-SetupProblems $t)
    if ($problems.Count -gt 0) { $status = 'setup-failed'; $flags += $problems; $hasReport = $false }

    $line = "$n`t$repeatOf`t$($r.group)`t$($r.id)`t$($r.version)`t$($item.K)`t$status`t$($flags -join ';')`t$($proc.ExitCode)`t$([int]$clock.Elapsed.TotalSeconds)`t$calls`t$unparsed`t$(if ($hasReport) { "eval/findings/$reportName" } else { '' })`n"
    [IO.File]::AppendAllText($log, $line, $utf8)
    Write-Host ("        {0} exit {1} in {2:N0} s, {3} silvergun calls, report {4}{5}" -f $status, $proc.ExitCode, $clock.Elapsed.TotalSeconds, $calls,
        $(if ($hasReport) { 'accepted' } else { 'MISSING' }), $(if ($flags) { " [$($flags -join '; ')]" } else { '' }))
    if ($problems.Count -gt 0) {
        throw "Run $n setup check failed ($($problems -join '; ')); see $runDir. Trial stopped. If the fix changes no hashed file (server, eval CLAUDE.md, settings.json, manifest), continue with -Resume $stamp; otherwise the trial is void (docs/agent/tasks/mcp-server.md S6)."
    }
    $infra
}

# An interrupted run (folder, no row) is scored from its report, like a timeout, only when: its transcript passes the
# setup checks (else it is logged setup-failed and repeated); the report is a JSON object written between the folder's
# creation and creation + timeout; and no other findings file was written in that window. Otherwise it must be moved
# aside by hand and is then rerun. Returns $true when the run was logged here.
function Resolve-InterruptedRun([string]$n, $item, [string]$repeatOf) {
    $runDir = Join-Path $trialDir $n
    if (-not (Test-Path -LiteralPath $runDir)) { return $false }
    if (@(Get-CimInstance Win32_Process -Filter "Name='claude.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($trialDir) }).Count -gt 0) {
        throw "Run $n was interrupted and the trial's claude.exe is still running; stop it before resuming."
    }
    $r = $item.Row
    $reportName = "$stamp-$n.json"
    $reportPath = Join-Path $findings $reportName
    $t = Read-Transcript (Join-Path $runDir 'transcript.jsonl')
    $problems = @(Get-SetupProblems $t)
    if ($problems.Count -gt 0) {
        [IO.File]::AppendAllText($log, "$n`t$repeatOf`t$($r.group)`t$($r.id)`t$($r.version)`t$($item.K)`tsetup-failed`tinterrupted;$($problems -join ';')`t`t`t$($t.Calls)`t$($t.Unparsed)`t`n", $utf8)
        Write-Host "        $n was interrupted and fails the setup checks ($($problems -join '; ')); logged setup-failed, to be repeated."
        return $true
    }
    $from = (Get-Item -LiteralPath $runDir).CreationTimeUtc
    $until = $from.AddMinutes($TimeoutMin)
    if ($sessionStart -lt $until) { $until = $sessionStart }  # files from this resume's own runs are not the interrupted run's
    $why = ''
    if (-not (Test-Path -LiteralPath $reportPath)) { $why = "no $reportName" } else {
        $obj = $null
        try { $obj = Get-Content -Raw -Encoding UTF8 -LiteralPath $reportPath | ConvertFrom-Json } catch { }
        $written = (Get-Item -LiteralPath $reportPath).LastWriteTimeUtc
        if ($obj -isnot [System.Management.Automation.PSCustomObject]) { $why = "$reportName is not a JSON object" }
        elseif ($written -lt $from -or $written -gt $until) { $why = "$reportName was written outside the run's window" }
        else {
            $others = @(Get-ChildItem -LiteralPath $findings -File -Recurse -Force |
                Where-Object { $_.Name -ne $reportName -and $_.LastWriteTimeUtc -ge $from -and $_.LastWriteTimeUtc -le $until })
            if ($others.Count -gt 0) { $why = "other findings files were written during the run: $(($others | ForEach-Object { $_.Name }) -join ', ')" }
        }
    }
    if (-not $why) {
        [IO.File]::AppendAllText($log, "$n`t$repeatOf`t$($r.group)`t$($r.id)`t$($r.version)`t$($item.K)`tinterrupted`t`t`t`t$($t.Calls)`t$($t.Unparsed)`teval/findings/$reportName`n", $utf8)
        Write-Host "        $n was interrupted after writing its report; logged as interrupted and scored from that report."
        return $true
    }
    throw "Run folder $n exists but is not in runs.tsv and cannot be scored ($why). Move the folder and findings\$reportName (if any) aside, keeping both for the result, then -Resume $stamp."
}

function Read-Transcript([string]$path) {
    $script:unparsedLines = 0
    $events = @(Get-Content -Encoding UTF8 -LiteralPath $path -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } |
        ForEach-Object { try { $_ | ConvertFrom-Json } catch { $script:unparsedLines++; $null } } | Where-Object { $_ })
    $result = $events | Where-Object { $_.type -eq 'result' } | Select-Object -Last 1
    $uses = @($events | Where-Object { $_.type -eq 'assistant' } | ForEach-Object { $_.message.content } | Where-Object { $_.type -eq 'tool_use' })
    # Denials from the in-band events as well as the result, so a killed run (no result event) still shows them.
    # Rule denials (e.g. a deny rule covering the path) appear only as tool_result errors and in the result.
    $ruleDenied = @($events | Where-Object { $_.type -eq 'user' } | ForEach-Object { $_.message.content } |
        Where-Object { $_.type -eq 'tool_result' -and $_.is_error -and "$($_.content)" -match 'covered by a \w+ deny rule|has been denied' } |
        ForEach-Object { $_.tool_use_id })
    $deniedIds = @(@($events | Where-Object { $_.type -eq 'system' -and $_.subtype -eq 'permission_denied' } | ForEach-Object { $_.tool_use_id }) +
        @($result.permission_denials | Where-Object { $_ } | ForEach-Object { $_.tool_use_id }) + $ruleDenied | Where-Object { $_ } | Select-Object -Unique)
    $stderr = Join-Path (Split-Path -Parent $path) 'stderr.log'
    $debug = Join-Path (Split-Path -Parent $path) 'debug.log'
    [pscustomobject]@{
        Unparsed = [int]$script:unparsedLines
        Init = $events | Where-Object { $_.type -eq 'system' -and $_.subtype -eq 'init' } | Select-Object -First 1
        # Denied calls are not calls: they reached no server.
        Calls = @($uses | Where-Object { $_.name -like 'mcp__silvergun__*' -and $deniedIds -notcontains $_.id }).Count
        Denied = @($uses | Where-Object { $deniedIds -contains $_.id } | ForEach-Object { [pscustomobject]@{ Name = $_.name; Path = $_.input.file_path } })
        IgnoredSettings = @(Get-Content -LiteralPath $stderr -ErrorAction SilentlyContinue | Where-Object { $_ -match '^Ignoring ' })
        HasDebug = Test-Path -LiteralPath $debug
        Withheld = @(Get-Content -LiteralPath $debug -ErrorAction SilentlyContinue | Where-Object { $_ -match 'Instruction file not loaded' })
        Result = $result
    }
}

# True when a denied Edit/Write targeted findings\, i.e. the grant itself failed.
function Test-InFindings([string]$p) {
    if (-not $p) { return $false }
    $full = [IO.Path]::GetFullPath($(if ([IO.Path]::IsPathRooted($p)) { $p } else { Join-Path $evalDir $p }))
    $full.StartsWith($findings.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}
# Denials outside the grant are evaluator behaviour: recorded as flags, the run is still scored.
function Get-DenialNotes($t) {
    @($t.Denied | Where-Object { $_.Name -notlike 'mcp__silvergun__*' -and -not ($_.Name -in 'Edit', 'Write' -and (Test-InFindings $_.Path)) } |
        ForEach-Object { "denied:$($_.Name)$(if ($_.Path) { "($($_.Path))" })" })
}

function Get-SetupProblems($t) {
    $init = $t.Init
    if (-not $init) { 'no init message' } else {
        if ($init.permissionMode -ne 'dontAsk') { "permissionMode is $($init.permissionMode)" }
        $bad = @($init.tools | Where-Object { $allowedTools -notcontains $_ -and $_ -notlike 'mcp__silvergun__*' })
        if ($bad.Count -gt 0) { "tools outside the allowlist offered: $($bad -join ', ')" }
        $sg = @($init.mcp_servers | Where-Object { $_.name -eq 'silvergun' }) | Select-Object -First 1
        if (-not $sg -or ($sg.status -ne 'connected' -and $t.Calls -eq 0)) { "silvergun status $(if ($sg) { $sg.status } else { 'absent' }) and no silvergun call" }
    }
    # A granted tool that was denied means the grant did not take effect; the run tested the permissions, not the server.
    $grantDenied = @($t.Denied | Where-Object { $_.Name -like 'mcp__silvergun__*' -or ($_.Name -in 'Edit', 'Write' -and (Test-InFindings $_.Path)) } |
        ForEach-Object { $_.Name } | Select-Object -Unique)
    if ($grantDenied.Count -gt 0) { "granted tools denied: $($grantDenied -join ', ')" }
    if ($t.IgnoredSettings.Count -gt 0) { "settings ignored: $($t.IgnoredSettings -join ' ')" }
    # 2.1.309 logs withheld instruction files but not loaded ones; no debug log means it cannot be checked.
    if (-not $t.HasDebug) { 'no debug.log, so CLAUDE.md loading cannot be checked' }
    if ($t.Withheld.Count -gt 0) { "instruction file withheld: $($t.Withheld -join ' ')" }
    if ((Get-MemoryFiles).Count -gt 0) { 'auto-memory files appeared under ~\.claude\projects' }
}

# Repeats take fresh numbers after the plan, so a repeat's report name does not tell the evaluator it is a retry.
$numbered = @($done.Keys | ForEach-Object { [int]$_ })
$nextRepeat = [Math]::Max($plan.Count, $(if ($numbered.Count) { ($numbered | Measure-Object -Maximum).Maximum } else { 0 })) + 1
$repeated = @{}
foreach ($row in $done.Values) {
    if (-not $row.repeatOf) { continue }
    $original = $done[$row.repeatOf]
    if (-not $original -or $original.repeatOf -or $original.group -ne $row.group -or $original.id -ne $row.id -or $original.run -ne $row.run) {
        throw "Repeat row $($row.n) does not match its original $($row.repeatOf) in runs.tsv. Resume refused."
    }
    $repeated[$row.repeatOf] = $true
}

$script:unparsedLines = 0
$infraStreak = 0
$index = 0
foreach ($item in $plan) {
    $index++
    $n = '{0:D3}' -f $index
    $repeatOf = ''
    $prior = $done[$n]
    if ($prior) {
        if ($prior.id -ne $item.Row.id -or $prior.group -ne $item.Row.group -or [int]$prior.run -ne $item.K) {
            throw "Run $n in runs.tsv is $($prior.group)/$($prior.id)/$($prior.run) but the re-derived plan says $($item.Row.group)/$($item.Row.id)/$($item.K); the shuffle did not reproduce. Resume refused."
        }
        if ($prior.status -notin 'infra', 'setup-failed' -or $repeated[$n]) { continue }
        $repeatOf = $n
        $n = '{0:D3}' -f $nextRepeat
        $nextRepeat++
    }
    if (Resolve-InterruptedRun $n $item $repeatOf) { continue }
    $infra = Invoke-Run $n $item $index $repeatOf
    if ($infra) { $infraStreak++ } else { $infraStreak = 0 }
    if ($infraStreak -ge 3) { throw "Three infrastructure failures in a row (last: run $n). Trial stopped; continue with -Resume $stamp." }
}
$pending = @(Import-Csv -Delimiter "`t" -LiteralPath $log)
$repeatedNow = @($pending | Where-Object { $_.repeatOf } | ForEach-Object { $_.repeatOf })
$toRepeat = @($pending | Where-Object { -not $_.repeatOf -and $_.status -in 'infra', 'setup-failed' -and $repeatedNow -notcontains $_.n })
Write-Host "Trial $stamp finished: $log"
if ($toRepeat.Count -gt 0) { Write-Host "$($toRepeat.Count) run(s) need their one repeat: run with -Resume $stamp." }
