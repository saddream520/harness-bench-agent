[CmdletBinding()]
param(
    [string]$DataId = "websearch-bench@v2",
    [string]$HarnessPath = "",
    [string]$AgentPath = "",
    [string]$RunsRoot = "",
    [string]$ResumeRunId = "",
    [switch]$Rerun,
    [switch]$SkipProviderCheck,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Resolve-PythonForProviderCheck {
    if (-not [string]::IsNullOrWhiteSpace($env:HB_PYTHON)) {
        if (-not (Test-Path -LiteralPath $env:HB_PYTHON -PathType Leaf)) {
            throw "HB_PYTHON points to a missing file: $env:HB_PYTHON"
        }
        return (Resolve-Path -LiteralPath $env:HB_PYTHON).Path
    }
    if (Test-Path -LiteralPath "B:\python2\python.exe" -PathType Leaf) {
        return "B:\python2\python.exe"
    }
    $command = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }
    throw "Python interpreter not found for the provider check. Set HB_PYTHON or use -SkipProviderCheck."
}

function Import-TavilyEnvironment {
    $loaded = @()
    foreach ($scope in @("User", "Machine")) {
        foreach ($name in @("HB_TAVILY_API_KEY", "TAVILY_API_KEY")) {
            $current = [Environment]::GetEnvironmentVariable($name, "Process")
            if (-not [string]::IsNullOrWhiteSpace($current)) {
                continue
            }
            $value = [Environment]::GetEnvironmentVariable($name, $scope)
            if (-not [string]::IsNullOrWhiteSpace($value)) {
                [Environment]::SetEnvironmentVariable($name, $value, "Process")
                $loaded += $name
                Write-Host "[provider-check] Loaded $name from $scope environment (value not shown)."
            }
        }
    }
    return $loaded
}

if ($ResumeRunId -and $Rerun) {
    throw "Use either -ResumeRunId or -Rerun, not both."
}

$projectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($HarnessPath)) {
    $HarnessPath = Join-Path $projectRoot "harness-bench.exe"
}
if ([string]::IsNullOrWhiteSpace($AgentPath)) {
    $AgentPath = Join-Path $projectRoot "hb-agent.exe"
}
if (-not (Test-Path -LiteralPath $HarnessPath -PathType Leaf)) {
    throw "harness-bench.exe not found: $HarnessPath"
}
if (-not (Test-Path -LiteralPath $AgentPath -PathType Leaf)) {
    throw "Agent executable not found: $AgentPath"
}
$HarnessPath = (Resolve-Path -LiteralPath $HarnessPath).Path
$AgentPath = (Resolve-Path -LiteralPath $AgentPath).Path

if ([string]::IsNullOrWhiteSpace($RunsRoot)) {
    $RunsRoot = Join-Path $env:USERPROFILE "harness-bench-runs"
}
$runRoot = Join-Path $RunsRoot ("run_" + (Get-Date -Format "yyyyMMdd-HHmmss"))
$workspace = Join-Path $runRoot "workspace"
$traceDir = Join-Path $runRoot "agent_traces"

if ($ResumeRunId) {
    $harnessArgs = @("run", "--resume", $ResumeRunId, "--", $AgentPath)
} else {
    $harnessArgs = @("run", "--data-id", $DataId)
    if ($Rerun) {
        $harnessArgs += "--rerun"
    }
    $harnessArgs += @("--", $AgentPath)
}

Write-Host "Run root:    $runRoot"
Write-Host "Workspace:   $workspace"
Write-Host "Agent trace: $traceDir"
Write-Host "Command:     `"$HarnessPath`" $($harnessArgs -join ' ')"

if ($DryRun) {
    return
}

$providerEnv = @()
if ($SkipProviderCheck) {
    Write-Host "[provider-check] Skipping Tavily precheck (-SkipProviderCheck)."
}
else {
    $python = Resolve-PythonForProviderCheck
    $providerEnv = @(Import-TavilyEnvironment)
    Write-Host "[provider-check] Checking Tavily (one minimal search request) ..."
    & $python (Join-Path $projectRoot "scripts\check_providers.py")
    $providerExit = $LASTEXITCODE
    if ($providerExit -ne 0) {
        foreach ($name in $providerEnv) {
            [Environment]::SetEnvironmentVariable($name, $null, "Process")
        }
        throw "Tavily provider precheck failed (exit code $providerExit). Check TAVILY_API_KEY/HB_TAVILY_API_KEY, credits, and network; after updating env vars restart the terminal or DSH, or use -SkipProviderCheck."
    }
}

New-Item -ItemType Directory -Force -Path $workspace, $traceDir | Out-Null

$oldTraceDir = [Environment]::GetEnvironmentVariable("HB_TRACE_DIR")
$oldPythonUtf8 = [Environment]::GetEnvironmentVariable("PYTHONUTF8")
$exitCode = 1
Push-Location -LiteralPath $workspace
try {
    $env:HB_TRACE_DIR = $traceDir
    $env:PYTHONUTF8 = "1"
    & $HarnessPath @harnessArgs
    $exitCode = $LASTEXITCODE
}
finally {
    Pop-Location
    if ($null -eq $oldTraceDir) {
        Remove-Item Env:HB_TRACE_DIR -ErrorAction SilentlyContinue
    } else {
        $env:HB_TRACE_DIR = $oldTraceDir
    }
    if ($null -eq $oldPythonUtf8) {
        Remove-Item Env:PYTHONUTF8 -ErrorAction SilentlyContinue
    } else {
        $env:PYTHONUTF8 = $oldPythonUtf8
    }
    foreach ($name in $providerEnv) {
        [Environment]::SetEnvironmentVariable($name, $null, "Process")
    }
}

Write-Host "Agent traces: $traceDir"
if ($exitCode -ne 0) {
    Write-Host "harness-bench exited with code $exitCode."
}
exit $exitCode
