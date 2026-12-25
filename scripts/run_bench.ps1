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
. (Join-Path $PSScriptRoot "_python.ps1")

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

function Test-IsLowIntegrityProcess {
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $groups = @(& whoami.exe /groups 2>$null)
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($code -ne 0) {
        return $false
    }
    return [bool]($groups | Select-String -SimpleMatch "S-1-16-4096" -Quiet)
}

function Test-LowMandatoryLabel {
    param(
        [Parameter(Mandatory = $true)][string]$Path
    )
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $lines = @(& icacls $Path 2>$null)
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($code -ne 0) {
        return $false
    }
    return [bool]($lines | Select-String -Pattern "Low Mandatory Level|低强制级别" -Quiet)
}

function Repair-LowMandatoryLabel {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$Directory
    )
    if (-not (Test-LowMandatoryLabel -Path $Path)) {
        return $false
    }
    $level = if ($Directory) { "(OI)(CI)M" } else { "M" }
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & icacls $Path /setintegritylevel $level 2>&1 | Out-Null
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($code -ne 0 -or (Test-LowMandatoryLabel -Path $Path)) {
        throw "无法将完整性标签修复为 Medium：$Path。请改从普通 Windows PowerShell（或 DSH 的「完全权限」会话）运行；若仍失败，请检查该路径的所有者和权限。"
    }
    return $true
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

$lowIntegrityMessage = "当前会话以 Low Mandatory Level 运行（DSH 的 workspace-write 受限沙箱）。harness-bench 在该级别下无法读取 WMI 设备标识，也无法写入 .harness-bench\runner\tmp；请把本会话切换到「完全权限」（danger-full-access），或在普通 Windows PowerShell 中运行此脚本。"
if (Test-IsLowIntegrityProcess) {
    if ($DryRun) {
        Write-Warning "$lowIntegrityMessage 当前 -DryRun 只预览路径和命令，不会启动评测。"
    }
    else {
        throw $lowIntegrityMessage
    }
}
else {
    if (Repair-LowMandatoryLabel -Path $projectRoot -Directory) {
        Write-Host "[integrity] 工作区为 Low Mandatory Level，已修复为 Medium。"
    }
    foreach ($executable in @($HarnessPath, $AgentPath)) {
        if (Repair-LowMandatoryLabel -Path $executable) {
            Write-Host "[integrity] 已修复可执行文件完整性标签：$executable"
        }
    }
}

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
    $python = Resolve-ProjectPython -ProjectRoot $projectRoot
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
