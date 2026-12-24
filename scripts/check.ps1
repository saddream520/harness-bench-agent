[CmdletBinding()]
param(
    [switch]$SkipSelftest,
    [switch]$SkipUnitTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
. (Join-Path $PSScriptRoot "_python.ps1")
$python = Resolve-ProjectPython -ProjectRoot $root

function Invoke-NativeChecked {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Action,
        [Parameter(Mandatory = $true)][string]$FailureMessage
    )
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Action
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($code -ne 0) {
        throw $FailureMessage
    }
}

Write-Host "[1/3] 编译检查..."
Invoke-NativeChecked -FailureMessage "compileall 未通过。" -Action {
    & $python -m compileall -q hb_agent scripts tests
}

if (-not $SkipUnitTests) {
    Write-Host "[2/3] 运行单元测试..."
    $env:PYTHONPATH = $root
    Invoke-NativeChecked -FailureMessage "单元测试未通过。" -Action {
        & $python -m unittest discover -s tests -t . -q
    }
}

if (-not $SkipSelftest) {
    Write-Host "[3/3] 运行 mock 端到端自测..."
    $agent = Join-Path $root "hb-agent.exe"
    $agentArgs = @()
    if (Test-Path -LiteralPath $agent -PathType Leaf) {
        $agentArgs = @("--agent", $agent)
    }
    foreach ($scenario in @("hello", "history", "platform")) {
        Invoke-NativeChecked -FailureMessage "selftest 未通过：$scenario" -Action {
            & $python (Join-Path $PSScriptRoot "selftest.py") --scenario $scenario @agentArgs
        }
    }
}

Write-Host "CHECK OK"
