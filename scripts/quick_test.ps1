param(
    [string]$BaseUrl = "https://api.deepseek.com/v1",
    [string]$Model = "deepseek-chat",
    [string]$Prompt = "火影忍者简介",
    [switch]$SkipUnitTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root

$python = if ($env:HB_PYTHON) { $env:HB_PYTHON } else { "B:\python2\python.exe" }
if (-not (Test-Path -LiteralPath $python)) {
    throw "找不到 Python：$python。请设置环境变量 HB_PYTHON。"
}

$key = [Environment]::GetEnvironmentVariable("DEEPSEEK_API_KEY")
if ([string]::IsNullOrWhiteSpace($key)) {
    throw '请先设置模型密钥：$env:DEEPSEEK_API_KEY = "sk-..."'
}

if (-not $SkipUnitTests) {
    Write-Host "[1/2] 运行本地单元测试..."
    $env:PYTHONPATH = $root
    & $python -m unittest discover -s tests -t .
    if ($LASTEXITCODE -ne 0) {
        throw "本地单元测试未通过。"
    }
}

$agent = Join-Path $root "hb-agent.exe"
if (-not (Test-Path -LiteralPath $agent)) {
    throw "找不到 hb-agent.exe"
}

$oldModel = [Environment]::GetEnvironmentVariable("HB_MODEL")
try {
    $env:HB_MODEL = $Model
    Write-Host "[2/2] 运行真实模型测试（key 不会打印）..."
    & $agent --baseurl $BaseUrl --key $key prompt $Prompt
    $code = $LASTEXITCODE
} finally {
    if ($null -eq $oldModel) {
        Remove-Item Env:HB_MODEL -ErrorAction SilentlyContinue
    } else {
        $env:HB_MODEL = $oldModel
    }
}

if ($code -ne 0) {
    throw "Agent 退出码为 $code，请查看上面的 stderr。"
}
Write-Host "测试成功。stdout 中应包含 <hb_result> 标记。"
