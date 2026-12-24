function Resolve-ProjectPython {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot
    )

    if (-not [string]::IsNullOrWhiteSpace($env:HB_PYTHON)) {
        if (-not (Test-Path -LiteralPath $env:HB_PYTHON -PathType Leaf)) {
            throw "HB_PYTHON 指向的文件不存在：$env:HB_PYTHON"
        }
        return (Resolve-Path -LiteralPath $env:HB_PYTHON).Path
    }

    $venvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
    if (Test-Path -LiteralPath $venvPython -PathType Leaf) {
        return (Resolve-Path -LiteralPath $venvPython).Path
    }

    $command = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }

    throw "找不到 Python 解释器。请设置 HB_PYTHON，在项目根目录创建 .venv，或把 python.exe 加入 PATH。"
}
