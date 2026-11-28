[CmdletBinding()]
param(
    [switch]$Local
)

$ErrorActionPreference = "Stop"

Write-Host "==> 红岩 RedCrag (rc / redcrag) Windows 本机源码编译安装" -ForegroundColor Cyan
Write-Host "    说明: 采用本机 go install / go build 源码编译，不下载未签名 exe，无 MoTW 标记以防 Defender 误报。" -ForegroundColor Gray

$goCmd = Get-Command go -ErrorAction SilentlyContinue
if (-not $goCmd) {
    Write-Host "错误: 未检测到 Go 工具链。" -ForegroundColor Red
    Write-Host "请先安装 Go 1.22+ 后重新运行本脚本:" -ForegroundColor Yellow
    Write-Host "  winget install GoLang.Go"
    Write-Host "  或访问 https://go.dev/dl/"
    exit 1
}

$version = if ([string]::IsNullOrWhiteSpace($env:REDCRAG_VERSION)) { "v1.0.0" } else { $env:REDCRAG_VERSION.Trim() }

$gobin = (& go env GOBIN).Trim()
if ($LASTEXITCODE -ne 0) { throw "go env GOBIN 执行失败" }
if ([string]::IsNullOrWhiteSpace($gobin)) {
    $gopathRaw = (& go env GOPATH).Trim()
    if ($LASTEXITCODE -ne 0) { throw "go env GOPATH 执行失败" }
    $firstGoPath = ($gopathRaw -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1)
    if ([string]::IsNullOrWhiteSpace($firstGoPath)) { throw "未解析到有效的 GOPATH" }
    $gobin = Join-Path $firstGoPath.Trim() "bin"
}
if (-not (Test-Path -LiteralPath $gobin)) {
    New-Item -ItemType Directory -Force -Path $gobin | Out-Null
}

$redcragExe = Join-Path $gobin "redcrag.exe"
$rcExe = Join-Path $gobin "rc.exe"
$tmpExe = Join-Path $gobin ".redcrag-tmp-$PID.exe"

$scriptPath = $MyInvocation.MyCommand.Path
$scriptDir = $null
if (-not [string]::IsNullOrWhiteSpace($scriptPath) -and (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    $scriptDir = Split-Path -Parent $scriptPath
}

$useLocal = $false
if ($Local) {
    $useLocal = $true
} elseif ($scriptDir) {
    $candidateGoMod = Join-Path $scriptDir "go.mod"
    if ((Test-Path -LiteralPath $candidateGoMod -PathType Leaf) -and ((Get-Content -LiteralPath $candidateGoMod -Raw) -match "module\s+github\.com/joy7758/redcrag")) {
        $useLocal = $true
    }
}

try {
    if ($useLocal) {
        $buildDir = if ($scriptDir) { $scriptDir } else { (Get-Location).Path }
        Write-Host "==> 检测到本地源码仓 ($buildDir)，执行本机源码编译..." -ForegroundColor Cyan
        Push-Location $buildDir
        try {
            & go build -trimpath -ldflags="-s -w" -o $tmpExe .
            if ($LASTEXITCODE -ne 0) { throw "go build 失败 (退出码 $LASTEXITCODE)" }
        } finally {
            Pop-Location
        }
        & $tmpExe version | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "新编译二进制冒烟自检失败" }
        Move-Item -LiteralPath $tmpExe -Destination $redcragExe -Force
    } else {
        Write-Host "==> 执行 go install github.com/joy7758/redcrag@$version 本机源码编译..." -ForegroundColor Cyan
        $prevGobin = $env:GOBIN
        $env:GOBIN = $gobin
        try {
            & go install -trimpath -ldflags="-s -w" "github.com/joy7758/redcrag@$version"
            if ($LASTEXITCODE -ne 0) { throw "go install 失败 (退出码 $LASTEXITCODE)" }
        } finally {
            $env:GOBIN = $prevGobin
        }
        & $redcragExe version | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "已安装的 redcrag.exe 冒烟自检失败" }
    }

    Copy-Item -LiteralPath $redcragExe -Destination $rcExe -Force
    & $rcExe version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "rc.exe 冒烟自检失败" }
} finally {
    if (Test-Path -LiteralPath $tmpExe) {
        Remove-Item -LiteralPath $tmpExe -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "==> 安装完成: $rcExe & $redcragExe" -ForegroundColor Green
& $rcExe version

$pathEntries = ($env:PATH -split ";") | ForEach-Object { $_.TrimEnd("\") }
if ($pathEntries -notcontains $gobin.TrimEnd("\")) {
    Write-Host "提示: $gobin 尚未加入当前 PATH，请将它添加到用户环境变量 PATH 后重启终端。" -ForegroundColor Yellow
}
