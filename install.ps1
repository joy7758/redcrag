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

$gobin = (& go env GOBIN).Trim()
if ([string]::IsNullOrWhiteSpace($gobin)) {
    $gopath = (& go env GOPATH).Trim()
    $gobin = Join-Path $gopath "bin"
}
if (-not (Test-Path $gobin)) {
    New-Item -ItemType Directory -Force -Path $gobin | Out-Null
}

$redcragExe = Join-Path $gobin "redcrag.exe"
$rcExe = Join-Path $gobin "rc.exe"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$localGoMod = Join-Path $scriptDir "go.mod"

if ((Test-Path $localGoMod) -and ((Get-Content $localGoMod -Raw) -match "module\s+github\.com/joy7758/redcrag")) {
    Write-Host "==> 检测到本地源码仓，执行本机源码编译..." -ForegroundColor Cyan
    Push-Location $scriptDir
    try {
        & go build -trimpath -ldflags="-s -w" -o $redcragExe .
        if ($LASTEXITCODE -ne 0) { throw "go build 失败 (退出码 $LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "==> 执行 go install github.com/joy7758/redcrag@latest 本机源码编译..." -ForegroundColor Cyan
    & go install -trimpath -ldflags="-s -w" github.com/joy7758/redcrag@latest
    if ($LASTEXITCODE -ne 0) { throw "go install 失败 (退出码 $LASTEXITCODE)" }
}

Copy-Item -Path $redcragExe -Destination $rcExe -Force

Write-Host "==> 安装完成: $rcExe & $redcragExe" -ForegroundColor Green
if (Test-Path $rcExe) {
    & $rcExe version
}

$pathEntries = ($env:PATH -split ";") | ForEach-Object { $_.TrimEnd("\") }
if ($pathEntries -notcontains $gobin.TrimEnd("\")) {
    Write-Host "提示: $gobin 尚未加入当前 PATH，请将它添加到用户环境变量 PATH 后重启终端。" -ForegroundColor Yellow
}
