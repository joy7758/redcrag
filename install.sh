#!/usr/bin/env sh
set -eu

echo "==> 红岩 RedCrag (rc / redcrag) 安装引导"

if ! command -v go >/dev/null 2>&1; then
  echo "错误: 未检测到 Go 工具链。请先安装 Go 1.22+ (https://go.dev/dl/) 后重试。" >&2
  exit 1
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || pwd)"
BIN_DIR="$(go env GOBIN)"
if [ -z "$BIN_DIR" ]; then
  BIN_DIR="$(go env GOPATH)/bin"
fi
mkdir -p "$BIN_DIR"

rm -f "$BIN_DIR/redcrag" "$BIN_DIR/rc"

if [ -f "$SCRIPT_DIR/go.mod" ] && grep -q "module github.com/joy7758/redcrag" "$SCRIPT_DIR/go.mod"; then
  echo "==> 检测到本地源码目录，正在本机编译安装..."
  (cd "$SCRIPT_DIR" && go build -trimpath -ldflags="-s -w" -o "$BIN_DIR/redcrag" .)
else
  echo "==> 正在通过 go install 本机源码编译..."
  go install -trimpath -ldflags="-s -w" github.com/joy7758/redcrag@latest
fi

ln -sf "$BIN_DIR/redcrag" "$BIN_DIR/rc"
chmod 755 "$BIN_DIR/redcrag" "$BIN_DIR/rc"

echo "==> 已安装到: $BIN_DIR/rc 与 $BIN_DIR/redcrag"
"$BIN_DIR/rc" version

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo "提示: 请将 $BIN_DIR 加入你的 PATH，例如:"
    echo "  export PATH=\"$BIN_DIR:\$PATH\""
    ;;
esac
