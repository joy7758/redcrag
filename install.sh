#!/usr/bin/env sh
set -eu

echo "==> 红岩 RedCrag (rc / redcrag) 安装引导"

if ! command -v go >/dev/null 2>&1; then
  echo "错误: 未检测到 Go 工具链。请先安装 Go 1.25+ (https://go.dev/dl/) 后重试。" >&2
  exit 1
fi

REDCRAG_VERSION="${REDCRAG_VERSION:-v1.1.0}"

BIN_DIR="$(go env GOBIN)"
if [ -z "$BIN_DIR" ]; then
  GOPATH_FIRST="$(go env GOPATH | awk -F: '{print $1}')"
  BIN_DIR="$GOPATH_FIRST/bin"
fi
mkdir -p "$BIN_DIR"

SCRIPT_DIR=""
if [ -f "$0" ]; then
  SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)"
fi

USE_LOCAL=0
if [ "${1:-}" = "--local" ]; then
  USE_LOCAL=1
else
  case "$0" in
    */install.sh|install.sh)
      if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/go.mod" ] && grep -q "module github.com/joy7758/redcrag" "$SCRIPT_DIR/go.mod"; then
        USE_LOCAL=1
      fi
      ;;
  esac
fi

TMP_BIN="$BIN_DIR/.redcrag.tmp.$$"
trap 'rm -f "$TMP_BIN"' EXIT INT TERM

if [ "$USE_LOCAL" -eq 1 ]; then
  if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/go.mod" ]; then
    BUILD_DIR="$SCRIPT_DIR"
  else
    BUILD_DIR="$(pwd)"
  fi
  echo "==> 检测到本地源码目录 ($BUILD_DIR)，正在本机编译安装..."
  (cd "$BUILD_DIR" && go build -trimpath -ldflags="-s -w" -o "$TMP_BIN" .)
  "$TMP_BIN" version >/dev/null
  chmod 755 "$TMP_BIN"
  mv -f "$TMP_BIN" "$BIN_DIR/redcrag"
else
  echo "==> 正在通过 go install (github.com/joy7758/redcrag@$REDCRAG_VERSION) 本机源码编译..."
  GOBIN="$BIN_DIR" go install -trimpath -ldflags="-s -w" "github.com/joy7758/redcrag@$REDCRAG_VERSION"
  "$BIN_DIR/redcrag" version >/dev/null
fi

if [ -d "$BIN_DIR/rc" ] && [ ! -L "$BIN_DIR/rc" ]; then
  echo "错误: 目标路径 $BIN_DIR/rc 是一个已存在的目录，拒绝覆盖，请先手动移除后重试。" >&2
  exit 1
fi
rm -f "$BIN_DIR/rc"
ln -s "$BIN_DIR/redcrag" "$BIN_DIR/rc"
chmod 755 "$BIN_DIR/redcrag" "$BIN_DIR/rc"
"$BIN_DIR/rc" version >/dev/null

echo "==> 已安装到: $BIN_DIR/rc 与 $BIN_DIR/redcrag"
"$BIN_DIR/rc" version

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo "提示: 请将 $BIN_DIR 加入你的 PATH，例如:"
    echo "  export PATH=\"$BIN_DIR:\$PATH\""
    ;;
esac
