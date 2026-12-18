#!/bin/sh
# 在 VPS 上从 git 检出目录编译并安装 / 升级 puregate-probe。可重复执行。
#   sudo sh server/deploy/install.sh
# 首次安装后编辑 /etc/puregate-probe/env，再 systemctl restart puregate-probe。
set -eu
cd "$(dirname "$0")/.."            # server/
GO_VERSION=1.26.0

if [ "$(id -u)" != 0 ]; then echo "请用 sudo 运行" >&2; exit 1; fi

# Go：没有或太旧（< 1.21 不会自动下载新工具链）就装官方版到 /usr/local/go
GO=/usr/local/go/bin/go
if ! [ -x "$GO" ]; then
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "不支持的架构 $(uname -m)" >&2; exit 1 ;; esac
  echo "安装 Go $GO_VERSION ($arch)…"
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz" -o /tmp/go.tgz
  rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz
fi

echo "编译…"
HOME=/root GOFLAGS=-trimpath CGO_ENABLED=0 "$GO" build -ldflags="-s -w" -o /tmp/puregate-probe .

id puregate-probe >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin puregate-probe
install -m 0755 /tmp/puregate-probe /usr/local/bin/puregate-probe && rm -f /tmp/puregate-probe
install -d -m 0755 /etc/puregate-probe
[ -f /etc/puregate-probe/env ] || install -m 0644 deploy/env.example /etc/puregate-probe/env
install -m 0755 deploy/certbot-auth-hook.sh deploy/certbot-cleanup-hook.sh deploy/certbot-deploy-hook.sh /etc/puregate-probe/
install -m 0644 deploy/puregate-probe.service /etc/systemd/system/puregate-probe.service
systemctl daemon-reload
systemctl enable puregate-probe >/dev/null 2>&1

if grep -q '^ZONE=d.example.com' /etc/puregate-probe/env; then
  echo "已安装。请先编辑 /etc/puregate-probe/env（ZONE / IP4 / NS），再执行：systemctl restart puregate-probe"
else
  systemctl restart puregate-probe
  sleep 1
  systemctl --no-pager --lines=15 status puregate-probe || true
fi
