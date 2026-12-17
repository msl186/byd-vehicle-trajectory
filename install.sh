#!/usr/bin/env bash
# BYD 行车轨迹服务器 —— 一键部署脚本
# 用法：./install.sh            使用默认端口 8787
#       PORT=9000 ./install.sh  指定端口
set -euo pipefail

cd "$(dirname "$0")"

say() { printf '\033[1;36m[byd-tracker]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[错误]\033[0m %s\n' "$*" >&2; exit 1; }

# ── 1. 依赖检查 ────────────────────────────────────────────────
command -v docker >/dev/null 2>&1 || die "没找到 docker，请先安装 Docker"
if docker compose version >/dev/null 2>&1; then
  DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
  DC="docker-compose"
else
  die "没找到 docker compose（v2 插件或 docker-compose 均可）"
fi
say "docker 就绪：$($DC version --short 2>/dev/null || echo ok)"

# ── 2. 生成 .env（幂等：已存在就不动） ─────────────────────────
if [ -f .env ]; then
  say ".env 已存在，沿用现有配置（要重置请先备份并删除 .env）"
else
  PORT="${PORT:-8787}"
  SECRET="$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)"
  cat > .env <<EOF
# 访问密钥：所有 /api/* 都要它（URL 带 ?secret= 或请求头 X-Tracker-Secret）
API_SECRET=${SECRET}
PORT=${PORT}
TZ=Asia/Shanghai
# 可选：高德 Web 服务 Key（经纬度→地址）
AMAP_KEY=
EOF
  chmod 600 .env
  say "已生成 .env（密钥随机 20 位）"
fi

# shellcheck disable=SC1091
set -a; . ./.env; set +a

# ── 3. 构建并启动 ─────────────────────────────────────────────
mkdir -p data
say "构建镜像（首次约 1~2 分钟）…"
$DC build

say "启动容器…"
$DC up -d

# ── 4. 等健康检查 ─────────────────────────────────────────────
say "等待服务就绪…"
for i in $(seq 1 40); do
  if docker exec byd-tracker python -c \
     "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8787/health',timeout=3)" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "${IP:-}" ] || IP="127.0.0.1"

echo
if [ "${READY:-0}" = "1" ]; then
  say "部署完成 ✅"
  echo "  本机：   http://127.0.0.1:${PORT}/?secret=${API_SECRET}"
  echo "  局域网： http://${IP}:${PORT}/?secret=${API_SECRET}"
  echo "  数据台： http://${IP}:${PORT}/viewer?secret=${API_SECRET}"
  echo
  echo "  下一步：打开上面的地址 → 填 VIN 与品牌 → 选账户登录或扫码授权"
  echo "  日志：  $DC logs -f --tail 50"
else
  say "容器已启动，但健康检查没通过，贴日志排查："
  $DC logs --tail 60
  exit 1
fi
