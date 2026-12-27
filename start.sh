#!/bin/sh
# 启动团队群聊服务器版（后台运行，日志写同目录 server.log）
cd "$(dirname "$0")" || exit 1
PORT="${PORT:-5800}"
export PORT
if [ -f server.pid ] && kill -0 "$(cat server.pid)" 2>/dev/null; then
  echo "already running pid $(cat server.pid)"
  exit 0
fi
nohup node server.js >> server.log 2>&1 &
echo $! > server.pid
echo "started pid $(cat server.pid) port $PORT"
