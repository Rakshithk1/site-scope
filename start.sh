#!/usr/bin/env bash

# Determine the absolute project root regardless of current working directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Verify required commands are available
missing=()
for cmd in node npm nc; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    missing+=("$cmd")
  fi
done
if [ ${#missing[@]} -ne 0 ]; then
  echo "Error: required command(s) missing: ${missing[*]}"
  exit 1
fi

# Helper to determine if a PID file points to a running process
is_running() {
  local pidfile=$1
  if [ -f "$pidfile" ]; then
    local pid
    pid=$(cat "$pidfile")
    if kill -0 "$pid" >/dev/null 2>&1; then
      return 0
    fi
  fi
  return 1
}

# ---------- Backend ----------
BACKEND_PID_FILE="$SCRIPT_DIR/backend.pid"
if is_running "$BACKEND_PID_FILE"; then
  echo "Backend already running (PID $(cat $BACKEND_PID_FILE))"
else
  echo "Starting Backend..."
  cd "$SCRIPT_DIR/backend"
  setsid nohup node server.js >"$SCRIPT_DIR/backend.log" 2>&1 &
  echo $! >"$BACKEND_PID_FILE"
fi

# Determine backend port (fallback to 5000)
BACKEND_PORT=$(grep -m1 "port" "$SCRIPT_DIR/backend/server.js" | grep -oE "[0-9]+" || echo 5000)

# ---------- Frontend ----------
FRONTEND_PID_FILE="$SCRIPT_DIR/frontend.pid"
if is_running "$FRONTEND_PID_FILE"; then
  echo "Frontend already running (PID $(cat $FRONTEND_PID_FILE))"
else
  echo "Starting Frontend..."
  cd "$SCRIPT_DIR/frontend"
  # Prefer npm dev script if defined, otherwise fall back to vite directly
  if grep -q '"dev"' package.json; then
    setsid nohup npm run dev >"$SCRIPT_DIR/frontend.log" 2>&1 &
  else
    setsid nohup npx vite --host 0.0.0.0 >"$SCRIPT_DIR/frontend.log" 2>&1 &
  fi
  echo $! >"$FRONTEND_PID_FILE"
fi

FRONTEND_PORT=5174  # SiteScope frontend port (Uptime+ uses 5173)

# ---------- Health checks ----------
wait_for_port() {
  local port=$1
  local name=$2
  local timeout=30
  local start=$(date +%s)
  while true; do
    if nc -z localhost "$port" >/dev/null 2>&1; then
      echo "✓ $name ready"
      return 0
    fi
    local now=$(date +%s)
    if (( now - start >= timeout )); then
      echo "✗ $name failed to start within $timeout seconds"
      return 1
    fi
    sleep 1
done
}

echo "Waiting for services to become ready..."
backend_ok=1
frontend_ok=1
wait_for_port "$BACKEND_PORT" "Backend" || backend_ok=0
wait_for_port "$FRONTEND_PORT" "Frontend" || frontend_ok=0

if [ $backend_ok -eq 0 ] || [ $frontend_ok -eq 0 ]; then
  echo "Startup failed."
  [ $backend_ok -eq 0 ] && echo "Check backend.log"
  [ $frontend_ok -eq 0 ] && echo "Check frontend.log"
  exit 1
fi

# ---------- Final output ----------
echo ""
echo "SiteScope is ready."
echo ""
echo "Frontend: http://localhost:$FRONTEND_PORT"
echo "Backend: http://localhost:$BACKEND_PORT"
echo ""
echo "Logs:"
echo "  frontend.log"
echo "  backend.log"

exit 0
