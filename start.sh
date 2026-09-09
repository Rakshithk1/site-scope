#!/bin/bash

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$DIR"

echo "Stopping any existing instances..."
pkill -9 -f "node server.js" 2>/dev/null
pkill -9 -f "vite" 2>/dev/null
rm -f "$DIR/backend.pid" "$DIR/frontend.pid"

echo "Starting Backend on port 5000..."
cd "$DIR/backend"
setsid nohup node server.js </dev/null > "$DIR/backend.log" 2>&1 &
echo $! > "$DIR/backend.pid"

echo "Starting Frontend on port 5173..."
cd "$DIR/frontend"
setsid nohup npx vite --host 0.0.0.0 --port 5173 </dev/null > "$DIR/frontend.log" 2>&1 &
echo $! > "$DIR/frontend.pid"

sleep 2

echo "------------------------------------------------------"
echo "✅ Services started in persistent background mode."
echo "Frontend: http://localhost:5173"
echo "Backend:  http://localhost:5000"
echo "------------------------------------------------------"
