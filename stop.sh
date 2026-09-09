#!/bin/bash

cd "$(dirname "$0")"

# Function to recursively kill child processes
kill_tree() {
    local pid=$1
    # Get all child processes
    for child in $(pgrep -P "$pid" 2>/dev/null); do
        kill_tree "$child"
    done
    # Kill the parent after its children
    kill "$pid" 2>/dev/null
}

if [ -f backend.pid ]; then
    BACKEND_PID=$(cat backend.pid)
    echo "Stopping Backend (PID $BACKEND_PID)..."
    kill_tree "$BACKEND_PID"
    rm backend.pid
    echo "✅ Backend stopped."
else
    echo "Backend is not running (no backend.pid found)."
fi

if [ -f frontend.pid ]; then
    FRONTEND_PID=$(cat frontend.pid)
    echo "Stopping Frontend (PID $FRONTEND_PID)..."
    kill_tree "$FRONTEND_PID"
    rm frontend.pid
    echo "✅ Frontend stopped."
else
    echo "Frontend is not running (no frontend.pid found)."
fi
