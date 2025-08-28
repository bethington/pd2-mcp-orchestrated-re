#!/bin/bash

# Enhanced Diablo 2 Debug Startup Script
# This script starts D2 with comprehensive Wine debugging enabled

set -e

# Debug configuration
export WINEPREFIX=/root/.wine
export WINEARCH=win32
export DISPLAY=:1

# Configure Wine Debug channels for comprehensive monitoring
export WINEDEBUG=+all,+dll,+ntdll,+kernel32,+advapi32,+user32,+gdi32,+wsock32,+ws2_32,+wininet

# D2-specific debug channels
export WINEDEBUG="${WINEDEBUG},+d2client,+d2common,+d2net,+d2game,+d2launch,+d2lang,+d2win,+d2gfx,+d2sound,+d2music,+d2direct3d"

# Memory and API tracing
export WINEDEBUG="${WINEDEBUG},+heap,+virtual,+module,+loaddll,+relay"

# Network debugging
export WINEDEBUG="${WINEDEBUG},+winsock,+socket,+tcp,+udp"

# Create debug output directories
mkdir -p /memory_dumps/wine_debug
mkdir -p /sessions/debug_logs
mkdir -p /sessions/api_traces

# Start Wine debug server for interactive debugging
echo "Starting Wine debug server..."
wineserver -p &
WINESERVER_PID=$!

# Function to cleanup on exit
cleanup() {
    echo "Cleaning up debug session..."
    kill $WINESERVER_PID 2>/dev/null || true
    pkill -f winedbg 2>/dev/null || true
    echo "Debug session ended"
}
trap cleanup EXIT

# Start debug log capture
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
DEBUG_LOG="/sessions/debug_logs/d2_debug_${TIMESTAMP}.log"
API_TRACE="/sessions/api_traces/d2_api_${TIMESTAMP}.log"

echo "Starting comprehensive D2 debug session: $TIMESTAMP"
echo "Debug log: $DEBUG_LOG"
echo "API trace: $API_TRACE"

# Start D2 with debugger attached
cd /game/pd2

# Create Wine debugger script for automated commands
cat > /tmp/winedbg_script.txt << 'EOF'
# Wine debugger automation script for D2 analysis

# Set breakpoints on critical functions
break D2Client.dll:SendPacket
break D2Client.dll:ReceivePacket
break D2Common.dll:GetPlayerUnit
break D2Common.dll:GetUnitStat
break D2Common.dll:GetUnitX
break D2Common.dll:GetUnitY
break D2Client.dll:Ordinal_10000
break D2Client.dll:Ordinal_10054

# Enable call tracing
set wine.debug.trace=1

# Continue execution
continue
EOF

# Start D2 with Wine debugger
echo "Launching D2 with Wine debugger..."
winedbg --gdb --command=/tmp/winedbg_script.txt wine Game.exe 2>&1 | tee "$DEBUG_LOG" &
D2_PID=$!

# Start API call monitoring
python3 /app/wine_api_monitor.py --pid="$D2_PID" --output="$API_TRACE" &
API_MONITOR_PID=$!

# Start memory dump scheduler
python3 /app/memory_dump_scheduler.py --pid="$D2_PID" --interval=60 &
MEMORY_MONITOR_PID=$!

# Start real-time analysis streaming
python3 /app/realtime_analyzer.py --debug-log="$DEBUG_LOG" --api-trace="$API_TRACE" &
RT_ANALYZER_PID=$!

echo "D2 debug session started successfully"
echo "Game PID: $D2_PID"
echo "API Monitor PID: $API_MONITOR_PID" 
echo "Memory Monitor PID: $MEMORY_MONITOR_PID"
echo "RT Analyzer PID: $RT_ANALYZER_PID"

# Wait for game to exit
wait $D2_PID

# Cleanup background processes
kill $API_MONITOR_PID $MEMORY_MONITOR_PID $RT_ANALYZER_PID 2>/dev/null || true

echo "D2 debug session completed"
