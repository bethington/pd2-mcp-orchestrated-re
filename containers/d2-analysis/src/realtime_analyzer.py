#!/usr/bin/env python3
"""
Real-time Analyzer for Diablo 2 Wine Debug Output
Processes debug logs and API traces in real-time for immediate insights
"""

import argparse
import json
import asyncio
import websockets
import re
import sys
from datetime import datetime
from pathlib import Path
import threading
import time

class RealtimeAnalyzer:
    def __init__(self, debug_log, api_trace):
        self.debug_log = Path(debug_log)
        self.api_trace = Path(api_trace)
        self.running = False
        
        # WebSocket connections for real-time streaming
        self.websocket_clients = set()
        self.websocket_server = None
        
        # Pattern recognition for D2 structures
        self.patterns = {
            'player_stat_update': re.compile(r'GetUnitStat.*player.*stat=(\d+).*value=(\d+)'),
            'position_update': re.compile(r'(GetUnitX|GetUnitY).*unit=(\w+).*position=(\d+)'),
            'packet_send': re.compile(r'SendPacket.*size=(\d+).*data=([0-9A-Fa-f]+)'),
            'packet_receive': re.compile(r'ReceivePacket.*size=(\d+).*data=([0-9A-Fa-f]+)'),
            'inventory_change': re.compile(r'inventory.*item=(\w+).*action=(\w+)'),
            'level_transition': re.compile(r'level.*change.*from=(\d+).*to=(\d+)'),
            'memory_allocation': re.compile(r'VirtualAlloc.*size=(\d+).*address=(0x[0-9A-Fa-f]+)'),
            'dll_function': re.compile(r'(D2\w+\.dll):(\w+).*args=\((.*?)\).*ret=(.+)')
        }
        
        # Real-time metrics
        self.metrics = {
            'api_calls_per_second': 0,
            'memory_allocations': 0,
            'network_packets': 0,
            'player_actions': 0,
            'current_level': None,
            'player_position': {'x': None, 'y': None},
            'active_functions': set()
        }

    async def start_analysis(self):
        """Start real-time analysis with WebSocket server"""
        self.running = True
        
        # Start WebSocket server for real-time streaming
        self.websocket_server = await websockets.serve(
            self.handle_websocket_client, "localhost", 8766
        )
        print("WebSocket server started on ws://localhost:8766")
        
        # Start file monitoring threads
        debug_thread = threading.Thread(target=self._monitor_debug_log)
        debug_thread.daemon = True
        debug_thread.start()
        
        api_thread = threading.Thread(target=self._monitor_api_trace)
        api_thread.daemon = True
        api_thread.start()
        
        # Start metrics reporting thread
        metrics_thread = threading.Thread(target=self._report_metrics)
        metrics_thread.daemon = True
        metrics_thread.start()
        
        print(f"Started real-time analysis")
        print(f"Debug log: {self.debug_log}")
        print(f"API trace: {self.api_trace}")
        
        try:
            # Keep the server running
            await self.websocket_server.wait_closed()
        except KeyboardInterrupt:
            await self.stop_analysis()

    async def stop_analysis(self):
        """Stop real-time analysis"""
        self.running = False
        if self.websocket_server:
            self.websocket_server.close()
            await self.websocket_server.wait_closed()
        print("Real-time analysis stopped")

    async def handle_websocket_client(self, websocket, path):
        """Handle WebSocket client connections"""
        self.websocket_clients.add(websocket)
        print(f"WebSocket client connected from {websocket.remote_address}")
        
        try:
            async for message in websocket:
                # Handle client commands
                await self._handle_client_command(websocket, message)
        except websockets.exceptions.ConnectionClosed:
            pass
        finally:
            self.websocket_clients.discard(websocket)
            print(f"WebSocket client disconnected")

    async def _handle_client_command(self, websocket, message):
        """Handle commands from WebSocket clients"""
        try:
            command = json.loads(message)
            
            if command.get('type') == 'get_metrics':
                await websocket.send(json.dumps({
                    'type': 'metrics',
                    'data': self.metrics
                }))
            elif command.get('type') == 'get_patterns':
                await websocket.send(json.dumps({
                    'type': 'patterns', 
                    'data': list(self.patterns.keys())
                }))
                
        except Exception as e:
            print(f"Error handling client command: {e}")

    def _monitor_debug_log(self):
        """Monitor debug log file for new entries"""
        try:
            # Wait for file to be created
            while not self.debug_log.exists() and self.running:
                time.sleep(1)
                
            if not self.running:
                return
                
            with open(self.debug_log, 'r') as f:
                # Seek to end of existing file
                f.seek(0, 2)
                
                while self.running:
                    line = f.readline()
                    if line:
                        self._process_debug_line(line.strip())
                    else:
                        time.sleep(0.1)
                        
        except Exception as e:
            print(f"Error monitoring debug log: {e}")

    def _monitor_api_trace(self):
        """Monitor API trace file for new entries"""
        try:
            # Wait for file to be created
            while not self.api_trace.exists() and self.running:
                time.sleep(1)
                
            if not self.running:
                return
                
            with open(self.api_trace, 'r') as f:
                # Seek to end of existing file
                f.seek(0, 2)
                
                while self.running:
                    line = f.readline()
                    if line:
                        try:
                            api_call = json.loads(line.strip())
                            self._process_api_call(api_call)
                        except json.JSONDecodeError:
                            continue
                    else:
                        time.sleep(0.1)
                        
        except Exception as e:
            print(f"Error monitoring API trace: {e}")

    def _process_debug_line(self, line):
        """Process a single debug log line"""
        try:
            # Apply pattern matching
            insights = {}
            
            for pattern_name, pattern in self.patterns.items():
                match = pattern.search(line)
                if match:
                    insights[pattern_name] = match.groups()
                    self._update_metrics_from_pattern(pattern_name, match.groups())
            
            if insights:
                # Send real-time insight to WebSocket clients
                asyncio.run_coroutine_threadsafe(
                    self._broadcast_insight({
                        'timestamp': datetime.now().isoformat(),
                        'type': 'debug_insight',
                        'line': line,
                        'insights': insights
                    }),
                    asyncio.get_event_loop()
                )
                
        except Exception as e:
            print(f"Error processing debug line: {e}")

    def _process_api_call(self, api_call):
        """Process a single API call from trace"""
        try:
            # Update API call metrics
            if api_call.get('type') == 'api_call':
                self.metrics['active_functions'].add(api_call.get('function', ''))
                
                # Special handling for high-priority D2 functions
                if api_call.get('priority') == 'high':
                    self.metrics['player_actions'] += 1
            
            # Send real-time API call to WebSocket clients
            asyncio.run_coroutine_threadsafe(
                self._broadcast_insight({
                    'timestamp': datetime.now().isoformat(),
                    'type': 'api_call',
                    'data': api_call
                }),
                asyncio.get_event_loop()
            )
            
        except Exception as e:
            print(f"Error processing API call: {e}")

    def _update_metrics_from_pattern(self, pattern_name, groups):
        """Update real-time metrics based on pattern matches"""
        try:
            if pattern_name == 'position_update':
                coord_type, unit, position = groups
                if coord_type == 'GetUnitX':
                    self.metrics['player_position']['x'] = int(position)
                elif coord_type == 'GetUnitY':  
                    self.metrics['player_position']['y'] = int(position)
                    
            elif pattern_name == 'level_transition':
                from_level, to_level = groups
                self.metrics['current_level'] = int(to_level)
                
            elif pattern_name in ['packet_send', 'packet_receive']:
                self.metrics['network_packets'] += 1
                
            elif pattern_name == 'memory_allocation':
                self.metrics['memory_allocations'] += 1
                
        except Exception as e:
            print(f"Error updating metrics: {e}")

    async def _broadcast_insight(self, insight):
        """Broadcast insight to all connected WebSocket clients"""
        if self.websocket_clients:
            message = json.dumps(insight)
            await asyncio.gather(
                *[client.send(message) for client in self.websocket_clients],
                return_exceptions=True
            )

    def _report_metrics(self):
        """Periodically report metrics"""
        while self.running:
            try:
                # Calculate API calls per second
                current_functions = len(self.metrics['active_functions'])
                self.metrics['api_calls_per_second'] = current_functions
                
                # Print summary metrics
                print(f"\n=== Real-time Metrics ===")
                print(f"API Calls/sec: {self.metrics['api_calls_per_second']}")
                print(f"Network Packets: {self.metrics['network_packets']}")
                print(f"Player Actions: {self.metrics['player_actions']}")
                print(f"Current Level: {self.metrics['current_level']}")
                print(f"Position: ({self.metrics['player_position']['x']}, {self.metrics['player_position']['y']})")
                print(f"Active Functions: {len(self.metrics['active_functions'])}")
                
                # Reset counters
                self.metrics['active_functions'] = set()
                
                time.sleep(10)  # Report every 10 seconds
                
            except Exception as e:
                print(f"Error reporting metrics: {e}")
                time.sleep(10)

def main():
    parser = argparse.ArgumentParser(description='Real-time Analyzer for D2 Wine Debug')
    parser.add_argument('--debug-log', required=True, help='Debug log file to monitor')
    parser.add_argument('--api-trace', required=True, help='API trace file to monitor')
    
    args = parser.parse_args()
    
    analyzer = RealtimeAnalyzer(args.debug_log, args.api_trace)
    
    try:
        asyncio.run(analyzer.start_analysis())
    except KeyboardInterrupt:
        print("Analyzer interrupted")
        sys.exit(0)

if __name__ == '__main__':
    main()