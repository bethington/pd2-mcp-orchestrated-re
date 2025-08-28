#!/usr/bin/env python3
"""
Wine API Monitor for Diablo 2 Analysis
Monitors and logs all API calls made by D2 processes in Wine environment
"""

import argparse
import json
import subprocess
import time
import threading
from datetime import datetime
from pathlib import Path
import re
import sys
import os

class WineAPIMonitor:
    def __init__(self, pid, output_file):
        self.pid = pid
        self.output_file = Path(output_file)
        self.running = False
        self.api_calls = []
        
        # D2-specific function patterns to monitor
        self.d2_functions = {
            # D2Client.dll functions
            'D2Client': [
                'SendPacket', 'ReceivePacket', 'GamePacketHandler',
                'Ordinal_10000', 'Ordinal_10054', 'GetClientPlayer',
                'GetSelectedUnit', 'GetMouseX', 'GetMouseY'
            ],
            # D2Common.dll functions  
            'D2Common': [
                'GetPlayerUnit', 'GetUnitStat', 'GetUnitX', 'GetUnitY',
                'GetUnitType', 'GetUnitRoom', 'GetLevel', 'GetItemCode',
                'GetInventorySize', 'GetSkillLevel'
            ],
            # D2Net.dll functions
            'D2Net': [
                'SendGamePacket', 'ReceiveGamePacket', 'GetNetworkAddress',
                'InitializeNetwork', 'CloseConnection'
            ],
            # D2Game.dll functions
            'D2Game': [
                'GetPlayerData', 'UpdatePlayerStat', 'ProcessGameLogic',
                'HandlePlayerAction', 'ValidateAction'
            ]
        }
        
        # Kernel32 functions of interest
        self.kernel32_functions = [
            'CreateFileA', 'CreateFileW', 'ReadFile', 'WriteFile',
            'VirtualAlloc', 'VirtualFree', 'GetProcAddress',
            'LoadLibraryA', 'LoadLibraryW', 'GetModuleHandleA'
        ]

    def start_monitoring(self):
        """Start API monitoring using strace and wine debug output"""
        self.running = True
        
        # Start strace for system calls
        strace_thread = threading.Thread(target=self._monitor_strace)
        strace_thread.daemon = True
        strace_thread.start()
        
        # Start Wine relay monitoring for API calls
        relay_thread = threading.Thread(target=self._monitor_wine_relay)
        relay_thread.daemon = True
        relay_thread.start()
        
        print(f"Started API monitoring for PID {self.pid}")
        
        # Main monitoring loop
        try:
            while self.running:
                time.sleep(1)
                if len(self.api_calls) > 0:
                    self._flush_to_file()
        except KeyboardInterrupt:
            self.stop_monitoring()

    def stop_monitoring(self):
        """Stop API monitoring"""
        self.running = False
        self._flush_to_file()
        print("API monitoring stopped")

    def _monitor_strace(self):
        """Monitor system calls using strace"""
        try:
            cmd = ['strace', '-p', str(self.pid), '-f', '-e', 'trace=all']
            process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, 
                text=True, bufsize=1
            )
            
            while self.running:
                line = process.stderr.readline()
                if not line:
                    break
                    
                # Parse strace output
                api_call = self._parse_strace_line(line.strip())
                if api_call:
                    self.api_calls.append(api_call)
                    
        except Exception as e:
            print(f"Error monitoring strace: {e}")

    def _monitor_wine_relay(self):
        """Monitor Wine relay calls for API function calls"""
        try:
            # Set Wine debug to relay mode for API tracing
            env = os.environ.copy()
            env['WINEDEBUG'] = '+relay'
            
            cmd = ['wine', 'winedbg', '--gdb', f'--attach={self.pid}']
            process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=env, bufsize=1
            )
            
            while self.running:
                line = process.stdout.readline()
                if not line:
                    break
                    
                # Parse Wine relay output
                api_call = self._parse_wine_relay_line(line.strip())
                if api_call:
                    self.api_calls.append(api_call)
                    
        except Exception as e:
            print(f"Error monitoring Wine relay: {e}")

    def _parse_strace_line(self, line):
        """Parse strace output line into structured API call data"""
        try:
            # Pattern: PID syscall(args) = return_value
            match = re.match(r'^(\d+)\s+(\w+)\((.*?)\)\s+=\s+(.*?)$', line)
            if not match:
                return None
                
            pid, syscall, args, return_value = match.groups()
            
            return {
                'timestamp': datetime.now().isoformat(),
                'type': 'syscall',
                'pid': int(pid),
                'function': syscall,
                'arguments': args,
                'return_value': return_value.strip(),
                'raw_line': line
            }
        except Exception:
            return None

    def _parse_wine_relay_line(self, line):
        """Parse Wine relay output for D2-specific API calls"""
        try:
            # Look for D2 DLL function calls
            for dll, functions in self.d2_functions.items():
                for func in functions:
                    if f'{dll}.dll' in line and func in line:
                        return {
                            'timestamp': datetime.now().isoformat(),
                            'type': 'api_call',
                            'dll': dll,
                            'function': func,
                            'raw_line': line,
                            'priority': 'high'  # D2 functions are high priority
                        }
                        
            # Look for kernel32 calls
            if 'kernel32.dll' in line:
                for func in self.kernel32_functions:
                    if func in line:
                        return {
                            'timestamp': datetime.now().isoformat(),
                            'type': 'api_call',
                            'dll': 'kernel32',
                            'function': func,
                            'raw_line': line,
                            'priority': 'medium'
                        }
            
            return None
        except Exception:
            return None

    def _flush_to_file(self):
        """Write collected API calls to output file"""
        if not self.api_calls:
            return
            
        try:
            with open(self.output_file, 'a') as f:
                for call in self.api_calls:
                    f.write(json.dumps(call) + '\n')
            
            self.api_calls.clear()
        except Exception as e:
            print(f"Error writing to file: {e}")

def main():
    parser = argparse.ArgumentParser(description='Wine API Monitor for D2 Analysis')
    parser.add_argument('--pid', type=int, required=True, help='Process ID to monitor')
    parser.add_argument('--output', required=True, help='Output file for API traces')
    
    args = parser.parse_args()
    
    monitor = WineAPIMonitor(args.pid, args.output)
    
    try:
        monitor.start_monitoring()
    except KeyboardInterrupt:
        monitor.stop_monitoring()
        sys.exit(0)

if __name__ == '__main__':
    main()