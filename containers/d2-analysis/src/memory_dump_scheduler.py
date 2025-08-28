#!/usr/bin/env python3
"""
Memory Dump Scheduler for Diablo 2 Analysis
Periodically captures memory dumps and correlates with game events
"""

import argparse
import subprocess
import time
import json
import os
import sys
from datetime import datetime
from pathlib import Path

class MemoryDumpScheduler:
    def __init__(self, pid, interval=60):
        self.pid = pid
        self.interval = interval
        self.running = False
        self.dump_count = 0
        self.base_path = Path('/memory_dumps')
        
        # Ensure directories exist
        (self.base_path / 'wine_debug').mkdir(parents=True, exist_ok=True)
        (self.base_path / 'periodic').mkdir(parents=True, exist_ok=True)
        (self.base_path / 'event_triggered').mkdir(parents=True, exist_ok=True)

    def start_scheduling(self):
        """Start periodic memory dumping"""
        self.running = True
        print(f"Started memory dump scheduler for PID {self.pid} (interval: {self.interval}s)")
        
        try:
            while self.running:
                self._create_memory_dump()
                time.sleep(self.interval)
        except KeyboardInterrupt:
            self.stop_scheduling()

    def stop_scheduling(self):
        """Stop memory dumping"""
        self.running = False
        print("Memory dump scheduler stopped")

    def _create_memory_dump(self):
        """Create a memory dump of the D2 process"""
        try:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            dump_file = self.base_path / 'periodic' / f'd2_memory_{timestamp}_{self.dump_count:04d}.dmp'
            
            # Use gcore to create memory dump
            cmd = ['gcore', '-o', str(dump_file.with_suffix('')), str(self.pid)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                self.dump_count += 1
                
                # Create metadata file
                metadata = {
                    'timestamp': timestamp,
                    'pid': self.pid,
                    'dump_number': self.dump_count,
                    'file_size': dump_file.with_suffix('.core').stat().st_size if dump_file.with_suffix('.core').exists() else 0,
                    'type': 'periodic'
                }
                
                metadata_file = dump_file.with_suffix('.json')
                with open(metadata_file, 'w') as f:
                    json.dump(metadata, f, indent=2)
                
                print(f"Memory dump #{self.dump_count} created: {dump_file.with_suffix('.core')}")
                
                # Trigger analysis
                self._trigger_analysis(dump_file.with_suffix('.core'), metadata)
                
            else:
                print(f"Failed to create memory dump: {result.stderr}")
                
        except Exception as e:
            print(f"Error creating memory dump: {e}")

    def _trigger_analysis(self, dump_file, metadata):
        """Trigger immediate analysis of the memory dump"""
        try:
            # Call memory forensics container for analysis
            analysis_cmd = [
                'python3', '/app/immediate_dump_analysis.py',
                '--dump-file', str(dump_file),
                '--metadata', json.dumps(metadata)
            ]
            
            subprocess.Popen(analysis_cmd)
            print(f"Triggered analysis for dump: {dump_file}")
            
        except Exception as e:
            print(f"Error triggering analysis: {e}")

    def create_event_dump(self, event_type, event_data):
        """Create an event-triggered memory dump"""
        try:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            dump_file = self.base_path / 'event_triggered' / f'd2_event_{event_type}_{timestamp}.dmp'
            
            cmd = ['gcore', '-o', str(dump_file.with_suffix('')), str(self.pid)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                metadata = {
                    'timestamp': timestamp,
                    'pid': self.pid,
                    'event_type': event_type,
                    'event_data': event_data,
                    'type': 'event_triggered'
                }
                
                metadata_file = dump_file.with_suffix('.json')
                with open(metadata_file, 'w') as f:
                    json.dump(metadata, f, indent=2)
                
                print(f"Event dump created for {event_type}: {dump_file.with_suffix('.core')}")
                self._trigger_analysis(dump_file.with_suffix('.core'), metadata)
                
        except Exception as e:
            print(f"Error creating event dump: {e}")

def main():
    parser = argparse.ArgumentParser(description='Memory Dump Scheduler for D2 Analysis')
    parser.add_argument('--pid', type=int, required=True, help='Process ID to monitor')
    parser.add_argument('--interval', type=int, default=60, help='Dump interval in seconds')
    
    args = parser.parse_args()
    
    scheduler = MemoryDumpScheduler(args.pid, args.interval)
    
    try:
        scheduler.start_scheduling()
    except KeyboardInterrupt:
        scheduler.stop_scheduling()
        sys.exit(0)

if __name__ == '__main__':
    main()