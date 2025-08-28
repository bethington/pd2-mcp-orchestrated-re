#!/usr/bin/env python3
"""
Live memory scanning test for UnitAny structure discovery
Test Scenario 1: UnitAny Structure Discovery
"""

import subprocess
import psutil
import struct
import time
from typing import List, Tuple, Optional

class MemoryScanner:
    def __init__(self, process_name: str = "Game.exe"):
        self.process_name = process_name
        self.pid = None
        self.find_process()
        
    def find_process(self):
        """Find the Game.exe process"""
        for proc in psutil.process_iter(['pid', 'name']):
            if self.process_name in proc.info['name']:
                self.pid = proc.info['pid']
                print(f"Found {self.process_name}: PID {self.pid}")
                return
        raise Exception(f"Process {self.process_name} not found")
        
    def get_memory_regions(self) -> List[Tuple[int, int, str]]:
        """Get writable memory regions that might contain game data"""
        result = subprocess.run(['cat', f'/proc/{self.pid}/maps'], 
                              capture_output=True, text=True)
        if result.returncode != 0:
            raise Exception(f"Failed to read memory maps: {result.stderr}")
            
        regions = []
        for line in result.stdout.split('\n'):
            if 'rw-p' in line and line.strip():
                parts = line.split()
                if len(parts) >= 2:
                    addr_range = parts[0]
                    start_str, end_str = addr_range.split('-')
                    start = int(start_str, 16)
                    end = int(end_str, 16)
                    size = end - start
                    # Focus on reasonably sized regions (100KB - 100MB)
                    if 100*1024 <= size <= 100*1024*1024:
                        regions.append((start, end, f"{size//1024}KB"))
        return regions
        
    def read_memory_chunk(self, start_addr: int, size: int) -> Optional[bytes]:
        """Read a chunk of memory from the process"""
        try:
            with open(f'/proc/{self.pid}/mem', 'rb') as mem_file:
                mem_file.seek(start_addr)
                data = mem_file.read(size)
                return data
        except (OSError, PermissionError) as e:
            return None
            
    def find_unitany_patterns(self, data: bytes, base_addr: int) -> List[dict]:
        """
        Look for UnitAny structure patterns based on D2Structs.h reference:
        - Structure size: 0xEC (236) bytes
        - dwType at offset 0x00 (should be 0-4 for player/monster/object/missile/item)
        - dwUnitId at offset 0x0C 
        - wX, wY at offsets 0x8C, 0x8E
        """
        patterns = []
        chunk_size = 0xEC  # UnitAny structure size
        
        for i in range(0, len(data) - chunk_size, 4):  # Check every 4 bytes (alignment)
            try:
                # Check dwType at offset 0x00 (should be 0-4)
                dwType = struct.unpack('<I', data[i:i+4])[0]
                if dwType > 4:  # Invalid unit type
                    continue
                    
                # Check dwUnitId at offset 0x0C (should be non-zero)
                if i + 0x0C + 4 > len(data):
                    continue
                dwUnitId = struct.unpack('<I', data[i+0x0C:i+0x0C+4])[0]
                if dwUnitId == 0:
                    continue
                    
                # Check coordinates at 0x8C, 0x8E (should be reasonable game coordinates)
                if i + 0x8E + 2 > len(data):
                    continue
                wX = struct.unpack('<H', data[i+0x8C:i+0x8C+2])[0]
                wY = struct.unpack('<H', data[i+0x8E:i+0x8E+2])[0]
                
                # Reasonable D2 coordinates (0-65535, but usually < 10000)
                if wX > 10000 or wY > 10000:
                    continue
                    
                # Extract additional fields for validation
                dwTxtFileNo = struct.unpack('<I', data[i+0x04:i+0x04+4])[0] if i+0x08 <= len(data) else 0
                dwMode = struct.unpack('<I', data[i+0x10:i+0x10+4])[0] if i+0x14 <= len(data) else 0
                
                pattern = {
                    'address': hex(base_addr + i),
                    'offset': i,
                    'dwType': dwType,
                    'dwTxtFileNo': dwTxtFileNo,
                    'dwUnitId': dwUnitId,
                    'dwMode': dwMode,
                    'wX': wX,
                    'wY': wY,
                    'confidence': self.calculate_confidence(dwType, dwUnitId, wX, wY, dwMode)
                }
                
                if pattern['confidence'] > 0.7:  # Only high-confidence matches
                    patterns.append(pattern)
                    
            except (struct.error, IndexError):
                continue
                
        return patterns
        
    def calculate_confidence(self, dwType: int, dwUnitId: int, wX: int, wY: int, dwMode: int) -> float:
        """Calculate confidence score for UnitAny structure match"""
        confidence = 0.0
        
        # Type validation (0=player, 1=monster, 2=object, 3=missile, 4=item)
        if 0 <= dwType <= 4:
            confidence += 0.3
            
        # UnitId should be reasonable
        if 1 <= dwUnitId <= 0xFFFFFF:  # Not zero, not too large
            confidence += 0.2
            
        # Coordinates should be reasonable for D2
        if 0 <= wX <= 5000 and 0 <= wY <= 5000:
            confidence += 0.3
            
        # Mode should be reasonable (0-30 are valid D2 modes)
        if 0 <= dwMode <= 30:
            confidence += 0.2
            
        return confidence
        
    def scan_for_unitany(self) -> List[dict]:
        """Main scanning function"""
        print("Starting UnitAny structure scan...")
        regions = self.get_memory_regions()
        print(f"Scanning {len(regions)} memory regions")
        
        all_patterns = []
        for i, (start, end, size_str) in enumerate(regions[:20]):  # Limit to first 20 regions
            print(f"Scanning region {i+1}/{len(regions)}: {hex(start)}-{hex(end)} ({size_str})")
            
            # Read in 1MB chunks
            chunk_size = min(1024 * 1024, end - start)
            data = self.read_memory_chunk(start, chunk_size)
            
            if data:
                patterns = self.find_unitany_patterns(data, start)
                if patterns:
                    print(f"  Found {len(patterns)} potential UnitAny structures")
                    all_patterns.extend(patterns)
            else:
                print(f"  Could not read memory region")
                
        return all_patterns

def main():
    """Execute Test Scenario 1: UnitAny Structure Discovery"""
    print("=== Test Scenario 1: UnitAny Structure Discovery ===")
    print("Objective: Automatically discover and validate the core UnitAny structure")
    print()
    
    try:
        scanner = MemoryScanner()
        patterns = scanner.scan_for_unitany()
        
        if patterns:
            print(f"\n=== DISCOVERY RESULTS ===")
            print(f"Found {len(patterns)} potential UnitAny structures")
            print()
            
            # Sort by confidence
            patterns.sort(key=lambda x: x['confidence'], reverse=True)
            
            print("Top 10 candidates:")
            for i, pattern in enumerate(patterns[:10]):
                print(f"{i+1:2d}. Address: {pattern['address']}")
                print(f"    Type: {pattern['dwType']} | UnitId: {pattern['dwUnitId']} | Mode: {pattern['dwMode']}")
                print(f"    Coordinates: ({pattern['wX']}, {pattern['wY']}) | Confidence: {pattern['confidence']:.2f}")
                print()
                
            # Validation against reference
            print("=== VALIDATION AGAINST D2Structs.h REFERENCE ===")
            valid_patterns = [p for p in patterns if p['confidence'] >= 0.9]
            print(f"High-confidence matches (>90%): {len(valid_patterns)}")
            
            if valid_patterns:
                print("SUCCESS: UnitAny structures discovered and validated!")
                return True
            else:
                print("PARTIAL: Potential structures found but need validation")
                return False
        else:
            print("FAILED: No UnitAny structures detected")
            return False
            
    except Exception as e:
        print(f"ERROR: {e}")
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)