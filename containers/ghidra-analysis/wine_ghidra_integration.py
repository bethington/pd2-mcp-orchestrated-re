#!/usr/bin/env python3
"""
Wine Debug and Ghidra Integration System
Correlates runtime Wine debug data with static Ghidra analysis
for comprehensive reverse engineering of Diablo 2
"""

import json
import asyncio
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
import re
import sqlite3
from datetime import datetime
import xml.etree.ElementTree as ET

@dataclass
class RuntimeFunction:
    """Runtime function data from Wine debug"""
    name: str
    dll: str
    address: str
    parameters: List[Dict]
    return_values: List[str]
    call_count: int
    call_contexts: List[Dict]

@dataclass
class GhidraFunction:
    """Static function analysis from Ghidra"""
    name: str
    address: str
    signature: str
    decompiled_code: str
    assembly_code: str
    parameters: List[Dict]
    cross_references: List[str]

@dataclass
class CorrelationResult:
    """Result of correlating Wine and Ghidra data"""
    function_name: str
    correlation_confidence: float
    runtime_data: RuntimeFunction
    static_data: GhidraFunction
    discrepancies: List[str]
    validated_fields: List[str]
    recommendations: List[str]

class WineGhidraIntegration:
    """Integration system for Wine Debug and Ghidra analysis"""
    
    def __init__(self, ghidra_install_dir: str, project_dir: str):
        self.ghidra_install_dir = Path(ghidra_install_dir)
        self.project_dir = Path(project_dir)
        self.project_dir.mkdir(parents=True, exist_ok=True)
        
        # Ghidra headless analyzer path
        self.ghidra_headless = self.ghidra_install_dir / "support" / "analyzeHeadless"
        
        # Wine debug data cache
        self.wine_data_cache = {}
        
        # Ghidra analysis cache
        self.ghidra_cache = {}
        
        # Correlation database
        self.correlation_db_path = self.project_dir / "correlations.db"
        self._init_correlation_database()

    def _init_correlation_database(self):
        """Initialize SQLite database for storing correlations"""
        
        with sqlite3.connect(self.correlation_db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS function_correlations (
                    id INTEGER PRIMARY KEY,
                    function_name TEXT,
                    dll_name TEXT,
                    wine_address TEXT,
                    ghidra_address TEXT,
                    correlation_confidence REAL,
                    validation_timestamp TEXT,
                    discrepancies TEXT,
                    validated_fields TEXT,
                    recommendations TEXT
                )
            """)
            
            conn.execute("""
                CREATE TABLE IF NOT EXISTS structure_correlations (
                    id INTEGER PRIMARY KEY,
                    structure_name TEXT,
                    wine_size INTEGER,
                    ghidra_size INTEGER,
                    field_mappings TEXT,
                    correlation_confidence REAL,
                    validation_timestamp TEXT
                )
            """)

    async def correlate_session_data(self, session_id: str, wine_debug_data: str, binary_path: str) -> Dict[str, Any]:
        """Correlate Wine debug session data with Ghidra analysis"""
        
        try:
            # Step 1: Process Wine debug data
            wine_functions = await self._process_wine_debug_data(wine_debug_data)
            
            # Step 2: Perform Ghidra analysis on binary
            ghidra_project = f"d2_analysis_{session_id}"
            ghidra_functions = await self._perform_ghidra_analysis(binary_path, ghidra_project)
            
            # Step 3: Correlate functions
            correlations = await self._correlate_functions(wine_functions, ghidra_functions)
            
            # Step 4: Validate correlations
            validated_correlations = await self._validate_correlations(correlations)
            
            # Step 5: Generate integrated analysis report
            report = await self._generate_correlation_report(session_id, validated_correlations)
            
            # Step 6: Update Dgraph with correlated data
            await self._update_dgraph_with_correlations(session_id, validated_correlations)
            
            return {
                'success': True,
                'session_id': session_id,
                'wine_functions': len(wine_functions),
                'ghidra_functions': len(ghidra_functions),
                'correlations': len(correlations),
                'validated_correlations': len(validated_correlations),
                'report_path': report,
                'high_confidence_correlations': len([c for c in validated_correlations if c.correlation_confidence > 0.8])
            }
            
        except Exception as e:
            return {'error': f'Correlation failed: {str(e)}'}

    async def _process_wine_debug_data(self, wine_debug_data: str) -> List[RuntimeFunction]:
        """Process Wine debug trace data to extract function information"""
        
        functions = {}
        
        # Read wine debug log
        if Path(wine_debug_data).exists():
            with open(wine_debug_data, 'r') as f:
                for line in f:
                    # Parse Wine debug output for function calls
                    function_match = re.search(r'(\w+\.dll):(\w+)\((.*?)\).*ret=(.+)', line)
                    if function_match:
                        dll, func_name, params, ret_val = function_match.groups()
                        
                        func_key = f"{dll}:{func_name}"
                        
                        if func_key not in functions:
                            functions[func_key] = RuntimeFunction(
                                name=func_name,
                                dll=dll,
                                address="",  # Will be filled from other sources
                                parameters=[],
                                return_values=[],
                                call_count=0,
                                call_contexts=[]
                            )
                        
                        functions[func_key].call_count += 1
                        functions[func_key].return_values.append(ret_val)
                        
                        # Parse parameters
                        if params.strip():
                            param_values = [p.strip() for p in params.split(',')]
                            functions[func_key].parameters.extend(param_values)
        
        return list(functions.values())

    async def _perform_ghidra_analysis(self, binary_path: str, project_name: str) -> List[GhidraFunction]:
        """Run Ghidra headless analysis on the binary"""
        
        try:
            # Create Ghidra project
            project_path = self.project_dir / project_name
            
            # Run headless analysis
            cmd = [
                str(self.ghidra_headless),
                str(project_path),
                project_name,
                "-import", binary_path,
                "-scriptPath", str(self.project_dir / "scripts"),
                "-postScript", "ExportFunctions.py",
                "-deleteProject"  # Clean up after analysis
            ]
            
            # Create analysis script
            self._create_ghidra_analysis_script()
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            if process.returncode == 0:
                # Parse Ghidra analysis results
                return await self._parse_ghidra_results(project_name)
            else:
                raise Exception(f"Ghidra analysis failed: {stderr.decode()}")
                
        except Exception as e:
            print(f"Error in Ghidra analysis: {e}")
            return []

    def _create_ghidra_analysis_script(self):
        """Create Ghidra Python script for function analysis"""
        
        script_dir = self.project_dir / "scripts"
        script_dir.mkdir(exist_ok=True)
        
        script_content = '''# Ghidra Python script for D2 function analysis
import json
from ghidra.program.model.listing import Function
from ghidra.program.model.symbol import SymbolType

def analyze_functions():
    """Extract function information for Wine correlation"""
    
    functions_data = []
    program = getCurrentProgram()
    
    # Get all functions
    function_manager = program.getFunctionManager()
    functions = function_manager.getFunctions(True)
    
    for func in functions:
        func_data = {
            "name": func.getName(),
            "address": str(func.getEntryPoint()),
            "signature": str(func.getSignature()),
            "parameters": [],
            "decompiled_code": "",
            "assembly_code": "",
            "cross_references": []
        }
        
        # Get parameters
        for param in func.getParameters():
            func_data["parameters"].append({
                "name": param.getName(),
                "type": str(param.getDataType()),
                "ordinal": param.getOrdinal()
            })
        
        # Get cross-references
        references = func.getSymbol().getReferences()
        for ref in references:
            if ref.getReferenceType().isCall():
                func_data["cross_references"].append(str(ref.getFromAddress()))
        
        # Get decompiled code (if decompiler is available)
        try:
            from ghidra.app.decompiler import DecompInterface
            decompiler = DecompInterface()
            decompiler.openProgram(program)
            
            decompile_results = decompiler.decompileFunction(func, 30, None)
            if decompile_results:
                func_data["decompiled_code"] = decompile_results.getDecompiledFunction().getC()
        except:
            pass
        
        functions_data.append(func_data)
    
    # Save results to JSON
    output_file = "/tmp/ghidra_functions.json"
    with open(output_file, 'w') as f:
        json.dump(functions_data, f, indent=2)
    
    print(f"Exported {len(functions_data)} functions to {output_file}")

if __name__ == "__main__":
    analyze_functions()
'''
        
        script_file = script_dir / "ExportFunctions.py"
        with open(script_file, 'w') as f:
            f.write(script_content)

    async def _parse_ghidra_results(self, project_name: str) -> List[GhidraFunction]:
        """Parse Ghidra analysis results from JSON export"""
        
        results_file = Path("/tmp/ghidra_functions.json")
        if not results_file.exists():
            return []
        
        functions = []
        
        try:
            with open(results_file, 'r') as f:
                ghidra_data = json.load(f)
            
            for func_data in ghidra_data:
                function = GhidraFunction(
                    name=func_data.get("name", ""),
                    address=func_data.get("address", ""),
                    signature=func_data.get("signature", ""),
                    decompiled_code=func_data.get("decompiled_code", ""),
                    assembly_code=func_data.get("assembly_code", ""),
                    parameters=func_data.get("parameters", []),
                    cross_references=func_data.get("cross_references", [])
                )
                functions.append(function)
            
            # Clean up temp file
            results_file.unlink()
            
        except Exception as e:
            print(f"Error parsing Ghidra results: {e}")
        
        return functions

    async def _correlate_functions(self, wine_functions: List[RuntimeFunction], 
                                 ghidra_functions: List[GhidraFunction]) -> List[CorrelationResult]:
        """Correlate Wine runtime data with Ghidra static analysis"""
        
        correlations = []
        
        for wine_func in wine_functions:
            best_match = None
            best_confidence = 0.0
            
            for ghidra_func in ghidra_functions:
                confidence = self._calculate_correlation_confidence(wine_func, ghidra_func)
                
                if confidence > best_confidence and confidence > 0.5:  # Minimum threshold
                    best_confidence = confidence
                    best_match = ghidra_func
            
            if best_match:
                discrepancies = self._find_discrepancies(wine_func, best_match)
                validated_fields = self._find_validated_fields(wine_func, best_match)
                recommendations = self._generate_recommendations(wine_func, best_match, discrepancies)
                
                correlation = CorrelationResult(
                    function_name=wine_func.name,
                    correlation_confidence=best_confidence,
                    runtime_data=wine_func,
                    static_data=best_match,
                    discrepancies=discrepancies,
                    validated_fields=validated_fields,
                    recommendations=recommendations
                )
                
                correlations.append(correlation)
        
        return correlations

    def _calculate_correlation_confidence(self, wine_func: RuntimeFunction, 
                                        ghidra_func: GhidraFunction) -> float:
        """Calculate confidence score for function correlation"""
        
        confidence = 0.0
        
        # Name similarity
        if wine_func.name.lower() == ghidra_func.name.lower():
            confidence += 0.4
        elif wine_func.name.lower() in ghidra_func.name.lower():
            confidence += 0.2
        
        # Parameter count similarity
        wine_param_count = len(set(wine_func.parameters))
        ghidra_param_count = len(ghidra_func.parameters)
        
        if wine_param_count > 0 and ghidra_param_count > 0:
            param_similarity = 1.0 - abs(wine_param_count - ghidra_param_count) / max(wine_param_count, ghidra_param_count)
            confidence += 0.3 * param_similarity
        
        # Return value consistency
        if wine_func.return_values and ghidra_func.signature:
            # Simple heuristic - if return values are consistent
            consistent_returns = len(set(wine_func.return_values)) < 5  # Not too many different returns
            if consistent_returns:
                confidence += 0.2
        
        # Call frequency indicates importance
        if wine_func.call_count > 10:
            confidence += 0.1
        
        return min(confidence, 1.0)

    def _find_discrepancies(self, wine_func: RuntimeFunction, ghidra_func: GhidraFunction) -> List[str]:
        """Find discrepancies between runtime and static analysis"""
        
        discrepancies = []
        
        # Parameter count mismatch
        wine_param_count = len(set(wine_func.parameters))
        ghidra_param_count = len(ghidra_func.parameters)
        
        if abs(wine_param_count - ghidra_param_count) > 1:
            discrepancies.append(f"Parameter count mismatch: Wine={wine_param_count}, Ghidra={ghidra_param_count}")
        
        # Return value inconsistencies
        if len(set(wine_func.return_values)) > 10:
            discrepancies.append("High variability in return values suggests complex behavior")
        
        # Call frequency vs complexity
        if wine_func.call_count > 100 and len(ghidra_func.decompiled_code) < 100:
            discrepancies.append("High call frequency but simple static analysis - may be missing complexity")
        
        return discrepancies

    def _find_validated_fields(self, wine_func: RuntimeFunction, ghidra_func: GhidraFunction) -> List[str]:
        """Find fields validated between runtime and static analysis"""
        
        validated = []
        
        if wine_func.name == ghidra_func.name:
            validated.append("Function name confirmed")
        
        if len(wine_func.parameters) > 0 and len(ghidra_func.parameters) > 0:
            validated.append("Function accepts parameters (confirmed)")
        
        if wine_func.call_count > 0:
            validated.append("Function is actively called during runtime")
        
        if ghidra_func.cross_references:
            validated.append("Function has cross-references in binary")
        
        return validated

    def _generate_recommendations(self, wine_func: RuntimeFunction, ghidra_func: GhidraFunction, 
                                discrepancies: List[str]) -> List[str]:
        """Generate recommendations for further analysis"""
        
        recommendations = []
        
        if discrepancies:
            recommendations.append("Investigate discrepancies between runtime and static analysis")
        
        if wine_func.call_count > 100:
            recommendations.append("High-frequency function - consider detailed parameter analysis")
        
        if not ghidra_func.decompiled_code:
            recommendations.append("Run Ghidra decompiler for better code understanding")
        
        if len(set(wine_func.return_values)) > 5:
            recommendations.append("Analyze return value patterns for state information")
        
        return recommendations

    async def _validate_correlations(self, correlations: List[CorrelationResult]) -> List[CorrelationResult]:
        """Validate correlations using additional analysis"""
        
        validated = []
        
        for correlation in correlations:
            # Additional validation logic
            if correlation.correlation_confidence > 0.6:
                # Store in database for future reference
                await self._store_correlation(correlation)
                validated.append(correlation)
        
        return validated

    async def _store_correlation(self, correlation: CorrelationResult):
        """Store correlation result in database"""
        
        with sqlite3.connect(self.correlation_db_path) as conn:
            conn.execute("""
                INSERT INTO function_correlations 
                (function_name, dll_name, wine_address, ghidra_address, correlation_confidence,
                 validation_timestamp, discrepancies, validated_fields, recommendations)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                correlation.function_name,
                correlation.runtime_data.dll,
                correlation.runtime_data.address,
                correlation.static_data.address,
                correlation.correlation_confidence,
                datetime.now().isoformat(),
                json.dumps(correlation.discrepancies),
                json.dumps(correlation.validated_fields),
                json.dumps(correlation.recommendations)
            ))

    async def _generate_correlation_report(self, session_id: str, 
                                         correlations: List[CorrelationResult]) -> str:
        """Generate comprehensive correlation report"""
        
        report_content = f"""# Wine-Ghidra Correlation Report
## Session: {session_id}
**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## Summary
- **Total Correlations:** {len(correlations)}
- **High Confidence (>0.8):** {len([c for c in correlations if c.correlation_confidence > 0.8])}
- **Medium Confidence (0.6-0.8):** {len([c for c in correlations if 0.6 <= c.correlation_confidence <= 0.8])}
- **Low Confidence (<0.6):** {len([c for c in correlations if c.correlation_confidence < 0.6])}

## Detailed Analysis

"""
        
        # Sort by confidence
        correlations.sort(key=lambda c: c.correlation_confidence, reverse=True)
        
        for correlation in correlations:
            report_content += f"""### {correlation.function_name}
**Confidence:** {correlation.correlation_confidence:.2f}  
**DLL:** {correlation.runtime_data.dll}  
**Runtime Calls:** {correlation.runtime_data.call_count}  
**Ghidra Address:** {correlation.static_data.address}

**Validated Fields:**
{chr(10).join([f"- {field}" for field in correlation.validated_fields])}

**Discrepancies:**
{chr(10).join([f"- {disc}" for disc in correlation.discrepancies])}

**Recommendations:**
{chr(10).join([f"- {rec}" for rec in correlation.recommendations])}

---

"""
        
        # Save report
        report_file = self.project_dir / f"{session_id}_correlation_report.md"
        with open(report_file, 'w') as f:
            f.write(report_content)
        
        return str(report_file)

    async def _update_dgraph_with_correlations(self, session_id: str, 
                                             correlations: List[CorrelationResult]):
        """Update Dgraph with correlation results"""
        
        # This would implement the actual Dgraph updates
        # For now, just log the operation
        print(f"Updating Dgraph with {len(correlations)} correlations for session {session_id}")

# Example usage
if __name__ == "__main__":
    async def test_integration():
        integration = WineGhidraIntegration("/opt/ghidra", "/app/projects")
        
        result = await integration.correlate_session_data(
            "test_session_001",
            "/sessions/debug_logs/wine_debug.log",
            "/app/binaries/Game.exe"
        )
        
        print(f"Correlation result: {result}")
    
    asyncio.run(test_integration())