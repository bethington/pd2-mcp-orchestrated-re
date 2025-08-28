#!/usr/bin/env python3
"""
Automated Documentation Generator for Diablo 2 Analysis
Uses AI/ML techniques to automatically generate comprehensive documentation
from analysis data, Wine debug traces, and Ghidra outputs
"""

import json
import asyncio
import re
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
import jinja2
import markdown
from dataclasses import dataclass, asdict
from collections import defaultdict, Counter
import sqlite3
import requests

@dataclass
class FunctionAnalysis:
    """Structured representation of function analysis data"""
    name: str
    dll: str
    signature: str = ""
    parameters: List[Dict] = None
    return_type: str = ""
    calling_convention: str = ""
    description: str = ""
    behavior_analysis: str = ""
    usage_patterns: List[str] = None
    cross_references: List[str] = None
    confidence: float = 0.0
    source_data: Dict = None

    def __post_init__(self):
        if self.parameters is None:
            self.parameters = []
        if self.usage_patterns is None:
            self.usage_patterns = []
        if self.cross_references is None:
            self.cross_references = []
        if self.source_data is None:
            self.source_data = {}

@dataclass
class StructureAnalysis:
    """Structured representation of memory structure analysis"""
    name: str
    size: int
    fields: List[Dict] = None
    description: str = ""
    alignment: int = 1
    usage_context: List[str] = None
    validation_samples: int = 0
    confidence: float = 0.0
    ghidra_correlation: str = ""
    
    def __post_init__(self):
        if self.fields is None:
            self.fields = []
        if self.usage_context is None:
            self.usage_context = []

class AutomatedDocumentationGenerator:
    """AI-powered documentation generation system"""
    
    def __init__(self, dgraph_endpoint: str, output_dir: str = "/app/outputs/documentation"):
        self.dgraph_endpoint = dgraph_endpoint
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Template engine setup
        self.jinja_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(self.output_dir / "templates")),
            autoescape=jinja2.select_autoescape(['html', 'xml'])
        )
        
        # Documentation templates directory
        self.template_dir = self.output_dir / "templates"
        self.template_dir.mkdir(exist_ok=True)
        
        # Analysis patterns for automatic insights
        self.function_patterns = {
            'getter': re.compile(r'^Get\w+', re.IGNORECASE),
            'setter': re.compile(r'^Set\w+', re.IGNORECASE),
            'send_packet': re.compile(r'.*Send.*Packet.*', re.IGNORECASE),
            'receive_packet': re.compile(r'.*Receive.*Packet.*', re.IGNORECASE),
            'ordinal': re.compile(r'Ordinal_\d+'),
            'unit_function': re.compile(r'.*Unit.*', re.IGNORECASE),
            'stat_function': re.compile(r'.*Stat.*', re.IGNORECASE)
        }
        
        # Initialize documentation templates
        self._create_default_templates()
        
        # Cache for processed data
        self.analysis_cache = {}

    def _create_default_templates(self):
        """Create default Jinja2 templates for documentation"""
        
        # Function documentation template
        function_template = """# {{ function.name }}

**DLL:** {{ function.dll }}  
**Signature:** `{{ function.signature }}`  
**Calling Convention:** {{ function.calling_convention }}  
**Confidence:** {{ "%.2f"|format(function.confidence) }}

## Description
{{ function.description }}

## Behavior Analysis
{{ function.behavior_analysis }}

{% if function.parameters %}
## Parameters
| Name | Type | Description |
|------|------|-------------|
{% for param in function.parameters %}
| {{ param.name }} | {{ param.type }} | {{ param.description or "No description" }} |
{% endfor %}
{% endif %}

{% if function.usage_patterns %}
## Usage Patterns
{% for pattern in function.usage_patterns %}
- {{ pattern }}
{% endfor %}
{% endif %}

{% if function.cross_references %}
## Cross References
{% for ref in function.cross_references %}
- [{{ ref }}](#{{ ref|lower|replace(' ', '-') }})
{% endfor %}
{% endif %}

---
*Generated on {{ generation_date }} by Automated Documentation System*
*Source data: {{ function.source_data.keys()|list|join(', ') }}*
"""

        # Structure documentation template
        structure_template = """# {{ structure.name }}

**Size:** {{ structure.size }} bytes  
**Alignment:** {{ structure.alignment }}  
**Validation Samples:** {{ structure.validation_samples }}  
**Confidence:** {{ "%.2f"|format(structure.confidence) }}

## Description
{{ structure.description }}

{% if structure.fields %}
## Fields
| Offset | Name | Type | Size | Description |
|--------|------|------|------|-------------|
{% for field in structure.fields %}
| 0x{{ "%02X"|format(field.offset) }} | {{ field.name }} | {{ field.type }} | {{ field.size }} | {{ field.description or "No description" }} |
{% endfor %}
{% endif %}

{% if structure.usage_context %}
## Usage Context
{% for context in structure.usage_context %}
- {{ context }}
{% endfor %}
{% endif %}

{% if structure.ghidra_correlation %}
## Ghidra Correlation
{{ structure.ghidra_correlation }}
{% endif %}

---
*Generated on {{ generation_date }} by Automated Documentation System*
"""

        # Save templates
        (self.template_dir / "function.md").write_text(function_template)
        (self.template_dir / "structure.md").write_text(structure_template)

    async def generate_comprehensive_documentation(self, session_id: str) -> Dict[str, Any]:
        """Generate comprehensive documentation for an analysis session"""
        
        try:
            # Fetch all analysis data for the session
            analysis_data = await self._fetch_session_data(session_id)
            
            # Process and analyze the data
            functions = await self._analyze_functions(analysis_data.get('functions', []))
            structures = await self._analyze_structures(analysis_data.get('structures', []))
            api_calls = await self._analyze_api_calls(analysis_data.get('api_calls', []))
            
            # Generate documentation
            results = {
                'session_id': session_id,
                'generation_timestamp': datetime.now().isoformat(),
                'functions_documented': len(functions),
                'structures_documented': len(structures),
                'files_generated': []
            }
            
            # Generate function documentation
            for func in functions:
                doc_file = await self._generate_function_doc(func, session_id)
                results['files_generated'].append(doc_file)
            
            # Generate structure documentation  
            for struct in structures:
                doc_file = await self._generate_structure_doc(struct, session_id)
                results['files_generated'].append(doc_file)
            
            # Generate summary documentation
            summary_file = await self._generate_session_summary(
                session_id, functions, structures, api_calls
            )
            results['files_generated'].append(summary_file)
            
            # Generate API reference
            api_ref_file = await self._generate_api_reference(functions, session_id)
            results['files_generated'].append(api_ref_file)
            
            # Generate C++ headers
            cpp_header_file = await self._generate_cpp_headers(functions, structures, session_id)
            results['files_generated'].append(cpp_header_file)
            
            return results
            
        except Exception as e:
            return {'error': f'Documentation generation failed: {str(e)}'}

    async def _fetch_session_data(self, session_id: str) -> Dict[str, Any]:
        """Fetch comprehensive analysis data for a session from Dgraph"""
        
        # This would implement actual Dgraph queries
        # For now, return mock data structure
        return {
            'functions': [],
            'structures': [],
            'api_calls': [],
            'memory_dumps': [],
            'wine_traces': []
        }

    async def _analyze_functions(self, function_data: List[Dict]) -> List[FunctionAnalysis]:
        """Analyze and enhance function data using AI/pattern recognition"""
        
        functions = []
        
        for func_data in function_data:
            func = FunctionAnalysis(
                name=func_data.get('name', 'Unknown'),
                dll=func_data.get('dll', 'Unknown'),
                signature=func_data.get('signature', ''),
                return_type=func_data.get('return_type', ''),
                source_data=func_data
            )
            
            # Apply AI analysis to enhance documentation
            await self._enhance_function_analysis(func, func_data)
            functions.append(func)
        
        return functions

    async def _enhance_function_analysis(self, func: FunctionAnalysis, raw_data: Dict):
        """Use AI/ML to enhance function analysis and generate insights"""
        
        # Pattern-based behavior analysis
        func.behavior_analysis = self._analyze_function_behavior(func.name, raw_data)
        
        # Parameter analysis
        func.parameters = self._analyze_parameters(raw_data.get('parameters', []))
        
        # Usage pattern detection
        func.usage_patterns = self._detect_usage_patterns(func.name, raw_data)
        
        # Cross-reference analysis
        func.cross_references = self._find_cross_references(func.name, raw_data)
        
        # Confidence calculation
        func.confidence = self._calculate_function_confidence(func, raw_data)

    def _analyze_function_behavior(self, func_name: str, raw_data: Dict) -> str:
        """Analyze function behavior based on name patterns and call data"""
        
        behaviors = []
        
        # Pattern-based analysis
        for pattern_name, pattern in self.function_patterns.items():
            if pattern.match(func_name):
                if pattern_name == 'getter':
                    behaviors.append("Retrieves data or state information from game objects")
                elif pattern_name == 'setter':
                    behaviors.append("Updates or modifies game object properties")
                elif pattern_name == 'send_packet':
                    behaviors.append("Sends network packets to game server")
                elif pattern_name == 'receive_packet':
                    behaviors.append("Processes incoming network packets from server")
                elif pattern_name == 'unit_function':
                    behaviors.append("Operates on game unit objects (players, monsters, NPCs)")
                elif pattern_name == 'stat_function':
                    behaviors.append("Manages character or unit statistics")
        
        # Analyze call patterns if available
        api_calls = raw_data.get('api_calls', [])
        if api_calls:
            call_frequency = len(api_calls)
            if call_frequency > 100:
                behaviors.append("High-frequency function, likely called in game loops")
            elif call_frequency < 10:
                behaviors.append("Low-frequency function, possibly for initialization or cleanup")
        
        return " ".join(behaviors) or "Function behavior requires further analysis"

    def _analyze_parameters(self, param_data: List[Dict]) -> List[Dict]:
        """Analyze function parameters and enhance with type information"""
        
        enhanced_params = []
        
        for param in param_data:
            enhanced_param = {
                'name': param.get('name', f'param_{len(enhanced_params)}'),
                'type': param.get('type', 'UNKNOWN'),
                'description': param.get('description', ''),
                'possible_values': param.get('observed_values', [])
            }
            
            # Infer parameter purpose from name/type
            param_name = enhanced_param['name'].lower()
            if 'unit' in param_name:
                enhanced_param['description'] = "Pointer to game unit structure"
            elif 'stat' in param_name:
                enhanced_param['description'] = "Statistic identifier or value"
            elif 'id' in param_name:
                enhanced_param['description'] = "Unique identifier"
            elif 'ptr' in param_name or enhanced_param['type'] in ['PTR', 'LPVOID']:
                enhanced_param['description'] = "Pointer to memory location"
            
            enhanced_params.append(enhanced_param)
        
        return enhanced_params

    def _detect_usage_patterns(self, func_name: str, raw_data: Dict) -> List[str]:
        """Detect common usage patterns for the function"""
        
        patterns = []
        
        # Analyze call context
        api_calls = raw_data.get('api_calls', [])
        if api_calls:
            # Group calls by time to find patterns
            call_contexts = [call.get('context', {}) for call in api_calls]
            
            # Find common contexts
            if call_contexts:
                context_patterns = Counter([
                    ctx.get('game_state', 'unknown') for ctx in call_contexts
                ])
                
                for state, count in context_patterns.most_common(3):
                    if count > 1:
                        patterns.append(f"Frequently called during {state} game state")
        
        # Pattern based on function name
        if 'Get' in func_name:
            patterns.append("Used to query game state information")
        if 'Update' in func_name:
            patterns.append("Called when game state changes")
        
        return patterns

    def _find_cross_references(self, func_name: str, raw_data: Dict) -> List[str]:
        """Find cross-references to other functions"""
        
        refs = []
        
        # Look for related functions in call traces
        traces = raw_data.get('wine_traces', [])
        for trace in traces:
            trace_msg = trace.get('raw_message', '')
            # Extract other function names from traces
            other_funcs = re.findall(r'(D2\w+\.dll:\w+)', trace_msg)
            refs.extend([f for f in other_funcs if f != func_name])
        
        return list(set(refs))  # Remove duplicates

    def _calculate_function_confidence(self, func: FunctionAnalysis, raw_data: Dict) -> float:
        """Calculate confidence score for function analysis"""
        
        confidence = 0.0
        
        # Base confidence from data availability
        if func.signature:
            confidence += 0.2
        if func.parameters:
            confidence += 0.2
        if func.behavior_analysis and func.behavior_analysis != "Function behavior requires further analysis":
            confidence += 0.3
        if raw_data.get('api_calls'):
            confidence += 0.1
        if raw_data.get('ghidra_analysis'):
            confidence += 0.2
        
        return min(confidence, 1.0)

    async def _analyze_structures(self, structure_data: List[Dict]) -> List[StructureAnalysis]:
        """Analyze memory structures and enhance with AI insights"""
        
        structures = []
        
        for struct_data in structure_data:
            struct = StructureAnalysis(
                name=struct_data.get('name', 'UnknownStruct'),
                size=struct_data.get('size', 0),
                fields=struct_data.get('fields', []),
                description=struct_data.get('description', ''),
                validation_samples=struct_data.get('validation_samples', 0)
            )
            
            # Enhance with AI analysis
            await self._enhance_structure_analysis(struct, struct_data)
            structures.append(struct)
        
        return structures

    async def _enhance_structure_analysis(self, struct: StructureAnalysis, raw_data: Dict):
        """Enhance structure analysis with AI insights"""
        
        # Analyze structure purpose based on name and fields
        struct.description = self._infer_structure_purpose(struct.name, struct.fields)
        
        # Analyze field relationships
        struct.fields = self._enhance_structure_fields(struct.fields)
        
        # Calculate confidence
        struct.confidence = self._calculate_structure_confidence(struct, raw_data)

    def _infer_structure_purpose(self, name: str, fields: List[Dict]) -> str:
        """Infer the purpose of a structure from its name and fields"""
        
        name_lower = name.lower()
        
        if 'unit' in name_lower:
            return "Represents a game unit (player, monster, NPC, or item)"
        elif 'stat' in name_lower:
            return "Contains character or unit statistics and attributes"
        elif 'inventory' in name_lower:
            return "Manages player or unit inventory data"
        elif 'packet' in name_lower:
            return "Network packet structure for client-server communication"
        elif 'player' in name_lower:
            return "Player-specific data and state information"
        
        # Analyze fields for clues
        field_names = [f.get('name', '').lower() for f in fields]
        if any('position' in fname or 'coord' in fname for fname in field_names):
            return "Contains positional or coordinate information"
        if any('hp' in fname or 'health' in fname for fname in field_names):
            return "Contains health and vitality information"
        
        return "Purpose requires further analysis based on usage patterns"

    def _enhance_structure_fields(self, fields: List[Dict]) -> List[Dict]:
        """Enhance structure field analysis"""
        
        enhanced_fields = []
        
        for field in fields:
            enhanced_field = field.copy()
            
            field_name = field.get('name', '').lower()
            field_type = field.get('type', '')
            
            # Infer field purpose
            if not enhanced_field.get('description'):
                if 'id' in field_name:
                    enhanced_field['description'] = "Unique identifier"
                elif 'ptr' in field_name or 'pointer' in field_name:
                    enhanced_field['description'] = "Pointer to related structure"
                elif 'size' in field_name:
                    enhanced_field['description'] = "Size or length value"
                elif 'flag' in field_name:
                    enhanced_field['description'] = "Boolean flag or bit field"
                elif 'stat' in field_name:
                    enhanced_field['description'] = "Statistical value or attribute"
            
            enhanced_fields.append(enhanced_field)
        
        return enhanced_fields

    def _calculate_structure_confidence(self, struct: StructureAnalysis, raw_data: Dict) -> float:
        """Calculate confidence score for structure analysis"""
        
        confidence = 0.0
        
        if struct.size > 0:
            confidence += 0.2
        if struct.fields:
            confidence += 0.3
        if struct.validation_samples > 0:
            confidence += 0.2
        if raw_data.get('ghidra_correlation'):
            confidence += 0.3
        
        return min(confidence, 1.0)

    async def _analyze_api_calls(self, api_call_data: List[Dict]) -> Dict[str, Any]:
        """Analyze API call patterns for insights"""
        
        analysis = {
            'total_calls': len(api_call_data),
            'function_frequency': Counter(),
            'temporal_patterns': [],
            'parameter_analysis': {}
        }
        
        for call in api_call_data:
            func_name = call.get('function_name', 'Unknown')
            analysis['function_frequency'][func_name] += 1
        
        return analysis

    async def _generate_function_doc(self, func: FunctionAnalysis, session_id: str) -> str:
        """Generate documentation file for a function"""
        
        template = self.jinja_env.get_template('function.md')
        content = template.render(
            function=func,
            generation_date=datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        )
        
        doc_file = self.output_dir / session_id / 'functions' / f'{func.name}.md'
        doc_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(doc_file, 'w') as f:
            f.write(content)
        
        return str(doc_file)

    async def _generate_structure_doc(self, struct: StructureAnalysis, session_id: str) -> str:
        """Generate documentation file for a structure"""
        
        template = self.jinja_env.get_template('structure.md')
        content = template.render(
            structure=struct,
            generation_date=datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        )
        
        doc_file = self.output_dir / session_id / 'structures' / f'{struct.name}.md'
        doc_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(doc_file, 'w') as f:
            f.write(content)
        
        return str(doc_file)

    async def _generate_session_summary(
        self, session_id: str, functions: List[FunctionAnalysis], 
        structures: List[StructureAnalysis], api_calls: Dict
    ) -> str:
        """Generate comprehensive session summary"""
        
        summary_content = f"""# Analysis Session Summary: {session_id}

**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## Overview
- **Functions Analyzed:** {len(functions)}
- **Structures Identified:** {len(structures)}
- **Total API Calls:** {api_calls.get('total_calls', 0)}

## Function Analysis Summary
"""
        
        # Add function summary
        for func in sorted(functions, key=lambda f: f.confidence, reverse=True)[:10]:
            summary_content += f"- **{func.name}** ({func.dll}) - Confidence: {func.confidence:.2f}\n"
        
        summary_content += "\n## Structure Analysis Summary\n"
        
        # Add structure summary
        for struct in sorted(structures, key=lambda s: s.confidence, reverse=True)[:10]:
            summary_content += f"- **{struct.name}** ({struct.size} bytes) - Confidence: {struct.confidence:.2f}\n"
        
        # Save summary
        summary_file = self.output_dir / session_id / f'{session_id}_summary.md'
        summary_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(summary_file, 'w') as f:
            f.write(summary_content)
        
        return str(summary_file)

    async def _generate_api_reference(self, functions: List[FunctionAnalysis], session_id: str) -> str:
        """Generate complete API reference"""
        
        api_content = f"""# Diablo 2 API Reference - Session {session_id}

**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

"""
        
        # Group functions by DLL
        functions_by_dll = defaultdict(list)
        for func in functions:
            functions_by_dll[func.dll].append(func)
        
        for dll, dll_functions in sorted(functions_by_dll.items()):
            api_content += f"\n## {dll}\n\n"
            
            for func in sorted(dll_functions, key=lambda f: f.name):
                api_content += f"### {func.name}\n"
                api_content += f"**Signature:** `{func.signature}`\n"
                api_content += f"**Description:** {func.description}\n\n"
        
        # Save API reference
        api_file = self.output_dir / session_id / f'{session_id}_api_reference.md'
        api_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(api_file, 'w') as f:
            f.write(api_content)
        
        return str(api_file)

    async def _generate_cpp_headers(
        self, functions: List[FunctionAnalysis], 
        structures: List[StructureAnalysis], session_id: str
    ) -> str:
        """Generate C++ header files for reverse engineering"""
        
        header_content = f"""// Diablo 2 Reverse Engineering Headers
// Generated from analysis session: {session_id}
// Generation date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

#pragma once
#include <windows.h>

// Forward declarations
"""
        
        # Add structure definitions
        header_content += "\n// ==================== STRUCTURES ====================\n"
        
        for struct in structures:
            header_content += f"\n// {struct.description}\n"
            header_content += f"struct {struct.name} {{\n"
            
            for field in struct.fields:
                field_type = field.get('type', 'DWORD')
                field_name = field.get('name', f'field_{field.get("offset", 0)}')
                comment = f"  // {field.get('description', '')}" if field.get('description') else ""
                header_content += f"    {field_type} {field_name};{comment}\n"
            
            header_content += f"}}; // Size: {struct.size} bytes\n"
        
        # Add function declarations
        header_content += "\n// ==================== FUNCTIONS ====================\n"
        
        functions_by_dll = defaultdict(list)
        for func in functions:
            functions_by_dll[func.dll].append(func)
        
        for dll, dll_functions in sorted(functions_by_dll.items()):
            header_content += f"\n// {dll} Functions\n"
            
            for func in sorted(dll_functions, key=lambda f: f.name):
                if func.signature:
                    header_content += f"{func.signature}; // {func.description}\n"
                else:
                    header_content += f"// {func.name} - Signature unknown\n"
        
        # Save header file
        header_file = self.output_dir / session_id / f'{session_id}_d2_headers.h'
        header_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(header_file, 'w') as f:
            f.write(header_content)
        
        return str(header_file)

# Example usage
if __name__ == "__main__":
    async def test_documentation_generator():
        generator = AutomatedDocumentationGenerator("http://dgraph:8080")
        results = await generator.generate_comprehensive_documentation("test_session_001")
        print(f"Generated {len(results.get('files_generated', []))} documentation files")
        
    asyncio.run(test_documentation_generator())