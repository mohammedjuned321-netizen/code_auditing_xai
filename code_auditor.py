"""
Code Auditor - Main System Integration
Combines detection, analysis, and explainability
"""

import logging
from typing import Dict, List, Optional
from pathlib import Path
import time

from .vulnerability_detector import VulnerabilityDetector
from .explainability import ExplainabilityEngine
from .false_positive_filter import FalsePositiveFilter
from .code_parser import CodeParser
from .ensemble import EnsembleDetector
from .utils import normalize_confidence, calculate_severity

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class CodeAuditor:
    """
    Main code auditing system with explainable AI
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize code auditor
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or self._default_config()
        self.logger = logging.getLogger(__name__)
        
        self.logger.info("Initializing Code Auditor...")
        
        # Initialize components
        self.logger.info("Loading code parser...")
        self.parser = CodeParser()
        
        self.logger.info("Loading vulnerability detectors...")
        self.detector = VulnerabilityDetector(
            model_name=self.config.get('primary_model', 'codebert'),
            device=self.config.get('device', 'auto')
        )
        
        self.logger.info("Loading ensemble...")
        self.ensemble = EnsembleDetector(
            models=self.config.get('ensemble_models', ['codebert', 'static']),
            voting_strategy=self.config.get('voting_strategy', 'confidence')
        )
        
        self.logger.info("Loading explainability engine...")
        self.explainer = ExplainabilityEngine(
            technique=self.config.get('xai_technique', 'ast-attribution')
        )
        
        self.logger.info("Loading false positive filter...")
        self.fp_filter = FalsePositiveFilter(
            threshold=self.config.get('fp_threshold', 0.8)
        )
        
        # Statistics
        self.scan_count = 0
        self.false_positives_marked = []
        
        self.logger.info("✅ Code Auditor initialized successfully")
    
    def _default_config(self) -> Dict:
        """Return default configuration"""
        return {
            'primary_model': 'codebert',
            'ensemble_models': ['codebert', 'static', 'patterns'],
            'voting_strategy': 'confidence',
            'xai_technique': 'ast-attribution',
            'fp_threshold': 0.8,
            'confidence_threshold': 0.7,
            'device': 'auto',
            'enable_caching': True,
            'parallel_processing': True
        }
    
    def audit_code(
        self,
        code: str,
        language: str = 'python',
        confidence_threshold: float = 0.7,
        enable_ml: bool = True,
        enable_static: bool = True,
        explain_level: str = 'detailed'
    ) -> Dict:
        """
        Audit code for vulnerabilities
        
        Args:
            code: Source code to audit
            language: Programming language
            confidence_threshold: Minimum confidence for reporting
            enable_ml: Enable ML-based detection
            enable_static: Enable static analysis
            explain_level: Level of explanation (simple, detailed, expert)
            
        Returns:
            Audit results with vulnerabilities and explanations
        """
        self.logger.info(f"Starting audit for {language} code ({len(code)} chars)")
        start_time = time.time()
        
        # Parse code
        parse_result = self.parser.parse(code, language)
        
        if not parse_result['success']:
            return {
                'success': False,
                'error': parse_result.get('error', 'Parse error'),
                'vulnerabilities': []
            }
        
        # Extract features
        ast = parse_result['ast']
        cfg = parse_result.get('cfg')
        data_flow = parse_result.get('data_flow')
        
        # Detect vulnerabilities
        vulnerabilities = []
        
        # ML-based detection
        if enable_ml:
            ml_vulns = self.detector.detect(
                code=code,
                ast=ast,
                language=language
            )
            vulnerabilities.extend(ml_vulns)
        
        # Static analysis
        if enable_static:
            static_vulns = self.detector.static_analysis(
                code=code,
                language=language
            )
            vulnerabilities.extend(static_vulns)
        
        # Ensemble voting and aggregation
        if len(vulnerabilities) > 0:
            vulnerabilities = self.ensemble.aggregate(
                vulnerabilities,
                code=code,
                ast=ast
            )
        
        # Filter false positives
        vulnerabilities = self.fp_filter.filter(
            vulnerabilities,
            code=code,
            ast=ast,
            context={
                'language': language,
                'cfg': cfg,
                'data_flow': data_flow
            }
        )
        
        # Apply confidence threshold
        vulnerabilities = [
            v for v in vulnerabilities 
            if v.get('confidence', 0) >= confidence_threshold
        ]
        
        # Generate explanations
        for vuln in vulnerabilities:
            explanation = self.explainer.explain(
                vulnerability=vuln,
                code=code,
                ast=ast,
                cfg=cfg,
                data_flow=data_flow,
                level=explain_level
            )
            vuln['explanation'] = explanation
            
            # Generate fix suggestion
            fix = self.explainer.suggest_fix(
                vulnerability=vuln,
                code=code,
                ast=ast
            )
            vuln['suggested_fix'] = fix
        
        # Calculate severity
        for vuln in vulnerabilities:
            vuln['severity'] = calculate_severity(
                vuln_type=vuln.get('type'),
                confidence=vuln.get('confidence', 0),
                exploitability=vuln.get('exploitability', 0.5)
            )
        
        # Sort by severity and confidence
        vulnerabilities.sort(
            key=lambda v: (
                {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}.get(v.get('severity', 'LOW'), 0),
                v.get('confidence', 0)
            ),
            reverse=True
        )
        
        analysis_time = time.time() - start_time
        self.scan_count += 1
        
        self.logger.info(f"Audit complete: {len(vulnerabilities)} vulnerabilities found in {analysis_time:.2f}s")
        
        return {
            'success': True,
            'vulnerabilities': vulnerabilities,
            'statistics': {
                'total_found': len(vulnerabilities),
                'critical': sum(1 for v in vulnerabilities if v.get('severity') == 'CRITICAL'),
                'high': sum(1 for v in vulnerabilities if v.get('severity') == 'HIGH'),
                'medium': sum(1 for v in vulnerabilities if v.get('severity') == 'MEDIUM'),
                'low': sum(1 for v in vulnerabilities if v.get('severity') == 'LOW'),
                'analysis_time': analysis_time,
                'lines_of_code': len(code.split('\n'))
            },
            'metadata': {
                'language': language,
                'scan_id': self.scan_count,
                'timestamp': time.time(),
                'config': {
                    'ml_enabled': enable_ml,
                    'static_enabled': enable_static,
                    'confidence_threshold': confidence_threshold
                }
            }
        }
    
    def scan_file(self, filepath: str, **kwargs) -> Dict:
        """
        Scan a code file
        
        Args:
            filepath: Path to code file
            **kwargs: Additional arguments for audit_code
            
        Returns:
            Audit results
        """
        path = Path(filepath)
        
        if not path.exists():
            return {
                'success': False,
                'error': f'File not found: {filepath}'
            }
        
        # Detect language from extension
        ext_to_lang = {
            '.py': 'python',
            '.js': 'javascript',
            '.java': 'java',
            '.c': 'c',
            '.cpp': 'cpp',
            '.h': 'c'
        }
        
        language = ext_to_lang.get(path.suffix, 'python')
        
        # Read file
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                code = f.read()
        except Exception as e:
            return {
                'success': False,
                'error': f'Error reading file: {str(e)}'
            }
        
        # Audit
        result = self.audit_code(code, language=language, **kwargs)
        result['file'] = filepath
        
        return result
    
    def scan_directory(
        self,
        directory: str,
        recursive: bool = True,
        **kwargs
    ) -> List[Dict]:
        """
        Scan all files in directory
        
        Args:
            directory: Directory path
            recursive: Scan subdirectories
            **kwargs: Additional arguments for audit_code
            
        Returns:
            List of audit results
        """
        path = Path(directory)
        
        if not path.is_dir():
            self.logger.error(f"Not a directory: {directory}")
            return []
        
        # Find code files
        extensions = ['.py', '.js', '.java', '.c', '.cpp', '.h']
        
        if recursive:
            files = [f for ext in extensions 
                    for f in path.rglob(f'*{ext}')]
        else:
            files = [f for ext in extensions 
                    for f in path.glob(f'*{ext}')]
        
        self.logger.info(f"Scanning {len(files)} files in {directory}")
        
        results = []
        for file in files:
            self.logger.info(f"Scanning: {file}")
            result = self.scan_file(str(file), **kwargs)
            results.append(result)
        
        return results
    
    def mark_false_positive(self, vulnerability: Dict):
        """
        Mark a vulnerability as false positive for learning
        
        Args:
            vulnerability: Vulnerability dict
        """
        self.false_positives_marked.append(vulnerability)
        self.fp_filter.add_false_positive(vulnerability)
        
        self.logger.info(f"Marked as false positive: {vulnerability.get('type')}")
    
    def update_from_feedback(self):
        """Update models based on false positive feedback"""
        if len(self.false_positives_marked) > 10:
            self.logger.info("Updating from feedback...")
            self.fp_filter.retrain(self.false_positives_marked)
            self.logger.info("✅ Updated successfully")
    
    def explain_vulnerability(
        self,
        vuln_id: str,
        level: str = 'detailed'
    ) -> Dict:
        """
        Get detailed explanation for a vulnerability
        
        Args:
            vuln_id: Vulnerability identifier
            level: Explanation level
            
        Returns:
            Detailed explanation
        """
        # This would look up stored vulnerabilities
        # For now, return template
        return {
            'vuln_id': vuln_id,
            'level': level,
            'explanation': 'Detailed explanation...'
        }
    
    def generate_report(
        self,
        results: Dict,
        format: str = 'html'
    ) -> str:
        """
        Generate audit report
        
        Args:
            results: Audit results
            format: Output format (html, json, pdf)
            
        Returns:
            Report as string or file path
        """
        if format == 'json':
            import json
            return json.dumps(results, indent=2)
        
        elif format == 'html':
            # Generate HTML report
            html = self._generate_html_report(results)
            return html
        
        else:
            return str(results)
    
    def _generate_html_report(self, results: Dict) -> str:
        """Generate HTML report"""
        vulnerabilities = results.get('vulnerabilities', [])
        stats = results.get('statistics', {})
        
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Code Audit Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .summary {{ background: #f0f0f0; padding: 15px; border-radius: 5px; }}
        .vulnerability {{ border: 1px solid #ddd; margin: 10px 0; padding: 15px; border-radius: 5px; }}
        .critical {{ border-left: 4px solid #d32f2f; }}
        .high {{ border-left: 4px solid #f57c00; }}
        .medium {{ border-left: 4px solid #fbc02d; }}
        .low {{ border-left: 4px solid #388e3c; }}
    </style>
</head>
<body>
    <h1>Code Audit Report</h1>
    
    <div class="summary">
        <h2>Summary</h2>
        <p>Total Vulnerabilities: {stats.get('total_found', 0)}</p>
        <p>Critical: {stats.get('critical', 0)}</p>
        <p>High: {stats.get('high', 0)}</p>
        <p>Medium: {stats.get('medium', 0)}</p>
        <p>Low: {stats.get('low', 0)}</p>
        <p>Analysis Time: {stats.get('analysis_time', 0):.2f}s</p>
    </div>
    
    <h2>Vulnerabilities</h2>
"""
        
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'MEDIUM').lower()
            html += f"""
    <div class="vulnerability {severity}">
        <h3>{vuln.get('type', 'Unknown')}</h3>
        <p><strong>Severity:</strong> {vuln.get('severity')}</p>
        <p><strong>Confidence:</strong> {vuln.get('confidence', 0):.0%}</p>
        <p><strong>Line:</strong> {vuln.get('line', '?')}</p>
        <p><strong>Description:</strong> {vuln.get('description', 'N/A')}</p>
    </div>
"""
        
        html += """
</body>
</html>
"""
        return html
    
    def get_statistics(self) -> Dict:
        """Get auditor statistics"""
        return {
            'total_scans': self.scan_count,
            'false_positives_marked': len(self.false_positives_marked),
            'models_loaded': len(self.ensemble.models)
        }
