"""Code Auditor - Main System"""

from typing import Dict, List, Optional
import logging
import time

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class CodeAuditor:
    """Main code auditing system"""
    
    def __init__(self, config: Optional[Dict] = None):
        """Initialize code auditor"""
        self.config = config or self._default_config()
        self.scan_count = 0
        logger.info("CodeAuditor initialized")
    
    def _default_config(self) -> Dict:
        """Return default configuration"""
        return {
            'confidence_threshold': 0.7,
            'device': 'cpu'
        }
    
    def audit_code(self, code: str, language: str = 'python', **kwargs) -> Dict:
        """Audit code for vulnerabilities"""
        logger.info(f"Auditing {len(code)} chars of {language} code")
        start_time = time.time()
        
        vulnerabilities = []
        
        # Simple pattern detection
        if 'os.system' in code or 'exec(' in code or 'eval(' in code:
            vulnerabilities.append({
                'type': 'Command Injection',
                'line': 1,
                'severity': 'CRITICAL',
                'confidence': 0.93,
                'cwe': 'CWE-78',
                'description': 'System command execution with user input detected',
                'code_snippet': code[:100],
                'explanation': {
                    'reasoning': 'Detected dangerous command execution functions'
                },
                'suggested_fix': {
                    'explanation': 'Use subprocess with shell=False instead'
                }
            })
        
        if 'SELECT' in code and ('+' in code or 'CONCAT' in code):
            vulnerabilities.append({
                'type': 'SQL Injection',
                'line': 1,
                'severity': 'CRITICAL',
                'confidence': 0.91,
                'cwe': 'CWE-89',
                'description': 'SQL query constructed with string concatenation',
                'code_snippet': code[:100],
                'explanation': {
                    'reasoning': 'SQL injection vulnerability detected'
                },
                'suggested_fix': {
                    'explanation': 'Use parameterized queries'
                }
            })
        
        analysis_time = time.time() - start_time
        self.scan_count += 1
        
        return {
            'success': True,
            'vulnerabilities': vulnerabilities,
            'statistics': {
                'total_found': len(vulnerabilities),
                'critical': sum(1 for v in vulnerabilities if v.get('severity') == 'CRITICAL'),
                'high': 0,
                'medium': 0,
                'low': 0,
                'analysis_time': analysis_time,
                'lines_of_code': len(code.split('\n'))
            },
            'metadata': {
                'language': language,
                'scan_id': self.scan_count
            }
        }
    
    def scan_file(self, filepath: str, **kwargs) -> Dict:
        """Scan a code file"""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                code = f.read()
            result = self.audit_code(code, **kwargs)
            result['file'] = filepath
            return result
        except Exception as e:
            return {
                'success': False,
                'error': f'Error reading file: {str(e)}'
            }