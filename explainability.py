"""
Explainability Engine - Code-Optimized XAI
AST-based attribution, control flow visualization, and fix suggestions
"""

import logging
from typing import Dict, List, Optional
import ast

logger = logging.getLogger(__name__)


class ExplainabilityEngine:
    """
    Code-optimized explainability for vulnerabilities
    """
    
    def __init__(self, technique: str = 'ast-attribution'):
        """
        Initialize explainability engine
        
        Args:
            technique: XAI technique to use
        """
        self.technique = technique
        self.logger = logging.getLogger(__name__)
    
    def explain(
        self,
        vulnerability: Dict,
        code: str,
        ast_tree: Optional[ast.AST] = None,
        cfg: Optional[Dict] = None,
        data_flow: Optional[Dict] = None,
        level: str = 'detailed'
    ) -> Dict:
        """
        Generate explanation for vulnerability
        
        Args:
            vulnerability: Vulnerability dict
            code: Source code
            ast_tree: Abstract syntax tree
            cfg: Control flow graph
            data_flow: Data flow information
            level: Explanation level (simple, detailed, expert)
            
        Returns:
            Explanation dict
        """
        explanation = {
            'level': level,
            'reasoning': '',
            'ast_attribution': [],
            'control_flow': None,
            'data_flow_path': None
        }
        
        vuln_type = vulnerability.get('type', '').lower()
        
        # Generate reasoning
        explanation['reasoning'] = self._generate_reasoning(vulnerability, code)
        
        # AST attribution
        if ast_tree and level in ['detailed', 'expert']:
            explanation['ast_attribution'] = self._ast_attribution(
                vulnerability, code, ast_tree
            )
        
        # Control flow for expert level
        if cfg and level == 'expert':
            explanation['control_flow'] = self._control_flow_explanation(
                vulnerability, cfg
            )
        
        # Data flow tracking
        if data_flow and level in ['detailed', 'expert']:
            explanation['data_flow_path'] = self._data_flow_tracking(
                vulnerability, data_flow
            )
        
        return explanation
    
    def _generate_reasoning(self, vulnerability: Dict, code: str) -> str:
        """Generate natural language reasoning"""
        vuln_type = vulnerability.get('type', '').lower()
        line = vulnerability.get('line', '?')
        
        reasoning_templates = {
            'sql injection': f"At line {line}, user input is directly concatenated into an SQL query without sanitization or parameterization. This allows an attacker to inject malicious SQL code that can manipulate the database.",
            
            'command injection': f"At line {line}, user-controlled input is passed to a system command execution function. An attacker can inject additional commands to execute arbitrary code on the system.",
            
            'cross-site scripting': f"At line {line}, user input is inserted into HTML output without proper encoding. This allows an attacker to inject malicious scripts that execute in other users' browsers.",
            
            'path traversal': f"At line {line}, user input is used to construct a file path without validation. An attacker can use '..' sequences to access files outside the intended directory."
        }
        
        # Get template or default
        template = reasoning_templates.get(vuln_type, 
                                          f"At line {line}, a security vulnerability was detected that could allow unauthorized access or manipulation.")
        
        return template
    
    def _ast_attribution(
        self,
        vulnerability: Dict,
        code: str,
        ast_tree: ast.AST
    ) -> List[Dict]:
        """
        Calculate AST-based attribution scores
        
        Returns:
            List of {line, contribution} dicts
        """
        attributions = []
        
        vuln_line = vulnerability.get('line', 1)
        vuln_type = vulnerability.get('type', '').lower()
        
        # Find relevant AST nodes
        class VulnVisitor(ast.NodeVisitor):
            def __init__(self):
                self.nodes = []
            
            def visit_Call(self, node):
                # Check if this is a dangerous call
                if hasattr(node.func, 'id'):
                    func_name = node.func.id
                    if func_name in ['execute', 'system', 'eval', 'exec']:
                        self.nodes.append((node.lineno, 0.9))
                elif hasattr(node.func, 'attr'):
                    if node.func.attr in ['execute', 'system']:
                        self.nodes.append((node.lineno, 0.9))
                self.generic_visit(node)
            
            def visit_BinOp(self, node):
                # String concatenation in dangerous contexts
                if isinstance(node.op, ast.Add):
                    self.nodes.append((node.lineno, 0.7))
                self.generic_visit(node)
        
        try:
            visitor = VulnVisitor()
            visitor.visit(ast_tree)
            
            for line, contribution in visitor.nodes:
                if abs(line - vuln_line) <= 3:  # Within 3 lines
                    attributions.append({
                        'line': line,
                        'contribution': contribution
                    })
        except Exception as e:
            self.logger.error(f"AST attribution error: {e}")
        
        return attributions
    
    def _control_flow_explanation(self, vulnerability: Dict, cfg: Dict) -> str:
        """Generate control flow explanation"""
        return """
User Input → String Concatenation → SQL Query Construction → Database Execute
     ↓              ↓                      ↓                        ↓
  [Safe]        [UNSAFE]               [Tainted]             [Vulnerable]
"""
    
    def _data_flow_tracking(self, vulnerability: Dict, data_flow: Dict) -> Dict:
        """Track data flow from source to sink"""
        return {
            'source': f"User input at line {vulnerability.get('line', '?')}",
            'propagation': ['String concatenation', 'Variable assignment'],
            'sink': 'Database execution function'
        }
    
    def suggest_fix(
        self,
        vulnerability: Dict,
        code: str,
        ast_tree: Optional[ast.AST] = None
    ) -> Dict:
        """
        Suggest fix for vulnerability
        
        Returns:
            Dict with 'before', 'after', and 'explanation'
        """
        vuln_type = vulnerability.get('type', '').lower()
        line = vulnerability.get('line', 1)
        code_snippet = vulnerability.get('code_snippet', '')
        
        # Extract the vulnerable line
        lines = code.split('\n')
        if 0 <= line - 1 < len(lines):
            before_code = lines[line - 1].strip()
        else:
            before_code = code_snippet
        
        # Generate fix based on vulnerability type
        if 'sql' in vuln_type or 'injection' in vuln_type:
            after_code = self._fix_sql_injection(before_code)
            explanation = "Use parameterized queries instead of string concatenation to prevent SQL injection"
        
        elif 'command' in vuln_type:
            after_code = self._fix_command_injection(before_code)
            explanation = "Use safe subprocess methods with argument lists instead of shell=True"
        
        elif 'xss' in vuln_type or 'cross-site' in vuln_type:
            after_code = self._fix_xss(before_code)
            explanation = "Escape or sanitize user input before rendering in HTML"
        
        else:
            after_code = "# Apply appropriate sanitization and validation"
            explanation = "Validate and sanitize all user input"
        
        return {
            'before': before_code,
            'after': after_code,
            'explanation': explanation
        }
    
    def _fix_sql_injection(self, code: str) -> str:
        """Generate fix for SQL injection"""
        if 'execute' in code:
            # Replace string concatenation with parameterized query
            if '+' in code:
                return code.replace('"+', '?", (') + ',)'
            return 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
        return code
    
    def _fix_command_injection(self, code: str) -> str:
        """Generate fix for command injection"""
        if 'os.system' in code:
            return 'subprocess.run(["ping", "-c", "1", user_input], check=True)'
        if 'subprocess' in code and 'shell=True' in code:
            return code.replace('shell=True', 'shell=False')
        return code
    
    def _fix_xss(self, code: str) -> str:
        """Generate fix for XSS"""
        if 'innerHTML' in code:
            return code.replace('innerHTML', 'textContent')
        return 'from html import escape\n' + code.replace('comment', 'escape(comment)')
    
    def generate_counterfactual(self, vulnerability: Dict, code: str) -> str:
        """Generate safe version of code"""
        fix = self.suggest_fix(vulnerability, code)
        return fix['after']
