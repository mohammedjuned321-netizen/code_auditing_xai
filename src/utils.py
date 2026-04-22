"""Utility Functions"""

import logging

logger = logging.getLogger(__name__)


class CodeParser:
    """Parse code"""
    def parse(self, code, language):
        return {'success': True, 'ast': None, 'cfg': None, 'data_flow': None}


class FalsePositiveFilter:
    """Filter false positives"""
    def __init__(self, threshold=0.8):
        self.threshold = threshold
        self.false_positives = []
    
    def filter(self, vulnerabilities, code, ast, context):
        return vulnerabilities
    
    def add_false_positive(self, vuln):
        self.false_positives.append(vuln)


class EnsembleDetector:
    """Ensemble of models"""
    def __init__(self, models, voting_strategy='confidence'):
        self.models = models
        self.voting_strategy = voting_strategy
    
    def aggregate(self, vulnerabilities, code, ast):
        return vulnerabilities


def load_config(path='config.yaml'):
    """Load configuration"""
    return {}


def normalize_confidence(confidence):
    """Normalize confidence to [0, 1]"""
    return max(0.0, min(1.0, confidence))


def calculate_severity(vuln_type, confidence, exploitability):
    """Calculate severity level"""
    score = confidence * 0.5 + exploitability * 0.5
    if score >= 0.8:
        return 'CRITICAL'
    elif score >= 0.6:
        return 'HIGH'
    elif score >= 0.4:
        return 'MEDIUM'
    else:
        return 'LOW'


def format_code(code, language):
    """Format code for display"""
    return code


def get_severity_color(severity):
    """Get color for severity"""
    colors = {
        'CRITICAL': '#d32f2f',
        'HIGH': '#f57c00',
        'MEDIUM': '#fbc02d',
        'LOW': '#388e3c'
    }
    return colors.get(severity, '#666')