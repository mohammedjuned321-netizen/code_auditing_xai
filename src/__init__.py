"""Code Auditing XAI Package"""

__version__ = "1.0.0"

from .code_auditor import CodeAuditor
from .utils import load_config

__all__ = ['CodeAuditor', 'load_config']