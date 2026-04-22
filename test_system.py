#!/usr/bin/env python3
"""
Test System
Verify all components of the Code Auditing XAI system
"""

import sys
import logging

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger(__name__)


def test_imports():
    """Test if all modules can be imported"""
    logger.info("Testing imports...")
    
    try:
        from src import CodeAuditor
        from src.vulnerability_detector import VulnerabilityDetector
        from src.explainability import ExplainabilityEngine
        logger.info("  ✅ All imports successful")
        return True
    except ImportError as e:
        logger.error(f"  ❌ Import error: {e}")
        return False


def test_auditor_init():
    """Test auditor initialization"""
    logger.info("\nTesting auditor initialization...")
    
    try:
        from src import CodeAuditor
        auditor = CodeAuditor()
        logger.info("  ✅ Auditor initialized")
        return True
    except Exception as e:
        logger.error(f"  ❌ Initialization error: {e}")
        return False


def test_detection():
    """Test vulnerability detection"""
    logger.info("\nTesting vulnerability detection...")
    
    try:
        from src import CodeAuditor
        
        auditor = CodeAuditor()
        
        # Test code with command injection
        test_code = '''import os
user_input = input("Enter command: ")
os.system(user_input)  # Command injection vulnerability
'''
        
        result = auditor.audit_code(test_code, language='python')
        
        if result['success']:
            vulns = len(result['vulnerabilities'])
            logger.info(f"  ✅ Detection working ({vulns} vulnerabilities found)")
            
            if vulns > 0:
                logger.info(f"     Detected: {result['vulnerabilities'][0]['type']}")
            
            return True
        else:
            logger.error("  ❌ Detection failed")
            return False
    
    except Exception as e:
        logger.error(f"  ❌ Detection error: {e}")
        return False


def test_explainability():
    """Test explainability features"""
    logger.info("\nTesting explainability...")
    
    try:
        from src.explainability import ExplainabilityEngine
        
        explainer = ExplainabilityEngine()
        
        # Mock vulnerability
        vuln = {
            'type': 'SQL Injection',
            'line': 3,
            'confidence': 0.9
        }
        
        code = "query = 'SELECT * FROM users WHERE id = ' + user_id"
        
        explanation = explainer.explain(vuln, code, None)
        
        if explanation.get('reasoning'):
            logger.info("  ✅ Explainability working")
            return True
        else:
            logger.error("  ❌ No explanation generated")
            return False
    
    except Exception as e:
        logger.error(f"  ❌ Explainability error: {e}")
        return False


def main():
    """Run all tests"""
    logger.info("=" * 60)
    logger.info("Code Auditing XAI - System Test")
    logger.info("=" * 60)
    
    tests = [
        ("Imports", test_imports),
        ("Auditor Init", test_auditor_init),
        ("Detection", test_detection),
        ("Explainability", test_explainability)
    ]
    
    results = []
    for name, test_func in tests:
        success = test_func()
        results.append((name, success))
    
    # Summary
    logger.info("\n" + "=" * 60)
    logger.info("Test Summary")
    logger.info("=" * 60)
    
    for name, success in results:
        status = "✅ PASS" if success else "❌ FAIL"
        logger.info(f"{status} - {name}")
    
    passed = sum(1 for _, s in results if s)
    total = len(results)
    
    logger.info(f"\n{passed}/{total} tests passed")
    logger.info("=" * 60)
    
    if passed == total:
        logger.info("\n🎉 All tests passed! System is ready to use.")
        logger.info("\nNext steps:")
        logger.info("1. Run: streamlit run app.py")
        logger.info("2. Or: python cli_audit.py --help")
        return 0
    else:
        logger.error("\n⚠️  Some tests failed. Please check the errors above.")
        logger.error("\nTroubleshooting:")
        logger.error("1. Ensure all dependencies are installed: pip install -r requirements.txt")
        logger.error("2. Download models: python setup_models.py")
        return 1


if __name__ == '__main__':
    sys.exit(main())
