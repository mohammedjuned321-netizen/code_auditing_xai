"""
setup_models.py - Download and setup required models
"""

import os
import logging
from transformers import AutoTokenizer, AutoModel
from pathlib import Path

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def create_directories():
    """Create necessary directories"""
    dirs = ['models', 'datasets', 'logs', 'outputs']
    for d in dirs:
        os.makedirs(d, exist_ok=True)
        logger.info(f"✓ Created: {d}/")


def download_models():
    """Download required models"""
    models_to_download = [
        'microsoft/codebert-base',
        'microsoft/graphcodebert-base'
    ]
    
    for model_name in models_to_download:
        logger.info(f"Downloading: {model_name}")
        try:
            tokenizer = AutoTokenizer.from_pretrained(model_name)
            model = AutoModel.from_pretrained(model_name)
            logger.info(f"✓ Downloaded: {model_name}")
        except Exception as e:
            logger.error(f"✗ Error downloading {model_name}: {e}")


def main():
    logger.info("=" * 60)
    logger.info("Code Auditing XAI - Setup")
    logger.info("=" * 60)
    
    create_directories()
    download_models()
    
    logger.info("\n" + "=" * 60)
    logger.info("✅ Setup complete!")
    logger.info("=" * 60)
    logger.info("\nNext steps:")
    logger.info("1. Run: streamlit run app.py")
    logger.info("2. Or: python cli_audit.py --help")


if __name__ == '__main__':
    main()


# test_system.py - Test the system
"""
Test System
"""

def test_imports():
    """Test imports"""
    print("Testing imports...")
    try:
        from src import CodeAuditor
        print("✅ Imports successful")
        return True
    except Exception as e:
        print(f"❌ Import error: {e}")
        return False


def test_auditor():
    """Test auditor"""
    print("\nTesting auditor...")
    try:
        from src import CodeAuditor
        
        auditor = CodeAuditor()
        
        # Test code
        code = '''
import os
user_input = input("Enter filename: ")
os.system("cat " + user_input)
'''
        
        result = auditor.audit_code(code, language='python')
        
        if result['success']:
            print(f"✅ Auditor working: {len(result['vulnerabilities'])} vulnerabilities found")
            return True
        else:
            print("❌ Auditor failed")
            return False
    
    except Exception as e:
        print(f"❌ Auditor error: {e}")
        return False


def main():
    print("=" * 60)
    print("Code Auditing XAI - System Test")
    print("=" * 60)
    
    tests = [
        ("Imports", test_imports),
        ("Auditor", test_auditor)
    ]
    
    results = []
    for name, test_func in tests:
        success = test_func()
        results.append((name, success))
    
    print("\n" + "=" * 60)
    print("Test Results")
    print("=" * 60)
    
    for name, success in results:
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"{status} - {name}")
    
    passed = sum(1 for _, s in results if s)
    print(f"\n{passed}/{len(results)} tests passed")
    
    return 0 if passed == len(results) else 1


if __name__ == '__main__':
    import sys
    sys.exit(main())
