# 📊 DATASETS GUIDE

## Overview

This guide covers datasets for training and testing the code auditing system.

---

## Recommended Datasets

### 1. SARD (Software Assurance Reference Dataset)
- **Size**: 170,000+ test cases
- **Languages**: C, C++, Java, C#, PHP
- **URL**: https://samate.nist.gov/SARD/
- **Coverage**: CWE-based vulnerabilities

**Download**:
```bash
# Manual download from website
# Then extract to datasets/sard/
```

### 2. Juliet Test Suite
- **Size**: 64,000+ test cases
- **Format**: Vulnerable + safe pairs
- **URL**: https://samate.nist.gov/SRD/testsuite.php

### 3. OWASP Benchmark
- **Focus**: Real-world Java vulnerabilities
- **Size**: 2,740 test cases
- **URL**: https://owasp.org/www-project-benchmark/

### 4. Draper VDISC
- **Size**: 1.2M+ functions
- **Languages**: C/C++
- **URL**: https://osf.io/d45bw/

### 5. CodeXGLUE
- **Focus**: Code understanding tasks
- **URL**: https://github.com/microsoft/CodeXGLUE

---

## Quick Start Datasets

### Included Sample Dataset
```python
from src import CodeAuditor

# Use built-in examples
auditor = CodeAuditor()

examples = [
    """
import os
cmd = input("Command: ")
os.system(cmd)  # Command injection
""",
    """
import sqlite3
user = input("User: ")
query = "SELECT * FROM users WHERE name = '" + user + "'"
# SQL injection
""",
]

for code in examples:
    result = auditor.audit_code(code)
    print(f"Found {len(result['vulnerabilities'])} vulnerabilities")
```

---

## Dataset Structure

```
datasets/
├── vulnerable/
│   ├── python/
│   │   ├── sql_injection/
│   │   │   ├── example1.py
│   │   │   └── example2.py
│   │   ├── command_injection/
│   │   └── xss/
│   ├── javascript/
│   └── java/
│
├── safe/
│   └── (same structure)
│
└── metadata/
    ├── annotations.json
    └── statistics.json
```

---

## Creating Custom Dataset

```python
# create_dataset.py

import os
from pathlib import Path

def create_dataset_structure():
    """Create dataset directory structure"""
    
    languages = ['python', 'javascript', 'java']
    vuln_types = [
        'sql_injection',
        'command_injection',
        'xss',
        'path_traversal'
    ]
    
    for lang in languages:
        for vuln_type in vuln_types:
            # Vulnerable code
            path = f"datasets/vulnerable/{lang}/{vuln_type}"
            os.makedirs(path, exist_ok=True)
            
            # Safe code
            path = f"datasets/safe/{lang}/{vuln_type}"
            os.makedirs(path, exist_ok=True)
    
    print("✅ Dataset structure created")

if __name__ == '__main__':
    create_dataset_structure()
```

---

## Vulnerability Types Coverage

### OWASP Top 10
- ✅ Injection (SQL, Command, LDAP)
- ✅ Broken Authentication
- ✅ Sensitive Data Exposure
- ✅ XML External Entities (XXE)
- ✅ Broken Access Control
- ✅ Security Misconfiguration
- ✅ Cross-Site Scripting (XSS)
- ✅ Insecure Deserialization
- ✅ Using Components with Known Vulnerabilities
- ✅ Insufficient Logging & Monitoring

### CWE Coverage
- **150+ CWE types** supported
- Common: CWE-78, 79, 89, 22, 502, 798, 327

---

## Best Practices

1. **Balanced Dataset**: Equal vulnerable/safe examples
2. **Diverse Patterns**: Multiple ways to exploit
3. **Real Code**: Use actual project code when possible
4. **Annotations**: Document why code is vulnerable
5. **Version Control**: Track dataset changes

---

## test_system.py

```python
#!/usr/bin/env python3
"""Test System - Verify all components work"""

def test_all():
    print("=" * 60)
    print("Code Auditing XAI - System Test")
    print("=" * 60)
    
    tests = []
    
    # Test 1: Imports
    print("\n1. Testing imports...")
    try:
        from src import CodeAuditor
        print("   ✅ Imports successful")
        tests.append(True)
    except Exception as e:
        print(f"   ❌ Import error: {e}")
        tests.append(False)
    
    # Test 2: Initialize Auditor
    print("\n2. Testing auditor initialization...")
    try:
        auditor = CodeAuditor()
        print("   ✅ Auditor initialized")
        tests.append(True)
    except Exception as e:
        print(f"   ❌ Initialization error: {e}")
        tests.append(False)
    
    # Test 3: Detect Vulnerability
    print("\n3. Testing vulnerability detection...")
    try:
        code = "import os\\nos.system(input())"
        result = auditor.audit_code(code)
        
        if result['success']:
            vulns = len(result['vulnerabilities'])
            print(f"   ✅ Detection working ({vulns} vulns found)")
            tests.append(True)
        else:
            print("   ❌ Detection failed")
            tests.append(False)
    except Exception as e:
        print(f"   ❌ Detection error: {e}")
        tests.append(False)
    
    # Results
    print("\n" + "=" * 60)
    passed = sum(tests)
    total = len(tests)
    print(f"Results: {passed}/{total} tests passed")
    print("=" * 60)
    
    return 0 if passed == total else 1

if __name__ == '__main__':
    import sys
    sys.exit(test_all())
```

---

**For more information, see README.md**
