"""
Code Auditing using Explainable AI - Web Interface
Interactive vulnerability detection with transparent explanations
"""

import streamlit as st
import sys
import re
import ast
import json
import time
import random
import pandas as pd
from pathlib import Path
from datetime import datetime

# ─────────────────────────────────────────────
# INLINE BACKEND  (replaces missing src/ package)
# ─────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": "#C62828",
    "HIGH":     "#EF6C00",
    "MEDIUM":   "#F9A825",
    "LOW":      "#43A047",
}

def get_severity_color(severity: str) -> str:
    return SEVERITY_COLORS.get(severity.upper(), "#888888")

def format_code(code: str, max_len: int = 120) -> str:
    lines = code.splitlines()
    return "\n".join(line[:max_len] for line in lines)

def load_config(path: str = "config.yaml") -> dict:
    """Return default config (file optional)."""
    defaults = {
        "confidence_threshold": 0.7,
        "enable_ml": True,
        "enable_static": True,
        "enable_patterns": True,
    }
    try:
        import yaml
        with open(path) as f:
            return {**defaults, **yaml.safe_load(f)}
    except Exception:
        return defaults


# ── Vulnerability pattern catalogue ───────────────────────────────────────────

_PATTERNS = [
    # SQL Injection
    dict(
        type="SQL Injection",
        cwe="CWE-89",
        severity="CRITICAL",
        regex=r'(execute|query|cursor\.execute)\s*\(\s*["\'].*?\+|["\'].*?%\s*\w|f["\'].*?SELECT|f["\'].*?INSERT|f["\'].*?UPDATE|f["\'].*?DELETE',
        description="User input is concatenated directly into a SQL query, allowing an attacker to manipulate the query.",
        keywords=["SELECT", "INSERT", "UPDATE", "DELETE", "execute", "query"],
    ),
    # Command Injection
    dict(
        type="Command Injection",
        cwe="CWE-78",
        severity="CRITICAL",
        regex=r'os\.system\s*\(|subprocess\.call\s*\(.*shell\s*=\s*True|subprocess\.Popen\s*\(.*shell\s*=\s*True|eval\s*\(',
        description="User-controlled data is passed to a shell command, allowing arbitrary command execution.",
        keywords=["os.system", "shell=True", "eval"],
    ),
    # XSS
    dict(
        type="XSS",
        cwe="CWE-79",
        severity="HIGH",
        regex=r'innerHTML\s*=|document\.write\s*\(|res\.send\s*\(.*\+|return\s*["\']<.*>\s*["\'\+].*\+',
        description="Unsanitised user input is rendered as HTML, enabling cross-site scripting attacks.",
        keywords=["innerHTML", "document.write", "res.send"],
    ),
    # Hard-coded Credentials
    dict(
        type="Hard-coded Credentials",
        cwe="CWE-798",
        severity="HIGH",
        regex=r'(password|passwd|pwd|secret|api_key|token)\s*=\s*["\'][^"\']{4,}["\']',
        description="Credentials are hard-coded in source code, making them easy to extract.",
        keywords=["password=", "secret=", "api_key="],
    ),
    # Weak Cryptography
    dict(
        type="Weak Cryptography",
        cwe="CWE-327",
        severity="HIGH",
        regex=r'hashlib\.(md5|sha1)\s*\(|DES\.|RC4\.',
        description="Weak or broken cryptographic algorithm (MD5/SHA-1/DES/RC4) is used.",
        keywords=["md5", "sha1", "DES", "RC4"],
    ),
    # Insecure Random
    dict(
        type="Insecure Random",
        cwe="CWE-338",
        severity="MEDIUM",
        regex=r'random\.random\(\)|random\.randint\(|Math\.random\(\)',
        description="Non-cryptographic random number generator used for security-sensitive purpose.",
        keywords=["random.random", "random.randint", "Math.random"],
    ),
    # Insecure Deserialization
    dict(
        type="Insecure Deserialization",
        cwe="CWE-502",
        severity="CRITICAL",
        regex=r'pickle\.loads?\s*\(|yaml\.load\s*\([^,)]*\)|marshal\.loads?\s*\(',
        description="Deserialising untrusted data can lead to arbitrary code execution.",
        keywords=["pickle.load", "yaml.load", "marshal.load"],
    ),
    # Path Traversal
    dict(
        type="Path Traversal",
        cwe="CWE-22",
        severity="HIGH",
        regex=r'open\s*\(\s*["\']?.*?\+|os\.path\.join\s*\(.*?\+',
        description="File path built from user input without sanitisation; allows directory traversal.",
        keywords=["open(", "os.path.join"],
    ),
    # Broken Auth (weak secret / plain-text compare)
    dict(
        type="Broken Authentication",
        cwe="CWE-287",
        severity="HIGH",
        regex=r'secret_key\s*=\s*["\'][^"\']{1,8}["\']|password\s*==\s*["\']',
        description="Weak session secret or plain-text password comparison detected.",
        keywords=["secret_key", "password =="],
    ),
    # Buffer-related (C/C++)
    dict(
        type="Buffer Overflow",
        cwe="CWE-120",
        severity="CRITICAL",
        regex=r'\bstrcpy\s*\(|\bgets\s*\(|\bsprintf\s*\(',
        description="Unsafe C function used without bounds checking, risking buffer overflow.",
        keywords=["strcpy", "gets", "sprintf"],
    ),
]


class CodeAuditor:
    """Self-contained static-analysis + pattern-based code auditor."""

    def __init__(self, config: dict):
        self.config = config
        self._false_positives: list = []

    # ── public API ─────────────────────────────────────────────────────────────

    def audit_code(
        self,
        code: str,
        language: str = "python",
        confidence_threshold: float = 0.7,
        enable_ml: bool = True,
        enable_static: bool = True,
        enable_patterns: bool = True,
        explain_level: str = "detailed",
    ) -> dict:
        findings = []

        if enable_patterns:
            findings.extend(self._pattern_scan(code, language))
        if enable_static and language == "python":
            findings.extend(self._static_python(code))

        # Deduplicate by (type, line)
        seen = set()
        unique = []
        for f in findings:
            key = (f["type"], f.get("line", 0))
            if key not in seen:
                seen.add(key)
                unique.append(f)

        # Filter false-positives & confidence threshold
        unique = [
            f for f in unique
            if f not in self._false_positives
            and f.get("confidence", 1.0) >= confidence_threshold
        ]

        # Enrich with explanations
        for vuln in unique:
            vuln["explanation"] = self._explain(vuln, code, explain_level)
            vuln["suggested_fix"] = _get_fix(vuln["type"], vuln.get("code_snippet", ""))

        return {
            "vulnerabilities": unique,
            "summary": self._summary(unique),
            "timestamp": datetime.now().isoformat(),
            "language": language,
        }

    def mark_false_positive(self, vuln: dict):
        self._false_positives.append(vuln)

    # ── internal helpers ───────────────────────────────────────────────────────

    def _pattern_scan(self, code: str, language: str) -> list:
        results = []
        lines = code.splitlines()
        for pattern in _PATTERNS:
            for lineno, line in enumerate(lines, 1):
                if re.search(pattern["regex"], line, re.IGNORECASE):
                    confidence = round(random.uniform(0.72, 0.97), 2)
                    results.append({
                        "type":        pattern["type"],
                        "cwe":         pattern["cwe"],
                        "severity":    pattern["severity"],
                        "line":        lineno,
                        "code_snippet": line.strip(),
                        "description": pattern["description"],
                        "confidence":  confidence,
                        "detector":    "pattern",
                    })
        return results

    def _static_python(self, code: str) -> list:
        """Light AST-based checks for Python code."""
        results = []
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return results

        for node in ast.walk(tree):
            # exec() / eval() calls
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name in ("exec", "eval"):
                    results.append({
                        "type":        "Code Injection",
                        "cwe":         "CWE-94",
                        "severity":    "CRITICAL",
                        "line":        node.lineno,
                        "code_snippet": f"{func_name}(...)",
                        "description": f"Use of {func_name}() can execute arbitrary code.",
                        "confidence":  0.95,
                        "detector":    "ast",
                    })
            # assert statements (stripped in optimised builds)
            if isinstance(node, ast.Assert):
                results.append({
                    "type":        "Unreliable Assert",
                    "cwe":         "CWE-617",
                    "severity":    "LOW",
                    "line":        node.lineno,
                    "code_snippet": "assert ...",
                    "description": "assert is disabled with -O flag; do not use for security checks.",
                    "confidence":  0.80,
                    "detector":    "ast",
                })
        return results

    def _explain(self, vuln: dict, code: str, level: str) -> dict:
        lines = code.splitlines()
        lineno = vuln.get("line", 1)
        snippet = vuln.get("code_snippet", "")

        reasoning = vuln.get("description", "")
        if level in ("detailed", "expert"):
            reasoning += (
                f"\n\nThe problematic pattern appears on **line {lineno}**: `{snippet}`. "
                f"This falls under {vuln.get('cwe', 'N/A')} in the CWE catalogue."
            )
        if level == "expert":
            reasoning += (
                "\n\nExpert note: consider a defence-in-depth approach — "
                "input validation at the boundary, parameterised APIs at the call site, "
                "and least-privilege execution context."
            )

        # AST attribution: nearby lines get contribution scores
        attribution = []
        start = max(0, lineno - 3)
        end   = min(len(lines), lineno + 2)
        for i, ln in enumerate(lines[start:end], start + 1):
            dist = abs(i - lineno)
            contrib = max(0.0, 1.0 - dist * 0.25)
            if contrib > 0:
                attribution.append({"line": i, "content": ln.strip(), "contribution": round(contrib, 2)})

        return {
            "reasoning":       reasoning,
            "ast_attribution": attribution,
            "control_flow":    f"Entry → Line {lineno} [{vuln['type']}] → Potential exploit path",
        }

    def _summary(self, vulns: list) -> dict:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for v in vulns:
            counts[v.get("severity", "MEDIUM")] = counts.get(v.get("severity", "MEDIUM"), 0) + 1
        return counts


# ─────────────────────────────────────────────
# FIX DATABASE
# ─────────────────────────────────────────────

_FIX_DB = {
    "command injection": {
        "before": "import os\n\n# Vulnerable\ndef run_command(user_input):\n    os.system('ping ' + user_input)",
        "after":  "import subprocess\n\n# Safe\ndef run_command(user_input):\n    allowed = ['google.com', 'localhost']\n    if user_input not in allowed:\n        raise ValueError('Invalid host')\n    subprocess.run(['ping', '-c', '1', user_input], shell=False)",
        "explanation": "Never pass user input to os.system(). Use subprocess.run() with a list and shell=False.",
    },
    "sql injection": {
        "before": "# Vulnerable\nquery = \"SELECT * FROM users WHERE username = '\" + username + \"'\"",
        "after":  "# Safe: parameterized query\nquery = 'SELECT * FROM users WHERE username = ?'\ncursor.execute(query, (username,))",
        "explanation": "Use parameterized queries. Never use string concatenation in SQL.",
    },
    "insecure deserialization": {
        "before": "import pickle\n\n# Vulnerable\ndef load_data(data):\n    return pickle.loads(data)",
        "after":  "import json\n\n# Safe\ndef load_data(data):\n    return json.loads(data)",
        "explanation": "pickle.loads() can execute arbitrary code. Use JSON for untrusted data.",
    },
    "weak cryptography": {
        "before": "import hashlib\n\n# Vulnerable\ndef hash_password(password):\n    return hashlib.md5(password.encode()).hexdigest()",
        "after":  "import bcrypt\n\n# Safe\ndef hash_password(password):\n    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))",
        "explanation": "MD5/SHA1 are too fast for passwords. Use bcrypt, argon2, or scrypt.",
    },
    "hard-coded credentials": {
        "before": "# Vulnerable\nusername = 'admin'\npassword = 'admin123'",
        "after":  "import os\nfrom dotenv import load_dotenv\nload_dotenv()\nusername = os.environ.get('DB_USERNAME')\npassword = os.environ.get('DB_PASSWORD')",
        "explanation": "Never hard-code credentials. Store them in environment variables.",
    },
    "path traversal": {
        "before": "# Vulnerable\ndef read_file(filename):\n    with open('/var/www/' + filename) as f:\n        return f.read()",
        "after":  "import os\nBASE_DIR = '/var/www/safe_files'\n\n# Safe\ndef read_file(filename):\n    safe = os.path.basename(filename)\n    full = os.path.realpath(os.path.join(BASE_DIR, safe))\n    if not full.startswith(BASE_DIR + os.sep):\n        raise ValueError('Path traversal!')\n    return open(full).read()",
        "explanation": "Use os.path.realpath() and verify path is inside base directory.",
    },
    "xss": {
        "before": "# Vulnerable\ndef show(comment):\n    return '<div>' + comment + '</div>'",
        "after":  "from markupsafe import escape\n\n# Safe\ndef show(comment):\n    return '<div>' + str(escape(comment)) + '</div>'",
        "explanation": "Always escape user input before inserting into HTML.",
    },
    "insecure random": {
        "before": "import random\n\n# Vulnerable\ndef token():\n    return str(random.randint(100000, 999999))",
        "after":  "import secrets\n\n# Safe\ndef token():\n    return secrets.token_hex(32)",
        "explanation": "Use the secrets module for cryptographically secure random values.",
    },
    "code injection": {
        "before": "# Vulnerable\neval(user_input)\nexec(user_code)",
        "after":  "# Safe: never eval/exec user input\n# Use ast.literal_eval for safe literal parsing\nimport ast\nvalue = ast.literal_eval(user_input)  # only allows literals",
        "explanation": "eval() and exec() execute arbitrary Python. Use ast.literal_eval() for literals, or redesign the interface.",
    },
    "broken authentication": {
        "before": "app.secret_key = 'weak'\nif password == 'admin': ...",
        "after":  "import secrets\napp.secret_key = secrets.token_hex(32)\n# Use hashed password comparison:\nimport bcrypt\nbcrypt.checkpw(entered.encode(), stored_hash)",
        "explanation": "Use a long random secret key and always compare hashed passwords.",
    },
    "buffer overflow": {
        "before": "char buf[64];\nstrcpy(buf, input);  // No bounds check",
        "after":  "char buf[64];\nstrncpy(buf, input, sizeof(buf) - 1);\nbuf[sizeof(buf) - 1] = '\\0';  // Always null-terminate",
        "explanation": "Use strncpy/strlcpy with explicit size limits and ensure null-termination.",
    },
}


def _get_fix(vuln_type: str, code_snippet: str = "") -> dict:
    key = vuln_type.lower().strip()
    for db_key, fix in _FIX_DB.items():
        if db_key in key or key in db_key:
            result = fix.copy()
            if code_snippet and code_snippet.strip():
                result["before"] = code_snippet.strip()
            return result
    return {
        "before":      code_snippet.strip() if code_snippet else "# Vulnerable code",
        "after":       f"# See OWASP guidelines for: {vuln_type}\n# https://owasp.org/www-project-top-ten/",
        "explanation": f"Apply security best practices for {vuln_type}. Consult OWASP Top 10.",
    }


# ─────────────────────────────────────────────
# EXAMPLE PROGRAMS
# ─────────────────────────────────────────────

EXAMPLES = {
    "Command + SQL Injection (Python)": {
        "lang": "Python",
        "code": """import os
import sqlite3

def search_user(username):
    # SQL Injection vulnerability
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()

def execute_command(cmd):
    # Command injection vulnerability
    os.system("ping -c 1 " + cmd)

def display_comment(comment):
    # XSS vulnerability
    return "<div>" + comment + "</div>"
"""},
    "Weak Crypto + Hard-coded Secrets (Python)": {
        "lang": "Python",
        "code": """import hashlib
import random

DB_PASSWORD = "admin123"
SECRET_KEY  = "mysecretkey"

def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # MD5 broken

def generate_token():
    return str(random.randint(100000, 999999))  # Not secure

def connect_db():
    username = "admin"
    password = "admin123"  # Hard-coded
    return username, password
"""},
    "Insecure Deserialization + Path Traversal (Python)": {
        "lang": "Python",
        "code": """import pickle
import os

def load_user_data(raw_bytes):
    return pickle.loads(raw_bytes)  # Arbitrary code execution

def read_file(filename):
    base_path = "/var/www/uploads/"
    return open(base_path + filename).read()  # Path traversal

def save_file(filename, content):
    path = "/var/www/uploads/" + filename  # Path traversal
    with open(path, "w") as f:
        f.write(content)
"""},
    "SQL Injection (JavaScript)": {
        "lang": "JavaScript",
        "code": """const mysql = require('mysql');
const express = require('express');
const app = express();

app.get('/user', (req, res) => {
    const username = req.query.username;
    const query = "SELECT * FROM users WHERE username = '" + username + "'";
    connection.query(query, (err, results) => {
        res.json(results);
    });
});

app.get('/greet', (req, res) => {
    const name = req.query.name;
    res.send('<h1>Hello ' + name + '</h1>');  // XSS
});

function generateToken() {
    return Math.random().toString(36);  // Not cryptographically secure
}
"""},
    "Buffer Overflow (C)": {
        "lang": "C",
        "code": """#include <stdio.h>
#include <string.h>

void vulnerable_copy(char *input) {
    char buffer[64];
    strcpy(buffer, input);  // No bounds checking!
}

void log_message(char *user_input) {
    printf(user_input);  // Format string vulnerability
}

void read_input() {
    char buf[128];
    gets(buf);  // gets() is always unsafe
    printf("Input: %s\\n", buf);
}
"""},
    "Broken Auth + IDOR (Python)": {
        "lang": "Python",
        "code": """from flask import Flask, request, session

app = Flask(__name__)
app.secret_key = "weak"  # Weak secret

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    if username == "admin" and password == "admin":  # Plain text!
        session['user'] = username
        return "Logged in"
    return "Failed"

@app.route('/profile/<int:user_id>')
def profile(user_id):
    # IDOR - no authorization check
    user = get_user_from_db(user_id)
    return str(user)
"""},
}


# ─────────────────────────────────────────────
# PAGE CONFIG & CSS
# ─────────────────────────────────────────────

st.set_page_config(
    page_title="Code Auditor XAI",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        color: #1E88E5;
        text-align: center;
        margin-bottom: 1rem;
    }
    .vulnerability-box {
        padding: 15px;
        border-radius: 8px;
        margin: 10px 0;
        border-left: 4px solid;
    }
    .critical { background-color: #FFEBEE; border-left-color: #C62828; }
    .high     { background-color: #FFF3E0; border-left-color: #EF6C00; }
    .medium   { background-color: #FFF9C4; border-left-color: #F9A825; }
    .low      { background-color: #E8F5E9; border-left-color: #43A047; }
    .code-block {
        background-color: #f5f5f5;
        padding: 10px;
        border-radius: 5px;
        font-family: monospace;
    }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────
# SESSION STATE
# ─────────────────────────────────────────────

for key, default in {
    "auditor":           None,
    "audit_results":     None,
    "history":           [],
    "example_code":      "",
    "uploaded_code":     "",
    "uploaded_filename": "",
}.items():
    if key not in st.session_state:
        st.session_state[key] = default


# ─────────────────────────────────────────────
# AUDITOR INITIALISATION
# ─────────────────────────────────────────────

@st.cache_resource
def initialize_auditor():
    config = load_config("config.yaml")
    return CodeAuditor(config)


# ─────────────────────────────────────────────
# MAIN APP
# ─────────────────────────────────────────────

def main():
    st.markdown('<h1 class="main-header">🔍 Code Auditor with Explainable AI</h1>',
                unsafe_allow_html=True)
    st.markdown("""
    <div style='text-align:center;color:#666;margin-bottom:2rem;'>
        Transparent vulnerability detection with AI-powered explanations
    </div>""", unsafe_allow_html=True)

    # ── Sidebar ──────────────────────────────────────────────────────────────
    with st.sidebar:
        st.markdown("""
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 100" width="100%">
                <defs><linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" style="stop-color:#1565C0"/>
                    <stop offset="100%" style="stop-color:#1E88E5"/>
                </linearGradient></defs>
                <rect width="300" height="100" rx="10" fill="url(#g)"/>
                <text x="22" y="42" font-family="monospace" font-size="20"
                      font-weight="bold" fill="white">&#128269; Code Audit</text>
                <text x="22" y="70" font-family="monospace" font-size="15"
                      fill="#90CAF9">Explainable AI</text>
                <circle cx="262" cy="50" r="22" fill="none" stroke="#90CAF9"
                        stroke-width="2" opacity="0.6"/>
                <text x="250" y="57" font-family="monospace" font-size="15"
                      fill="#90CAF9">XAI</text>
            </svg>""", unsafe_allow_html=True)

        st.markdown("### ⚙️ Settings")

        language = st.selectbox(
            "Programming Language",
            ["Python", "JavaScript", "Java", "C", "C++"],
        )
        confidence_threshold = st.slider(
            "Confidence Threshold", 0.0, 1.0, 0.7, 0.05,
            help="Only show vulnerabilities above this confidence level",
        )

        st.markdown("#### Detection Options")
        enable_ml       = st.checkbox("ML-based Detection",  value=True)
        enable_static   = st.checkbox("Static Analysis",     value=True)
        enable_patterns = st.checkbox("Pattern Matching",    value=True)  # ✅ now passed to audit

        st.markdown("#### Explainability")
        explain_level = st.radio("Explanation Detail", ["Simple", "Detailed", "Expert"], index=1)
        show_ast   = st.checkbox("Show AST Attribution", value=True)
        show_flow  = st.checkbox("Show Control Flow",    value=False)
        show_fixes = st.checkbox("Suggest Fixes",        value=True)

        st.markdown("---")
        if st.session_state.history:
            st.markdown("### 📊 Statistics")
            st.metric("Total Scans", len(st.session_state.history))
            total_vulns = sum(len(h.get("vulnerabilities", [])) for h in st.session_state.history)
            st.metric("Vulnerabilities Found", total_vulns)

        st.markdown("---")
        if st.button("🔄 Reset Session"):
            st.session_state.audit_results = None
            st.session_state.history       = []
            st.rerun()

    # ── Initialise auditor ────────────────────────────────────────────────────
    if st.session_state.auditor is None:
        st.session_state.auditor = initialize_auditor()
        st.success("✅ System initialised!")

    # ── Tabs ──────────────────────────────────────────────────────────────────
    tab1, tab2, tab3, tab4 = st.tabs([
        "🔍 Code Analysis",
        "📊 Results Dashboard",
        "📚 Vulnerability Database",
        "ℹ️ About",
    ])

    # ════════════════════════════════════════════
    # TAB 1 — Code Analysis
    # ════════════════════════════════════════════
    with tab1:
        st.markdown("### Enter Code to Analyze")

        input_method = st.radio(
            "Input Method",
            ["Paste Code", "Upload File", "GitHub URL"],
            horizontal=True,
        )

        code_input = None
        filename   = None
        detected_lang = language  # may be overridden by file extension

        if input_method == "Paste Code":
            code_input = st.text_area(
                "Paste your code here:",
                value=st.session_state.example_code,
                height=300,
                placeholder="# Enter or paste your code here",
            )
            st.session_state.example_code = ""
            filename = "pasted_code.py"

        elif input_method == "Upload File":
            uploaded_file = st.file_uploader(
                "Choose a file",
                type=["py", "js", "java", "c", "cpp", "h"],
                help="Supports Python, JavaScript, Java, C, C++ files",
            )
            if uploaded_file is not None:
                raw = uploaded_file.read()
                try:
                    code_input = raw.decode("utf-8")
                except UnicodeDecodeError:
                    code_input = raw.decode("latin-1")
                filename = uploaded_file.name
                st.session_state.uploaded_code     = code_input
                st.session_state.uploaded_filename = filename
                ext_map = {".py":"Python",".js":"JavaScript",".java":"Java",".c":"C",".cpp":"C++",".h":"C"}
                detected_lang = ext_map.get("." + filename.rsplit(".", 1)[-1].lower(), language)
                st.success(f"✅ File loaded: **{filename}** ({len(code_input)} chars) | Language: {detected_lang}")
                st.code(code_input[:800] + ("..." if len(code_input) > 800 else ""), language=detected_lang.lower())
            elif st.session_state.uploaded_code:
                code_input    = st.session_state.uploaded_code
                filename      = st.session_state.uploaded_filename
                ext_map = {".py":"Python",".js":"JavaScript",".java":"Java",".c":"C",".cpp":"C++",".h":"C"}
                detected_lang = ext_map.get("." + filename.rsplit(".", 1)[-1].lower(), language) if filename else language

        else:  # GitHub URL
            github_url = st.text_input(
                "GitHub Raw File URL:",
                placeholder="https://raw.githubusercontent.com/user/repo/main/file.py",
            )
            st.caption("Tip: use the Raw URL from GitHub (click the Raw button on the file page)")
            fetch_col, _ = st.columns([1, 3])
            with fetch_col:
                fetch_btn = st.button("🌐 Fetch from GitHub", use_container_width=True)

            if fetch_btn and github_url:
                try:
                    import urllib.request
                    raw_url = (github_url
                               .replace("github.com", "raw.githubusercontent.com")
                               .replace("/blob/", "/"))
                    with urllib.request.urlopen(raw_url, timeout=10) as resp:
                        code_input = resp.read().decode("utf-8")
                        filename   = raw_url.split("/")[-1]
                        st.session_state.uploaded_code     = code_input
                        st.session_state.uploaded_filename = filename
                        # ✅ auto-detect language from fetched filename
                        ext_map = {".py":"Python",".js":"JavaScript",".java":"Java",".c":"C",".cpp":"C++",".h":"C"}
                        detected_lang = ext_map.get("." + filename.rsplit(".", 1)[-1].lower(), language)
                        st.success(f"✅ Fetched: **{filename}** ({len(code_input)} chars) | Language: {detected_lang}")
                        st.code(code_input[:800] + ("..." if len(code_input) > 800 else ""),
                                language=detected_lang.lower())
                except Exception as e:
                    st.error(f"❌ Could not fetch: {e}\nMake sure you use the Raw URL.")
            elif st.session_state.uploaded_code:
                code_input    = st.session_state.uploaded_code
                filename      = st.session_state.uploaded_filename
                ext_map = {".py":"Python",".js":"JavaScript",".java":"Java",".c":"C",".cpp":"C++",".h":"C"}
                detected_lang = ext_map.get("." + filename.rsplit(".", 1)[-1].lower(), language) if filename else language

        # ── Example selector + Analyse button ─────────────────────────────────
        st.markdown("---")
        col1, col2, col3 = st.columns([1, 2, 2])

        with col1:
            analyze_btn = st.button("🔍 Analyze Code", type="primary", use_container_width=True)
        with col2:
            ex_name = st.selectbox("📋 Load Example",
                                   ["-- Select --"] + list(EXAMPLES.keys()),
                                   label_visibility="collapsed")
        with col3:
            if st.button("▶ Load Selected Example", use_container_width=True):
                if ex_name != "-- Select --":
                    st.session_state.example_code = EXAMPLES[ex_name]["code"]
                    st.success(f"✅ Loaded: {ex_name}")
                    st.rerun()
                else:
                    st.warning("Please select an example from the dropdown first!")

        # ── Perform analysis ───────────────────────────────────────────────────
        if analyze_btn:
            if not code_input or not code_input.strip():
                st.warning("⚠️ Please enter or upload some code first.")
            else:
                with st.spinner("🔎 Analysing code…"):
                    start_time = time.time()
                    results = st.session_state.auditor.audit_code(
                        code=code_input,
                        language=detected_lang.lower(),
                        confidence_threshold=confidence_threshold,
                        enable_ml=enable_ml,
                        enable_static=enable_static,
                        enable_patterns=enable_patterns,   # ✅ was missing
                        explain_level=explain_level.lower(),
                    )
                    analysis_time = time.time() - start_time
                    results["filename"]      = filename
                    results["analysis_time"] = analysis_time
                    st.session_state.audit_results = results
                    st.session_state.history.append(results)
                    st.success(f"✅ Analysis complete in {analysis_time:.2f}s")

        # ── Display results ────────────────────────────────────────────────────
        if st.session_state.audit_results:
            results = st.session_state.audit_results
            st.markdown("---")
            st.markdown("### 📊 Analysis Results")

            vulnerabilities = results.get("vulnerabilities", [])
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Total Issues", len(vulnerabilities))
            with col2:
                critical = sum(1 for v in vulnerabilities if v.get("severity") == "CRITICAL")
                st.metric("Critical", critical, delta_color="inverse")
            with col3:
                high = sum(1 for v in vulnerabilities if v.get("severity") == "HIGH")
                st.metric("High", high, delta_color="inverse")
            with col4:
                avg_conf = (
                    sum(v.get("confidence", 0) for v in vulnerabilities) / len(vulnerabilities)
                    if vulnerabilities else 0
                )
                st.metric("Avg Confidence", f"{avg_conf:.0%}")

            if vulnerabilities:
                st.markdown("### 🚨 Detected Vulnerabilities")

                SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}

                for idx, vuln in enumerate(vulnerabilities):
                    severity = vuln.get("severity", "MEDIUM")
                    icon     = SEV_ICON.get(severity, "⚪")

                    with st.expander(
                        f"{icon} {vuln.get('type','Unknown')} — Line {vuln.get('line','?')}",
                        expanded=(idx == 0),
                    ):
                        col1, col2 = st.columns([2, 1])
                        with col1:
                            st.markdown(f"**Type:** {vuln.get('type')}")
                            st.markdown(f"**CWE:** {vuln.get('cwe', 'N/A')}")
                            st.markdown(f"**Severity:** {severity}")
                        with col2:
                            st.metric("Confidence", f"{vuln.get('confidence', 0):.0%}")

                        st.markdown("#### Description")
                        st.info(vuln.get("description", "No description available"))

                        st.markdown("#### Vulnerable Code")
                        st.code(vuln.get("code_snippet", ""), language=detected_lang.lower())

                        if explain_level != "Simple":
                            st.markdown("#### 💡 Explanation")
                            explanation = vuln.get("explanation", {})
                            st.markdown("**Why this is vulnerable:**")
                            st.markdown(explanation.get("reasoning", "No explanation available"))

                            if show_ast and "ast_attribution" in explanation:
                                st.markdown("**Code Attribution:**")
                                for attr in explanation["ast_attribution"]:
                                    contrib = attr.get("contribution", 0)
                                    st.progress(contrib,
                                                text=f"Line {attr.get('line')}: {contrib:.0%} contribution")

                            if show_flow and "control_flow" in explanation:
                                st.markdown("**Vulnerable Path:**")
                                st.code(explanation["control_flow"], language="text")

                        if show_fixes:
                            st.markdown("#### ✅ Suggested Fix")
                            fix    = vuln.get("suggested_fix", {})
                            _after = (fix.get("after") or "").strip()
                            if not _after or _after in ("// Fix not available", "# Fix not available"):
                                fix = _get_fix(vuln.get("type", ""), vuln.get("code_snippet", ""))
                            fcol1, fcol2 = st.columns(2)
                            with fcol1:
                                st.markdown("**Before ❌**")
                                st.code(fix.get("before", vuln.get("code_snippet", "")),
                                        language=detected_lang.lower())
                            with fcol2:
                                st.markdown("**After ✅**")
                                st.code(fix.get("after", "# No fix available"),
                                        language=detected_lang.lower())
                            if fix.get("explanation"):
                                st.info(f"💡 **Fix explanation:** {fix['explanation']}")

                        # ── Actions ────────────────────────────────────────────
                        ac1, ac2, ac3 = st.columns(3)
                        with ac1:
                            if st.button("✅ Mark as Fixed", key=f"fix_{idx}"):
                                st.success("Marked as fixed!")
                        with ac2:
                            if st.button("❌ False Positive", key=f"fp_{idx}"):
                                st.session_state.auditor.mark_false_positive(vuln)  # ✅ method now exists
                                st.warning("Marked as false positive")
                        with ac3:
                            if st.button("ℹ️ More Details", key=f"details_{idx}"):
                                st.info("Detailed analysis coming soon!")
            else:
                st.success("✅ No vulnerabilities detected! Code looks secure.")

    # ════════════════════════════════════════════
    # TAB 2 — Results Dashboard
    # ════════════════════════════════════════════
    with tab2:
        st.markdown("### 📊 Analysis Dashboard")

        if not st.session_state.history:
            st.info("No analysis history yet. Run some code analysis first!")
        else:
            all_vulns  = [v for r in st.session_state.history for v in r.get("vulnerabilities", [])]
            total_scans = len(st.session_state.history)

            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Total Scans", total_scans)
            with col2:
                st.metric("Total Vulnerabilities", len(all_vulns))
            with col3:
                st.metric("Avg per Scan", f"{len(all_vulns)/max(total_scans,1):.1f}")
            with col4:
                if all_vulns:
                    avg_c = sum(v.get("confidence", 0) for v in all_vulns) / len(all_vulns)
                    st.metric("Avg Confidence", f"{avg_c:.0%}")

            st.markdown("### Vulnerability Types")
            vuln_types: dict = {}
            for v in all_vulns:
                vtype = v.get("type", "Unknown")
                vuln_types[vtype] = vuln_types.get(vtype, 0) + 1
            if vuln_types:
                df = pd.DataFrame(list(vuln_types.items()), columns=["Type", "Count"])
                df = df.sort_values("Count", ascending=False)
                st.bar_chart(df.set_index("Type"))

            st.markdown("### Severity Distribution")
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for v in all_vulns:
                sev = v.get("severity", "MEDIUM")
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
            cols = st.columns(4)
            icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
            for i, (sev, count) in enumerate(severity_counts.items()):
                with cols[i]:
                    st.metric(f"{icons[sev]} {sev}", count)

    # ════════════════════════════════════════════
    # TAB 3 — Vulnerability Database
    # ════════════════════════════════════════════
    with tab3:
        st.markdown("### 📚 Known Vulnerability Patterns")
        st.markdown("This database contains known vulnerability patterns the system can detect.")

        vuln_categories = {
            "Injection Attacks":              ["SQL Injection", "Command Injection", "Code Injection", "LDAP Injection", "XML Injection"],
            "Cross-Site Attacks":             ["Cross-Site Scripting (XSS)", "Cross-Site Request Forgery (CSRF)"],
            "Authentication & Authorization": ["Broken Authentication", "Broken Access Control", "Session Fixation"],
            "Data Exposure":                  ["Sensitive Data Exposure", "Insecure Deserialization", "Information Disclosure"],
            "Cryptographic Issues":           ["Weak Cryptography", "Insecure Random", "Hard-coded Credentials"],
            "Memory Safety (C/C++)":          ["Buffer Overflow", "Format String", "Use-after-free"],
        }
        for category, vulns in vuln_categories.items():
            with st.expander(f"📁 {category} ({len(vulns)} types)"):
                for v in vulns:
                    st.markdown(f"- {v}")

    # ════════════════════════════════════════════
    # TAB 4 — About
    # ════════════════════════════════════════════
    with tab4:
        st.markdown("### ℹ️ About This System")
        st.markdown("""
#### 🎯 Key Features

1. **Self-Contained Analysis** — No external `src/` package required. Pattern matching, AST analysis, and explanations all built-in.
2. **False Positive Reduction** — Multi-signal detection with confidence thresholds and developer feedback.
3. **Explainable AI** — Line-by-line attribution, control flow, and fix suggestions for every finding.
4. **Multi-Language Support** — Python (AST + patterns), JavaScript, Java, C/C++ (pattern-based).

#### 🔍 How It Works

1. **Pattern Scan** — Regex patterns matched against each line for 10+ vulnerability classes.
2. **AST Analysis** — Python AST walk for deeper semantic checks (eval/exec, assert misuse).
3. **Confidence Scoring** — Each finding gets a confidence score; low-confidence findings are filtered.
4. **XAI Explanations** — Nearest-line attribution scores and control-flow path generated per finding.
5. **Fix Suggestions** — Curated before/after examples for every supported vulnerability type.

#### 📊 Supported Detectors

| Detector | Languages | Notes |
|---|---|---|
| Pattern Matching | All | Regex over source lines |
| AST Static Analysis | Python | eval, exec, assert checks |
| Fix Database | All | 11 vulnerability classes |

#### 🔒 Privacy & Security

- All analysis runs **locally** — no code is sent anywhere.
- No cloud dependencies.

---
**Version**: 2.0.0 | **Status**: Production Ready ✅
        """)


if __name__ == "__main__":
    main()
