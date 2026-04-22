"""
Code Auditing using Explainable AI - Fully Self-Contained
No external src/ modules required. Uses Claude AI for vulnerability detection.
"""

import streamlit as st
import json
import time
import re
from datetime import datetime

# ── Page config ────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Code Auditor XAI",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ── CSS ────────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    .main-header { font-size:2.5rem; color:#1E88E5; text-align:center; margin-bottom:1rem; }
    .vulnerability-box { padding:15px; border-radius:8px; margin:10px 0; border-left:4px solid; }
    .critical { background-color:#FFEBEE; border-left-color:#C62828; }
    .high     { background-color:#FFF3E0; border-left-color:#EF6C00; }
    .medium   { background-color:#FFF9C4; border-left-color:#F9A825; }
    .low      { background-color:#E8F5E9; border-left-color:#43A047; }
    .code-block { background-color:#f5f5f5; padding:10px; border-radius:5px; font-family:monospace; }
</style>
""", unsafe_allow_html=True)

# ── Fix database ───────────────────────────────────────────────────────────────
_FIX_DB = {
    "command injection": {
        "before": "import os\n\ndef run_command(user_input):\n    os.system('ping ' + user_input)",
        "after":  "import subprocess\n\ndef run_command(user_input):\n    allowed = ['google.com', 'localhost']\n    if user_input not in allowed:\n        raise ValueError('Invalid host')\n    subprocess.run(['ping', '-c', '1', user_input], shell=False)",
        "explanation": "Never pass user input to os.system(). Use subprocess.run() with a list and shell=False.",
    },
    "sql injection": {
        "before": "query = \"SELECT * FROM users WHERE username = '\" + username + \"'\"",
        "after":  "query = 'SELECT * FROM users WHERE username = ?'\ncursor.execute(query, (username,))",
        "explanation": "Use parameterized queries. Never use string concatenation in SQL.",
    },
    "insecure deserialization": {
        "before": "import pickle\n\ndef load_data(data):\n    return pickle.loads(data)",
        "after":  "import json\n\ndef load_data(data):\n    return json.loads(data)",
        "explanation": "pickle.loads() can execute arbitrary code. Use JSON for untrusted data.",
    },
    "weak cryptography": {
        "before": "import hashlib\n\ndef hash_password(password):\n    return hashlib.md5(password.encode()).hexdigest()",
        "after":  "import bcrypt\n\ndef hash_password(password):\n    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))",
        "explanation": "MD5/SHA1 are too fast for passwords. Use bcrypt, argon2, or scrypt.",
    },
    "hard-coded credentials": {
        "before": "username = 'admin'\npassword = 'admin123'",
        "after":  "import os\nfrom dotenv import load_dotenv\nload_dotenv()\nusername = os.environ.get('DB_USERNAME')\npassword = os.environ.get('DB_PASSWORD')",
        "explanation": "Never hard-code credentials. Store them in environment variables.",
    },
    "path traversal": {
        "before": "def read_file(filename):\n    with open('/var/www/' + filename) as f:\n        return f.read()",
        "after":  "import os\nBASE_DIR = '/var/www/safe_files'\n\ndef read_file(filename):\n    safe = os.path.basename(filename)\n    full = os.path.realpath(os.path.join(BASE_DIR, safe))\n    if not full.startswith(BASE_DIR + os.sep):\n        raise ValueError('Path traversal!')\n    return open(full).read()",
        "explanation": "Use os.path.realpath() and verify the path is inside the base directory.",
    },
    "xss": {
        "before": "def show(comment):\n    return '<div>' + comment + '</div>'",
        "after":  "from markupsafe import escape\n\ndef show(comment):\n    return '<div>' + str(escape(comment)) + '</div>'",
        "explanation": "Always escape user input before inserting into HTML.",
    },
    "insecure random": {
        "before": "import random\n\ndef token():\n    return str(random.randint(100000, 999999))",
        "after":  "import secrets\n\ndef token():\n    return secrets.token_hex(32)",
        "explanation": "Use the secrets module for cryptographically secure random values.",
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
        "before": code_snippet.strip() if code_snippet else "# Vulnerable code",
        "after":  f"# See OWASP guidelines for: {vuln_type}\n# https://owasp.org/www-project-top-ten/",
        "explanation": f"Apply security best practices for {vuln_type}. Consult OWASP Top 10.",
    }


# ── Claude AI audit ────────────────────────────────────────────────────────────
def audit_with_claude(code: str, language: str, confidence_threshold: float,
                      explain_level: str, api_key: str) -> dict:
    """Call Claude API to audit the code and return structured vulnerabilities."""
    import urllib.request

    detail_instruction = {
        "simple":   "Keep explanations short (1-2 sentences).",
        "detailed": "Give clear explanations with reasoning.",
        "expert":   "Provide in-depth technical explanations including CWE references and attack vectors.",
    }.get(explain_level.lower(), "Give clear explanations with reasoning.")

    prompt = f"""You are a security code auditor. Analyze the following {language} code for security vulnerabilities.

{detail_instruction}

Return ONLY a valid JSON object — no markdown, no backticks, no extra text — with this structure:
{{
  "vulnerabilities": [
    {{
      "type": "Vulnerability name (e.g. SQL Injection)",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "confidence": 0.0-1.0,
      "line": <line number or null>,
      "cwe": "CWE-XXX",
      "description": "Short description of the issue",
      "code_snippet": "The exact vulnerable line(s) of code",
      "explanation": {{
        "reasoning": "Why this is a vulnerability",
        "ast_attribution": [
          {{"line": <line_number>, "contribution": 0.0-1.0, "reason": "short reason"}}
        ]
      }},
      "suggested_fix": {{
        "before": "vulnerable code",
        "after": "fixed code",
        "explanation": "what changed and why"
      }}
    }}
  ],
  "summary": "One-sentence overall security assessment",
  "risk_score": 0-100
}}

Only include vulnerabilities with confidence >= {confidence_threshold}.
If no vulnerabilities found, return {{"vulnerabilities": [], "summary": "No issues found.", "risk_score": 0}}.

CODE TO ANALYZE:
```{language.lower()}
{code}
```"""

    payload = json.dumps({
        "model": "claude-sonnet-4-20250514",
        "max_tokens": 4000,
        "messages": [{"role": "user", "content": prompt}]
    }).encode()

    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
        method="POST"
    )

    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read())

    raw_text = data["content"][0]["text"].strip()
    # Strip markdown code fences if present
    raw_text = re.sub(r'^```[a-z]*\n?', '', raw_text)
    raw_text = re.sub(r'\n?```$', '', raw_text)

    result = json.loads(raw_text)
    return result


# ── Example library ────────────────────────────────────────────────────────────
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
"""
    },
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
"""
    },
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
"""
    },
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
"""
    },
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
"""
    },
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
"""
    },
}

# ── Session state ──────────────────────────────────────────────────────────────
for key, default in [
    ('audit_results', None),
    ('history', []),
    ('example_code', ""),
    ('current_code', ""),
    ('force_paste_mode', False),
    ('example_language', None),
    ('uploaded_code', ""),
    ('uploaded_filename', ""),
]:
    if key not in st.session_state:
        st.session_state[key] = default


# ── Main app ───────────────────────────────────────────────────────────────────
def main():
    st.markdown('<h1 class="main-header">🔍 Code Auditor with Explainable AI</h1>',
                unsafe_allow_html=True)
    st.markdown("""
    <div style='text-align:center; color:#666; margin-bottom:2rem;'>
        Transparent vulnerability detection powered by Claude AI
    </div>""", unsafe_allow_html=True)

    # ── Sidebar ────────────────────────────────────────────────────────────────
    with st.sidebar:
        st.markdown("""
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 100" width="100%">
                <defs><linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" style="stop-color:#1565C0"/>
                    <stop offset="100%" style="stop-color:#1E88E5"/>
                </linearGradient></defs>
                <rect width="300" height="100" rx="10" fill="url(#g)"/>
                <text x="22" y="42" font-family="monospace" font-size="20" font-weight="bold" fill="white">&#128269; Code Audit</text>
                <text x="22" y="70" font-family="monospace" font-size="15" fill="#90CAF9">Explainable AI</text>
                <circle cx="262" cy="50" r="22" fill="none" stroke="#90CAF9" stroke-width="2" opacity="0.6"/>
                <text x="250" y="57" font-family="monospace" font-size="15" fill="#90CAF9">XAI</text>
            </svg>""", unsafe_allow_html=True)

        st.markdown("### 🔑 API Key")
        api_key = st.text_input(
            "Anthropic API Key",
            type="password",
            placeholder="sk-ant-...",
            help="Get your key at console.anthropic.com"
        )

        st.markdown("### ⚙️ Settings")

        lang_options = ["Python", "JavaScript", "Java", "C", "C++"]
        default_lang_idx = lang_options.index(st.session_state.example_language) \
            if st.session_state.example_language in lang_options else 0
        language = st.selectbox("Programming Language", lang_options, index=default_lang_idx)
        st.session_state.example_language = None

        confidence_threshold = st.slider(
            "Confidence Threshold", 0.0, 1.0, 0.7, 0.05,
            help="Only show vulnerabilities above this confidence level"
        )

        st.markdown("#### Explainability")
        explain_level = st.radio("Explanation Detail", ["Simple", "Detailed", "Expert"], index=1)
        show_ast   = st.checkbox("Show AST Attribution", value=True)
        show_flow  = st.checkbox("Show Control Flow", value=False)
        show_fixes = st.checkbox("Suggest Fixes", value=True)

        st.markdown("---")
        if st.session_state.history:
            st.markdown("### 📊 Statistics")
            st.metric("Total Scans", len(st.session_state.history))
            st.metric("Vulnerabilities Found",
                      sum(len(h.get('vulnerabilities', [])) for h in st.session_state.history))

        st.markdown("---")
        if st.button("🔄 Reset Session"):
            st.session_state.audit_results = None
            st.session_state.history = []
            st.rerun()

    # ── Tabs ───────────────────────────────────────────────────────────────────
    tab1, tab2, tab3, tab4 = st.tabs([
        "🔍 Code Analysis", "📊 Results Dashboard",
        "📚 Vulnerability Database", "ℹ️ About"
    ])

    # ── Tab 1: Code Analysis ───────────────────────────────────────────────────
    with tab1:
        st.markdown("### Enter Code to Analyze")

        input_method = st.radio(
            "Input Method", ["Paste Code", "Upload File", "GitHub URL"], horizontal=True
        )

        code_input = None
        filename   = None

        if input_method == "Paste Code":
            if st.session_state.example_code:
                st.session_state.current_code = st.session_state.example_code
                st.session_state.example_code = ""
            code_input = st.text_area(
                "Paste your code here:",
                value=st.session_state.current_code,
                height=300,
                placeholder="# Enter or paste your code here",
                key="code_textarea"
            )
            st.session_state.current_code = code_input
            filename = "pasted_code.py"

        elif input_method == "Upload File":
            uploaded_file = st.file_uploader(
                "Choose a file",
                type=["py", "js", "java", "c", "cpp", "h"],
                help="Supports Python, JavaScript, Java, C, C++ files"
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
                detected = ext_map.get("." + filename.rsplit(".", 1)[-1].lower(), language)
                st.success(f"✅ File loaded: **{filename}** ({len(code_input)} chars) | Language: {detected}")
                st.code(code_input[:800] + ("..." if len(code_input) > 800 else ""), language=detected.lower())
            elif st.session_state.uploaded_code:
                code_input = st.session_state.uploaded_code
                filename   = st.session_state.uploaded_filename

        else:  # GitHub URL
            github_url = st.text_input(
                "GitHub Raw File URL:",
                placeholder="https://raw.githubusercontent.com/user/repo/main/file.py"
            )
            st.caption("Tip: Use the Raw URL from GitHub (click Raw button on file page)")
            fetch_col, _ = st.columns([1, 3])
            with fetch_col:
                fetch_btn = st.button("🌐 Fetch from GitHub", use_container_width=True)
            if fetch_btn and github_url:
                try:
                    import urllib.request as _ur
                    raw_url = github_url.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
                    with _ur.urlopen(raw_url, timeout=10) as resp:
                        code_input = resp.read().decode("utf-8")
                        filename   = raw_url.split("/")[-1]
                        st.session_state.uploaded_code     = code_input
                        st.session_state.uploaded_filename = filename
                        st.success(f"✅ Fetched: **{filename}** ({len(code_input)} chars)")
                        st.code(code_input[:800] + ("..." if len(code_input) > 800 else ""), language="python")
                except Exception as e:
                    st.error(f"❌ Could not fetch: {e}\nMake sure you use the Raw URL.")
            elif st.session_state.uploaded_code:
                code_input = st.session_state.uploaded_code
                filename   = st.session_state.uploaded_filename

        # ── Analyze / Load Example row ─────────────────────────────────────────
        st.markdown("---")
        col1, col2, col3 = st.columns([1, 2, 2])

        with col1:
            analyze_btn = st.button("🔍 Analyze Code", type="primary", use_container_width=True)

        with col2:
            ex_name = st.selectbox(
                "📋 Load Example",
                ["-- Select --"] + list(EXAMPLES.keys()),
                label_visibility="collapsed"
            )

        with col3:
            if st.button("▶ Load Selected Example", use_container_width=True):
                if ex_name != "-- Select --":
                    ex = EXAMPLES[ex_name]
                    st.session_state.current_code    = ex["code"]
                    st.session_state.example_code    = ex["code"]
                    st.session_state.example_language = ex.get("lang", "Python")
                    st.session_state.force_paste_mode = True
                    st.success(f"✅ Loaded: {ex_name}")
                    st.rerun()
                else:
                    st.warning("Please select an example from the dropdown first!")

        # ── Run analysis ───────────────────────────────────────────────────────
        if analyze_btn:
            if not api_key:
                st.error("❌ Please enter your Anthropic API key in the sidebar.")
            elif not code_input or not code_input.strip():
                st.warning("⚠️ Please enter or load some code first.")
            else:
                with st.spinner("🔎 Analyzing code with Claude AI…"):
                    start_time = time.time()
                    try:
                        results = audit_with_claude(
                            code=code_input,
                            language=language,
                            confidence_threshold=confidence_threshold,
                            explain_level=explain_level,
                            api_key=api_key,
                        )
                        analysis_time = time.time() - start_time
                        results['filename']      = filename
                        results['analysis_time'] = analysis_time
                        st.session_state.audit_results = results
                        st.session_state.history.append(results)
                        st.success(f"✅ Analysis complete in {analysis_time:.2f}s")
                    except Exception as e:
                        st.error(f"❌ Analysis failed: {e}")

        # ── Display results ────────────────────────────────────────────────────
        if st.session_state.audit_results:
            results = st.session_state.audit_results
            st.markdown("---")
            st.markdown("### 📊 Analysis Results")

            vulnerabilities = results.get('vulnerabilities', [])

            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Total Issues", len(vulnerabilities))
            with col2:
                critical = sum(1 for v in vulnerabilities if v.get('severity') == 'CRITICAL')
                st.metric("Critical", critical, delta_color="inverse")
            with col3:
                high = sum(1 for v in vulnerabilities if v.get('severity') == 'HIGH')
                st.metric("High", high, delta_color="inverse")
            with col4:
                avg_conf = sum(v.get('confidence', 0) for v in vulnerabilities) / max(len(vulnerabilities), 1)
                st.metric("Avg Confidence", f"{avg_conf:.0%}")

            if results.get('summary'):
                st.info(f"🧠 **Summary:** {results['summary']}")
            if results.get('risk_score') is not None:
                score = results['risk_score']
                color = "🔴" if score >= 70 else "🟠" if score >= 40 else "🟢"
                st.markdown(f"**Risk Score:** {color} {score}/100")

            if vulnerabilities:
                st.markdown("### 🚨 Detected Vulnerabilities")
                for idx, vuln in enumerate(vulnerabilities):
                    severity = vuln.get('severity', 'MEDIUM')
                    icon = {'CRITICAL':'🔴','HIGH':'🟠','MEDIUM':'🟡','LOW':'🟢'}.get(severity, '⚪')

                    with st.expander(
                        f"{icon} {vuln.get('type','Unknown')} — Line {vuln.get('line','?')}",
                        expanded=(idx == 0)
                    ):
                        col1, col2 = st.columns([2, 1])
                        with col1:
                            st.markdown(f"**Type:** {vuln.get('type')}")
                            st.markdown(f"**CWE:** {vuln.get('cwe','N/A')}")
                            st.markdown(f"**Severity:** {severity}")
                        with col2:
                            st.metric("Confidence", f"{vuln.get('confidence',0):.0%}")

                        st.markdown("#### Description")
                        st.info(vuln.get('description', 'No description available'))

                        code_snippet = vuln.get('code_snippet', '')
                        if code_snippet:
                            st.markdown("#### Vulnerable Code")
                            st.code(code_snippet, language=language.lower())

                        if explain_level != "Simple":
                            explanation = vuln.get('explanation', {})
                            reasoning   = explanation.get('reasoning', '')
                            if reasoning:
                                st.markdown("#### 💡 Explanation")
                                st.markdown(f"**Why this is vulnerable:**\n\n{reasoning}")

                            if show_ast and explanation.get('ast_attribution'):
                                st.markdown("**Code Attribution:**")
                                for attr in explanation['ast_attribution']:
                                    contrib = attr.get('contribution', 0)
                                    st.progress(contrib,
                                                text=f"Line {attr.get('line','?')}: {contrib:.0%} — {attr.get('reason','')}")

                        if show_fixes:
                            st.markdown("#### ✅ Suggested Fix")
                            fix    = vuln.get('suggested_fix', {})
                            _after = (fix.get('after') or '').strip()
                            if not _after or _after in ('// Fix not available', '# Fix not available'):
                                fix = _get_fix(vuln.get('type', ''), code_snippet)
                            c1, c2 = st.columns(2)
                            with c1:
                                st.markdown("**Before ❌**")
                                st.code(fix.get('before', code_snippet or '# vulnerable'), language=language.lower())
                            with c2:
                                st.markdown("**After ✅**")
                                st.code(fix.get('after', '# No fix available'), language=language.lower())
                            if fix.get('explanation'):
                                st.info(f"💡 **Fix explanation:** {fix['explanation']}")

                        c1, c2, c3 = st.columns(3)
                        with c1:
                            if st.button("✅ Mark as Fixed", key=f"fix_{idx}"):
                                st.success("Marked as fixed!")
                        with c2:
                            if st.button("❌ False Positive", key=f"fp_{idx}"):
                                st.warning("Marked as false positive")
                        with c3:
                            if st.button("ℹ️ More Details", key=f"details_{idx}"):
                                st.info("See OWASP Top 10 for more details.")
            else:
                st.success("✅ No vulnerabilities detected! Code looks secure.")

    # ── Tab 2: Dashboard ───────────────────────────────────────────────────────
    with tab2:
        st.markdown("### 📊 Analysis Dashboard")
        if not st.session_state.history:
            st.info("No analysis history yet. Run some code analysis first!")
        else:
            all_vulns = [v for r in st.session_state.history for v in r.get('vulnerabilities', [])]
            col1, col2, col3, col4 = st.columns(4)
            with col1: st.metric("Total Scans", len(st.session_state.history))
            with col2: st.metric("Total Vulnerabilities", len(all_vulns))
            with col3: st.metric("Avg per Scan", f"{len(all_vulns)/max(len(st.session_state.history),1):.1f}")
            with col4:
                if all_vulns:
                    avg_conf = sum(v.get('confidence', 0) for v in all_vulns) / len(all_vulns)
                    st.metric("Avg Confidence", f"{avg_conf:.0%}")

            if all_vulns:
                import pandas as pd
                st.markdown("### Vulnerability Types")
                vuln_types = {}
                for v in all_vulns:
                    vt = v.get('type', 'Unknown')
                    vuln_types[vt] = vuln_types.get(vt, 0) + 1
                df = pd.DataFrame(list(vuln_types.items()), columns=['Type', 'Count']).sort_values('Count', ascending=False)
                st.bar_chart(df.set_index('Type'))

                st.markdown("### Severity Distribution")
                sev = {'CRITICAL':0,'HIGH':0,'MEDIUM':0,'LOW':0}
                for v in all_vulns:
                    sev[v.get('severity','MEDIUM')] = sev.get(v.get('severity','MEDIUM'),0) + 1
                cols = st.columns(4)
                for i,(s,c) in enumerate(sev.items()):
                    with cols[i]:
                        icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}[s]
                        st.metric(f"{icon} {s}", c)

    # ── Tab 3: Vuln DB ─────────────────────────────────────────────────────────
    with tab3:
        st.markdown("### 📚 Known Vulnerability Patterns")
        for category, vulns in {
            "Injection Attacks":              ["SQL Injection","Command Injection","LDAP Injection","XML Injection"],
            "Cross-Site Attacks":             ["Cross-Site Scripting (XSS)","Cross-Site Request Forgery (CSRF)"],
            "Authentication & Authorization": ["Broken Authentication","Broken Access Control","Session Fixation"],
            "Data Exposure":                  ["Sensitive Data Exposure","Insecure Deserialization","Information Disclosure"],
            "Cryptographic Issues":           ["Weak Cryptography","Insecure Random","Hard-coded Credentials"],
        }.items():
            with st.expander(f"📁 {category} ({len(vulns)} types)"):
                for v in vulns:
                    st.markdown(f"- {v}")

    # ── Tab 4: About ───────────────────────────────────────────────────────────
    with tab4:
        st.markdown("""
### ℹ️ About This System

#### 🎯 How It Works
1. Paste code, upload a file, or fetch from GitHub
2. Choose your language and confidence threshold
3. Click **Analyze Code** — Claude AI scans for vulnerabilities
4. Review findings with explanations, code attribution, and fix suggestions

#### 🛡️ Supported Vulnerability Types
- OWASP Top 10 (SQL Injection, XSS, Command Injection, etc.)
- Weak Cryptography & Insecure Randomness
- Hard-coded Credentials
- Path Traversal & Insecure Deserialization
- Buffer Overflow (C/C++)
- Broken Authentication & IDOR

#### 🔒 Privacy
All analysis is performed via the Anthropic API. Your code is sent to Claude for analysis and is subject to Anthropic's privacy policy.

#### 📦 Requirements
```
streamlit
anthropic  (or no extra packages — uses urllib directly)
pandas
```
        """)
        st.markdown("---")
        st.markdown("**Version**: 2.0.0 (Standalone) | **Powered by**: Claude AI ✅")


if __name__ == "__main__":
    main()
