"""
Tool 1: Code Analyzer (Stateful — SQLite)
Stores submitted code snippets and tracks issues found across turns.
This is the stateful tool: state persists across the entire agent session.
"""

import sqlite3
import hashlib
import ast
import re
import time
import contextlib
from pathlib import Path
from typing import Optional

DB_PATH = Path(__file__).parent.parent / "data" / "code_store.db"


def _get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS snippets (
            id          TEXT PRIMARY KEY,
            language    TEXT,
            code        TEXT,
            submitted_at REAL,
            summary     TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS issues (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            snippet_id  TEXT,
            severity    TEXT,
            category    TEXT,
            line        INTEGER,
            message     TEXT,
            FOREIGN KEY (snippet_id) REFERENCES snippets(id)
        )
    """)
    conn.commit()
    return conn


def _detect_language(code: str) -> str:
    if re.search(r'\bdef |import |:\s*$', code, re.MULTILINE):
        return "python"
    if re.search(r'function |const |let |var |=>|;$', code, re.MULTILINE):
        return "javascript"
    if re.search(r'#include|int main|std::', code):
        return "cpp"
    return "unknown"


def _static_analyze(code: str, language: str) -> list[dict]:
    issues = []

    if language == "python":
        # Try AST parse for syntax errors
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return [{"severity": "error", "category": "syntax", "line": e.lineno or 0, "message": str(e)}]

        for node in ast.walk(tree):
            # Bare except
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                issues.append({
                    "severity": "warning",
                    "category": "error_handling",
                    "line": node.lineno,
                    "message": "Bare `except:` clause catches everything including KeyboardInterrupt. Use `except Exception:`."
                })
            # eval() usage
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id == "eval":
                    issues.append({
                        "severity": "high",
                        "category": "security",
                        "line": node.lineno,
                        "message": "`eval()` is a security risk — arbitrary code execution. Consider ast.literal_eval() for safe parsing."
                    })
                # exec() usage
                if isinstance(func, ast.Name) and func.id == "exec":
                    issues.append({
                        "severity": "high",
                        "category": "security",
                        "line": node.lineno,
                        "message": "`exec()` executes arbitrary code. Avoid in production."
                    })
            # Mutable default argument
            if isinstance(node, ast.FunctionDef):
                for default in node.args.defaults:
                    if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                        issues.append({
                            "severity": "warning",
                            "category": "correctness",
                            "line": node.lineno,
                            "message": f"Function `{node.name}` has a mutable default argument — shared across all calls. Use `None` and assign inside."
                        })

    # Language-agnostic checks
    lines = code.split("\n")
    for i, line in enumerate(lines, 1):
        if "password" in line.lower() and "=" in line and not line.strip().startswith("#"):
            if any(q in line for q in ['"', "'"]):
                issues.append({
                    "severity": "critical",
                    "category": "secrets",
                    "line": i,
                    "message": "Possible hardcoded password detected. Use environment variables or a secrets manager."
                })
        if "TODO" in line or "FIXME" in line or "HACK" in line:
            issues.append({
                "severity": "info",
                "category": "maintainability",
                "line": i,
                "message": f"Unresolved annotation: `{line.strip()}`"
            })

    # Complexity: long functions (rough heuristic)
    func_blocks = re.findall(r'(def \w+.*?)(?=\ndef |\Z)', code, re.DOTALL)
    for block in func_blocks:
        line_count = block.count("\n")
        if line_count > 40:
            name_match = re.match(r'def (\w+)', block)
            name = name_match.group(1) if name_match else "unknown"
            issues.append({
                "severity": "info",
                "category": "complexity",
                "line": 0,
                "message": f"Function `{name}` is {line_count} lines long. Consider breaking it up."
            })

    return issues


def analyze_code(code: str, label: Optional[str] = None) -> dict:
    """
    Analyze a code snippet. Stores it in SQLite with detected issues.
    Returns snippet_id, language, issue summary, and full issue list.
    """
    snippet_id = hashlib.sha256(code.encode()).hexdigest()[:12]
    language = _detect_language(code)
    issues = _static_analyze(code, language)
    summary = label or f"{language} snippet"

    with contextlib.closing(_get_conn()) as conn:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO snippets VALUES (?,?,?,?,?)",
                (snippet_id, language, code, time.time(), summary)
            )
            conn.execute("DELETE FROM issues WHERE snippet_id = ?", (snippet_id,))
            for iss in issues:
                conn.execute(
                    "INSERT INTO issues (snippet_id, severity, category, line, message) VALUES (?,?,?,?,?)",
                    (snippet_id, iss["severity"], iss["category"], iss["line"], iss["message"])
                )

    severity_counts = {}
    for iss in issues:
        severity_counts[iss["severity"]] = severity_counts.get(iss["severity"], 0) + 1

    return {
        "snippet_id": snippet_id,
        "language": language,
        "total_issues": len(issues),
        "severity_breakdown": severity_counts,
        "issues": issues,
        "stored": True,
        "message": f"Analyzed {language} snippet `{snippet_id}`. Found {len(issues)} issue(s)."
    }


def query_history(filter_severity: Optional[str] = None, limit: int = 10) -> dict:
    """
    Query the history of analyzed snippets and their issues.
    Optionally filter by severity: critical, high, warning, info.
    """
    with contextlib.closing(_get_conn()) as conn:
        if filter_severity:
            rows = conn.execute("""
                SELECT s.id, s.language, s.summary, s.submitted_at,
                       i.severity, i.category, i.line, i.message
                FROM snippets s JOIN issues i ON s.id = i.snippet_id
                WHERE i.severity = ?
                ORDER BY s.submitted_at DESC LIMIT ?
            """, (filter_severity, limit)).fetchall()
        else:
            rows = conn.execute("""
                SELECT s.id, s.language, s.summary, s.submitted_at,
                       COUNT(i.id) as issue_count
                FROM snippets s LEFT JOIN issues i ON s.id = i.snippet_id
                GROUP BY s.id ORDER BY s.submitted_at DESC LIMIT ?
            """, (limit,)).fetchall()

    return {
        "results": [dict(r) for r in rows],
        "count": len(rows),
        "filter": filter_severity or "none"
    }
