"""
Tool 3: Documentation Fetcher (Stateful — SQLite lookup cache + usage log)
Returns curated documentation for Python stdlib and popular libraries, and persists
a usage log across turns: every lookup is recorded with a hit/miss flag and request
count, so the agent can answer "what have I looked up?" and serve popular lookups.
Meaningfully different from the other two tools: answers "how do I use X" questions,
not "what's wrong with my code" questions.
"""

import time
import sqlite3
import contextlib
from pathlib import Path
from typing import Optional

DB_PATH = Path(__file__).parent.parent / "data" / "doc_usage.db"


def _get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS lookup_log (
            module       TEXT PRIMARY KEY,
            request_count INTEGER,
            first_requested REAL,
            last_requested  REAL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS misses (
            query        TEXT PRIMARY KEY,
            miss_count   INTEGER,
            last_seen    REAL
        )
    """)
    conn.commit()
    return conn


def _record_hit(module: str) -> int:
    now = time.time()
    with contextlib.closing(_get_conn()) as conn:
        with conn:
            row = conn.execute(
                "SELECT request_count FROM lookup_log WHERE module = ?", (module,)
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE lookup_log SET request_count = request_count + 1, last_requested = ? WHERE module = ?",
                    (now, module)
                )
                return row["request_count"] + 1
            conn.execute(
                "INSERT INTO lookup_log VALUES (?,?,?,?)", (module, 1, now, now)
            )
            return 1


def _record_miss(query: str) -> None:
    now = time.time()
    with contextlib.closing(_get_conn()) as conn:
        with conn:
            row = conn.execute("SELECT miss_count FROM misses WHERE query = ?", (query,)).fetchone()
            if row:
                conn.execute(
                    "UPDATE misses SET miss_count = miss_count + 1, last_seen = ? WHERE query = ?",
                    (now, query)
                )
            else:
                conn.execute("INSERT INTO misses VALUES (?,?,?)", (query, 1, now))


# Curated doc entries — models what a real doc-fetcher returns.
# In production this would call docs.python.org, PyPI, or a vector search over official docs.
DOC_STORE: dict[str, dict] = {
    # Python stdlib
    "pathlib": {
        "module": "pathlib",
        "summary": "Object-oriented filesystem paths.",
        "version": "Python 3.4+",
        "key_classes": ["Path", "PurePath", "PosixPath", "WindowsPath"],
        "common_patterns": [
            "Path(__file__).parent  # directory of current file",
            "Path('data') / 'file.txt'  # safe path joining",
            "p.read_text()  # read file contents",
            "p.write_text('hello')  # write file",
            "list(Path('.').glob('**/*.py'))  # recursive glob",
            "p.resolve()  # absolute, resolves symlinks (use to prevent path traversal)",
            "p.stem, p.suffix, p.name  # filename parts",
        ],
        "security_note": "Always call .resolve() before using user-supplied paths to prevent directory traversal.",
        "docs_url": "https://docs.python.org/3/library/pathlib.html"
    },
    "asyncio": {
        "module": "asyncio",
        "summary": "Asynchronous I/O, event loop, coroutines and tasks.",
        "version": "Python 3.4+, major improvements in 3.7+",
        "key_concepts": ["coroutine", "Task", "Event Loop", "Future", "gather", "shield"],
        "common_patterns": [
            "asyncio.run(main())  # entry point (Python 3.7+)",
            "await asyncio.sleep(1)  # non-blocking sleep",
            "tasks = [asyncio.create_task(coro()) for _ in range(5)]",
            "results = await asyncio.gather(*tasks)  # run concurrently",
            "asyncio.gather(*tasks, return_exceptions=True)  # don't cancel on first failure",
            "async with aiofiles.open('f.txt') as f: ...  # async file I/O",
        ],
        "common_pitfalls": [
            "Calling blocking I/O (open, requests) inside async functions — use aiofiles/httpx instead.",
            "Forgetting `await` — the coroutine silently never runs.",
            "asyncio.run() cannot be called inside an already-running loop (use nest_asyncio in notebooks).",
        ],
        "docs_url": "https://docs.python.org/3/library/asyncio.html"
    },
    "subprocess": {
        "module": "subprocess",
        "summary": "Spawn subprocesses, connect to their I/O, obtain return codes.",
        "version": "Python 2.4+, subprocess.run() added in 3.5",
        "common_patterns": [
            "result = subprocess.run(['ls', '-la'], capture_output=True, text=True, check=True)",
            "result.stdout  # captured stdout as string",
            "subprocess.run([...], timeout=30)  # avoid hanging",
            "subprocess.run([...], check=True)  # raises CalledProcessError on non-zero exit",
        ],
        "security_note": "Never use shell=True with user-supplied input — it's a command injection vector (CWE-78). Always pass args as a list.",
        "docs_url": "https://docs.python.org/3/library/subprocess.html"
    },
    "sqlite3": {
        "module": "sqlite3",
        "summary": "DB-API 2.0 interface for SQLite databases.",
        "version": "Python 2.5+",
        "common_patterns": [
            "conn = sqlite3.connect('data.db')",
            "conn.row_factory = sqlite3.Row  # access columns by name",
            "conn.execute('SELECT * FROM t WHERE id = ?', (user_id,))  # ALWAYS use ? placeholders",
            "with conn:  # auto-commit/rollback context manager",
            "conn.executemany('INSERT INTO t VALUES (?,?)', rows)  # batch insert",
        ],
        "security_note": "Always use parameterized queries (? placeholders). Never format user input into SQL strings — SQL injection risk (CWE-89).",
        "docs_url": "https://docs.python.org/3/library/sqlite3.html"
    },
    "dataclasses": {
        "module": "dataclasses",
        "summary": "Decorator and functions for automatically adding dunder methods to classes.",
        "version": "Python 3.7+",
        "common_patterns": [
            "@dataclass\nclass Point:\n    x: float\n    y: float = 0.0",
            "@dataclass(frozen=True)  # immutable, hashable",
            "@dataclass(order=True)  # enables <, >, <=, >=",
            "field(default_factory=list)  # correct way to use mutable defaults",
            "dataclasses.asdict(obj)  # convert to dict",
            "dataclasses.replace(obj, x=10)  # copy with changes (like namedtuple._replace)",
        ],
        "docs_url": "https://docs.python.org/3/library/dataclasses.html"
    },
    "typing": {
        "module": "typing",
        "summary": "Support for type hints (PEP 484).",
        "version": "Python 3.5+, major additions each release",
        "common_patterns": [
            "from typing import Optional, Union, Any, Callable",
            "from typing import TypeVar, Generic, Protocol",
            "T = TypeVar('T')\ndef first(lst: list[T]) -> T: ...",
            "Optional[str]  # equivalent to str | None (Python 3.10+ prefers the | syntax)",
            "from typing import TypedDict  # typed dicts",
            "from typing import Literal  # Literal['a', 'b', 'c']",
            "from __future__ import annotations  # postponed evaluation, avoids forward-ref issues",
        ],
        "docs_url": "https://docs.python.org/3/library/typing.html"
    },

    # Popular libraries
    "httpx": {
        "module": "httpx",
        "summary": "A fully featured HTTP client for Python 3, with sync and async support.",
        "version": "0.27+",
        "common_patterns": [
            "r = httpx.get('https://api.example.com/data')  # sync",
            "async with httpx.AsyncClient() as client:\n    r = await client.get(url)",
            "r.raise_for_status()  # raise on 4xx/5xx",
            "httpx.get(url, timeout=10.0)  # always set a timeout",
            "client = httpx.Client(base_url='https://api.example.com', headers={'Authorization': f'Bearer {token}'})",
        ],
        "vs_requests": "httpx supports HTTP/2, async, and has a more consistent API than requests. Prefer it for new projects.",
        "docs_url": "https://www.python-httpx.org/"
    },
    "pydantic": {
        "module": "pydantic",
        "summary": "Data validation using Python type annotations. V2 is 5-50x faster than V1.",
        "version": "Pydantic V2 (2.0+)",
        "common_patterns": [
            "from pydantic import BaseModel, Field, validator",
            "class User(BaseModel):\n    id: int\n    name: str\n    email: str | None = None",
            "user = User(id=1, name='Alice')  # validates on construction",
            "user.model_dump()  # dict output (V2 replaces .dict())",
            "User.model_validate({'id': '1', 'name': 'Alice'})  # coerces types",
            "Field(default=0, ge=0, le=100)  # constraints",
        ],
        "docs_url": "https://docs.pydantic.dev/"
    },
    "pytest": {
        "module": "pytest",
        "summary": "A mature full-featured Python testing framework.",
        "version": "7.0+",
        "common_patterns": [
            "def test_add():\n    assert add(1, 2) == 3",
            "@pytest.mark.parametrize('a,b,expected', [(1,2,3),(0,0,0)])\ndef test_add(a, b, expected): ...",
            "@pytest.fixture\ndef db(): return create_test_db()",
            "with pytest.raises(ValueError, match='invalid'): ...",
            "pytest -x  # stop at first failure",
            "pytest --tb=short -q  # compact output",
        ],
        "docs_url": "https://docs.pytest.org/"
    },
    "contextlib": {
        "module": "contextlib",
        "summary": "Utilities for with-statement contexts.",
        "version": "Python 2.5+",
        "common_patterns": [
            "@contextmanager\ndef managed_resource():\n    r = acquire()\n    try:\n        yield r\n    finally:\n        release(r)",
            "contextlib.suppress(FileNotFoundError)  # silently ignore specific exceptions",
            "contextlib.nullcontext()  # no-op context manager (useful in conditionals)",
            "@contextlib.asynccontextmanager  # async version",
        ],
        "docs_url": "https://docs.python.org/3/library/contextlib.html"
    },
}

# Alias map for common misspellings / alternate names
ALIASES = {
    "path": "pathlib",
    "async": "asyncio",
    "async io": "asyncio",
    "sql": "sqlite3",
    "sqlite": "sqlite3",
    "dataclass": "dataclasses",
    "type hints": "typing",
    "type annotations": "typing",
    "http": "httpx",
    "requests": "httpx",
    "validation": "pydantic",
    "testing": "pytest",
    "context manager": "contextlib",
    "with statement": "contextlib",
}


def fetch_documentation(query: str, module: Optional[str] = None) -> dict:
    """
    Fetch documentation for a Python module or library.
    Answers "how do I use X" questions — distinct from analyzing or scanning code.

    Args:
        query: Natural language query (e.g. "how do I read a file with pathlib")
        module: Optional explicit module name to look up.
    """
    if not query and not module:
        return {
            "found": False,
            "message": "Please provide a query or module name.",
            "available_modules": list(DOC_STORE.keys())
        }

    # Resolve module from explicit arg or query
    lookup_key = None
    if module:
        lookup_key = ALIASES.get(module.lower(), module.lower())

    if not lookup_key:
        q = query.lower()
        # Direct match
        for key in DOC_STORE:
            if key in q:
                lookup_key = key
                break
        # Alias match
        if not lookup_key:
            for alias, canonical in ALIASES.items():
                if alias in q:
                    lookup_key = canonical
                    break

    if lookup_key and lookup_key in DOC_STORE:
        doc = DOC_STORE[lookup_key]
        request_count = _record_hit(lookup_key)
        return {
            "found": True,
            "module": lookup_key,
            "documentation": doc,
            "times_requested": request_count,
            "message": f"Found documentation for `{lookup_key}`."
        }

    # Fuzzy fallback: suggest closest matches
    _record_miss(query or (module or ""))
    suggestions = [k for k in DOC_STORE if any(word in k for word in query.lower().split())]
    return {
        "found": False,
        "query": query,
        "suggestions": suggestions or list(DOC_STORE.keys())[:5],
        "message": f"No documentation found for '{query}'. Try one of the suggestions.",
    }


def query_doc_usage(limit: int = 20) -> dict:
    """
    Query the persistent documentation usage log built up across turns.
    Answers "what have I looked up?" and surfaces the most-requested modules
    and unresolved misses (candidates for expanding the doc store).
    """
    with contextlib.closing(_get_conn()) as conn:
        hits = conn.execute(
            "SELECT module, request_count, last_requested FROM lookup_log "
            "ORDER BY request_count DESC, last_requested DESC LIMIT ?", (limit,)
        ).fetchall()
        misses = conn.execute(
            "SELECT query, miss_count FROM misses ORDER BY miss_count DESC LIMIT ?", (limit,)
        ).fetchall()
    return {
        "most_requested": [dict(r) for r in hits],
        "unresolved_misses": [dict(r) for r in misses],
        "distinct_modules_used": len(hits)
    }
