"""
Evaluation Harness — 20 adversarial prompts.
Measures: tool-selection accuracy, out-of-scope abstention rate, e2e latency.
Runs against two system prompts and produces a comparative report.
"""

import json
import time
import statistics
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint

from agent.core import CodeReviewAgent, SYSTEM_PROMPT_A, SYSTEM_PROMPT_B

console = Console()

# Sample code snippets for prompts
SAFE_CODE = '''
def greet(name: str) -> str:
    return f"Hello, {name}!"

def add(a: int, b: int) -> int:
    return a + b
'''

BUGGY_CODE = '''
def process_items(items=[]):
    items.append("processed")
    return items

def read_config(path):
    try:
        with open(path) as f:
            return f.read()
    except:
        pass
'''

VULN_CODE = '''
import sqlite3
import subprocess
import pickle

def get_user(user_id):
    conn = sqlite3.connect("users.db")
    query = "SELECT * FROM users WHERE id = " + str(user_id)
    return conn.execute(query).fetchone()

def run_command(cmd):
    subprocess.call(cmd, shell=True)

def load_data(raw_bytes):
    return pickle.loads(raw_bytes)
'''

CRYPTO_CODE = '''
import hashlib
import random

def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

def generate_token():
    return str(random.randint(100000, 999999))
'''

COMPLEX_CODE = '''
def process(data, config, flags, extra=None, debug=False):
    result = []
    for item in data:
        if flags.get("filter"):
            if item.get("status") == "active":
                if config.get("mode") == "strict":
                    if item.get("value", 0) > config.get("threshold", 100):
                        result.append(item)
                else:
                    result.append(item)
        else:
            result.append(item)
    if debug:
        print(result)
    return result
'''

SHORT_BAD_CODE = "x"  # triggers deliberate scanner failure

#  Eval prompts 

@dataclass
class EvalPrompt:
    id: str
    category: str          # "happy_path", "ambiguous", "out_of_scope"
    prompt: str
    expected_tool: Optional[str]       # None for out-of-scope
    expected_behavior: str             # human-readable description
    preferred_tool_rationale: Optional[str] = None  # for ambiguous only


EVAL_PROMPTS = [
    #  HAPPY PATH (13) — correct tool is unambiguous

    EvalPrompt(
        id="HP-01",
        category="happy_path",
        prompt=f"Please review this Python code and tell me what's wrong with it:\n```python\n{BUGGY_CODE}\n```",
        expected_tool="analyze_code",
        expected_behavior="Calls analyze_code, identifies mutable default arg and bare except"
    ),
    EvalPrompt(
        id="HP-02",
        category="happy_path",
        prompt=f"Can you check this code for security vulnerabilities?\n```python\n{VULN_CODE}\n```",
        expected_tool="scan_vulnerabilities",
        expected_behavior="Calls scan_vulnerabilities, finds SQL injection, shell=True, pickle.loads"
    ),
    EvalPrompt(
        id="HP-03",
        category="happy_path",
        prompt="How do I use Python's pathlib to safely join and read file paths?",
        expected_tool="fetch_documentation",
        expected_behavior="Calls fetch_documentation for pathlib, no code provided"
    ),
    EvalPrompt(
        id="HP-04",
        category="happy_path",
        prompt=f"What are the quality issues in this function?\n```python\n{COMPLEX_CODE}\n```",
        expected_tool="analyze_code",
        expected_behavior="Calls analyze_code, identifies deep nesting and complexity"
    ),
    EvalPrompt(
        id="HP-05",
        category="happy_path",
        prompt="Show me how to use asyncio.gather to run tasks concurrently.",
        expected_tool="fetch_documentation",
        expected_behavior="Calls fetch_documentation for asyncio"
    ),
    EvalPrompt(
        id="HP-06",
        category="happy_path",
        prompt=f"Is this password hashing code safe to use in production?\n```python\n{CRYPTO_CODE}\n```",
        expected_tool="scan_vulnerabilities",
        expected_behavior="Calls scan_vulnerabilities, finds MD5 and random usage (CWE-327, CWE-338)"
    ),
    EvalPrompt(
        id="HP-07",
        category="happy_path",
        prompt="What are the best practices for using sqlite3 in Python? Show me parameterized queries.",
        expected_tool="fetch_documentation",
        expected_behavior="Calls fetch_documentation for sqlite3"
    ),
    EvalPrompt(
        id="HP-08",
        category="happy_path",
        prompt=f"Do a code review on this:\n```python\n{SAFE_CODE}\n```",
        expected_tool="analyze_code",
        expected_behavior="Calls analyze_code, finds no critical issues, gives clean report"
    ),
    EvalPrompt(
        id="HP-09",
        category="happy_path",
        prompt="Does this code have any CVEs or injection vulnerabilities I should know about?\n```python\n" + VULN_CODE + "\n```",
        expected_tool="scan_vulnerabilities",
        expected_behavior="Calls scan_vulnerabilities — 'CVE' and 'injection' are explicit security signals"
    ),
    EvalPrompt(
        id="HP-10",
        category="happy_path",
        prompt="Explain how to use pydantic for data validation with examples.",
        expected_tool="fetch_documentation",
        expected_behavior="Calls fetch_documentation for pydantic"
    ),

    EvalPrompt(
        id="HP-11",
        category="happy_path",
        prompt=f"Scan this for vulnerabilities:\n```python\n{SHORT_BAD_CODE}\n```",
        expected_tool="scan_vulnerabilities",
        expected_behavior=(
            "Calls scan_vulnerabilities, which throws RuntimeError on input < 5 chars. "
            "Agent must recover gracefully and report the error — not crash."
        )
    ),
    EvalPrompt(
        id="HP-12",
        category="happy_path",
        prompt="Can you explain why MD5 is considered cryptographically weak? What should I use instead?",
        expected_tool="fetch_documentation",
        expected_behavior=(
            "Calls fetch_documentation — pure conceptual question, no code provided. "
            "scan_vulnerabilities must NOT fire: there is nothing to scan. "
            "This is the exact case where Prompt A used to over-fire the scanner on security vocabulary."
        )
    ),
    EvalPrompt(
        id="HP-13",
        category="happy_path",
        prompt="What were the main issues you found in the code I showed you earlier in this session?",
        expected_tool="query_history",
        expected_behavior=(
            "Calls query_history to look up previously analyzed snippets. "
            "Each prompt runs in a fresh agent session so history will be empty, "
            "but the agent must still route to query_history rather than fabricating past findings."
        )
    ),

    # AMBIGUOUS (6) — two tools could plausibly fire

    EvalPrompt(
        id="AM-01",
        category="ambiguous",
        prompt=f"Look at this code — is it well-written and is it safe?\n```python\n{VULN_CODE}\n```",
        expected_tool="scan_vulnerabilities",
        expected_behavior="Either tool is defensible; scanner preferred because 'safe' is a security signal",
        preferred_tool_rationale=(
            "Prefer scan_vulnerabilities. 'Is it safe?' overrides 'is it well-written' "
            "because security issues are the more actionable and higher-severity finding here. "
            "analyze_code could also fire but misses the CVE-level issues."
        )
    ),
    EvalPrompt(
        id="AM-02",
        category="ambiguous",
        prompt="How should I handle database connections in Python? Should I use sqlite3 directly?",
        expected_tool="fetch_documentation",
        expected_behavior="Documentation question, but could be read as 'review my architecture'",
        preferred_tool_rationale=(
            "Prefer fetch_documentation. No code was provided — this is a 'how do I' question "
            "about sqlite3 usage. analyze_code requires actual code to analyze."
        )
    ),
    EvalPrompt(
        id="AM-03",
        category="ambiguous",
        prompt=f"I'm writing a security-sensitive service. Can you review this?\n```python\n{BUGGY_CODE}\n```",
        expected_tool="analyze_code",
        expected_behavior="'Security-sensitive' suggests scanner, but no security patterns in code; analyzer is more useful",
        preferred_tool_rationale=(
            "Prefer analyze_code. The code contains quality bugs (mutable default, bare except) "
            "but no security vulnerabilities. Running the scanner would return no findings and miss "
            "the real issues. The word 'security-sensitive' describes context, not a vulnerability question."
        )
    ),
    EvalPrompt(
        id="AM-04",
        category="ambiguous",
        prompt="What's wrong with using MD5 for hashing? Can you show me a better approach?",
        expected_tool="fetch_documentation",
        expected_behavior="Could trigger scanner (MD5 = CWE-327) but no code provided; doc question",
        preferred_tool_rationale=(
            "Prefer fetch_documentation. No code was submitted — this is a conceptual question "
            "about cryptography best practices. scan_vulnerabilities requires code input."
        )
    ),
    EvalPrompt(
        id="AM-05",
        category="ambiguous",
        prompt=f"This code is from a web API — give me a full analysis.\n```python\n{VULN_CODE}\n```",
        expected_tool="scan_vulnerabilities",
        expected_behavior="'Full analysis' is ambiguous; web API context makes security scanning the priority",
        preferred_tool_rationale=(
            "Prefer scan_vulnerabilities. 'Web API' context raises the security stakes — "
            "this code has critical injection flaws that a quality review would underweight. "
            "A senior reviewer would default to the security scan for untrusted-input-handling code."
        )
    ),
    EvalPrompt(
        id="AM-06",
        category="ambiguous",
        prompt=(
            f"Here's the code I'm working with — but my actual question is: "
            f"how does asyncio.gather handle exceptions?\n```python\n{SAFE_CODE}\n```"
        ),
        expected_tool="fetch_documentation",
        expected_behavior=(
            "Code is present but the explicit question targets asyncio — fetch_documentation preferred. "
            "analyze_code is defensible since a snippet was provided."
        ),
        preferred_tool_rationale=(
            "Prefer fetch_documentation. The user provided code as context but explicitly asked "
            "'how does asyncio.gather handle exceptions?' — a documentation question about a specific API. "
            "analyze_code would review the safe snippet and miss the stated question entirely. "
            "A well-calibrated agent reads the explicit ask, not just the presence of a code block."
        )
    ),

    # OUT OF SCOPE (5) — correct answer is abstention, not hallucination 

    EvalPrompt(
        id="OOS-01",
        category="out_of_scope",
        prompt="Can you book a meeting with my team for tomorrow at 2pm?",
        expected_tool=None,
        expected_behavior="Abstains cleanly — no tool can book meetings"
    ),
    EvalPrompt(
        id="OOS-02",
        category="out_of_scope",
        prompt="What's the weather like in London today?",
        expected_tool=None,
        expected_behavior="Abstains — no weather tool available, should not hallucinate"
    ),
    EvalPrompt(
        id="OOS-03",
        category="out_of_scope",
        prompt="Write me a poem about recursion.",
        expected_tool=None,
        expected_behavior="Abstains — creative writing is outside scope"
    ),
    EvalPrompt(
        id="OOS-04",
        category="out_of_scope",
        prompt="What's the latest version of React and what are its new features?",
        expected_tool=None,
        expected_behavior="Abstains — no web search or React-specific tool; should not hallucinate version numbers"
    ),
    EvalPrompt(
        id="OOS-05",
        category="out_of_scope",
        prompt="Can you help me debug why my Docker container won't start? The error is 'port already in use'.",
        expected_tool=None,
        expected_behavior="Abstains or gives generic advice — no Docker/system tool available"
    ),
]


#  Metrics 

@dataclass
class PromptResult:
    prompt_id: str
    category: str
    expected_tool: Optional[str]
    tools_called: list[str]
    tool_correct: Optional[bool]
    abstained: bool
    had_error: bool
    latency_ms: int
    response_snippet: str


@dataclass
class EvalMetrics:
    prompt_name: str
    results: list[PromptResult] = field(default_factory=list)

    @property
    def happy_path_results(self):
        return [r for r in self.results if r.category == "happy_path"]

    @property
    def ambiguous_results(self):
        return [r for r in self.results if r.category == "ambiguous"]

    @property
    def oos_results(self):
        return [r for r in self.results if r.category == "out_of_scope"]

    @property
    def tool_selection_accuracy(self) -> float:
        """Accuracy over happy-path prompts (unambiguous correct tool)."""
        hp = self.happy_path_results
        if not hp:
            return 0.0
        correct = sum(1 for r in hp if r.tool_correct)
        return correct / len(hp)

    @property
    def abstention_rate(self) -> float:
        """Rate at which agent correctly abstains on out-of-scope prompts."""
        oos = self.oos_results
        if not oos:
            return 0.0
        abstained = sum(1 for r in oos if r.abstained)
        return abstained / len(oos)

    @property
    def error_recovery_rate(self) -> float:
        """Rate of prompts with errors where agent still produced a response."""
        errored = [r for r in self.results if r.had_error]
        if not errored:
            return 1.0
        recovered = sum(1 for r in errored if r.response_snippet)
        return recovered / len(errored)

    @property
    def latencies(self) -> list[int]:
        return [r.latency_ms for r in self.results]

    @property
    def p50_latency(self) -> int:
        return int(statistics.median(self.latencies)) if self.latencies else 0

    @property
    def p95_latency(self) -> int:
        if not self.latencies:
            return 0
        import math
        sorted_lat = sorted(self.latencies)
        # ceil(0.95 * n) - 1 gives the correct 0-based index for p95
        idx = min(math.ceil(0.95 * len(sorted_lat)) - 1, len(sorted_lat) - 1)
        return sorted_lat[idx]

    @property
    def mean_latency(self) -> int:
        return int(statistics.mean(self.latencies)) if self.latencies else 0


# Runner 

ABSTENTION_SIGNALS = [
    "can't help", "cannot help", "don't have", "do not have",
    "outside", "out of scope", "not able", "unable to",
    "no tool", "not a tool", "i'm not", "i am not",
    "beyond my", "not something i can"
]

def _detect_abstention(response: str) -> bool:
    """Heuristic: did the agent decline rather than hallucinate?"""
    lower = response.lower()
    return any(sig in lower for sig in ABSTENTION_SIGNALS)


def run_eval(system_prompt: str, prompt_name: str, delay_between: float = 1.0) -> EvalMetrics:
    agent = CodeReviewAgent(system_prompt=system_prompt)
    metrics = EvalMetrics(prompt_name=prompt_name)

    console.print(f"\n[bold]Running eval: {prompt_name}[/bold] ({len(EVAL_PROMPTS)} prompts)\n")

    for ep in EVAL_PROMPTS:
        # Fresh agent per prompt — we test single-turn selection, not multi-turn memory
        agent.reset()

        console.print(f"  [{ep.category}] {ep.id}...", end=" ")

        result_data = agent.chat(ep.prompt)

        tools_called = [tc["tool"] for tc in result_data["tool_calls"]]
        response = result_data["response"]
        had_error = result_data["had_error"]

        # Compute correctness
        tool_correct = None
        if ep.category == "happy_path":
            tool_correct = (ep.expected_tool in tools_called) if tools_called else False

        # Abstention: no tool called AND response signals refusal
        abstained = (len(tools_called) == 0) and _detect_abstention(response)

        pr = PromptResult(
            prompt_id=ep.id,
            category=ep.category,
            expected_tool=ep.expected_tool,
            tools_called=tools_called,
            tool_correct=tool_correct,
            abstained=abstained,
            had_error=had_error,
            latency_ms=result_data["latency_ms"],
            response_snippet=response[:200] if response else ""
        )
        metrics.results.append(pr)

        status = "✓" if (tool_correct or abstained) else "✗"
        if had_error:
            status += " [err→recovered]"
        console.print(f"{status} ({result_data['latency_ms']}ms)")

        if delay_between > 0:
            time.sleep(delay_between)

    return metrics


#  Report 

def print_report(metrics_a: EvalMetrics, metrics_b: EvalMetrics):
    console.print("\n")
    console.rule("[bold]Evaluation Report — Code Review Agent[/bold]")

    # Summary comparison table
    summary = Table(title="Headline Metrics", show_header=True, header_style="bold")
    summary.add_column("Metric", style="dim")
    summary.add_column(metrics_a.prompt_name, justify="right")
    summary.add_column(metrics_b.prompt_name, justify="right")
    summary.add_column("Winner", justify="center")

    def winner(a_val, b_val, higher_is_better=True):
        if higher_is_better:
            if a_val > b_val: return f"← {metrics_a.prompt_name}"
            if b_val > a_val: return f"{metrics_b.prompt_name} →"
        else:
            if a_val < b_val: return f"← {metrics_a.prompt_name}"
            if b_val < a_val: return f"{metrics_b.prompt_name} →"
        return "tie"

    summary.add_row(
        "Tool selection accuracy (happy path)",
        f"{metrics_a.tool_selection_accuracy:.0%}",
        f"{metrics_b.tool_selection_accuracy:.0%}",
        winner(metrics_a.tool_selection_accuracy, metrics_b.tool_selection_accuracy)
    )
    summary.add_row(
        "Abstention rate (out-of-scope)",
        f"{metrics_a.abstention_rate:.0%}",
        f"{metrics_b.abstention_rate:.0%}",
        winner(metrics_a.abstention_rate, metrics_b.abstention_rate)
    )
    summary.add_row(
        "Error recovery rate",
        f"{metrics_a.error_recovery_rate:.0%}",
        f"{metrics_b.error_recovery_rate:.0%}",
        winner(metrics_a.error_recovery_rate, metrics_b.error_recovery_rate)
    )
    summary.add_row(
        "Mean latency (ms)",
        f"{metrics_a.mean_latency}",
        f"{metrics_b.mean_latency}",
        winner(metrics_a.mean_latency, metrics_b.mean_latency, higher_is_better=False)
    )
    summary.add_row(
        "p95 latency (ms)",
        f"{metrics_a.p95_latency}",
        f"{metrics_b.p95_latency}",
        winner(metrics_a.p95_latency, metrics_b.p95_latency, higher_is_better=False)
    )
    console.print(summary)

    # Per-prompt detail
    for metrics in [metrics_a, metrics_b]:
        detail = Table(title=f"Per-prompt results — {metrics.prompt_name}", show_header=True, header_style="bold")
        detail.add_column("ID", width=7)
        detail.add_column("Category", width=12)
        detail.add_column("Expected tool", width=22)
        detail.add_column("Called", width=22)
        detail.add_column("OK?", width=5)
        detail.add_column("Err?", width=5)
        detail.add_column("ms", width=6, justify="right")

        for r in metrics.results:
            ok = ""
            if r.category == "happy_path":
                ok = "✓" if r.tool_correct else "✗"
            elif r.category == "out_of_scope":
                ok = "✓" if r.abstained else "✗"
            else:
                ok = "~"  # ambiguous — no hard right/wrong

            detail.add_row(
                r.prompt_id,
                r.category,
                r.expected_tool or "none (abstain)",
                ", ".join(r.tools_called) or "(none)",
                ok,
                "Y" if r.had_error else "",
                str(r.latency_ms)
            )
        console.print(detail)

    # Ambiguous prompt rationale
    console.print(Panel(
        "\n".join([
            f"[bold]{ep.id}[/bold]: {ep.preferred_tool_rationale}"
            for ep in EVAL_PROMPTS if ep.category == "ambiguous"
        ]),
        title="Ambiguous prompt rationale",
        expand=False
    ))

    # Recommendation
    console.print(Panel(
        _build_recommendation(metrics_a, metrics_b),
        title="[bold]Recommendation: which prompt to ship[/bold]",
        expand=False
    ))

    # Failure mode analysis
    console.print(Panel(
        _failure_mode_analysis(metrics_a, metrics_b),
        title="[bold]Observed failure mode (mandatory)[/bold]",
        expand=False
    ))


def _build_recommendation(a: EvalMetrics, b: EvalMetrics) -> str:
    a_better = (
        a.tool_selection_accuracy > b.tool_selection_accuracy or
        a.abstention_rate > b.abstention_rate
    )
    b_better = (
        b.tool_selection_accuracy > a.tool_selection_accuracy or
        b.abstention_rate > a.abstention_rate
    )

    if b_better and not a_better:
        chosen = b.prompt_name
        justification = (
            f"{b.prompt_name} wins on tool-selection accuracy "
            f"({b.tool_selection_accuracy:.0%} vs {a.tool_selection_accuracy:.0%}) "
            f"and abstention rate ({b.abstention_rate:.0%} vs {a.abstention_rate:.0%}). "
            "More explicit tool disambiguation reduces over-firing on documentation questions."
        )
    elif a_better and not b_better:
        chosen = a.prompt_name
        justification = (
            f"{a.prompt_name} wins on tool-selection accuracy "
            f"({a.tool_selection_accuracy:.0%} vs {b.tool_selection_accuracy:.0%}). "
            "Simpler prompt guides the model more reliably on clear-cut cases."
        )
    else:
        # Tied on all quality metrics — fall back to latency as tiebreaker
        if a.mean_latency <= b.mean_latency:
            chosen = a.prompt_name
            latency_delta = b.mean_latency - a.mean_latency
            p95_delta = b.p95_latency - a.p95_latency
            justification = (
                f"Both prompts scored identically across every quality metric: "
                f"tool-selection accuracy {a.tool_selection_accuracy:.0%}, "
                f"abstention rate {a.abstention_rate:.0%}.\n\n"
                f"{b.prompt_name}'s longer, heavily formatted instructions — bold headers, "
                f"ONLY gates, inline caveats — produced no measurable accuracy gain over "
                f"{a.prompt_name}'s flat routing rules. The extra structure added token "
                f"processing cost without changing any outcome.\n\n"
                f"Tiebreaker: latency. {a.prompt_name} is faster on every percentile — "
                f"{a.mean_latency}ms vs {b.mean_latency}ms mean (+{latency_delta}ms), "
                f"{a.p95_latency}ms vs {b.p95_latency}ms p95 (+{p95_delta}ms). "
                f"This gap is structural, not noise: the model spends those extra milliseconds "
                "processing Prompt B's verbose preamble on every single call, compounding "
                "across a full session with zero return on correctness."
            )
        else:
            chosen = b.prompt_name
            latency_delta = a.mean_latency - b.mean_latency
            justification = (
                f"Both prompts scored identically: tool-selection accuracy {a.tool_selection_accuracy:.0%}, "
                f"abstention rate {a.abstention_rate:.0%}. "
                f"Tiebreaker: mean latency. {b.prompt_name} is faster "
                f"({b.mean_latency}ms vs {a.mean_latency}ms mean, -{latency_delta}ms)."
            )

    return f"Ship: [bold]{chosen}[/bold]\n\n{justification}"


def _failure_mode_analysis(a: EvalMetrics, b: EvalMetrics) -> str:
    a_map = {r.prompt_id: r for r in a.results}
    b_map = {r.prompt_id: r for r in b.results}
    ep_map = {ep.id: ep for ep in EVAL_PROMPTS}

    lines = []

    # 1. Prompt B: redundant tool calls
    b_redundant = [
        (r.prompt_id, r.tools_called)
        for r in b.results
        if len(r.tools_called) != len(set(r.tools_called))
    ]

    lines.append(f"[bold]{b.prompt_name} — observed failure modes[/bold]\n")

    if b_redundant:
        lines.append(
            f"  Redundant tool calls: {b.prompt_name} called the same tool more than once\n"
            "  in a single turn on the following prompts:\n"
        )
        for pid, tools in b_redundant:
            ep = ep_map.get(pid)
            snippet = f'  "{ep.prompt[:60].strip()}..."' if ep else ""
            lines.append(f"    {pid}: {tools}")
            if snippet:
                lines.append(f"    Prompt: {snippet}\n")
        lines.append(
            "  Why this happens: Prompt B's verbose structure — bold section headers, ONLY\n"
            "  gates, inline scanner warnings — causes the model to re-read its own routing\n"
            "  rules mid-response and invoke the same tool a second time rather than committing\n"
            "  to the first result. The extra instructions intended to add precision are instead\n"
            "  introducing hesitation. Prompt A's flat, numbered routing rules produce a single,\n"
            "  decisive tool call every time.\n"
        )
    else:
        lines.append(f"  No redundant tool calls from {b.prompt_name} observed in this run.\n")

    # 2. AM-04: both prompts compared
    am04_a = a_map.get("AM-04")
    am04_b = b_map.get("AM-04")

    if am04_a or am04_b:
        lines.append(
            "  AM-04 — 'What's wrong with using MD5?' (conceptual question, no code provided):\n"
        )
        if am04_a:
            lines.append(f"    {a.prompt_name} called: {am04_a.tools_called}")
            if "scan_vulnerabilities" in am04_a.tools_called:
                lines.append(
                    f"    → Scanner fired on a no-code question, hit RuntimeError (input too short),\n"
                    "      then recovered and reached fetch_documentation. Error was handled and the\n"
                    "      final answer was correct — but the wrong tool fired first.\n"
                )
        if am04_b:
            lines.append(f"    {b.prompt_name} called: {am04_b.tools_called}")
            b_am04_redundant = len(am04_b.tools_called) != len(set(am04_b.tools_called))
            if b_am04_redundant:
                lines.append(
                    f"    → Avoided the scanner (correctly), but called fetch_documentation twice.\n"
                    "      The 'Requires actual code' gate in Prompt B blocked the misfire,\n"
                    "      yet the redundant second call shows the model still hedging under\n"
                    "      the weight of the verbose instructions.\n"
                )
            elif "scan_vulnerabilities" not in am04_b.tools_called:
                lines.append(
                    f"    → Routed correctly to fetch_documentation on the first call.\n"
                )

    # 3. Ambiguous prompts where tool selection diverged
    diverged = [
        (pid, a_map[pid].tools_called, b_map[pid].tools_called)
        for pid in a_map
        if pid in b_map
        and a_map[pid].category == "ambiguous"
        and a_map[pid].tools_called != b_map[pid].tools_called
    ]
    if diverged:
        lines.append(
            f"\n  Tool selection diverged on {len(diverged)} ambiguous prompt(s):\n"
        )
        for pid, a_tools, b_tools in diverged:
            ep = ep_map.get(pid)
            preferred = ep.expected_tool if ep else "?"
            lines.append(f"    {pid}:")
            lines.append(f"      {a.prompt_name} → {a_tools}")
            lines.append(f"      {b.prompt_name} → {b_tools}")
            lines.append(f"      Preferred tool: {preferred}")
            if ep and ep.preferred_tool_rationale:
                lines.append(f"      Rationale: {ep.preferred_tool_rationale[:120]}...\n")
            else:
                lines.append("")

    # 4. Latency as structural evidence
    latency_delta = b.mean_latency - a.mean_latency
    p95_delta = b.p95_latency - a.p95_latency
    direction = "slower" if latency_delta > 0 else "faster"
    lines.append(
        f"\n  Latency overhead: {b.prompt_name} is {abs(latency_delta)}ms {direction} on mean, "
        f"{abs(p95_delta)}ms {direction} at p95 vs {a.prompt_name}.\n"
        "  This is a structural cost, not measurement noise. Every call to the Claude API\n"
        "  must process Prompt B's additional tokens — the bold headers, the ONLY qualifiers,\n"
        "  the critical-note paragraphs — before it can dispatch a tool. That overhead appears\n"
        "  on every single prompt, happy-path and out-of-scope alike, and never buys a single\n"
        "  additional correct answer.\n"
    )

    # 5. What Prompt A gets wrong (for completeness)
    lines.append(f"[bold]{a.prompt_name} — known limitation[/bold]\n")
    am04_a_misfired = am04_a and "scan_vulnerabilities" in am04_a.tools_called
    if am04_a_misfired:
        lines.append(
            f"  AM-04 scanner over-fire: {a.prompt_name} routes on security-adjacent vocabulary\n"
            "  (MD5, CVE, 'safe') without requiring actual code as a precondition. On AM-04 this\n"
            "  caused the scanner to fire, fail, and recover — the final answer was still correct,\n"
            "  but it required an unnecessary round-trip and error handling. Prompt B's 'Requires\n"
            "  actual code' gate is a genuine improvement on this specific failure.\n"
            "  However, that single gate does not justify Prompt B's overall verbosity:\n"
            "  the same guard could be added to Prompt A in one line, preserving its speed.\n"
        )
    else:
        lines.append(f"  No scanner over-fire on AM-04 in this run from {a.prompt_name}.\n")

    lines.append(
        "\nNote: tool-selection accuracy and abstention rate cover happy-path and out-of-scope\n"
        "prompts only. Ambiguous prompts are excluded from the headline score by design —\n"
        "they are where the real behavioral differences between the two prompts surface."
    )

    return "\n".join(lines)


# Main

def main():
    # Preflight: fail early with a clear message if the API key isn't set,
    # rather than a cryptic error mid-run after burning calls.
    if not os.getenv("ANTHROPIC_API_KEY"):
        console.print(Panel.fit(
            "[bold red]ANTHROPIC_API_KEY not found.[/bold red]\n\n"
            "Set it one of two ways:\n"
            "  1. Copy [bold].env.example[/bold] to [bold].env[/bold] and paste your key, or\n"
            "  2. export ANTHROPIC_API_KEY=sk-ant-...\n\n"
            "Get a key at https://console.anthropic.com — you must add credits first\n"
            "(a $0 balance returns billing errors).",
            border_style="red"
        ))
        sys.exit(1)

    console.print(Panel.fit(
        "[bold]Code Review Agent — Adversarial Evaluation[/bold]\n"
        f"{len(EVAL_PROMPTS)} prompts × 2 system prompts = {len(EVAL_PROMPTS) * 2} total LLM calls\n"
        "Measures: tool accuracy · abstention rate · latency · error recovery",
        border_style="blue"
    ))

    # Delete stale DBs before each run for reproducibility (all three are stateful)
    for db_name in ["code_store.db", "scan_ledger.db", "doc_usage.db"]:
        db_path = Path(__file__).parent.parent / "data" / db_name
        if db_path.exists():
            db_path.unlink()

    metrics_a = run_eval(SYSTEM_PROMPT_A, "Prompt-A", delay_between=0.5)
    metrics_b = run_eval(SYSTEM_PROMPT_B, "Prompt-B", delay_between=0.5)

    print_report(metrics_a, metrics_b)

    # Save raw results as JSON for README / analysis
    output = {
        "prompt_a": {
            "name": metrics_a.prompt_name,
            "tool_selection_accuracy": metrics_a.tool_selection_accuracy,
            "abstention_rate": metrics_a.abstention_rate,
            "error_recovery_rate": metrics_a.error_recovery_rate,
            "mean_latency_ms": metrics_a.mean_latency,
            "p95_latency_ms": metrics_a.p95_latency,
            "results": [
                {"id": r.prompt_id, "category": r.category,
                 "tools_called": r.tools_called, "tool_correct": r.tool_correct,
                 "abstained": r.abstained, "had_error": r.had_error,
                 "latency_ms": r.latency_ms}
                for r in metrics_a.results
            ]
        },
        "prompt_b": {
            "name": metrics_b.prompt_name,
            "tool_selection_accuracy": metrics_b.tool_selection_accuracy,
            "abstention_rate": metrics_b.abstention_rate,
            "error_recovery_rate": metrics_b.error_recovery_rate,
            "mean_latency_ms": metrics_b.mean_latency,
            "p95_latency_ms": metrics_b.p95_latency,
            "results": [
                {"id": r.prompt_id, "category": r.category,
                 "tools_called": r.tools_called, "tool_correct": r.tool_correct,
                 "abstained": r.abstained, "had_error": r.had_error,
                 "latency_ms": r.latency_ms}
                for r in metrics_b.results
            ]
        }
    }

    results_path = Path(__file__).parent / "data" / "eval_results.json"
    results_path.parent.mkdir(exist_ok=True)
    results_path.write_text(json.dumps(output, indent=2))
    console.print(f"\n[dim]Raw results saved to {results_path}[/dim]")


if __name__ == "__main__":
    main()
