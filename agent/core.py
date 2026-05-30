"""Handles the chat loop — picks the right tool for each message and keeps going if something goes wrong."""

import json
import time
import logging
from typing import Optional
from anthropic import Anthropic
from dotenv import load_dotenv

from tools.code_analyzer import analyze_code, query_history
from tools.vulnerability_scanner import scan_vulnerabilities, query_scan_ledger
from tools.doc_fetcher import fetch_documentation, query_doc_usage

# Load ANTHROPIC_API_KEY from a .env file in the project root if present.

load_dotenv()

client = Anthropic()
MODEL = "claude-sonnet-4-6"  # current Sonnet (4.6); swap to "claude-haiku-4-5" for cheaper debugging

 # Tool schemas (what the LLM sees) 

TOOLS = [
    {
        "name": "analyze_code",
        "description": (
            "Analyze a source code snippet for quality issues: syntax errors, "
            "bad patterns, complexity, maintainability, and correctness bugs. "
            "Stores results in a persistent session database so you can refer back to them. "
            "Use this when the user pastes code and wants a code review or quality analysis, "
            "NOT for security/vulnerability scanning and NOT for documentation questions."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "The source code to analyze."
                },
                "label": {
                    "type": "string",
                    "description": "Optional short label for this snippet (e.g. 'auth module', 'data loader')."
                }
            },
            "required": ["code"]
        }
    },
    {
        "name": "scan_vulnerabilities",
        "description": (
            "Scan source code specifically for security vulnerabilities: "
            "injection flaws (SQL, command), insecure deserialization, weak cryptography, "
            "hardcoded secrets, SSL misconfigurations, and XSS sinks. "
            "Returns CVE references and remediation guidance. "
            "Use this when the user explicitly asks about security, vulnerabilities, or CVEs. "
            "Do NOT use this for general code review or for documentation questions."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "The source code to scan for vulnerabilities."
                },
                "context": {
                    "type": "string",
                    "description": "Optional context about the code (e.g. 'web API handler', 'CLI tool')."
                }
            },
            "required": ["code"]
        }
    },
    {
        "name": "fetch_documentation",
        "description": (
            "Fetch documentation, usage examples, and best practices for Python standard library "
            "modules and popular third-party libraries (httpx, pydantic, pytest, etc.). "
            "Use this when the user asks HOW to use a module or library, wants examples, "
            "or asks about API signatures. Do NOT use for code review or security scanning."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Natural language query, e.g. 'how do I read files with pathlib'"
                },
                "module": {
                    "type": "string",
                    "description": "Optional explicit module name, e.g. 'asyncio', 'pydantic'"
                }
            },
            "required": ["query"]
        }
    },
    {
        "name": "query_history",
        "description": (
            "Query the history of code snippets analyzed this session. "
            "Returns previously reviewed snippets, their detected language, and the issues found. "
            "Use this when the user asks what code has been reviewed, wants to revisit earlier "
            "findings, or asks about issues seen across multiple snippets. "
            "Optionally filter by severity: critical, high, warning, info."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "filter_severity": {
                    "type": "string",
                    "description": "Optional severity filter: 'critical', 'high', 'warning', or 'info'."
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of results to return (default 10)."
                }
            },
            "required": []
        }
    },
    {
        "name": "query_scan_ledger",
        "description": (
            "Query the persistent vulnerability findings ledger built up across security scans this session. "
            "Returns vulnerability patterns seen, their recurrence counts, and when they were first and last seen. "
            "Use this when the user asks which vulnerabilities have been found, which ones recur most often, "
            "or wants a summary of security findings across multiple scans. "
            "Optionally filter by severity: critical, high, medium, low."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "filter_severity": {
                    "type": "string",
                    "description": "Optional severity filter: 'critical', 'high', 'medium', or 'low'."
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of results to return (default 20)."
                }
            },
            "required": []
        }
    },
    {
        "name": "query_doc_usage",
        "description": (
            "Query the documentation lookup history for this session. "
            "Returns the most-requested modules and any queries that returned no results (misses). "
            "Use this when the user asks what documentation has been looked up, "
            "which topics were searched but not found, or wants a usage summary."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of results to return (default 20)."
                }
            },
            "required": []
        }
    }
]


# ── Tool dispatcher ───────────────────────────────────────────────────────────

def dispatch_tool(name: str, inputs: dict) -> tuple[dict, bool]:
    """
    Execute a tool by name. Returns (result_dict, did_error).
    Errors are caught and returned as structured error dicts — agent never crashes.
    """
    try:
        if name == "analyze_code":
            result = analyze_code(**inputs)
        elif name == "scan_vulnerabilities":
            result = scan_vulnerabilities(**inputs)
        elif name == "fetch_documentation":
            result = fetch_documentation(**inputs)
        elif name == "query_history":
            result = query_history(**inputs)
        elif name == "query_scan_ledger":
            result = query_scan_ledger(**inputs)
        elif name == "query_doc_usage":
            result = query_doc_usage(**inputs)
        else:
            result = {"error": f"Unknown tool: {name}"}
        return result, False

    except RuntimeError as e:
        # Expected failure path (e.g. scanner on malformed input)
        return {
            "tool_error": True,
            "error_type": "RuntimeError",
            "message": str(e),
            "recovery_hint": "The scanner failed on this input. Try providing more complete code."
        }, True

    except Exception as e:
        # Unexpected failure — still don't crash
        return {
            "tool_error": True,
            "error_type": type(e).__name__,
            "message": str(e),
            "recovery_hint": "An unexpected error occurred. The agent is still running."
        }, True


# ── Agent ─────────────────────────────────────────────────────────────────────

MAX_TURNS = 10


class CodeReviewAgent:
    def __init__(self, system_prompt: str):
        self.system_prompt = system_prompt
        self.conversation: list[dict] = []
        self.tool_calls_log: list[dict] = []  # for eval harness

    def chat(self, user_message: str) -> dict:
        """
        Send a user message, run the agentic tool-use loop, return final response.
        Returns: {response, tool_calls, latency_ms, had_error}
        """
        t0 = time.perf_counter()
        self.conversation.append({"role": "user", "content": user_message})

        tool_calls_this_turn = []
        had_error = False
        final_text = ""
        turns = 0

        while turns < MAX_TURNS:
            turns += 1
            response = client.messages.create(
                model=MODEL,
                max_tokens=1024,
                system=self.system_prompt,
                tools=TOOLS,
                messages=self.conversation,
            )

            # Append assistant response to conversation
            self.conversation.append({"role": "assistant", "content": response.content})

            if response.stop_reason == "end_turn":
                # Accumulate all text blocks (there can be more than one)
                for block in response.content:
                    if hasattr(block, "text"):
                        final_text += block.text
                break

            if response.stop_reason == "tool_use":
                tool_results = []

                for block in response.content:
                    if block.type != "tool_use":
                        continue

                    tool_name = block.name
                    tool_inputs = block.input
                    tool_use_id = block.id

                    result, errored = dispatch_tool(tool_name, tool_inputs)
                    if errored:
                        had_error = True

                    tool_calls_this_turn.append({
                        "tool": tool_name,
                        "inputs": tool_inputs,
                        "result": result,
                        "errored": errored
                    })

                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "content": json.dumps(result),
                        "is_error": errored
                    })

                # Feed tool results back to the model
                self.conversation.append({"role": "user", "content": tool_results})
                continue

            # Unexpected stop reason (e.g. "max_tokens") — log and exit loop
            logging.warning("Unexpected stop_reason=%r after %d turn(s)", response.stop_reason, turns)
            break

        else:
            logging.warning("Agent hit MAX_TURNS=%d without end_turn", MAX_TURNS)

        latency_ms = int((time.perf_counter() - t0) * 1000)
        self.tool_calls_log.extend(tool_calls_this_turn)

        return {
            "response": final_text,
            "tool_calls": tool_calls_this_turn,
            "latency_ms": latency_ms,
            "had_error": had_error
        }

    def reset(self):
        self.conversation = []
        self.tool_calls_log = []


# ── System prompts (two variants for eval comparison) ─────────────────────────

SYSTEM_PROMPT_A = """You are a code review assistant with six tools:

1. analyze_code - for general code quality review (bugs, complexity, style)
2. scan_vulnerabilities - for security-focused scanning (injection, crypto, secrets)
3. fetch_documentation - for "how do I use X" questions about Python modules and libraries
4. query_history - to look up previously analyzed code snippets and their issues this session
5. query_scan_ledger - to look up the history of vulnerability findings across scans this session
6. query_doc_usage - to look up which documentation has been fetched this session

Tool selection rules:
- If the user pastes code and asks for a review → analyze_code
- If the user asks about security, vulnerabilities, or CVEs → scan_vulnerabilities
- If the user asks how to use a module or wants examples → fetch_documentation
- If the user asks what code was reviewed before, or about past issues → query_history
- If the user asks what vulnerabilities were found before or which recur → query_scan_ledger
- If the user asks what documentation was looked up → query_doc_usage
- If the request doesn't fit any tool, say so clearly. Do not guess or hallucinate an answer.

When a tool fails, explain what happened and what the user can try instead. Never fabricate tool output."""

SYSTEM_PROMPT_B = """You are a senior software engineer acting as a code review assistant.

You have access to six specialized tools. Choose the RIGHT tool for the task:

**analyze_code**: Use ONLY when reviewing code quality — bugs, anti-patterns, complexity,
maintainability. The user must have provided actual code. This tool stores results persistently.

**scan_vulnerabilities**: Use ONLY for explicit security analysis — when the user mentions
security, vulnerabilities, CVEs, injection, or asks "is this safe?". Requires actual code.
NOTE: This scanner may fail on very short or malformed input — if it does, report the error
and offer to do a general code review instead.

**fetch_documentation**: Use ONLY for documentation lookups — when the user asks how to use
a library, wants API examples, or asks about module behavior. Do NOT use this for code review.

**query_history**: Use when the user asks what code has been reviewed this session, wants to
revisit earlier findings, or asks about issues seen across multiple snippets.

**query_scan_ledger**: Use when the user asks what vulnerabilities have been found this session,
which ones keep recurring, or wants a summary of security findings across scans.

**query_doc_usage**: Use when the user asks what documentation has been looked up this session
or which queries returned no results.

**If no tool fits**: Respond honestly. Say "I can't help with that using my current tools"
and briefly explain what you CAN help with. Never invent an answer when no tool applies.

**Critical**: Do not fire scan_vulnerabilities on documentation questions just because they
mention code. The distinction is: "review my code" → analyze_code, "is this code safe?" →
scan_vulnerabilities, "how do I use asyncio?" → fetch_documentation."""
