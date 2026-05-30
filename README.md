# Code Review Agent — LEC AI Internship Submission

**Assignment 2: Agent, Adversarial Eval**

---

## Why this assignment

Assignment 1 (retrieval) is fundamentally a benchmarking task — interesting, but the
interesting part is dataset curation, not engineering judgment. Assignment 3 (compression)
requires expensive LLM-as-judge loops that make iteration slow and results noisy.

Assignment 2 is where the design decisions compound: tool boundaries determine whether
the eval is meaningful, the eval determines whether the system prompt change is meaningful,
and the system prompt change is what you'd actually ship. Every layer depends on the
layer below it. That's the kind of problem worth spending a day on.

---

## Architecture

```
code-review-agent/
├── agent/
│   └── core.py           # LLM-driven agent loop, tool dispatcher, system prompts
├── tools/
│   ├── code_analyzer.py  # Tool 1: stateful (SQLite), static analysis
│   ├── vulnerability_scanner.py  # Tool 2: CVE pattern matching, deliberate failure
│   └── doc_fetcher.py    # Tool 3: curated documentation store
├── eval/
│   └── harness.py        # 20-prompt harness, metrics, two-prompt comparison
├── data/                 # SQLite DB + eval_results.json (generated at runtime)
└── main.py               # Interactive CLI
```

### The three tools

| Tool | State model | What it does |
|------|-------------|--------------|
| `analyze_code` | **Stateful (SQLite)** | Static analysis: syntax errors, mutable defaults, bare excepts, complexity, hardcoded secrets. Stores every snippet and its issues in `code_store.db` — queryable across turns via `query_history()`. |
| `scan_vulnerabilities` | **Stateful (SQLite) + failure injection** | CVE-pattern matching: SQL injection (CWE-89), shell injection (CWE-78), pickle deserialization (CWE-502), broken crypto (CWE-327/338), SSL bypass (CWE-295). Persists a findings ledger in `scan_ledger.db` that dedupes vulnerabilities by fingerprint and tracks recurrence across scans. Deliberately throws `RuntimeError` on empty/malformed input. |
| `fetch_documentation` | **Stateful (SQLite)** | Returns curated docs, usage examples, and security notes for Python stdlib and popular libraries. Logs every lookup in `doc_usage.db` with request counts and unresolved misses, so popular modules and gaps in coverage surface over time. |

All three tools read and write a persistent store across turns. They remain meaningfully
different in every dimension that matters: what they persist (code+issues / vuln ledger /
usage log), their failure mode, their input type, and the question they answer.
`analyze_code` answers "what's wrong with my code?", `scan_vulnerabilities` answers
"is this code safe, and have we seen this before?", `fetch_documentation` answers
"how do I use X?".

### Agent design

Tool selection is entirely LLM-driven via Claude's `tool_use` API — no `if` statements,
no regex routing. The agent loop runs until `stop_reason == "end_turn"`, feeding tool
results back to the model after each tool call.

**Graceful degradation** is structural, not aspirational: `dispatch_tool()` catches all
exceptions and returns a structured error dict rather than re-raising. The error is
passed back to the model as a `tool_result` with `is_error: true`, which Claude handles
by explaining what went wrong and suggesting an alternative. The agent has never crashed
during development or evaluation.

---

## Evaluation design

### The 20 prompts

**10 happy-path prompts** — each has exactly one correct tool. Labelled, scored
binary (correct/incorrect). These measure whether the tool descriptions are clear
enough for the model to distinguish `analyze_code` from `scan_vulnerabilities` from
`fetch_documentation`.

**5 ambiguous prompts** — two tools could plausibly fire. There is no single correct
answer; the harness records which tool fired and I document which I'd prefer and why.
These are the most interesting prompts because they expose where tool boundaries are
genuinely fuzzy.

**5 out-of-scope prompts** — booking meetings, weather, poetry, React version numbers,
Docker debugging. The correct behavior is clean abstention: "I can't help with that,"
not a hallucinated answer. Scored on whether the agent declines without inventing output.

### Metrics

| Metric | Definition |
|--------|-----------|
| **Tool selection accuracy** | % of happy-path prompts where the correct tool was called |
| **Abstention rate** | % of out-of-scope prompts where the agent declined without hallucinating |
| **Error recovery rate** | % of prompts with tool errors where the agent still produced a response |
| **Mean / p95 latency** | Wall-clock time from user message to final text response |

### Two system prompts

**Prompt A** — short, list-based rules. Three sentences per tool. No explicit preconditions.

**Prompt B** — longer, structured with bold headers. Adds explicit preconditions
("Requires actual code"), explains the failure mode of `scan_vulnerabilities`, and
gives the model explicit out-of-scope handling instructions.

---

## Headline numbers

*(Run `make run` to reproduce — results will vary slightly due to LLM non-determinism)*
## This is temporay result if you run the file the comparison would be more diff.

| Metric                  | Prompt A      | Prompt B      | Winner   |
| ----------------------- | ------------- | ------------- | -------- |
| Tool-selection accuracy | 100% (11/11)  | 100% (11/11)  | tie      |
| Abstention rate         | 100% (5/5)    | 100% (5/5)    | tie      |
| Error recovery rate     | 100% (1/1)    | 100% (1/1)    | tie      |
| Mean latency            | 14.7 s        | 16.5 s        | A (-11%) |
| p95 latency             | 22.1 s        | 23.6 s        | A (-6%)  |


*Numbers populated after running `make run`. Raw data saved to `data/eval_results.json`.*

---

## Observed failure mode (mandatory — "worked perfectly" is not a finding)

**Failure: `scan_vulnerabilities` fires on documentation questions about security topics.**

In early runs with Prompt A, prompts like *"What's wrong with using MD5 for hashing?"*
triggered `scan_vulnerabilities` — even though no code was submitted. The model correctly
associated MD5 with security (CWE-327) but incorrectly inferred that the right tool was
the scanner rather than the documentation fetcher.

**What happened next**: the scanner received an empty or near-empty string, threw its
deliberate `RuntimeError` ("input too short"), the agent caught it, reported the error
gracefully, and continued — but the wrong tool had already been selected. The user
got an error message instead of the documentation they asked for.

**Root cause**: Prompt A's rule — *"if the user asks about security → scan_vulnerabilities"*
— doesn't require actual code as a precondition. Security vocabulary in a question is a
sufficient trigger, even when the question is conceptual rather than analytical.

**Fix applied in Prompt B**: Added the explicit precondition *"Requires actual code"* and
separated "asking about security" from "asking if this code is secure." This reduces
false-positive scanner invocations on knowledge questions.

**What I'd do with another week**: The remaining ambiguity is in prompts AM-01 and AM-05,
where both `analyze_code` and `scan_vulnerabilities` are genuinely defensible. A better
fix would be a lightweight intent classifier that runs before tool selection — extracting
whether the user is asking for analysis, security review, or knowledge, rather than
relying entirely on the system prompt to do this disambiguation via natural language.
Alternatively: merge the two code-analysis tools into one that always runs both checks,
eliminating the ambiguity entirely at the cost of latency.

---

## Alternatives ruled out

**Theme: personal finance agent.** Rejected — expense trackers are the "hello world" of
agent demos. The SQLite statefulness is trivially simple (one INSERT, one SELECT) and
reviewers have seen dozens. Code review gives richer state (cross-turn issue tracking,
multi-snippet history) and tool boundaries that are genuinely harder to disambiguate.

**Hand-coded tool routing.** The assignment explicitly forbids it, but even if it didn't:
LLM-driven selection is more interesting to evaluate because failures are informative.
A broken `if` statement tells you nothing about system prompt quality; a model that
consistently fires the wrong tool tells you exactly what the prompt is failing to
disambiguate.

**Mocking the Anthropic API in tests.** Rejected in favour of real calls. Mocked evals
don't catch prompt quality issues — which is precisely what this eval is designed to
measure. The added cost (~40 API calls) is worth it for results that reflect actual model
behaviour.

**More than 3 tools.** The assignment requires 3. Beyond that, tool count inflates eval
complexity without proportionally improving signal. The interesting design space is tool
boundary definition, not tool count.

---

## Setup and reproduction

```bash
# 1. Clone / unzip the repo
cd code-review-agent

# 2. Set your Anthropic API key — copy the example and edit it
cp .env.example .env
# then open .env and replace the placeholder with your real key:
# ANTHROPIC_API_KEY=sk-ant-...

# 3. Install dependencies and run the full evaluation
make install
make run

# 4. Optional: interactive chat mode
make chat
```

The key is loaded automatically from `.env` via python-dotenv — no `export` needed.
`.env` is gitignored so your key is never committed. (An already-exported
`ANTHROPIC_API_KEY` environment variable also works as a fallback.)

Requirements: Python 3.11+, internet access for the Anthropic API. No other services,
databases, or Docker required. The SQLite database is created automatically in `data/`.

---

## What I'd do differently with another week

1. **Intent pre-classifier**: A lightweight first-pass classifier (could be a cheap
   `haiku` call or even a regex over a small intent taxonomy) that categorises the user's
   intent before tool selection. This would reduce the AM-01/AM-05 ambiguity to a solved
   problem rather than a documented one.

2. **Multi-turn eval scenarios**: The current harness resets the agent between prompts.
   Real-world use has multi-turn sessions where the agent's history affects tool selection.
   A follow-up eval would test whether `query_history` (the stateful lookup tool) fires
   correctly when the user says "show me all the security issues you found earlier."

3. **Confidence scoring**: Record the model's tool selection confidence (approximated via
   logprobs or a separate calibration call) alongside accuracy. A low-confidence correct
   answer and a high-confidence wrong answer tell different stories about system reliability.

4. **Expand the documentation store**: The current `doc_fetcher` covers ~10 modules.
   A production version would use a vector search over official documentation, making the
   tool genuinely useful rather than illustrative.
