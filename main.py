"""
Interactive CLI — chat with the Code Review Agent manually.
Usage: python main.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from agent.core import CodeReviewAgent, SYSTEM_PROMPT_B

console = Console()


def main():
    console.print(Panel.fit(
        "[bold]Code Review Agent[/bold] — interactive mode\n"
        "Paste code, ask for security scans, or ask documentation questions.\n"
        "Type [bold]exit[/bold] to quit, [bold]reset[/bold] to start a new conversation.",
        border_style="blue"
    ))

    agent = CodeReviewAgent(system_prompt=SYSTEM_PROMPT_B)

    while True:
        try:
            console.print("\n[bold cyan]You:[/bold cyan] ", end="")
            user_input = input().strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Goodbye.[/dim]")
            break

        if not user_input:
            continue
        if user_input.lower() == "exit":
            break
        if user_input.lower() == "reset":
            agent.reset()
            console.print("[dim]Conversation reset.[/dim]")
            continue

        result = agent.chat(user_input)

        if result["tool_calls"]:
            for tc in result["tool_calls"]:
                status = "[red]ERROR[/red]" if tc["errored"] else "[green]OK[/green]"
                console.print(f"[dim]  → tool: {tc['tool']} {status}[/dim]")

        console.print(f"\n[bold green]Agent[/bold green] [dim]({result['latency_ms']}ms):[/dim]")
        console.print(Markdown(result["response"]))


if __name__ == "__main__":
    main()
