"""
ui.py
-----
Terminal rendering using `rich` for a clean SOC-style scan report.
"""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, BarColumn, TextColumn

console = Console()

RISK_COLORS = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "dark_orange", "CRITICAL": "bold red", "MINIMAL": "green"}

BANNER = r"""
[bold cyan] _   _      _    ____                     _ 
| \ | | ___| |_ / ___|_   _  __ _ _ __ __| |
|  \| |/ _ \ __| |  _| | | |/ _` | '__/ _` |
| |\  |  __/ |_| |_| | |_| | (_| | | | (_| |
|_| \_|\___|\__|\____|\__,_|\__,_|_|  \__,_|   [/bold cyan][dim]v1.0[/dim]
"""


def print_banner():
    console.print(BANNER)
    console.print("[dim]Network Port Scanner + Vulnerability Posture Report[/dim]\n")


def make_progress():
    return Progress(
        TextColumn("[cyan]Scanning ports...[/cyan]"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        console=console,
    )


def print_results(target: str, results: list, posture: dict, scan_duration: float):
    console.print(f"[bold]Target:[/bold] {target}    [bold]Ports scanned:[/bold] common 24    [bold]Duration:[/bold] {scan_duration:.2f}s\n")

    if not results:
        console.print("[green]No open ports found in the scanned range.[/green]\n")
        return

    table = Table(title="Open Ports", show_header=True, header_style="bold cyan")
    table.add_column("Port", justify="right")
    table.add_column("Service")
    table.add_column("Banner", overflow="fold", max_width=45)
    table.add_column("Risk", justify="center")
    table.add_column("Why", overflow="fold", max_width=45)

    for r in results:
        color = RISK_COLORS.get(r["risk"], "white")
        table.add_row(
            str(r["port"]),
            r["service"],
            r["banner"],
            f"[{color}]{r['risk']}[/{color}]",
            r["reason"],
        )
    console.print(table)
    console.print()

    level = posture["level"]
    color = RISK_COLORS.get(level, "white")
    body = Text()
    body.append(f"Posture Score: {posture['score']}/100\n", style="bold")
    body.append("Overall Risk Level: ", style="bold")
    body.append(f"{level}\n", style=color)
    console.print(Panel(body, title="[bold]NETWORK POSTURE[/bold]", border_style=color, expand=False))
