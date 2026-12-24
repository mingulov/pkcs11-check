"""pkcs11-check list command - list available tests."""

from __future__ import annotations

import typer
from rich.console import Console
from rich.markup import escape

console = Console()

TEST_CATEGORIES = {
    "interface": "Library & Interface Management",
    "slot": "Slot / Token / Session",
    "object": "Object / Key / Attribute",
    "mechanism": "Mechanism Discovery",
    "encrypt": "Encrypt / Decrypt",
    "sign": "Sign / Verify",
    "digest": "Digest / MAC / Wrap / Unwrap",
    "pqc": "PQC (ML-KEM, ML-DSA, SLH-DSA)",
    "profiles": "Profiles & Validation",
    "async": "Async Operations",
    "concurrency": "Concurrency Stress",
    "errors": "Error Handling & Edge Cases",
}


def list_command(
    category: str | None = typer.Option(None, "--category", "-c", help="Filter by category"),
) -> None:
    """List available PKCS#11 test categories."""
    if category and category not in TEST_CATEGORIES:
        console.print(
            f"[red]Error:[/red] no category {escape(repr(category))}. "
            f"Use one of: {', '.join(TEST_CATEGORIES)}",
            soft_wrap=True,
        )
        raise typer.Exit(code=2)
    for key, desc in TEST_CATEGORIES.items():
        if category and key != category:
            continue
        console.print(f"  [bold]{key}[/bold] - {desc}")
