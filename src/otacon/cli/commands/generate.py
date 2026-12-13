"""CLI generate subcommand implementation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from ...permutations.generator import generate as run_generate
from ...permutations.idn import to_ace
from ...utils.validate import is_valid_domain, normalize_domain
from ..output import write_text_output
from ..state import _state
from .scan import _load_exclusions, _load_project_config


def execute_generate(
    ctx: typer.Context,
    console: Console,
    domain: str,
    limit: int,
    output: Path | None,
    exclude: str | None,
    exclude_file: Path | None,
    *,
    config_file: Path | None = None,
) -> None:
    """Generates and prints domain variants without network checks."""
    quiet = _state(ctx).quiet
    cfg = _load_project_config(config_file)
    domain = normalize_domain(domain)
    if not is_valid_domain(to_ace(domain) or domain):
        console.print("[danger]Error: invalid domain format.[/danger]")
        raise typer.Exit(1)
    exclusions = set(cfg.exclude) | _load_exclusions(exclude, exclude_file)
    if cfg.keywords or cfg.tlds:
        perms = run_generate(
            domain,
            exclude=exclusions,
            extra_keywords=cfg.keywords or None,
            extra_tlds=cfg.tlds or None,
        )
    else:
        perms = run_generate(domain, exclude=exclusions)

    console.print(
        f"[field]Generated[/field] [value]{len(perms)}[/value] "
        f"[field]variants for[/field] [value]{escape(domain)}[/value]\n"
    )

    shown = perms[:limit] if limit > 0 else perms
    for p in shown:
        console.print(
            f"  [value]{escape(p.domain):<40}[/value]"
            f" [muted]{p.kind.value:<12} {escape(p.note)}[/muted]"
        )

    if limit and len(perms) > limit:
        console.print(f"\n[muted]... and {len(perms) - limit} more (use --limit 0)[/muted]")

    if output:
        try:
            target_path = write_text_output(output, "\n".join(p.domain for p in perms) + "\n")
        except OSError as exc:
            console.print(f"[danger]Error saving wordlist: {escape(str(exc))}[/danger]")
            raise typer.Exit(1) from exc
        else:
            if target_path is None:
                console.print(f"[danger]Error: unsafe path: {escape(str(output))}[/danger]")
                raise typer.Exit(1)
            else:
                console.print(f"[ok]→ Wordlist saved:[/ok] [url]{escape(str(target_path))}[/url]")

    if quiet and not output:
        sys.stdout.write(json.dumps([p.domain for p in perms]) + "\n")


__all__ = ["execute_generate"]
