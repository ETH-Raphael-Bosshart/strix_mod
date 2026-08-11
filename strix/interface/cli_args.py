"""Command-line argument parsing for the ``strix`` scan entrypoint."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from strix.config import apply_config_override
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.paths import run_dir_for, runtime_state_dir
from strix.interface.scan_setup import attach_workspace_mount, build_targets_info
from strix.interface.update_check import self_update
from strix.interface.utils import (
    check_mountable_dir,
    collect_local_sources,
    validate_config_file,
)


def get_version() -> str:
    try:
        from importlib.metadata import version

        return version("strix-agent")
    except Exception:
        return "unknown"


def _positive_budget(value: str) -> float:
    try:
        budget = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from exc
    import math

    if not math.isfinite(budget) or budget <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than 0")
    return budget


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be an integer greater than 0")
    return parsed


_URL_RE = re.compile(r"https?://[^\s,;\"']+")
# Rough "looks like a domain" fallback for a --plan description with no
# scheme, e.g. "test mybank.com thoroughly" — deliberately conservative
# (requires a real-looking TLD) since a false match here would silently
# scan the wrong thing.
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE)
_DOMAIN_STOPWORDS = {"e.g", "i.e", "etc"}


def extract_target_from_text(text: str) -> str | None:
    """Pull a URL (or bare domain) out of a free-text ``--plan`` description.

    Used only when the description carries no separate ``-t/--target`` —
    the whole point is letting ``strix --plan "test https://example.com, "
    "focus on auth"`` work without repeating the target twice. Returns
    ``None`` when nothing URL/domain-shaped is found — there's no LLM in
    the loop yet at CLI-parse time to interpret pure natural language like
    "test my banking app" into an actual target, so that case is left to
    the caller to reject with an actionable error rather than guessing.
    """
    url_match = _URL_RE.search(text)
    if url_match:
        return url_match.group(0).rstrip(").,;!?")
    for raw_candidate in _DOMAIN_RE.findall(text):
        candidate = str(raw_candidate)
        if candidate.lower() not in _DOMAIN_STOPWORDS:
            return candidate
    return None


def _compliance_frameworks(value: str) -> list[str]:
    valid = {"SOC2", "ISO27001"}
    frameworks = [f.strip().upper() for f in value.split(",") if f.strip()]
    unknown = [f for f in frameworks if f not in valid]
    if unknown:
        raise argparse.ArgumentTypeError(
            f"unknown framework(s): {', '.join(unknown)} (choices: SOC2, ISO27001)"
        )
    return frameworks


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Strix Multi-Agent Cybersecurity Penetration Testing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Web application penetration test
  strix --target https://example.com

  # GitHub repository analysis
  strix --target https://github.com/user/repo
  strix --target git@github.com:user/repo.git

  # Local code analysis
  strix --target ./my-project

  # API spec test (OpenAPI/Swagger file or Postman collection export)
  strix --target ./openapi.yaml --target https://api.example.com
  strix --target ./collection.postman_collection.json

  # Postman collection pulled live by id (needs POSTMAN_API_KEY); optional environment
  strix --target postman://<collection-uuid> --target https://api.example.com
  strix --target "postman://<collection-uuid>?env=<environment-uuid>"

  # Domain penetration test
  strix --target example.com

  # IP address penetration test
  strix --target 192.168.1.42

  # Multiple targets (e.g., white-box testing with source and deployed app)
  strix --target https://github.com/user/repo --target https://example.com
  strix --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # Targets from a file, one target per non-empty, non-comment line
  strix --target-list ./targets.txt

  # Custom instructions (inline)
  strix --target example.com --instruction "Focus on authentication vulnerabilities"

  # Custom instructions (from file)
  strix --target example.com --instruction-file ./instructions.txt
  strix --target https://app.com --instruction-file /path/to/detailed_instructions.md
        """,
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"strix {get_version()}",
    )

    parser.add_argument(
        "--update",
        action="store_true",
        help="Update strix to the latest version and exit. Self-updates the "
        "standalone binary install; for pip/pipx/uv installs, prints the "
        "matching upgrade command instead.",
    )

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        action="append",
        help="Target to test: URL, repository, local directory path, domain name, IP address, "
        "an API spec file (OpenAPI/Swagger .json/.yaml or a Postman collection export), or a "
        "Postman collection by id (postman://<collection-uuid>[?env=<environment-uuid>], needs "
        "POSTMAN_API_KEY). Local directories are mounted into the sandbox writable. "
        "Can be specified multiple times for multi-target scans. "
        "Fresh runs require --target or --target-list.",
    )
    parser.add_argument(
        "--target-list",
        type=str,
        action="append",
        metavar="PATH",
        help="Path to a file containing targets, one per non-empty, non-comment line. "
        "Can be specified multiple times and combined with --target.",
    )
    parser.add_argument(
        "--workspace-mount",
        type=str,
        metavar="DIR",
        help="Local directory to mount into the sandbox as the agent's working directory, "
        "without making it an authorized target itself (e.g. a whitebox checkout that "
        "corresponds to a --target URL). Combine with --instruction to say what to do "
        "with it. Still requires -t/--target or --target-list.",
    )
    parser.add_argument(
        "--instruction",
        type=str,
        help="Custom instructions for the penetration test. This can be "
        "specific vulnerability types to focus on (e.g., 'Focus on IDOR and XSS'), "
        "testing approaches (e.g., 'Perform thorough authentication testing'), "
        "test credentials (e.g., 'Use the following credentials to access the app: "
        "admin:password123'), "
        "or areas of interest (e.g., 'Check login API endpoint for security issues').",
    )

    parser.add_argument(
        "--instruction-file",
        type=str,
        help="Path to a file containing detailed custom instructions for the penetration test. "
        "Use this option when you have lengthy or complex instructions saved in a file "
        "(e.g., '--instruction-file ./detailed_instructions.txt').",
    )

    parser.add_argument(
        "-n",
        "--non-interactive",
        action="store_true",
        help=(
            "Run in non-interactive mode (no TUI, exits on completion). "
            "Default is interactive mode with TUI."
        ),
    )

    parser.add_argument(
        "-m",
        "--scan-mode",
        type=str,
        choices=["quick", "standard", "deep"],
        default="deep",
        help=(
            "Scan mode: "
            "'quick' for fast CI/CD checks, "
            "'standard' for routine testing, "
            "'deep' for thorough security reviews (default). "
            "Default: deep."
        ),
    )

    parser.add_argument(
        "--scope-mode",
        type=str,
        choices=["auto", "diff", "full"],
        default="auto",
        help=(
            "Scope mode for code targets: "
            "'auto' enables PR diff-scope in CI/headless runs, "
            "'diff' forces changed-files scope, "
            "'full' disables diff-scope."
        ),
    )

    parser.add_argument(
        "--diff-base",
        type=str,
        help=(
            "Target branch or commit to compare against (e.g., origin/main). "
            "Defaults to the repository's default branch."
        ),
    )

    parser.add_argument(
        "--config",
        type=str,
        help="Path to a custom config file (JSON) to use instead of ~/.strix/cli-config.json",
    )

    parser.add_argument(
        "--max-budget",
        "--max-budget-usd",
        dest="max_budget_usd",
        metavar="USD",
        type=_positive_budget,
        default=None,
        help=(
            "Maximum LLM cost in USD (> 0). The scan stops cleanly when this limit is reached. "
            "Graduated wrap-up warnings are sent to all agents as it is approached."
        ),
    )

    parser.add_argument(
        "--max-turns",
        dest="max_turns",
        metavar="N",
        type=_positive_int,
        default=DEFAULT_MAX_TURNS,
        help=(
            "Maximum turns per agent (> 0, default %(default)s). Each agent is force-stopped "
            "when it reaches this limit, with graduated wrap-up warnings as it is approached."
        ),
    )

    parser.add_argument(
        "--resume",
        type=str,
        metavar="RUN_NAME",
        help=(
            "Resume a prior scan by its run name (the dir under ./strix_runs/). "
            "Picks up the root + every non-terminal subagent's full LLM history "
            "and agent topology. Skips fresh run-name generation."
        ),
    )

    parser.add_argument(
        "--run-name",
        dest="requested_run_name",
        type=str,
        metavar="NAME",
        help=(
            "Use this exact name for a fresh run's directory (./strix_runs/NAME) instead of "
            "an auto-generated one. Fails if that directory already exists. Ignored with "
            "--resume (which always reuses the resumed run's own name)."
        ),
    )

    parser.add_argument(
        "--backend",
        type=str,
        choices=["agent-graph", "claude-code", "codex", "local-llm"],
        default="agent-graph",
        help=(
            "Agent engine to run the scan with. 'agent-graph' (default) is Strix's normal "
            "multi-agent LLM-API engine (needs STRIX_LLM). 'claude-code' launches the local "
            "'claude' CLI as the pentesting agent instead, authenticated via its own login — "
            "no LLM API key needed. 'codex' does the same with the local 'codex' CLI "
            "(npm i -g @openai/codex; then `codex login`) instead. 'local-llm' runs fully "
            "offline against a self-hosted model (Ollama/llama.cpp/vLLM/TabbyAPI) — no CLI "
            "login, no API key; see --list-local-models and --model. "
            "See: strix --backend claude-code --help"
        ),
    )
    parser.add_argument(
        "--model",
        dest="local_llm_model",
        type=str,
        metavar="NAME",
        help=(
            "Which installed/loaded model to use with --backend local-llm (e.g. "
            "'qwen2.5:32b'). Omit to auto-select the largest model that fits the "
            "detected VRAM — see --list-local-models."
        ),
    )
    parser.add_argument(
        "--list-local-models",
        action="store_true",
        help=(
            "Discover GPUs, running inference services (Ollama/llama.cpp/vLLM/TabbyAPI), and "
            "their models; print a table of what's available, its estimated VRAM use, whether "
            "it fits, and whether it's a Strix-recommended pick (⭐); then exit. No target "
            "needed."
        ),
    )
    parser.add_argument(
        "--remote-host",
        type=str,
        metavar="HOST",
        help=(
            "Use a single remote inference worker (e.g. a home PC's GPU, reached over "
            "Tailscale/WireGuard) for --backend local-llm, instead of GPUs/services on this "
            "machine. Quick one-off alternative to configuring local_llm.workers in "
            "~/.strix/config.yaml — skips that file entirely when set. "
            "Combine with --remote-port/--remote-type/--remote-auth."
        ),
    )
    parser.add_argument(
        "--remote-port",
        type=int,
        default=11434,
        metavar="PORT",
        help="Port of the --remote-host worker (default: 11434, Ollama's default).",
    )
    parser.add_argument(
        "--remote-type",
        type=str,
        choices=["ollama", "llamacpp", "vllm", "tabbyapi"],
        default="ollama",
        help="Engine type of the --remote-host worker (default: ollama).",
    )
    parser.add_argument(
        "--remote-auth",
        type=str,
        metavar="TOKEN",
        help=(
            "Bearer token for the --remote-host worker, if it requires one. Required (or an "
            "explicit override) for any non-localhost host — see --backend local-llm --help."
        ),
    )

    parser.add_argument(
        "--plugins",
        type=str,
        metavar="NAME,NAME,...",
        help=(
            "Comma-separated plugin names to enable (claude-code/codex/local-llm backends "
            "only). See `strix --list-plugins` for available names."
        ),
    )
    parser.add_argument(
        "--plugin-category",
        type=str,
        metavar="CATEGORY,CATEGORY,...",
        help="Comma-separated plugin categories to enable (recon,web,cloud,exploit,ad,traffic).",
    )
    parser.add_argument(
        "--traffic-audit",
        action="store_true",
        help="Shortcut: enable all traffic-security plugins (testssl, sslyze, securityheaders, "
        "dns_exfil, mitmproxy, network_ingress).",
    )
    parser.add_argument(
        "--tls-only",
        action="store_true",
        help="Shortcut: enable only testssl + sslyze.",
    )
    parser.add_argument(
        "--list-plugins",
        action="store_true",
        help="List all available plugins (name, category, version) and exit.",
    )
    parser.add_argument(
        "--plan",
        nargs="?",
        const=True,
        default=False,
        metavar="DESCRIPTION",
        help=(
            "Run auto-discovery first, show what was found, ask targeted scope questions, "
            "then propose a plugin plan before scanning (claude-code/codex/local-llm; implies "
            "--backend claude-code if none was given). Optionally takes a free-text "
            'description instead of a bare flag, e.g. --plan "test https://example.com, '
            'focus on auth" — a URL/domain found in it becomes the target (skipped if '
            "-t/--target is also given); the full text always becomes --instruction."
        ),
    )
    parser.add_argument(
        "--report-format",
        type=str,
        choices=["html", "pdf", "json", "all"],
        default=None,
        help=(
            "Generate a structured, SOC2/ISO27001-mapped report in this format in addition to "
            "the markdown report (claude-code/codex/local-llm backends only). "
            "'all' generates html+pdf+json."
        ),
    )
    parser.add_argument(
        "--compliance",
        type=_compliance_frameworks,
        metavar="SOC2,ISO27001",
        default=None,
        help=(
            "Comma-separated compliance frameworks to include in --report-format exports "
            "(default: both SOC2 and ISO27001)."
        ),
    )

    parser.add_argument(
        "--runs",
        action="store_true",
        help=(
            "List past claude-code/codex backend runs (from ~/.strix/runs/) and exit. "
            "Combine with -t/--target to filter by target substring, or --failed to show "
            "only failed/interrupted runs."
        ),
    )
    parser.add_argument(
        "--failed",
        action="store_true",
        help="With --runs, show only failed/interrupted runs.",
    )
    parser.add_argument(
        "--continue",
        dest="continue_run_id",
        type=str,
        metavar="RUN_ID",
        help=(
            "Continue an interrupted/failed claude-code/codex run by id, with the same "
            "backend it originally ran with. Re-launches a fresh scan against the same "
            "target with an auto-built continuation prompt describing what was already "
            "done and which findings already exist, so nothing is re-scanned."
        ),
    )
    parser.add_argument(
        "--continue-last",
        action="store_true",
        help="Like --continue, but picks the most recent interrupted/failed run.",
    )
    parser.add_argument(
        "--retest",
        dest="retest_run_id",
        type=str,
        metavar="RUN_ID",
        help=(
            "Re-run a completed claude-code/codex scan (with the same backend it "
            "originally ran with) using the same target/scan-mode/plugins. "
            "After it finishes, findings are automatically compared against the original "
            "run (fixed / persisting / new) and the comparison is printed and, with "
            "--report-format, added as a report section."
        ),
    )

    args = parser.parse_args()

    if args.plan and args.backend == "agent-graph":
        args.backend = "claude-code"

    if isinstance(args.plan, str):
        plan_text = args.plan
        if not args.target and not args.target_list:
            extracted = extract_target_from_text(plan_text)
            if extracted is None:
                parser.error(
                    f"--plan {plan_text!r} has no URL/domain in it, and no -t/--target was "
                    'given. Include a target in the description (e.g. --plan "test '
                    'https://example.com") or pass -t/--target explicitly.'
                )
            args.target = [extracted]
        # The full description is useful context either way — even when
        # -t/--target was given separately and intent-parsing was skipped
        # for the target itself, per "skip parsing the target, not the text".
        args.instruction = f"{plan_text}\n\n{args.instruction}" if args.instruction else plan_text
        args.plan = True

    if args.list_plugins:
        from strix.plugins.registry import PluginRegistry

        PluginRegistry.discover()
        for plugin_name, plugin in sorted(PluginRegistry.all().items()):
            print(f"{plugin_name:20} {plugin.category:10} {plugin.version}")  # noqa: T201
        sys.exit(0)

    if args.list_local_models:
        from rich.console import Console

        from strix.backends.local_llm.discovery import run_discovery
        from strix.backends.local_llm.model_registry import print_model_table

        print_model_table(Console(), run_discovery())
        sys.exit(0)

    if args.runs:
        from strix.backends.claude_code import run_history

        target_filter = args.target[0] if args.target else None
        run_history.print_runs_report(target_filter=target_filter, failed_only=args.failed)
        sys.exit(0)

    if (args.continue_run_id or args.continue_last) and args.retest_run_id:
        parser.error("Cannot combine --continue/--continue-last with --retest.")

    if args.continue_run_id or args.continue_last:
        from strix.backends.claude_code import run_history

        record = (
            run_history.get_last(statuses=("interrupted", "failed"))
            if args.continue_last
            else run_history.load(args.continue_run_id)
        )
        if record is None:
            parser.error(
                "--continue-last: no interrupted/failed run found."
                if args.continue_last
                else f"--continue {args.continue_run_id}: no such run."
            )
        args.backend = record.backend
        # record.target is the display string backend.py joined multi-target scans
        # into ("a.com, b.com") — reused as-is here, so a continued/retested
        # multi-target run is treated as one target string, not split back apart.
        args.target = [record.target]
        args.scan_mode = record.scan_mode
        if record.plugins:
            args.plugins = ",".join(record.plugins)
        args.instruction = run_history.build_continuation_prompt(record)
        args.instruction_file = None
        args.retest_of_run_id = None
    elif args.retest_run_id:
        from strix.backends.claude_code import run_history

        record = run_history.load(args.retest_run_id)
        if record is None:
            parser.error(f"--retest {args.retest_run_id}: no such run.")
        args.backend = record.backend
        args.target = [record.target]
        args.scan_mode = record.scan_mode
        if record.plugins:
            args.plugins = ",".join(record.plugins)
        args.retest_of_run_id = record.run_id
    else:
        args.retest_of_run_id = None
    # Startup-resolved state lives alongside the parsed flags. The full schema
    # is established here so downstream code reads attributes directly.
    args.needs_setup = False
    args.targets_info = []
    args.local_sources = []
    args.diff_scope = {"active": False}
    args.run_name = None

    if args.config:
        apply_config_override(validate_config_file(args.config))

    if args.update:
        sys.exit(0 if self_update() else 1)

    if args.instruction and args.instruction_file:
        parser.error(
            "Cannot specify both --instruction and --instruction-file. Use one or the other."
        )

    if args.instruction_file:
        instruction_path = Path(args.instruction_file)
        try:
            with instruction_path.open(encoding="utf-8") as f:
                args.instruction = f.read().strip()
                if not args.instruction:
                    parser.error(f"Instruction file '{instruction_path}' is empty")
        except Exception as e:
            parser.error(f"Failed to read instruction file '{instruction_path}': {e}")

    args.user_explicit_instruction = args.instruction if args.resume else None
    # What the user actually asked for, kept apart from args.instruction because
    # prepare_run prepends the diff-scope preamble to that. This is the text the
    # transcript shows as their opening message.
    args.user_instruction = args.instruction or None

    if args.resume:
        if args.target or args.target_list:
            parser.error(
                "Cannot combine --resume with --target/--target-list. "
                "--resume picks up where the prior run left off, including the "
                "original target list."
            )
        if args.backend in ("claude-code", "codex", "local-llm"):
            parser.error(
                f"--resume is not supported with --backend {args.backend}: that run history is "
                "agent-graph-specific. Start a fresh scan instead."
            )
        _load_resume_state(args, parser)
        agents_path = runtime_state_dir(run_dir_for(args.resume)) / "agents.json"
        if not agents_path.exists():
            parser.error(
                f"--resume {args.resume}: missing {agents_path}. The run was "
                f"persisted but never reached its first agent snapshot — "
                f"there's nothing to resume from. Pick a fresh --run-name "
                f"or remove --resume to start over with the same targets."
            )
    else:
        if not args.target and not args.target_list:
            if args.non_interactive:
                parser.error(
                    "the following arguments are required: -t/--target or --target-list "
                    "(or use --resume <run_name> to continue a prior scan)"
                )
            # Interactive launch with no target: open the normal TUI on its
            # start screen, where the user gives a target or a bare prompt
            # before the scan starts.
            args.needs_setup = True
            return args

        if args.workspace_mount and not Path(args.workspace_mount).expanduser().is_dir():
            parser.error(f"--workspace-mount {args.workspace_mount}: not a directory")

        try:
            build_targets_info(args)
        except ValueError as e:
            parser.error(str(e))

    return args


def _load_resume_state(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Populate ``args.targets_info`` and friends from a prior run's run.json."""
    from strix.report.writer import read_run_record

    run_dir = run_dir_for(args.resume)
    state_path = run_dir / "run.json"
    if not state_path.exists():
        parser.error(
            f"--resume {args.resume}: no such run "
            f"(missing {state_path}; remove --resume for a fresh start)"
        )
    try:
        state = read_run_record(run_dir)
    except RuntimeError as exc:
        parser.error(f"--resume {args.resume}: run.json unreadable: {exc}")

    args.targets_info = state.get("targets_info") or []
    # A target-less run has no targets_info at all: it works in a mounted
    # directory, driven by its instruction.
    workspace_mount = state.get("workspace_mount") or None
    if not args.targets_info and not workspace_mount:
        parser.error(f"--resume {args.resume}: run.json has no targets_info")

    for target in args.targets_info:
        if not isinstance(target, dict):
            continue
        details = target.get("details") or {}
        if target.get("type") == "local_code" and details.get("target_path"):
            try:
                check_mountable_dir(Path(details["target_path"]).expanduser())
            except ValueError as exc:
                parser.error(f"--resume {args.resume}: {exc}")
            continue
        if target.get("type") != "repository":
            continue
        cloned = details.get("cloned_repo_path")
        if not cloned:
            continue
        if not Path(cloned).expanduser().exists():
            parser.error(
                f"--resume {args.resume}: cloned repo at {cloned} is missing. "
                f"It was deleted between runs. Pick a fresh --run-name to "
                f"re-clone, or restore the directory before resuming."
            )

    if args.instruction is None:
        args.instruction = state.get("instruction")
    if not getattr(args, "user_instruction", None):
        args.user_instruction = state.get("user_instruction") or None
    args.local_sources = collect_local_sources(args.targets_info)
    # Remount the workspace the run was started with. The user already confirmed
    # this directory, so the target mount guard does not apply to it; it only has
    # to still be there.
    args.workspace_mount = workspace_mount
    if workspace_mount:
        if not Path(workspace_mount).expanduser().is_dir():
            parser.error(
                f"--resume {args.resume}: the working directory {workspace_mount} "
                f"is missing. Restore it before resuming, or start a fresh run."
            )
        attach_workspace_mount(args)
    if state.get("diff_scope"):
        args.diff_scope = state.get("diff_scope")
    persisted_scan_mode = state.get("scan_mode")
    if persisted_scan_mode and args.scan_mode == "deep":
        args.scan_mode = persisted_scan_mode
