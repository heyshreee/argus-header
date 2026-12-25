import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rich.console import Console
from rich.panel import Panel

from argus_header import __version__

from .config_loader import load_config
from .connection import connection_lines
from .diff.scanner_diff import compare_reports
from .engine.policy import SEVERITY_ORDER, evaluate_gate
from .models.report import ScoreData
from .output.html_report import save_html
from .output.json_report import load_report, render_json, save_report
from .output.sarif import build_sarif, build_sarif_reports, render_sarif, save_sarif
from .output.terminal import (
    print_ci_result,
    print_diff_result,
    print_findings_professional,
    print_score_breakdown,
)
from .scanner import scan_target

console = Console()
errors = Console(stderr=True)

BANNER = rf"""
   ___
  / _ | _______ _____ _____ _____
 / __ |/ __/ _ `/ // (_-</(_-<(_-<
/_/ |_/_/  \_, /\_,_/___/___/___/
            /_/

 ARGUS-HEADER v{__version__}
 DEEP SECURITY ANALYSIS
"""


def print_banner():
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print(f"[bold]Version:[/bold] {__version__}\n")


def build_scan_parser():
    parser = argparse.ArgumentParser(
        prog="argus-header",
        description="Argus Header - Deep HTTP Security Header Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  argus-header check-config [FILE]
  argus-header --web [--port 8765] [--no-browser]
  argus-header https://example.com
  argus-header https://example.com --score
  argus-header https://example.com --fail-on high
  argus-header https://example.com --min-score 80
  argus-header https://example.com --json report.json
  argus-header https://example.com --json            (stdout)
  argus-header https://example.com --sarif report.sarif
  argus-header https://example.com --sarif          (stdout)
  argus-header https://example.com --report report.html
  argus-header https://example.com --config .argus.yml
  argus-header diff before.json after.json [--json] [--fail-on-new high] [--max-score-drop 5]
""",
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"Argus Header {__version__}",
    )

    parser.add_argument(
        "url",
        nargs="+",
        help="One or more target URLs to analyze.",
    )

    parser.add_argument(
        "--method",
        choices=["GET", "HEAD"],
        default=None,
        help="HTTP request method (default: GET).",
    )

    parser.add_argument(
        "--no-redirect",
        action="store_true",
        help="Disable HTTP redirect following.",
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Request timeout in seconds (default: 10).",
    )

    parser.add_argument(
        "--config",
        metavar="FILE",
        help="Path to a .argus.yml configuration file.",
    )

    parser.add_argument(
        "--score",
        action="store_true",
        help="Display the security score breakdown (Score 2.0).",
    )

    parser.add_argument(
        "--json",
        nargs="?",
        const="-",
        metavar="FILE",
        help="Write a JSON report (to FILE, or stdout when omitted).",
    )

    parser.add_argument(
        "--sarif",
        nargs="?",
        const="-",
        metavar="FILE",
        help="Write a SARIF 2.1.0 report (to FILE, or stdout when omitted).",
    )

    parser.add_argument(
        "--report",
        metavar="FILE",
        help="Write a cyberpunk-style HTML security report.",
    )

    parser.add_argument(
        "--markdown",
        metavar="FILE",
        help="Save a Markdown security report.",
    )

    parser.add_argument(
        "--html",
        metavar="FILE",
        help="Save a legacy HTML security report.",
    )

    parser.add_argument(
        "--parallel",
        action="store_true",
        help="Scan multiple URLs concurrently.",
    )

    parser.add_argument(
        "--verbose", action="store_true", help="Show detailed scan information."
    )

    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default=None,
        help="CI mode: fail the build when a finding at this severity (or worse) exists.",
    )

    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="CI mode: fail the build when the score is below this value.",
    )

    return parser


def scan_targets(args) -> int:
    """Run the v0.8 scan pipeline. Returns the process exit code."""
    try:
        config = load_config(args.config)
    except (OSError, ValueError) as exc:
        errors.print(f"Configuration error: {exc}", markup=False)
        return 2

    fail_on = args.fail_on or (config.policy.fail_on if config else None) or "none"
    min_score = (
        args.min_score
        if args.min_score is not None
        else (config.policy.minimum_score if config else 80)
    )

    ci_mode = (
        args.fail_on is not None
        or args.min_score is not None
        or (
            config is not None
            and (
                config.policy.fail_on != "none" or config.policy.minimum_score_explicit
            )
        )
    )

    reports = _collect_reports(args, config)

    exit_code = 0
    for index, report in enumerate(reports, 1):
        target = report["scan"]["target"]
        if report.get("error"):
            errors.print(
                f"[bold red]Error scanning {target}: {report['error']}[/bold red]"
            )
            exit_code = exit_code or 1
            continue

        if not _machine_output(args):
            _present_report(report, args, config)
        _handle_outputs(report, args, index)

        if ci_mode:
            result = evaluate_gate(
                report["score"],
                report["findings"],
                fail_on=fail_on,
                minimum_score=min_score,
            )
            if _machine_output(args):
                if not result.passed:
                    errors.print(f"{target}: {result.reason}", markup=False)
            else:
                print_ci_result(
                    ScoreData.from_dict(report["score"]),
                    target,
                    None if result.passed else result.reason,
                )
            if not result.passed:
                exit_code = exit_code or 1

    if args.json == "-":
        print(render_json(reports if len(reports) > 1 else reports[0]))
    elif args.sarif == "-":
        document = build_sarif_reports(reports)
        print(render_sarif(document))
    return exit_code


def _collect_reports(args, config):
    urls = args.url

    def run(url):
        return scan_target(
            url,
            method=args.method,
            follow_redirects=False if args.no_redirect else None,
            timeout=args.timeout,
            config=config,
        )

    if args.parallel and len(urls) > 1:
        if not _machine_output(args):
            console.print(
                f"[bold green][*][/bold green] Scanning {len(urls)} targets in parallel...\n"
            )
        with ThreadPoolExecutor(max_workers=5) as executor:
            return list(executor.map(run, urls))

    return [run(url) for url in urls]


def _present_report(report, args, config) -> None:
    console.print(
        Panel(
            f"[bold green]Target:[/bold green] {report['scan']['target']}\n"
            f"[bold blue]Status:[/bold blue] {report['scan'].get('status', 'N/A')}\n"
            f"[bold]Headers Found:[/bold] {len(report.get('headers', {}))}",
            title="Scan Summary",
            expand=False,
        )
    )

    for line in connection_lines(report.get("connection", {})):
        console.print(line, markup=False)

    findings = report.get("findings", [])
    if findings:
        print_findings_professional(findings)
    else:
        console.print(
            "[bold green]✓ No security misconfigurations detected.[/bold green]"
        )

    score = ScoreData.from_dict(report["score"])
    if args.score:
        print_score_breakdown(score)
    else:
        console.print(
            f"Score: {score.score}/100  Grade: {score.grade}  Risk: {score.risk_level}",
            markup=False,
        )
    if args.verbose:
        scan = report["scan"]
        timeout = args.timeout or (config.timeout if config else 10)
        redirects = not args.no_redirect and (config is None or config.redirects)
        console.rule("Request details")
        console.print(
            f"Scan ID: {scan['id']}\nTime: {scan['timestamp']}\n"
            f"Method: {scan['method']}\nTimeout: {timeout}s\n"
            f"Follow redirects: {redirects}\nFinal URL: {scan['final_url']}\n"
            f"Duration: {scan['duration_seconds']:.4f}s",
            markup=False,
        )
        console.rule("Response headers")
        for key, value in sorted(report["headers"].items()):
            console.print(f"{key}: {value}", markup=False)
        console.rule("Finding totals")
        console.print(
            "  ".join(f"{name}: {count}" for name, count in report["summary"].items()),
            markup=False,
        )


def _machine_output(args) -> bool:
    return args.json == "-" or args.sarif == "-"


def _handle_outputs(report, args, index: int) -> None:
    def destination(filename):
        if len(args.url) == 1:
            return filename
        path = Path(filename)
        return str(path.with_name(f"{path.stem}-{index}{path.suffix}"))

    if args.json and args.json != "-":
        save_report(report, destination(args.json))

    if args.sarif and args.sarif != "-":
        sarif = build_sarif(report["findings"], report["scan"]["target"])
        save_sarif(sarif, destination(args.sarif))

    if args.report:
        save_html(report, destination(args.report))

    if args.html:
        from .html_report import save_html as save_legacy_html

        save_legacy_html(report, destination(args.html))

    if args.markdown:
        from .markdown import save_markdown

        save_markdown(report, destination(args.markdown))


def print_comparison_context(context: dict) -> None:
    fields = {
        "method": context["method"],
        "version": context["version"],
        **context["rules"],
    }
    for status in ("changed", "unavailable", "matching"):
        labels = []
        for name, field in fields.items():
            if field["status"] != status:
                continue
            if status == "changed":
                labels.append(f"{name}: {field['before']} -> {field['after']}")
            else:
                labels.append(name)
        if labels:
            console.print(f"Context {status}: " + ", ".join(labels), markup=False)


def run_diff(argv) -> int:
    parser = argparse.ArgumentParser(
        prog="argus-header diff",
        description="Compare saved JSON reports or arrays offline.",
    )
    parser.add_argument("before", help="Path to the before.json report.")
    parser.add_argument("after", help="Path to the after.json report.")

    parser.add_argument(
        "--json",
        nargs="?",
        const="-",
        metavar="FILE",
        help="Write comparison JSON to a file or stdout.",
    )
    parser.add_argument(
        "--fail-on-new",
        choices=[s.lower() for s in SEVERITY_ORDER],
        help="Fail for new findings at this severity or higher.",
    )
    parser.add_argument(
        "--max-score-drop",
        type=int,
        metavar="N",
        help="Maximum permitted score decrease per target (0–100).",
    )
    args = parser.parse_args(argv)

    try:
        result = compare_reports(
            load_report(args.before),
            load_report(args.after),
            args.fail_on_new,
            args.max_score_drop,
        )
        if args.json == "-":
            print(render_json(result))
        else:
            if args.json is not None:
                destination = Path(args.json)
                if destination.exists() and any(
                    destination.samefile(path) for path in (args.before, args.after)
                ):
                    raise ValueError(
                        "Choose an output file different from both input files."
                    )
                save_report(result, args.json)
            print_banner()
            for change in result["comparisons"]:
                console.print(change["target"], markup=False)
                print_diff_result(change)
                print_comparison_context(change["context"])
                for reason in change["violations"]:
                    errors.print(reason, markup=False)
            for label in ("added_targets", "removed_targets"):
                for target in result[label]:
                    console.print(
                        f"{label.replace('_',' ').title()}: {target}", markup=False
                    )
    except (OSError, TypeError, ValueError, RecursionError) as exc:
        errors.print(f"Diff error: {exc}", markup=False)
        return 2
    return 0 if result["passed"] else 1


def main():
    argv = sys.argv[1:]

    if argv and argv[0] == "check-config":
        check = argparse.ArgumentParser(
            prog="argus-header check-config",
            description="Validate a configuration without scanning.",
        )
        check.add_argument("file", nargs="?")
        try:
            if load_config(check.parse_args(argv[1:]).file) is None:
                check.error("No .argus.yml, .argus.yaml or .argus.json found.")
        except (OSError, ValueError) as exc:
            check.error(str(exc))
        print("Configuration valid.")
        sys.exit(0)

    if "--web" in argv:
        from .web import serve

        web = argparse.ArgumentParser(
            prog="argus-header", description="Local browser dashboard"
        )
        web.add_argument("--web", action="store_true", required=True)
        web.add_argument(
            "--port", type=int, default=0, help="Local port (default: automatic)"
        )
        web.add_argument(
            "--no-browser", action="store_true", help="Only print the local URL"
        )
        options = web.parse_args(argv)
        if not 0 <= options.port <= 65535:
            web.error("Port must be between 0 and 65535.")
        try:
            serve(options.port, not options.no_browser)
        except OSError as exc:
            web.error(str(exc))
        return

    if argv and argv[0] == "diff":
        sys.exit(run_diff(argv[1:]))

    parser = build_scan_parser()

    if not argv:
        parser.print_help()
        sys.exit(0)

    args = parser.parse_args(argv)

    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be positive.")
    if args.min_score is not None and not 0 <= args.min_score <= 100:
        parser.error("--min-score must be between 0 and 100.")
    if args.json == args.sarif == "-":
        parser.error("Choose one stdout format or specify an output file.")
    if not _machine_output(args):
        print_banner()

    try:
        sys.exit(scan_targets(args))
    except KeyboardInterrupt:
        errors.print("\n[bold yellow]Scan cancelled by user.[/bold yellow]")
        sys.exit(130)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        errors.print(f"\n[bold red]Unexpected error:[/bold red] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
