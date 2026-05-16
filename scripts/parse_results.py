#!/usr/bin/env python3
"""
══════════════════════════════════════════════════════════════
  Trivy Scan Results Parser
  Reads trivy-report.json and generates:
    1. A beautifully formatted terminal report
    2. A Prometheus metrics file for Grafana dashboards
══════════════════════════════════════════════════════════════
"""

import json
import sys
import os
from collections import Counter
from datetime import datetime


# ── ANSI Color Codes for Terminal Output ─────────────────────
class Colors:
    """ANSI escape codes to make terminal output colorful and readable"""
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


# Map each severity level to a color for consistent output
SEVERITY_COLORS = {
    "CRITICAL": Colors.RED,
    "HIGH": Colors.MAGENTA,
    "MEDIUM": Colors.YELLOW,
    "LOW": Colors.CYAN,
    "UNKNOWN": Colors.DIM,
}

# Severity levels in order from most to least dangerous
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

# Emoji indicators for each severity level
SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "UNKNOWN": "⚪",
}


def load_trivy_report(filepath):
    """
    Load and parse the Trivy JSON report file.
    Exits with an error message if the file is missing or invalid.
    """
    try:
        with open(filepath, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"{Colors.RED}  ✗ Error: Report file not found: {filepath}{Colors.RESET}")
        sys.exit(2)
    except json.JSONDecodeError:
        print(f"{Colors.RED}  ✗ Error: Invalid JSON in report file{Colors.RESET}")
        sys.exit(2)


def extract_vulnerabilities(report):
    """
    Extract all vulnerabilities from every target in the Trivy report.
    Returns a list of dicts with CVE details.
    """
    vulns = []
    results = report.get("Results", [])

    for result in results:
        target = result.get("Target", "unknown")
        target_type = result.get("Type", "unknown")

        for vuln in result.get("Vulnerabilities", []):
            vulns.append(
                {
                    "id": vuln.get("VulnerabilityID", "N/A"),
                    "package": vuln.get("PkgName", "N/A"),
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "installed_version": vuln.get("InstalledVersion", "N/A"),
                    "fixed_version": vuln.get("FixedVersion", "Not fixed yet"),
                    "title": vuln.get("Title", "No description available"),
                    "target": target,
                    "target_type": target_type,
                }
            )

    return vulns


def count_by_severity(vulns):
    """Count how many vulnerabilities exist at each severity level"""
    counts = Counter()
    for v in vulns:
        counts[v["severity"]] += 1
    return counts


def get_top_dangerous(vulns, n=5):
    """
    Get the top N most dangerous vulnerabilities.
    Sorted by severity: CRITICAL first, then HIGH, MEDIUM, LOW.
    """
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    sorted_vulns = sorted(vulns, key=lambda x: severity_rank.get(x["severity"], 5))

    # Remove duplicates by CVE ID (keep the highest severity instance)
    seen = set()
    unique_vulns = []
    for v in sorted_vulns:
        if v["id"] not in seen:
            seen.add(v["id"])
            unique_vulns.append(v)

    return unique_vulns[:n]


def determine_risk(counts):
    """
    Determine the overall risk verdict:
      BLOCKED → CRITICAL or HIGH vulnerabilities found
      ALLOWED → Only MEDIUM or LOW vulnerabilities
    """
    if counts.get("CRITICAL", 0) > 0 or counts.get("HIGH", 0) > 0:
        return "BLOCKED"
    return "ALLOWED"


# ── Terminal Output Functions ────────────────────────────────


def print_header():
    """Print the styled report header"""
    print()
    print(f"{Colors.CYAN}{'═' * 70}{Colors.RESET}")
    print(
        f"{Colors.BOLD}{Colors.CYAN}  🔒 DOCKER IMAGE SECURITY SCAN REPORT{Colors.RESET}"
    )
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"{Colors.CYAN}  Generated: {timestamp}{Colors.RESET}")
    print(f"{Colors.CYAN}{'═' * 70}{Colors.RESET}")


def print_summary(total, counts):
    """Print vulnerability summary with colored bar chart"""
    print()
    print(f"  {Colors.BOLD}📊 VULNERABILITY SUMMARY{Colors.RESET}")
    print(f"  {'─' * 50}")
    print(f"  Total Vulnerabilities Found: {Colors.BOLD}{total}{Colors.RESET}")
    print()

    # Find the maximum count for scaling the bar chart
    max_count = max(counts.values()) if counts else 1

    for sev in SEVERITY_ORDER:
        count = counts.get(sev, 0)
        color = SEVERITY_COLORS.get(sev, Colors.WHITE)
        emoji = SEVERITY_EMOJI.get(sev, "⚪")

        # Scale bars to a maximum width of 30 characters
        bar_width = int((count / max_count) * 30) if max_count > 0 and count > 0 else 0
        bar = "█" * bar_width + "░" * (30 - bar_width)

        print(f"  {emoji} {color}{sev:<10}{Colors.RESET} {count:>4}  {color}{bar}{Colors.RESET}")

    print()


def print_top_vulns(top_vulns):
    """Print table of the top 5 most dangerous vulnerabilities"""
    print(f"  {Colors.BOLD}⚠️  TOP 5 MOST DANGEROUS VULNERABILITIES{Colors.RESET}")
    print(f"  {'─' * 65}")
    print(
        f"  {Colors.DIM}{'#':<4} {'CVE ID':<22} {'PACKAGE':<20} {'SEVERITY':<12}{Colors.RESET}"
    )
    print(f"  {'─' * 65}")

    for i, v in enumerate(top_vulns, 1):
        color = SEVERITY_COLORS.get(v["severity"], Colors.WHITE)
        emoji = SEVERITY_EMOJI.get(v["severity"], "⚪")
        # Truncate long package names
        pkg = v["package"][:18] + ".." if len(v["package"]) > 20 else v["package"]
        cve = v["id"][:20] + ".." if len(v["id"]) > 22 else v["id"]
        print(
            f"  {i:<4} {color}{cve:<22} {pkg:<20} {emoji} {v['severity']:<10}{Colors.RESET}"
        )

    print()


def print_verdict(verdict):
    """Print the final risk verdict with visual emphasis"""
    print(f"  {'─' * 50}")

    if verdict == "BLOCKED":
        print(f"  {Colors.RED}{Colors.BOLD}🚫 VERDICT: {verdict}{Colors.RESET}")
        print(
            f"  {Colors.RED}  Critical or High severity vulnerabilities detected!{Colors.RESET}"
        )
        print(
            f"  {Colors.RED}  This image should NOT be deployed to production.{Colors.RESET}"
        )
        print(
            f"  {Colors.RED}  Update the base image and dependencies to fix.{Colors.RESET}"
        )
    else:
        print(f"  {Colors.GREEN}{Colors.BOLD}✅ VERDICT: {verdict}{Colors.RESET}")
        print(
            f"  {Colors.GREEN}  No critical or high vulnerabilities found.{Colors.RESET}"
        )
        print(
            f"  {Colors.GREEN}  This image is approved for deployment.{Colors.RESET}"
        )

    print()
    print(f"{Colors.CYAN}{'═' * 70}{Colors.RESET}")
    print()


# ── Prometheus Metrics Export ────────────────────────────────


def write_prometheus_metrics(counts, total, verdict, top_vulns, output_path):
    """
    Write vulnerability data as Prometheus metrics format.
    This file gets pushed to Pushgateway so Grafana can display it.
    """
    lines = []

    # Total vulnerability count
    lines.append("# HELP trivy_vulnerabilities_total Total number of vulnerabilities found in the Docker image scan")
    lines.append("# TYPE trivy_vulnerabilities_total gauge")
    lines.append(f"trivy_vulnerabilities_total {total}")
    lines.append("")

    # Vulnerability count broken down by severity level
    lines.append("# HELP trivy_vulnerabilities_by_severity Number of vulnerabilities grouped by severity level")
    lines.append("# TYPE trivy_vulnerabilities_by_severity gauge")
    for sev in SEVERITY_ORDER:
        count = counts.get(sev, 0)
        lines.append(f'trivy_vulnerabilities_by_severity{{severity="{sev}"}} {count}')
    lines.append("")

    # Risk status: 1 means BLOCKED (dangerous), 0 means ALLOWED (safe)
    lines.append("# HELP trivy_risk_status Overall risk status of the scanned image (1=BLOCKED, 0=ALLOWED)")
    lines.append("# TYPE trivy_risk_status gauge")
    lines.append(f'trivy_risk_status {1 if verdict == "BLOCKED" else 0}')
    lines.append("")

    # Individual counts for each severity (easier to query in Grafana)
    lines.append("# HELP trivy_critical_count Number of CRITICAL severity vulnerabilities")
    lines.append("# TYPE trivy_critical_count gauge")
    lines.append(f"trivy_critical_count {counts.get('CRITICAL', 0)}")
    lines.append("")

    lines.append("# HELP trivy_high_count Number of HIGH severity vulnerabilities")
    lines.append("# TYPE trivy_high_count gauge")
    lines.append(f"trivy_high_count {counts.get('HIGH', 0)}")
    lines.append("")

    lines.append("# HELP trivy_medium_count Number of MEDIUM severity vulnerabilities")
    lines.append("# TYPE trivy_medium_count gauge")
    lines.append(f"trivy_medium_count {counts.get('MEDIUM', 0)}")
    lines.append("")

    lines.append("# HELP trivy_low_count Number of LOW severity vulnerabilities")
    lines.append("# TYPE trivy_low_count gauge")
    lines.append(f"trivy_low_count {counts.get('LOW', 0)}")
    lines.append("")

    # Top vulnerability details as labeled metrics (for Grafana table panel)
    lines.append("# HELP trivy_vulnerability_info Details of the most critical vulnerabilities found")
    lines.append("# TYPE trivy_vulnerability_info gauge")
    for i, v in enumerate(top_vulns):
        # Escape any double quotes in values
        cve_id = v["id"].replace('"', '\\"')
        package = v["package"].replace('"', '\\"')
        severity = v["severity"].replace('"', '\\"')
        installed = v["installed_version"].replace('"', '\\"')
        fixed = v["fixed_version"].replace('"', '\\"')
        lines.append(
            f'trivy_vulnerability_info{{cve_id="{cve_id}",package="{package}",'
            f'severity="{severity}",installed_version="{installed}",'
            f'fixed_version="{fixed}",rank="{i + 1}"}} 1'
        )
    lines.append("")

    # Write the metrics file
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        f.write("\n".join(lines))


# ── Main Entry Point ─────────────────────────────────────────


def main():
    """Main function — orchestrates parsing, display, and metrics export"""

    # Determine file paths relative to this script's location
    script_dir = os.path.dirname(os.path.abspath(__file__))
    project_dir = os.path.dirname(script_dir)
    report_path = os.path.join(project_dir, "results", "trivy-report.json")
    metrics_path = os.path.join(project_dir, "results", "metrics.prom")

    # Allow passing a custom report path as a command-line argument
    if len(sys.argv) > 1:
        report_path = sys.argv[1]
        # If a custom report path is given, store metrics next to it
        metrics_dir = os.path.dirname(report_path) or "."
        metrics_path = os.path.join(metrics_dir, "metrics.prom")
        # But if running from project, use results/
        if os.path.exists(os.path.join(project_dir, "results")):
            metrics_path = os.path.join(project_dir, "results", "metrics.prom")

    # Load and parse the Trivy report
    report = load_trivy_report(report_path)
    vulns = extract_vulnerabilities(report)
    total = len(vulns)
    counts = count_by_severity(vulns)
    top_vulns = get_top_dangerous(vulns, 5)
    verdict = determine_risk(counts)

    # Print the beautiful terminal report
    print_header()
    print_summary(total, counts)

    if top_vulns:
        print_top_vulns(top_vulns)
    else:
        print(f"  {Colors.GREEN}  No vulnerabilities found! Image is clean.{Colors.RESET}")
        print()

    print_verdict(verdict)

    # Write Prometheus metrics file for Grafana
    os.makedirs(os.path.join(project_dir, "results"), exist_ok=True)
    metrics_path = os.path.join(project_dir, "results", "metrics.prom")
    write_prometheus_metrics(counts, total, verdict, top_vulns, metrics_path)
    print(f"  {Colors.DIM}📁 Prometheus metrics saved to: results/metrics.prom{Colors.RESET}")
    print()

    # Return exit code: 1 if BLOCKED (has critical/high), 0 if ALLOWED
    if verdict == "BLOCKED":
        return 1
    return 0


if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)
