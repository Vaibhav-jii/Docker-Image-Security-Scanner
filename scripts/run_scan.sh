#!/bin/bash
# ══════════════════════════════════════════════════════════════
# Trivy Scan Script — Local Mac Execution
# ══════════════════════════════════════════════════════════════
# This script:
#   1. Checks/installs Trivy via Homebrew
#   2. Scans the Docker image for vulnerabilities
#   3. Saves results to results/trivy-report.json
#   4. Runs the Python parser to display results
# ══════════════════════════════════════════════════════════════

set -euo pipefail

# ── Colors for terminal output ───────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

# ── Configuration ────────────────────────────────────────────
IMAGE_NAME="${1:-security-scan-demo:latest}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
RESULTS_DIR="$PROJECT_DIR/results"
REPORT_FILE="$RESULTS_DIR/trivy-report.json"

# ── Functions ────────────────────────────────────────────────

check_trivy() {
    echo -e "${BOLD}🔍 Checking for Trivy...${RESET}"

    if command -v trivy &> /dev/null; then
        TRIVY_VERSION=$(trivy --version 2>/dev/null | head -1)
        echo -e "${GREEN}  ✓ Trivy is installed: $TRIVY_VERSION${RESET}"
    else
        echo -e "${YELLOW}  ⚠ Trivy not found. Installing via Homebrew...${RESET}"

        # Check if Homebrew is installed
        if ! command -v brew &> /dev/null; then
            echo -e "${RED}  ✗ Homebrew is not installed.${RESET}"
            echo -e "${RED}  Install it from: https://brew.sh${RESET}"
            exit 1
        fi

        brew install trivy
        echo -e "${GREEN}  ✓ Trivy installed successfully${RESET}"
    fi

    echo ""
}

check_docker() {
    echo -e "${BOLD}🐳 Checking Docker...${RESET}"

    if ! command -v docker &> /dev/null; then
        echo -e "${RED}  ✗ Docker is not installed. Please install Docker Desktop.${RESET}"
        exit 1
    fi

    if ! docker info &> /dev/null 2>&1; then
        echo -e "${RED}  ✗ Docker daemon is not running. Please start Docker Desktop.${RESET}"
        exit 1
    fi

    echo -e "${GREEN}  ✓ Docker is running${RESET}"

    # Check if the image exists
    if ! docker image inspect "$IMAGE_NAME" &> /dev/null 2>&1; then
        echo -e "${YELLOW}  ⚠ Image '$IMAGE_NAME' not found locally.${RESET}"
        echo -e "${YELLOW}  Building from app/ directory...${RESET}"
        docker build -t "$IMAGE_NAME" "$PROJECT_DIR/app" -q
        echo -e "${GREEN}  ✓ Image built successfully${RESET}"
    else
        echo -e "${GREEN}  ✓ Image '$IMAGE_NAME' found locally${RESET}"
    fi

    echo ""
}

run_scan() {
    echo -e "${BOLD}🔍 Scanning image: $IMAGE_NAME${RESET}"
    echo -e "${DIM}  This may take a minute on first run (downloading vulnerability DB)...${RESET}"
    echo ""

    # Create results directory
    mkdir -p "$RESULTS_DIR"

    # Run Trivy scan and save as JSON
    trivy image \
        --format json \
        --output "$REPORT_FILE" \
        --severity CRITICAL,HIGH,MEDIUM,LOW \
        "$IMAGE_NAME" 2>/dev/null

    echo -e "${GREEN}  ✓ Scan complete!${RESET}"
    echo -e "${GREEN}  ✓ Results saved to: $REPORT_FILE${RESET}"
    echo ""
}

parse_results() {
    echo -e "${BOLD}📊 Parsing results...${RESET}"
    echo ""

    # Run the Python parser (it handles its own output formatting)
    python3 "$SCRIPT_DIR/parse_results.py" "$REPORT_FILE" || true
}

# ── Main Execution ───────────────────────────────────────────

echo ""
echo -e "${CYAN}══════════════════════════════════════════════════════${RESET}"
echo -e "${BOLD}${CYAN}  🔒 Trivy Vulnerability Scanner — Local Scan${RESET}"
echo -e "${CYAN}══════════════════════════════════════════════════════${RESET}"
echo ""

check_trivy
check_docker
run_scan
parse_results

echo -e "${DIM}  Scan completed at: $(date '+%Y-%m-%d %H:%M:%S')${RESET}"
echo ""
