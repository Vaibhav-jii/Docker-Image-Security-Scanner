#!/bin/bash
# ══════════════════════════════════════════════════════════════
# Docker Image Security Scanner — One Command Setup
# ══════════════════════════════════════════════════════════════
#
# This is the ONE COMMAND that runs everything:
#   1. Checks and installs dependencies (Trivy, Docker)
#   2. Builds the Docker image
#   3. Runs Trivy vulnerability scan
#   4. Parses results and shows them in terminal
#   5. Starts Grafana + Prometheus monitoring stack
#   6. Pushes metrics to the dashboard
#   7. Opens the Grafana dashboard in your browser
#
# Usage:
#   chmod +x start.sh
#   ./start.sh
#
# ══════════════════════════════════════════════════════════════

set -uo pipefail

# ── Colors ───────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

# ── Configuration ────────────────────────────────────────────
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="security-scan-demo:latest"
RESULTS_DIR="$PROJECT_DIR/results"
REPORT_FILE="$RESULTS_DIR/trivy-report.json"
METRICS_FILE="$RESULTS_DIR/metrics.prom"
SCAN_FAILED=false

# ═══════════════════════════════════════════════════════════════
#  FUNCTIONS
# ═══════════════════════════════════════════════════════════════

print_banner() {
    clear
    echo ""
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   ${BOLD}🔒  Docker Image Security Scanner${RESET}                         ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   ${DIM}DevSecOps Pipeline — SDC Club Demonstration${RESET}                ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   ${DIM}Tools: Trivy • Syft • OPA • Grafana • Prometheus${RESET}           ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${RESET}"
    echo ""
}

print_step() {
    echo ""
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "${BOLD} $1${RESET}"
    echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo ""
}

# ── Step 1: Check Dependencies ───────────────────────────────
check_dependencies() {
    print_step "STEP 1/6 — 🔍 Checking Dependencies"

    # Check Docker
    if ! command -v docker &> /dev/null; then
        echo -e "${RED}  ✗ Docker is not installed!${RESET}"
        echo -e "${RED}    Please install Docker Desktop from: https://docker.com${RESET}"
        exit 1
    fi
    echo -e "${GREEN}  ✓ Docker: $(docker --version | head -1)${RESET}"

    # Check Docker daemon
    if ! docker info &> /dev/null 2>&1; then
        echo -e "${RED}  ✗ Docker daemon is not running!${RESET}"
        echo -e "${RED}    Please start Docker Desktop and try again.${RESET}"
        exit 1
    fi
    echo -e "${GREEN}  ✓ Docker daemon is running${RESET}"

    # Check/Install Trivy
    if ! command -v trivy &> /dev/null; then
        echo -e "${YELLOW}  ⚠ Trivy not found — installing via Homebrew...${RESET}"
        if ! command -v brew &> /dev/null; then
            echo -e "${RED}  ✗ Homebrew not installed!${RESET}"
            echo -e "${RED}    Install: /bin/bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\"${RESET}"
            exit 1
        fi
        brew install trivy
    fi
    echo -e "${GREEN}  ✓ Trivy: $(trivy --version 2>/dev/null | head -1)${RESET}"

    # Check Python 3
    if ! command -v python3 &> /dev/null; then
        echo -e "${RED}  ✗ Python 3 not found!${RESET}"
        echo -e "${RED}    Install: brew install python3${RESET}"
        exit 1
    fi
    echo -e "${GREEN}  ✓ Python: $(python3 --version 2>/dev/null)${RESET}"

    # Check curl (needed for pushing metrics)
    if ! command -v curl &> /dev/null; then
        echo -e "${RED}  ✗ curl not found!${RESET}"
        exit 1
    fi
    echo -e "${GREEN}  ✓ curl: available${RESET}"

    echo ""
    echo -e "${GREEN}  All dependencies satisfied ✓${RESET}"
}

# ── Step 2: Build Docker Image ───────────────────────────────
build_image() {
    print_step "STEP 2/6 — 🐳 Building Docker Image"

    echo -e "${DIM}  Building from: app/Dockerfile${RESET}"
    echo -e "${DIM}  Using base: python:3.9-slim (intentionally older for demo)${RESET}"
    echo ""

    docker build -t "$IMAGE_NAME" "$PROJECT_DIR/app" -q > /dev/null 2>&1

    echo -e "${GREEN}  ✓ Image '${IMAGE_NAME}' built successfully${RESET}"

    # Show image size
    IMAGE_SIZE=$(docker images "$IMAGE_NAME" --format "{{.Size}}" 2>/dev/null | head -1)
    echo -e "${DIM}  Image size: ${IMAGE_SIZE}${RESET}"
}

# ── Step 3: Run Trivy Scan ───────────────────────────────────
run_trivy_scan() {
    print_step "STEP 3/6 — 🔍 Running Trivy Vulnerability Scan"

    mkdir -p "$RESULTS_DIR"

    echo -e "${DIM}  Scanning image for known CVEs...${RESET}"
    echo -e "${DIM}  (First run may take 1-2 min to download vulnerability database)${RESET}"
    echo ""

    trivy image \
        --format json \
        --output "$REPORT_FILE" \
        --severity CRITICAL,HIGH,MEDIUM,LOW \
        "$IMAGE_NAME" 2>/dev/null

    # Count total vulnerabilities for quick summary
    TOTAL_VULNS=$(python3 -c "
import json
with open('$REPORT_FILE') as f:
    data = json.load(f)
total = sum(len(r.get('Vulnerabilities', [])) for r in data.get('Results', []))
print(total)
" 2>/dev/null || echo "N/A")

    echo -e "${GREEN}  ✓ Scan complete — ${TOTAL_VULNS} vulnerabilities found${RESET}"
    echo -e "${DIM}  Results saved to: results/trivy-report.json${RESET}"
}

# ── Step 4: Parse & Display Results ──────────────────────────
parse_results() {
    print_step "STEP 4/6 — 📊 Parsing Scan Results"

    # Run the Python parser — it prints a beautiful terminal report
    # and writes Prometheus metrics to results/metrics.prom
    if ! python3 "$PROJECT_DIR/scripts/parse_results.py"; then
        SCAN_FAILED=true
    fi
}

# ── Step 5: Start Monitoring Stack ───────────────────────────
start_monitoring() {
    print_step "STEP 5/6 — 📈 Starting Monitoring Stack"

    echo -e "${DIM}  Starting Grafana, Prometheus, and Pushgateway...${RESET}"
    echo ""

    # Stop any existing containers from previous runs
    docker compose -f "$PROJECT_DIR/monitoring/docker-compose.yml" down 2>/dev/null || true

    # Start all services
    docker compose -f "$PROJECT_DIR/monitoring/docker-compose.yml" up -d 2>/dev/null

    echo ""
    echo -e "${GREEN}  ✓ Prometheus   → http://localhost:9090${RESET}"
    echo -e "${GREEN}  ✓ Pushgateway  → http://localhost:9091${RESET}"
    echo -e "${GREEN}  ✓ Grafana      → http://localhost:3000${RESET}"
    echo -e "${DIM}    (Login: admin / admin — or just browse anonymously)${RESET}"
}

# ── Step 6: Push Metrics to Dashboard ────────────────────────
push_metrics() {
    print_step "STEP 6/6 — 📤 Pushing Metrics to Grafana Dashboard"

    echo -e "${DIM}  Waiting for Pushgateway to be ready...${RESET}"

    # Wait for pushgateway to be healthy (up to 30 seconds)
    READY=false
    for i in $(seq 1 30); do
        if curl -s http://localhost:9091/-/healthy > /dev/null 2>&1; then
            READY=true
            break
        fi
        sleep 1
    done

    if [ "$READY" = false ]; then
        echo -e "${YELLOW}  ⚠ Pushgateway not ready after 30s — metrics may be delayed${RESET}"
        echo -e "${YELLOW}    Try manually: curl --data-binary @results/metrics.prom http://localhost:9091/metrics/job/trivy_scan${RESET}"
        return
    fi

    # Push the metrics file to Pushgateway
    if [ -f "$METRICS_FILE" ]; then
        HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
            --data-binary @"$METRICS_FILE" \
            http://localhost:9091/metrics/job/trivy_scan)

        if [ "$HTTP_CODE" = "200" ]; then
            echo -e "${GREEN}  ✓ Metrics pushed successfully to Pushgateway${RESET}"
            echo -e "${GREEN}  ✓ Grafana dashboard is now live with scan data!${RESET}"
        else
            echo -e "${YELLOW}  ⚠ Push returned HTTP $HTTP_CODE — check Pushgateway logs${RESET}"
        fi
    else
        echo -e "${YELLOW}  ⚠ Metrics file not found at: $METRICS_FILE${RESET}"
        echo -e "${YELLOW}    Run the scan again to generate metrics.${RESET}"
    fi
}

# ── Final Summary ────────────────────────────────────────────
print_final_summary() {
    echo ""
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   ${BOLD}🎉  DEMO IS READY!${RESET}                                         ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}╠══════════════════════════════════════════════════════════════╣${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   ${BOLD}🌐 Open in Browser:${RESET}                                        ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}      Grafana:    ${BOLD}http://localhost:3000${RESET}                         ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}      Prometheus: ${BOLD}http://localhost:9090${RESET}                         ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}╠══════════════════════════════════════════════════════════════╣${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   ${BOLD}📋 Demo Flow (show this to sir):${RESET}                            ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   1. ${GREEN}✓${RESET} Terminal scan output                 ${DIM}(scroll up)${RESET}       ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   2. ${GREEN}→${RESET} Open Grafana dashboard               ${DIM}(auto-loaded)${RESET}     ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   3. ${GREEN}→${RESET} Show vulnerability breakdown charts                  ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   4. ${GREEN}→${RESET} Show the OPA policy file              ${DIM}(policies/)${RESET}      ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   5. ${GREEN}→${RESET} Show GitHub Actions workflow           ${DIM}(.github/)${RESET}      ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   6. ${GREEN}→${RESET} Explain DevSecOps pipeline flow                      ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}╠══════════════════════════════════════════════════════════════╣${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"

    if [ "$SCAN_FAILED" = true ]; then
        echo -e "${CYAN}║${RESET}   ${RED}🚫 Security Verdict: BLOCKED${RESET}                               ${CYAN}║${RESET}"
        echo -e "${CYAN}║${RESET}   ${RED}   CRITICAL/HIGH vulnerabilities detected!${RESET}                  ${CYAN}║${RESET}"
    else
        echo -e "${CYAN}║${RESET}   ${GREEN}✅ Security Verdict: ALLOWED${RESET}                               ${CYAN}║${RESET}"
        echo -e "${CYAN}║${RESET}   ${GREEN}   Image is safe for deployment${RESET}                            ${CYAN}║${RESET}"
    fi

    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}╠══════════════════════════════════════════════════════════════╣${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   ${DIM}To stop monitoring:${RESET}                                         ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}   ${DIM}docker compose -f monitoring/docker-compose.yml down${RESET}         ${CYAN}║${RESET}"
    echo -e "${CYAN}║${RESET}                                                              ${CYAN}║${RESET}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${RESET}"
    echo ""

    # Auto-open Grafana in the default browser on Mac
    if command -v open &> /dev/null; then
        echo -e "${DIM}  Opening Grafana in your browser...${RESET}"
        sleep 2
        open "http://localhost:3000"
    fi
}

# ═══════════════════════════════════════════════════════════════
#  MAIN EXECUTION
# ═══════════════════════════════════════════════════════════════

print_banner
check_dependencies
build_image
run_trivy_scan
parse_results
start_monitoring
push_metrics
print_final_summary
