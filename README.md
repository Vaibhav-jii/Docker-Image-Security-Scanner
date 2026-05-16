# 🔒 Docker Image Security Scanner

> **A complete DevSecOps pipeline that automatically scans Docker images for known vulnerabilities, enforces security policies using OPA, generates an SBOM, and shows results on a Grafana dashboard — all running locally on your Mac.**

---

## ⚡ What This Project Does

1. **Scans Docker images** for known CVEs (Common Vulnerabilities and Exposures) using Trivy — the same type of vulnerability that caused the [Log4Shell attack](https://en.wikipedia.org/wiki/Log4Shell) affecting millions of systems worldwide.
2. **Enforces security policies** using OPA (Open Policy Agent) — automatically blocks deployment if CRITICAL or HIGH severity vulnerabilities are found.
3. **Visualizes everything** on a beautiful Grafana dashboard with real-time vulnerability counts, severity breakdowns, and risk status.

## 🎯 The Problem It Solves

In December 2021, the **Log4Shell vulnerability (CVE-2021-44228)** exposed how a single unpatched dependency could compromise millions of servers — including those at Apple, Amazon, and the US Department of Defense. Organizations that had automated vulnerability scanning in their CI/CD pipelines caught it within hours. Those without it took days or weeks to even discover they were vulnerable.

This project demonstrates how to build that automated security layer into your Docker-based deployment pipeline — catching vulnerabilities **before** they reach production.

---

## 🚀 How to Run — Just One Command

### Prerequisites
- **macOS** with Terminal
- **Docker Desktop** installed and running
- **Homebrew** (for auto-installing Trivy)

### Run Everything

```bash
# Clone this repo (or navigate to the project folder)
cd docker-security-scanner

# Make the start script executable
chmod +x start.sh scripts/run_scan.sh

# Run everything with one command
./start.sh
```

That's it! The script will:
1. ✅ Check and install dependencies (Trivy via Homebrew)
2. 🐳 Build the Docker image
3. 🔍 Run the vulnerability scan
4. 📊 Display results in the terminal
5. 📈 Start Grafana + Prometheus
6. 📤 Push metrics to the dashboard
7. 🌐 Open Grafana in your browser

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    DevSecOps Pipeline Flow                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐  │
│  │  Docker   │───▶│  Trivy   │───▶│   OPA    │───▶│ Grafana  │  │
│  │  Build    │    │  Scan    │    │  Policy  │    │Dashboard │  │
│  └──────────┘    └──────────┘    └──────────┘    └──────────┘  │
│       │               │               │               │        │
│  Build image     Find CVEs      Enforce rules    Visualize     │
│  from Dockerfile  in image      BLOCK/ALLOW      results       │
│                                                                 │
│  ┌──────────┐    ┌──────────┐    ┌──────────────────────────┐  │
│  │   Syft   │    │  Python  │    │     Prometheus           │  │
│  │   SBOM   │    │  Parser  │    │  (Metrics → Pushgateway) │  │
│  └──────────┘    └──────────┘    └──────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🧰 Tools Used

| Tool | What It Does |
|------|-------------|
| **Trivy** | Scans Docker images for known vulnerabilities (CVEs) in OS packages and application dependencies. Think of it as an antivirus for containers. |
| **Syft** | Generates a Software Bill of Materials (SBOM) — a complete inventory of every package and library inside your Docker image, like an ingredient list for software. |
| **OPA (Open Policy Agent)** | A policy engine that reads the scan results and enforces rules — blocks deployment if CRITICAL/HIGH vulnerabilities are found. Acts as the security gatekeeper. |
| **Grafana** | Beautiful dashboarding tool that visualizes vulnerability data with charts, gauges, and tables. Makes the security data easy to understand at a glance. |
| **Prometheus** | Time-series database that stores the vulnerability metrics. Grafana reads data from Prometheus to build dashboards. |
| **GitHub Actions** | CI/CD platform that automatically runs the entire scan pipeline on every code push. Ensures every change is security-checked before merging. |

---

## 📁 Project Structure

```
docker-security-scanner/
├── app/                              # Sample vulnerable application
│   ├── Dockerfile                    # Uses python:3.9 (older, has real CVEs)
│   ├── app.py                        # Flask web app
│   └── requirements.txt             # Older dependencies with known CVEs
├── .github/
│   └── workflows/
│       └── scan.yml                  # GitHub Actions CI/CD pipeline
├── policies/
│   └── security.rego                 # OPA policy (BLOCK/ALLOW rules)
├── monitoring/
│   ├── docker-compose.yml            # Starts Grafana + Prometheus + Pushgateway
│   ├── grafana-dashboard.json        # Pre-built security dashboard
│   ├── prometheus.yml                # Prometheus scrape configuration
│   └── provisioning/                 # Auto-configures Grafana on startup
│       ├── datasources/
│       │   └── datasource.yml        # Points Grafana → Prometheus
│       └── dashboards/
│           └── dashboard.yml         # Tells Grafana where to find dashboards
├── scripts/
│   ├── parse_results.py              # Parses Trivy JSON → terminal report + metrics
│   └── run_scan.sh                   # Standalone scan script
├── results/                          # Generated after running (not in git)
│   ├── trivy-report.json             # Raw Trivy scan output
│   └── metrics.prom                  # Prometheus-format metrics file
├── start.sh                          # 🚀 ONE COMMAND TO RUN EVERYTHING
└── README.md                        # You are here
```

---

## 🎓 Demo Flow — What to Show During Viva

### Step-by-Step Presentation Guide

#### 1. **Introduction (1 minute)**
> "This project implements a DevSecOps pipeline that automatically scans Docker images for security vulnerabilities — the same kind of automated scanning that could have prevented the Log4Shell attack from going undetected."

#### 2. **Run the Scanner (30 seconds)**
```bash
./start.sh
```
Wait for the terminal to show the scan results. Point out:
- The colored vulnerability breakdown (CRITICAL 🔴, HIGH 🟠, MEDIUM 🟡, LOW 🔵)
- The top 5 most dangerous CVEs with their CVE IDs
- The **BLOCKED** verdict (because we're using an older base image)

#### 3. **Show Grafana Dashboard (30 seconds)**
The dashboard opens automatically at `http://localhost:3000`. Show:
- **Total Vulnerabilities** — big number panel
- **Risk Status** — BLOCKED in red or ALLOWED in green
- **Severity Breakdown** — bar chart with color-coded bars
- **Top Vulnerabilities Table** — CVE IDs, packages, and severity levels

#### 4. **Explain the OPA Policy (30 seconds)**
Open `policies/security.rego` and explain:
> "This OPA policy acts as our security gatekeeper. It reads the Trivy scan results and applies two rules:
> - If ANY critical or high CVEs are found → **BLOCKED**
> - If only medium or low CVEs → **ALLOWED**
> This is the same deny-by-default approach used in enterprise security."

#### 5. **Show GitHub Actions Workflow (30 seconds)**
Open `.github/workflows/scan.yml` and explain:
> "This GitHub Actions workflow runs automatically on every push to main. It builds the image, scans it with Trivy, generates an SBOM with Syft, checks the OPA policy, and fails the pipeline if the image is not secure. This ensures no vulnerable code reaches production."

#### 6. **Key Takeaway**
> "By integrating security scanning into the CI/CD pipeline, we shift security LEFT — catching vulnerabilities during development rather than after deployment. This is the core principle of DevSecOps."

---

## 🌐 Service URLs (After Running)

| Service | URL | Credentials |
|---------|-----|-------------|
| Grafana Dashboard | http://localhost:3000 | admin / admin (or anonymous) |
| Prometheus | http://localhost:9090 | No auth needed |
| Pushgateway | http://localhost:9091 | No auth needed |

---

## 🔧 Useful Commands

```bash
# Run the full demo
./start.sh

# Run just the scan (without monitoring)
./scripts/run_scan.sh

# Re-push metrics after a new scan
curl --data-binary @results/metrics.prom http://localhost:9091/metrics/job/trivy_scan

# Stop the monitoring stack
docker compose -f monitoring/docker-compose.yml down

# Rebuild the Docker image
docker build -t security-scan-demo:latest ./app

# View the raw scan report
cat results/trivy-report.json | python3 -m json.tool | head -100
```

---

## 📊 Grafana Dashboard — Import Instructions

The dashboard is **auto-loaded** when you run `./start.sh`. But if you need to import it manually:

1. Open Grafana at http://localhost:3000
2. Click the **☰ menu** → **Dashboards**
3. Click **New** → **Import**
4. Click **Upload JSON file**
5. Select `monitoring/grafana-dashboard.json`
6. Set the data source to **Prometheus**
7. Click **Import**

The dashboard should appear with all panels showing scan data.

---

## 📚 Key Concepts for Viva

| Concept | Explanation |
|---------|-------------|
| **DevSecOps** | Integrating security practices into every stage of the DevOps lifecycle, not just at the end |
| **Shift-Left Security** | Moving security testing earlier in the development process (left on the timeline) |
| **CVE** | Common Vulnerabilities and Exposures — a standardized ID for known security vulnerabilities |
| **SBOM** | Software Bill of Materials — a complete list of all software components in an application |
| **Container Scanning** | Analyzing Docker images for known vulnerabilities in OS packages and dependencies |
| **Policy as Code** | Defining security rules in machine-readable code (OPA/Rego) instead of manual checklists |
| **CI/CD Pipeline** | Automated workflow that builds, tests, and deploys code — with security gates added |
| **Log4Shell** | CVE-2021-44228, a critical RCE vulnerability in Apache Log4j that affected millions of systems |

---

## 🛑 Stopping Everything

```bash
# Stop the monitoring stack
docker compose -f monitoring/docker-compose.yml down

# Remove the demo Docker image
docker rmi security-scan-demo:latest

# Clean up results
rm -rf results/
```

---

## 👨‍💻 Built For

**SDC Club — DevSecOps Demonstration**

*Demonstrating how modern organizations secure their software supply chain through automated vulnerability scanning, policy enforcement, and real-time monitoring.*
