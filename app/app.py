"""
Docker Security Scanner — Sample Flask Application
A deliberately simple web app using an older base image so Trivy detects real CVEs.
This is the target application that gets scanned in our DevSecOps pipeline.
"""

from flask import Flask, jsonify, render_template_string
import platform
import datetime
import os

app = Flask(__name__)

# ─── HTML Template for the home page ──────────────────────────────────────────
HOME_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Docker Security Scanner Demo</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
            color: #e0e0e0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .container {
            text-align: center;
            padding: 3rem;
            background: rgba(255, 255, 255, 0.05);
            border-radius: 20px;
            border: 1px solid rgba(255, 255, 255, 0.1);
            backdrop-filter: blur(10px);
            max-width: 600px;
        }
        .shield { font-size: 4rem; margin-bottom: 1rem; }
        h1 { font-size: 1.8rem; margin-bottom: 0.5rem; color: #00d4ff; }
        .subtitle { color: #888; margin-bottom: 2rem; }
        .status {
            display: inline-block;
            padding: 0.5rem 1.5rem;
            background: rgba(0, 212, 255, 0.15);
            border: 1px solid rgba(0, 212, 255, 0.3);
            border-radius: 50px;
            color: #00d4ff;
            font-weight: 600;
        }
        .info { margin-top: 2rem; font-size: 0.85rem; color: #666; }
    </style>
</head>
<body>
    <div class="container">
        <div class="shield">🔒</div>
        <h1>Docker Security Scanner</h1>
        <p class="subtitle">DevSecOps Pipeline Demo — SDC Club</p>
        <div class="status">✅ Application Running</div>
        <p class="info">
            Python {{ python_version }} | Flask {{ flask_version }}<br>
            Container started at {{ start_time }}
        </p>
    </div>
</body>
</html>
"""

START_TIME = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@app.route("/")
def home():
    """Home page with a styled UI"""
    import flask
    return render_template_string(
        HOME_HTML,
        python_version=platform.python_version(),
        flask_version=flask.__version__,
        start_time=START_TIME,
    )


@app.route("/health")
def health():
    """Health check endpoint — used by container orchestrators"""
    return jsonify(
        {
            "status": "healthy",
            "timestamp": datetime.datetime.now().isoformat(),
            "python_version": platform.python_version(),
            "hostname": os.getenv("HOSTNAME", "unknown"),
        }
    )


@app.route("/api/info")
def info():
    """Project information endpoint"""
    return jsonify(
        {
            "project": "Docker Image Security Scanner",
            "purpose": "SDC Club DevSecOps Demonstration",
            "tools": {
                "scanner": "Trivy — Vulnerability Scanner",
                "sbom": "Syft — Software Bill of Materials",
                "policy": "OPA — Open Policy Agent",
                "monitoring": "Grafana + Prometheus",
                "ci_cd": "GitHub Actions",
            },
            "version": "1.0.0",
        }
    )


@app.route("/api/vulnerabilities")
def vulnerabilities():
    """
    Demo endpoint — In a real app, this would fetch live scan data.
    Intentionally included to show how an API could expose scan results.
    """
    return jsonify(
        {
            "message": "Run ./start.sh to perform a live scan",
            "scan_tool": "Trivy",
            "report_path": "results/trivy-report.json",
        }
    )


if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
