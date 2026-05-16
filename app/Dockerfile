# ──────────────────────────────────────────────────────────────
# Dockerfile — Sample Vulnerable Application
# Using python:3.9 (older base image) intentionally so that
# Trivy finds REAL CVEs during the security scan demo.
# ──────────────────────────────────────────────────────────────

FROM python:3.9-slim

# Set working directory inside the container
WORKDIR /app

# Copy dependency list and install packages
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY app.py .

# Expose the Flask default port
EXPOSE 5000

# Health check for container orchestrators
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/health')" || exit 1

# Run the Flask application
CMD ["python", "app.py"]
