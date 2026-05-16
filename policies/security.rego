# ══════════════════════════════════════════════════════════════
# OPA Security Policy for Docker Image Vulnerability Scanning
# ══════════════════════════════════════════════════════════════
#
# This Rego policy reads the JSON output from Trivy and decides
# whether the Docker image should be ALLOWED or BLOCKED from
# deployment based on the severity of vulnerabilities found.
#
# Policy Rules:
#   - BLOCKED → If ANY critical or high severity CVEs are found
#   - ALLOWED → If ONLY medium or low severity CVEs are found
#
# Usage:
#   opa eval --input trivy-report.json \
#            --data policies/security.rego \
#            "data.security.verdict"
# ══════════════════════════════════════════════════════════════

# Define the package name — all rules belong to this namespace
package security

# ── Default Values ────────────────────────────────────────────
# By default, the image is NOT allowed (deny-by-default approach)
# This is a security best practice — block unless proven safe
default allow := false

# By default, the image is NOT blocked
# This will be set to true if critical/high vulns are found
default blocked := false

# ── Collect CRITICAL Vulnerabilities ─────────────────────────
# This rule creates a set of all CRITICAL severity vulnerabilities
# It iterates through every Result and every Vulnerability inside it
# The 'some i, j' syntax means: for any valid index i and j
critical_vulns[vuln] {
    # Loop through each scan result (e.g., OS packages, Python libs)
    some i
    result := input.Results[i]

    # Loop through each vulnerability in that result
    some j
    vuln := result.Vulnerabilities[j]

    # Only include vulnerabilities with CRITICAL severity
    vuln.Severity == "CRITICAL"
}

# ── Collect HIGH Vulnerabilities ─────────────────────────────
# Same logic as above, but filters for HIGH severity only
high_vulns[vuln] {
    some i
    result := input.Results[i]
    some j
    vuln := result.Vulnerabilities[j]
    vuln.Severity == "HIGH"
}

# ── Collect MEDIUM Vulnerabilities ───────────────────────────
# Collects all MEDIUM severity vulnerabilities for reporting
medium_vulns[vuln] {
    some i
    result := input.Results[i]
    some j
    vuln := result.Vulnerabilities[j]
    vuln.Severity == "MEDIUM"
}

# ── Collect LOW Vulnerabilities ──────────────────────────────
# Collects all LOW severity vulnerabilities for reporting
low_vulns[vuln] {
    some i
    result := input.Results[i]
    some j
    vuln := result.Vulnerabilities[j]
    vuln.Severity == "LOW"
}

# ── Count Helpers ────────────────────────────────────────────
# These rules count how many vulnerabilities exist at each level
# Used in the pipeline logs to show a numeric breakdown
critical_count := count(critical_vulns)
high_count := count(high_vulns)
medium_count := count(medium_vulns)
low_count := count(low_vulns)

# Total count of all vulnerabilities found
total_count := critical_count + high_count + medium_count + low_count

# ── BLOCKED Rule ─────────────────────────────────────────────
# The image is BLOCKED if there is at least one CRITICAL vulnerability
# The 'count(critical_vulns) > 0' checks if the set is non-empty
blocked {
    count(critical_vulns) > 0
}

# The image is ALSO BLOCKED if there is at least one HIGH vulnerability
# OPA evaluates both 'blocked' rules — if EITHER is true, blocked = true
blocked {
    count(high_vulns) > 0
}

# ── ALLOWED Rule ─────────────────────────────────────────────
# The image is ALLOWED only when it is NOT blocked
# This means: no CRITICAL and no HIGH vulnerabilities exist
allow {
    not blocked
}

# ── Final Verdict ────────────────────────────────────────────
# Returns the string "BLOCKED" if the image has critical/high CVEs
# This is what the CI/CD pipeline reads to make the pass/fail decision
verdict := "BLOCKED" {
    blocked
}

# Returns the string "ALLOWED" if the image is clean
# Only one of these two 'verdict' rules will evaluate to true
verdict := "ALLOWED" {
    allow
}

# ── Summary Object ───────────────────────────────────────────
# A convenience rule that bundles everything into one JSON object
# Useful for debugging: opa eval ... "data.security.summary"
summary := {
    "verdict": verdict,
    "total_vulnerabilities": total_count,
    "critical": critical_count,
    "high": high_count,
    "medium": medium_count,
    "low": low_count,
}
