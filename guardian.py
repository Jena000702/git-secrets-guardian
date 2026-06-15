#!/usr/bin/env python3
import re
import sys
import math
import os
import json
import argparse  # Native CLI parsing utility

# 1. DevSecOps Signature Database with Severity Attributes
SECRET_PATTERNS = {
    "AWS Access Key ID": {"pattern": r"AKIA[0-9A-Z]{16}", "severity": "CRITICAL", "color": "#c0392b"},
    "GitHub Personal Access Token": {"pattern": r"ghp_[a-zA-Z0-9]{36}", "severity": "CRITICAL", "color": "#c0392b"},
    "Google Cloud (GCP) API Key": {"pattern": r"AIzaSy[a-zA-Z0-9-_]{33}", "severity": "CRITICAL", "color": "#c0392b"},
    "Slack Webhook URL": {"pattern": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}", "severity": "HIGH", "color": "#d35400"},
    "Generic Private Key": {"pattern": r"-----BEGIN [A-Z ]+ PRIVATE KEY-----", "severity": "HIGH", "color": "#d35400"},
    "High-Risk Assignment": {"pattern": r"(?i)(api_key|secret|password|token|passwd)\s*[:=]\s*['\"]([A-Za-z0-9%_+./-]{16,})['\"]", "severity": "MEDIUM", "color": "#f39c12"}
}

def calculate_entropy(string):
    if not string:
        return 0
    entropy = 0
    frequencies = {char: string.count(char) for char in set(string)}
    for count in frequencies.values():
        p = count / len(string)
        entropy -= p * math.log2(p)
    return entropy

def generate_html_report(findings, filename):
    """Generates an enterprise-ready HTML Dashboard with real-time summary metrics."""
    critical_count = sum(1 for f in findings if f['severity'] == 'CRITICAL')
    high_count = sum(1 for f in findings if f['severity'] == 'HIGH')
    medium_count = sum(1 for f in findings if f['severity'] == 'MEDIUM')
    total_count = len(findings)

    table_rows = ""
    for leak in findings:
        table_rows += f"""
        <tr>
            <td style="padding: 12px; font-weight: bold; color: #7f8c8d; border-bottom: 1px solid #ddd;">{leak['line']}</td>
            <td style="padding: 12px; border-bottom: 1px solid #ddd;">
                <span style="color: white; background: {leak['color']}; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; letter-spacing: 0.5px;">
                    {leak['severity']}
                </span>
            </td>
            <td style="padding: 12px; font-weight: bold; color: #2c3e50; border-bottom: 1px solid #ddd;">{leak['type']}</td>
            <td style="padding: 12px; border-bottom: 1px solid #ddd;"><span style="font-family: monospace; background: #f8f9fa; padding: 4px 8px; border-radius: 4px; border: 1px solid #e1e4e6; font-size: 13px;">{leak['snippet']}</span></td>
        </tr>
        """

    html_content = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>DevSecOps Security Audit Report</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f4f6f9; color: #333; margin: 0; padding: 20px; }}
        .container {{ max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
        h1 {{ color: #2c3e50; margin-top: 0; border-bottom: 2px solid #ecf0f1; padding-bottom: 10px; display: flex; align-items: center; gap: 10px; }}
        .status-badge {{ display: inline-block; padding: 6px 12px; background: #e74c3c; color: white; border-radius: 4px; font-weight: bold; font-size: 14px; margin-bottom: 20px; }}
        .target {{ background: #2c3e50; color: white; padding: 4px 8px; border-radius: 4px; font-family: monospace; font-size: 14px; }}
        .metrics-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin: 20px 0; }}
        .card {{ padding: 15px; border-radius: 6px; text-align: center; color: white; font-weight: bold; }}
        .card-total {{ background: #34495e; }}
        .card-crit {{ background: #c0392b; }}
        .card-high {{ background: #d35400; }}
        .card-med {{ background: #f39c12; }}
        .card-val {{ font-size: 24px; display: block; margin-top: 5px; }}
        .remediation {{ background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; border-radius: 4px; margin: 20px 0; font-size: 14px; }}
        .remediation h3 {{ margin-top: 0; color: #856404; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th {{ padding: 12px; text-align: left; background-color: #f8f9fa; color: #2c3e50; border-bottom: 2px solid #ddd; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ Git Secrets Guardian Executive Audit</h1>
        <div class="status-badge">🔴 PIPELINE BLOCKED - SECURITY RISK</div>
        <p><strong>Target Inspected Workspace:</strong> <span class="target">{filename}</span></p>
        
        <div class="metrics-grid">
            <div class="card card-total">Total Incidents<span class="card-val">{total_count}</span></div>
            <div class="card card-crit">Critical<span class="card-val">{critical_count}</span></div>
            <div class="card card-high">High Risk<span class="card-val">{high_count}</span></div>
            <div class="card card-med">Medium Risk<span class="card-val">{medium_count}</span></div>
        </div>

        <div class="remediation">
            <h3>💡 Automated Remediation Guidance</h3>
            <ul>
                <li><strong>Revoke Immediately:</strong> Treat these exposed credentials as compromised. Rotate tokens right now in your respective cloud provider consoles.</li>
                <li><strong>Clean Git History:</strong> Do not just delete the line and recommit. Use tools like <code>git-filter-repo</code> or BFG Repo-Cleaner to clear them from historical commits.</li>
                <li><strong>Implement Guardrails:</strong> Add this file to your local <code>.gitignore</code> or install pre-commit hooks to stop leaks before they leave your device.</li>
            </ul>
        </div>
        
        <table>
            <thead>
                <tr>
                    <th>Line</th>
                    <th>Severity</th>
                    <th>Vulnerability Type</th>
                    <th>Leaked Signature Preview</th>
                </tr>
            </thead>
            <tbody>
                {table_rows}
            </tbody>
        </table>
        <p style="margin-top:30px; font-size:12px; color:#95a5a6; text-align:center;">Report generated automatically via Git Secrets Guardian DevSecOps Engine.</p>
    </div>
</body>
</html>
"""
    try:
        with open("security_report.html", "w", encoding="utf-8") as r:
            r.write(html_content)
        print("📊 [Report Automation] Visual HTML Dashboard written successfully to security_report.html", flush=True)
    except Exception as e:
        print(f"⚠️ Could not export HTML report: {e}", flush=True)

def generate_json_report(findings):
    """Generates a machine-readable JSON structural artifact for CI/CD pipeline automation."""
    report_data = {
        "scan_status": "FAILED" if findings else "PASSED",
        "total_vulnerabilities": len(findings),
        "vulnerabilities": [
            {
                "vulnerability_type": leak["type"],
                "line_number": leak["line"],
                "severity_level": leak["severity"],
                "signature_preview": leak["snippet"]
            } for leak in findings
        ]
    }
    try:
        with open("security_report.json", "w", encoding="utf-8") as j:
            json.dump(report_data, j, indent=4)
        print("💾 [CI/CD Artifact] Machine-readable data exported successfully to security_report.json", flush=True)
    except Exception as e:
        print(f"⚠️ Could not export JSON report: {e}", flush=True)

def main():
    # Construct standard argparse routing instructions
    parser = argparse.ArgumentParser(
        description="🛡️  [Git Secrets Guardian] Highly optimized DevSecOps engine built to intercept secrets, API tokens, and credentials in codebase files."
    )
    parser.add_argument("-p", "--path", help="Specify the file path or directory tree to run a live sweep on.")
    parser.add_argument("--json-only", action="store_true", help="Generate only the raw JSON data artifact; skips generating the HTML dashboard.")
    parser.add_argument("--simulate", action="store_true", help="Execute an immediate diagnostic run using pre-built cloud token data streams.")
    
    args = parser.parse_args()

    print("\n🛡️  [Git Secrets Guardian] DevSecOps Code Auditor Engaged.", flush=True)
    print("---------------------------------------------------------")

    # Routing logic dependent on user flags
    files_to_scan = {}
    target_name = "deployment_config.py"

    if args.simulate or (not args.path and not args.simulate):
        if not args.path:
            print("💡 No path arguments passed. Defaulting to Simulated Cloud Audit Environment Mode.\n")
        print("🚀 Running simulated multi-cloud environment audit...", flush=True)
        files_to_scan[target_name] = [
            "# Production Deployment Configuration Environment",
            "ENV_TYPE = 'production'",
            "GCP_PROJECT_KEY = 'AIzaSyAz-X1v8N9_3LLmK92xZpQ0RSTuvwxYz12' # Google Cloud API",
            "GITHUB_SYNC_TOKEN = 'ghp_8f3KjM9aBcDeFgHiJkLmNoPqRsTuVwXyZ1a2b3c4'",
            "SLACK_NOTIFIER = 'https://hooks.slack.com/services/T01234567/B01234567/A1b2C3d4E5f6G7h8I9j0K1l2'",
            "DB_CONNECTION_STRING = 'mongodb://admin:super_secret_pass123@cluster0.example.com'"
        ]
    elif args.path:
        target_path = args.path.strip()
        if not os.path.exists(target_path):
            print(f"❌ Error: Targets path '{target_path}' does not exist on this filesystem.")
            sys.exit(1)
        
        target_name = os.path.basename(target_path) if os.path.basename(target_path) else target_path
        
        if os.path.isdir(target_path):
            print(f"📂 Target identified as a directory tree. Crawling source paths...", flush=True)
            for root, dirs, files in os.walk(target_path):
                dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ['__pycache__', 'venv', 'node_modules']]
                for file in files:
                    if file.endswith(('.py', '.json', '.env', '.yml', '.yaml', '.js', '.txt')):
                        full_file_path = os.path.join(root, file)
                        try:
                            with open(full_file_path, 'r', errors='ignore') as f:
                                relative_path = os.path.relpath(full_file_path, target_path)
                                files_to_scan[relative_path] = f.readlines()
                        except Exception:
                            continue
            print(f"📦 Successfully indexed {len(files_to_scan)} source files for auditing.\n")
        else:
            try:
                with open(target_path, 'r', errors='ignore') as f:
                    files_to_scan[target_name] = f.readlines()
            except Exception as e:
                print(f"❌ Failed to read target file: {e}")
                sys.exit(1)

    findings = []
    
    # Run structural audit loops across all parsed files
    for file_path, file_lines in files_to_scan.items():
        for line_num, line in enumerate(file_lines, 1):
            clean_line = line.strip()
            
            for name, data in SECRET_PATTERNS.items():
                match = re.search(data["pattern"], clean_line)
                if match:
                    findings.append({
                        "type": f"{name} ({file_path})",
                        "line": line_num,
                        "severity": data["severity"],
                        "color": data["color"],
                        "snippet": match.group(0)[:12] + "..." + match.group(0)[-4:] if len(match.group(0)) > 16 else match.group(0)[:10] + "..."
                    })
                    break 

            strings_in_quotes = re.findall(r"['\"]([A-Za-z0-9-_]{16,})['\"]", clean_line)
            for potential_secret in strings_in_quotes:
                entropy_score = calculate_entropy(potential_secret)
                if entropy_score > 4.5 and not any(f["line"] == line_num and file_path in f["type"] for f in findings):
                    findings.append({
                        "type": f"High Entropy Token ({file_path})",
                        "line": line_num,
                        "severity": "MEDIUM",
                        "color": "#f39c12",
                        "snippet": f"... {potential_secret[:6]}*******"
                    })

    if len(findings) > 0:
        print(f"❌ CRITICAL VULNERABILITY ALERT: {len(findings)} secrets detected across target workspace!", flush=True)
        print("="*70)
        for leak in findings:
            print(f"  📍 Line {leak['line']} in {leak['type']} -> {leak['snippet']}")
        print("="*70)
        
        # Obey CLI output control flags
        generate_json_report(findings)
        if not args.json_only:
            generate_html_report(findings, target_name)
            
        print("\n🛑 CI/CD Pipeline Blocked: Remove these credentials immediately.\n", flush=True)
        sys.exit(1) 
    else:
        print("\n✅ Pipeline Success! No exposed signatures found across workspace.\n", flush=True)
        sys.exit(0)

if __name__ == "__main__":
    main()
