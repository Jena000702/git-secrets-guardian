![Python Version](https://img.shields.io/badge/Python-3.10+-blue?style=for-the-badge&logo=python)
![Sec Ops](https://img.shields.io/badge/DevSecOps-SAST_Scanner-red?style=for-the-badge&logo=githubactions)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
# 🛡️ Automated Git Secrets Guardian (DevSecOps Focused)

An enterprise-ready, high-performance static application security testing (SAST) command-line interface utility built to recursively intercept exposed authentication credentials, API tokens, and cryptographic keys before they compromise production environments.

---

## 🚀 Core Architectural Pipeline

The script enforces code gate integrity by shifting security to the leftmost edge of the software development lifecycle (SDLC). It intercepts dangerous strings using two parallel evaluation methods:
1. **Precision Regex Signatures:** Maps patterns for prominent cloud architectures (AWS, Google Cloud, GitHub, Slack Webhooks).
2. **Shannon Entropy Analysis:** Computes the mathematical randomness of string sequences, mathematically identifying unique hashes and passwords that bypass regular expressions.

---

## 🛠️ CLI Arguments & Usage Manual

Invoke the scanner from your command terminal using your custom arguments:

```bash
# Print the dynamic utility manual and exit
python guardian.py --help

# Execute a safe diagnostic evaluation using pre-built cloud data streams
python guardian.py --simulate

# Run a live recursive scan across an entire project directory tree
python guardian.py --path /path/to/your/codebase

# Automate pipeline checks to output raw JSON tracking artifacts only
python guardian.py --path /path/to/your/codebase --json-only
