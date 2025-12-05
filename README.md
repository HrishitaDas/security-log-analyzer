# Security Log Analyzer (Beginner-Friendly Project)

This project is a simple Python-based **Security Log Analyzer** that scans a log file and detects common security issues such as:

- Brute-force login attempts
- Privilege escalation
- Port scanning activity

It then calculates an overall **risk score** and prints a clean, readable report.  
You can also save the results as a **JSON report**.

---

## Project Structure

security-log-analyzer/
│
├── logs/
│ └── sample.log
├── src/
│ ├── analyzers.py
│ ├── report.py
│ └── main.py
│
├── README.md
└── venv/ (Python virtual environment)
