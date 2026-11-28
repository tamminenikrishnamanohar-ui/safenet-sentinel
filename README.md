# SafeNet Sentinel
### Digital Security Agent | B/STACK RAG-A-THON 2026

**Team:** Hallucination Nation  
**Problem Statement:** PS-9 — SafeNet Digital Security Agent

## About the Project

SafeNet Sentinel is a web-based URL security analysis prototype designed to help users examine website URLs and identify potentially suspicious indicators before visiting them.

Users enter a URL through the dashboard. The frontend sends it to a FastAPI backend, which analyzes it using the project's current URL security checks and returns a risk score, risk classification, and findings.

## Features

- Simple and responsive web dashboard.
- URL input and analysis.
- Backend API integration using FastAPI.
- Risk score displayed out of 100.
- Risk classifications: LOW, MEDIUM, and HIGH.
- Security findings displayed after analysis.
- Clear feedback when analysis fails.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, FastAPI |
| API Server | Uvicorn |
| Environment Support | python-dotenv |

## Project Structure

```text
safenet-sentinel/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   └── security/
│   │       ├── __init__.py
│   │       ├── url_analyzer.py
│   │       └── url_analyzer_backup.py
│   ├── data/
│   └── requirements.txt
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── script.js
├── .env.example
└── README.md

