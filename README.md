# CyberGuard AI

AI-powered cybersecurity investigation platform for detecting suspicious URLs and phishing emails.

## Features

- URL phishing and malicious-link analysis
- Email phishing detection
- VirusTotal and Google Safe Browsing integrations
- DNS, RDAP, and lookalike-domain checks
- AI-powered threat explanations
- Multi-agent investigation workflow using LangGraph
- Background investigation processing
- Live agent and tool execution tracking
- Investigation history with saved results
- Evidence records, risk scores, and confidence levels
- Responsive web dashboard

## Technology Stack

- Python
- FastAPI
- SQLAlchemy
- LangGraph
- HTML, CSS, and JavaScript
- SQLite
- Pytest

## Project Structure

- `backend/` — API, agents, services, database, and investigation logic
- `frontend/` — HTML, CSS, and JavaScript dashboard
- `tests/` — Automated tests
- `test-data/` — Test data and sample files

## Setup

Create and activate the Python environment, then install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Configure your API keys using the local `.env` file where required. Never commit `.env` or expose API keys in frontend code.

## Run the Application

From the project root:

```powershell
python -m uvicorn backend.app.main:app --reload
```

Open the dashboard:

`http://127.0.0.1:8000/`

API documentation:

`http://127.0.0.1:8000/docs`

## Investigation History

The dashboard supports viewing saved investigations, opening previous results, and reviewing their evidence and execution timeline.

The investigation API uses the `X-Org-ID` header to identify the organization.

## Run Tests

```powershell
python -m pytest -q
```

## Security Notes

- Keep `.env` and API keys private.
- Do not put API keys in frontend JavaScript.
- Submitted URLs are analyzed by the backend; the frontend does not directly open them.
- User-provided content is rendered as text rather than interpreted as HTML.

## Project Status

Developed as a solo project for Homingo Hack Days — AI Agents Track.