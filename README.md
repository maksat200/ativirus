# 🛡️ File Suspiciousness & Threat Intel Analyzer

Check files and links before you open them. Local heuristics plus VirusTotal intelligence, combined into one clear risk report.

![Python](https://img.shields.io/badge/Python-3.9+-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688) ![VirusTotal](https://img.shields.io/badge/VirusTotal-API%20v3-394EFF)

## Screenshots

### Home
![Home page](screenshots/home.png)

### File report
> The VirusTotal results in this screenshot are **sample data** for illustration. The local analysis is real.

![File report](screenshots/file-report.png)

### Link report (local analysis, no API key)
![Link report](screenshots/url-report.png)

## Features
- **File analysis:** MD5, SHA-1, SHA-256, entropy, file signature, double extensions, suspicious strings
- **Link analysis:** raw IP hosts, look-alike domains, hidden addresses, executable downloads
- **VirusTotal:** hash lookup, optional upload, URL scanning, per-engine results
- **Reports:** risk score 0–100, PDF and JSON export

## Quick start
```bash
git clone https://github.com/YOUR_USERNAME/threat-analyzer.git
cd threat-analyzer
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # Windows: copy .env.example .env
uvicorn app:app --port 8000
```
Open http://127.0.0.1:8000

## How it works
```mermaid
flowchart LR
    A[File or link] --> B[FastAPI backend]
    B --> C[Local heuristics]
    B --> D[VirusTotal API]
    C --> E[Risk score]
    D --> E
    E --> F[Report]
```
1. The browser sends a file or link to the backend.
2. The backend runs local checks. It never executes the file or visits the link itself.
3. It asks VirusTotal about the file hash or URL.
4. Unknown links are submitted automatically. Unknown files are uploaded only if you tick the box.
5. While a scan is running, the page checks for the result every 20 seconds.

### Risk score
The local score is the sum of the points of all findings (max 100). If VirusTotal engines flag the object, the score becomes `max(local, min(100, malicious × 12 + suspicious × 5 + local // 4))`.

| Result | Meaning |
|---|---|
| 60–100 | Dangerous |
| 25–59 | Suspicious |
| 0–24, VirusTotal data available | No threats detected |
| 0–24, no VirusTotal data | Not enough data |

## VirusTotal API
1. Sign up at [virustotal.com](https://www.virustotal.com).
2. Open your profile menu, choose **API key** and copy it.
3. Put it in `.env`: `VT_API_KEY=your_key`

The key stays on the server and is never sent to the browser.

| VirusTotal endpoint | Used for |
|---|---|
| `GET /api/v3/files/{sha256}` | Look up a file by hash |
| `POST /api/v3/files` | Upload an unknown file |
| `GET /api/v3/urls/{id}` | Look up a link |
| `POST /api/v3/urls` | Submit a link |
| `GET /api/v3/analyses/{id}` | Get scan status and results |

The free public API allows 4 requests per minute and 500 per day, and is not for commercial use.

## Backend endpoints
| Endpoint | Description |
|---|---|
| `POST /api/file` | Form fields `file`, `upload` |
| `POST /api/url` | Form field `url` |
| `GET /api/analysis/{id}` | Scan status |
| `POST /api/rescore` | Rebuild the report with new results |

## Project structure
```
├── app.py
├── static/          index.html, style.css, app.js
├── screenshots/
├── requirements.txt
└── .env.example
```

## Privacy and limitations
- Files uploaded to VirusTotal can be accessed by its partners. Never upload private documents.
- A clean report does not guarantee that a file is safe.
- This is a local tool. Add authentication and per-user rate limiting before exposing it to the internet.
- Never commit your `.env` file.
