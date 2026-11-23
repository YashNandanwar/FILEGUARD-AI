# FILEGUARD AI — Smart File Security & Integrity Scanner

FILEGUARD AI is a production-oriented, full-stack cybersecurity web application engineered to analyze downloaded files (Windows executables, DLLs, MSI installers, compressed archives, scripts, and documents) before users install or execute them on their computers.

It features a premium cybersecurity SaaS interface with complete dark/light theme support, a 7-stage static inspection engine, transparent 0–100 risk scoring, downloadable PDF reports, persistent audit history, and zero-execution isolated file handling.

---

## 🛡️ Core Highlights

- **Zero-Execution Sandbox**: Uploaded files and embedded scripts are strictly parsed in read-only memory containers and never executed.
- **7-Stage Analysis Pipeline**:
  1. **File Identification & Magic Bytes**: Accurate binary header verification (4D 5A, PK, 7z, ELF) to defeat extension spoofing (e.g. `invoice.pdf.exe`).
  2. **File Integrity & Archive Safety**: SHA-256 and MD5 hashing, corrupted archive detection, zip-bomb prevention (>100:1 ratio limits), and relative path traversal attacks (`../`).
  3. **Malware Detection (ClamAV)**: Integration with ClamAV daemon and CLI with graceful fallback when offline.
  4. **YARA Pattern & Heuristics**: Curated rulesets detecting ransomware commands, AMSI bypasses, webshells, and evasive scripting patterns.
  5. **Windows PE Binary Deconstruction**: Complete PE analysis with `pefile` — section permissions (W+X indicators), Shannon entropy (>7.2 indicating packed/encrypted code), Authenticode signature verification, and categorized API import detection (Process Injection, Persistence, Keylogging, Network C2).
  6. **External Reputation (VirusTotal)**: Privacy-preserving SHA-256 lookup first; file upload only with explicit user consent.
  7. **Transparent Multi-Factor Risk Engine**: 0–100 evidence-based score with documented criteria (Low, Moderate, High, Critical) and plain-English recommendations.
- **Persistent Scan History**: Stored in PostgreSQL or SQLite with search by filename/hash, status filters, sorting, and single/batch deletion.
- **Automated PDF Reports**: Generates professional, printable cryptographic audit reports for any scanned file.
- **Threat Intelligence Encyclopedia**: Educational guide and taxonomy of modern Windows malware vectors.

---

## 🎨 Technology Stack

### Frontend
- **Framework**: Next.js 14 (App Router)
- **Language**: TypeScript
- **Styling**: Tailwind CSS with custom cyber palette (Dark: `#0B1020`, `#10182B`, `#151F35`; Light: `#F5F7FC`, `#FFFFFF`)
- **Icons**: Lucide React
- **Analytics Charts**: Recharts (Activity bar chart, Security distribution donut)
- **State Management**: TanStack React Query & Axios

### Backend
- **Framework**: Python FastAPI
- **Database**: PostgreSQL (via SQLAlchemy & Psycopg2) with seamless SQLite fallback for zero-setup local dev
- **Validation**: Pydantic v2
- **Binary Analysis**: `pefile`, `yara-python`, `hashlib`, pure-python magic byte signatures
- **Report Generation**: ReportLab PDF generator

---

## 🚀 Quick Start Guide

### Option 1: Run with Docker Compose (Recommended for Full Stack + DB + ClamAV)

```bash
# Clone and enter workspace
cd scanner

# Start all services (Frontend, Backend, PostgreSQL, and ClamAV)
docker-compose up --build
```
- Frontend: `http://localhost:3000`
- Backend API Docs: `http://localhost:8000/docs`

---

### Option 2: Run Locally (Fastest Zero-Setup Dev)

#### 1. Backend Setup
```bash
# Ensure Python 3.11+ is installed
cd backend

# Create and activate virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run FastAPI server
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

#### 2. Frontend Setup
```bash
cd frontend

# Install dependencies
npm install

# Start Next.js development server
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

---

## 🧪 Testing

The backend includes a test suite covering cryptographic integrity, spoofing detection, corrupted archives, path traversal exploits, YARA signatures, PDF report generation, and end-to-end upload APIs:

```bash
pytest backend/tests/test_scanners.py -v
```

---

## 📡 API Reference

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scan/upload` | Stage uploaded file in isolated temporary storage |
| `POST` | `/api/scan/analyze/{scan_id}` | Execute 7-stage scanning pipeline |
| `GET` | `/api/scan/{scan_id}` | Retrieve full report, findings, and technical breakdown |
| `GET` | `/api/scan/{scan_id}/report/pdf` | Download printable PDF security report |
| `GET` | `/api/scan/history/list` | Search, filter, and paginate audit history |
| `DELETE` | `/api/scan/{scan_id}` | Delete individual audit record |
| `DELETE` | `/api/scan/history/clear` | Purge all audit history |
| `GET` | `/api/dashboard/stats` | Real-time statistics, 7-day activity, and distribution |
| `GET` | `/api/engines/status` | Live health diagnostics for all scanning engines |
| `GET` | `/api/threats/intel` | Threat categories, vectors, and defense principles |
| `GET` | `/api/settings` | Security settings and engine availability |
| `POST` | `/api/settings` | Update retention policy, upload limits, and VT key |
| `GET` | `/api/health` | Service health status |

---

## 🔒 Security Architecture & Isolation

- **Non-Execution**: No subprocess or shell ever executes uploaded binaries. All analysis is strictly static memory and binary structure parsing.
- **Archive Safety**: ZIP and TAR files are traversed in-memory without extraction, validating against directory traversal (`../`) and zip bombs (uncompressed ratio limit > 100:1).
- **File Retention**: Uploads are staged with randomized UUID prefixes in isolated folders and cleaned automatically after the configured retention period.
- **Privacy First**: External VirusTotal lookups query SHA-256 hashes by default, preventing proprietary binary exposure.
