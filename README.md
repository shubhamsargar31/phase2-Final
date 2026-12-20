# QTICK (ABRFDS) — Smart Metro Ticketing & Passenger Flow System

> **One-line summary:** QTICK is a Flask-based smart metro ticketing prototype where passengers register with email OTP and optional biometrics, recharge a wallet, and travel by scanning a fingerprint or face at ESP32/ESP32-CAM gates, with automatic fare deduction, anomaly handling, concessions, and operator/admin monitoring.

Repository: <https://github.com/shubhamsargar31/phase2-Final>

---

## 1. Overview

QTICK (ABRFDS) replaces physical tickets with a **biometric identity + prepaid wallet** flow:

- Passengers register using **email OTP** and can optionally enrol a **fingerprint** and/or **face**.
- A **wallet** must hold a minimum balance before entry.
- **Entry gate** verifies identity and starts a journey.
- **Exit gate** verifies identity, calculates the fare, debits the wallet, and closes the journey.
- Unrealistic travel times are flagged as **anomalies** and require operator review/penalty handling.
- **Concessions** (student/senior citizen) are applied after operator/admin approval.
- Operators and admins monitor stations, devices, logs, enrolment requests, and fraud reports.
- The UI supports **English, Telugu and Hindi**.
- Data is stored in gitignored JSON collections by default, with an **optional PostgreSQL** backend and migration tool.
- Wallet recharge includes a Razorpay helper module; the current dashboard flow is a simulated UPI demo that credits the wallet through the backend.

This is a **hackathon/demo prototype**, not a production-ready payment or identity system.

---

## 2. Overall Architecture

The diagram below shows the complete system: clients and hardware → Flask web application → service layer → domain services → persistence and external services.

```mermaid
flowchart TB
    subgraph CLIENTS["Clients and Hardware"]
        P["Passenger browser"]
        O["Operator browser"]
        A["Admin browser"]
        EG["ESP8266 entry gate<br/>fingerprint + servo + LEDs/buzzer"]
        XG["ESP8266 exit gate<br/>fingerprint + servo + LEDs/buzzer"]
        CAM["ESP32-CAM<br/>face capture / live preview"]
    end

    subgraph WEB["Flask web application - backend/app.py"]
        UI["Jinja UI<br/>templates/, static/, photos/"]
        AUTH["Auth and OTP<br/>Flask session, SMTP / demo OTP"]
        I18N["i18n<br/>English / Telugu / Hindi"]
        PANELS["Passenger, Operator and Admin panels"]
        API["HTTP JSON APIs<br/>hardware, biometric, gate, sync"]
    end

    subgraph SVC["Service layer - backend/services.py"]
        WAL["Wallet service<br/>credit / debit / min balance"]
        FARE["Fare service<br/>distance + concession discount"]
        TRIP["Travel service<br/>do_entry / do_exit"]
        DEV["Device service<br/>verify / enroll / ping"]
        ANOM["Anomaly and penalty rules"]
    end

    subgraph DOMAIN["Domain services"]
        FACE["Face service<br/>OpenCV SFace + YuNet"]
        MODELS["ONNX models<br/>backend/models/"]
        FP["Fingerprint templates<br/>encrypted"]
        PAY["Payment helpers<br/>Razorpay module"]
    end

    subgraph DATA["Persistence"]
        JSONDB[("JSON collections<br/>database/*.json<br/>gitignored")]
        PG[("PostgreSQL<br/>pg_store.py")]
        MIG["Migration tool<br/>migrate_to_postgres.py"]
        DOCS["Concession and penalty documents"]
    end

    subgraph EXT["External services"]
        SMTP["SMTP mail server"]
        RZ["Razorpay gateway"]
    end

    P --> UI
    O --> UI
    A --> UI
    UI --> AUTH
    UI --> I18N
    UI --> PANELS
    PANELS --> API

    AUTH --> SMTP
    API --> WAL
    API --> FARE
    API --> TRIP
    API --> DEV
    API --> FACE
    API --> FP
    API --> ANOM

    EG -->|fingerprint verify / enroll| API
    XG -->|fingerprint verify / exit| API
    CAM -->|face frame / live preview| API

    TRIP --> WAL
    TRIP --> FARE
    TRIP --> ANOM
    DEV --> FP
    FACE --> MODELS

    WAL --> JSONDB
    FARE --> JSONDB
    FP --> JSONDB
    API --> JSONDB
    JSONDB --> DOCS
    JSONDB -. optional migration .-> MIG
    MIG --> PG

    WAL -. recharge .-> PAY
    PAY -. if configured .-> RZ
    RZ -. verification / webhook .-> PAY
```

### Architecture notes

- **Web tier:** `backend/app.py` owns routes, Flask sessions, OTP, templates, and the JSON/HTTP API surface used by both browsers and hardware.
- **Service tier:** `backend/services.py` contains wallet, fare, travel, device and anomaly logic; `app.py` calls into it rather than embedding all business rules.
- **Biometrics:** fingerprint templates are stored as encrypted template records; face matching is performed server-side from frames captured by ESP32-CAM using the bundled OpenCV ONNX models.
- **Storage:** the default runtime store is `database/*.json` (created on first run and gitignored). `backend/pg_store.py` plus `backend/migrate_to_postgres.py` provide an optional PostgreSQL path.
- **Hardware:** ESP8266 entry/exit firmware handles fingerprint sensing and servo gate control; ESP32-CAM firmware handles face capture only and does not control the servo.
- **Payments:** `backend/payment_service.py` provides Razorpay order creation and signature verification helpers. The shipped dashboard demonstrates a simulated UPI selection and calls `POST /wallet/recharge` to credit the wallet. Live Razorpay checkout requires wiring these helpers into routes and configuring `.env`.

---

## 3. Repository Map

| Path | Purpose |
|---|---|
| `backend/app.py` | Flask application: routes, sessions, OTP, registration, dashboards, hardware and sync APIs |
| `backend/services.py` | Wallet, fare, travel (entry/exit), device and anomaly/penalty business logic |
| `backend/json_db.py` | JSON-file data access, biometric record helpers, document storage helpers |
| `backend/i18n.py` | English / Telugu / Hindi translation strings and language switching |
| `backend/face_service.py` | Server-side face detection/recognition from ESP32-CAM frames |
| `backend/models/*.onnx` | Public OpenCV YuNet detector and SFace recognizer model files |
| `backend/pg_store.py` | Optional PostgreSQL storage adapter |
| `backend/migrate_to_postgres.py` | One-shot JSON/SQLite → PostgreSQL migration tool |
| `backend/payment_service.py` | Razorpay client helpers, order creation and signature verification |
| `backend/config.example.json` | Safe configuration template (copy to `config.json`) |
| `templates/` | Jinja pages: login, register, dashboard, wallet, operator, admin, OTP email |
| `static/` | CSS and images used by the UI |
| `photos/` | Demo screenshots/assets used in the UI |
| `esp32/entry_gate/` | Entry gate firmware — fingerprint enrolment + entry verification |
| `esp32/exit_gate.ino` | Exit gate firmware — fingerprint verification + exit flow |
| `esp32/entry_gate_cam/` | ESP32-CAM face capture firmware |
| `esp32/exit_gate_cam/` | Exit-side camera firmware |
| `esp32/abrfds/`, `esp32/simple_verification.ino` | Additional/legacy firmware examples |
| `tests/`, `backend/tests/`, `pytest.ini` | Pytest suites and configuration |
| `requirements.txt` | Python dependencies |
| `.env.example` | Razorpay environment variable template |
| `README.md` | This single project README |
| `SUBMISSION.md` | Phase 2 final submission record and tag reference |

---

## 4. Main Features

### Passenger
- Email OTP verification (SMTP when configured, visible demo OTP for local testing)
- Registration with optional fingerprint and/or face requirement toggles
- Multilingual UI: English / Telugu / Hindi
- Virtual wallet creation and recharge
- Wallet balance, transactions, travel history, filters and CSV export
- Concession application (student/senior citizen) with document upload
- Entry/exit anomaly and denial reason display

### Operator
- Operator login/signup and logout
- Station/device monitoring and hardware configuration
- Concession review (approve/reject)
- Anomaly/fraud review, penalty entry, penalty receipt download
- Emergency gate command

### Admin
- Admin login/logout
- Operator status management
- Anomaly assignment to operators
- System-wide summary and penalty totals

### Hardware
- ESP8266 fingerprint enrolment and verification at the entry gate
- ESP8266 fingerprint verification at the exit gate
- Servo gate control with LEDs and buzzer feedback
- ESP32-CAM face capture, live preview and enrolment/verification frames
- Offline gate event sync endpoints (`/api/sync/*`, `/api/gate/offline-sync`)
- Device registration, ping, status, config and gate command APIs

---

## 5. End-to-End Flows

### 5.1 Registration
1. Passenger opens the register page and enters name, email and mobile.
2. OTP is requested and verified (`POST /send-otp`, `POST /verify-otp`).
3. Optional fingerprint enrolment is completed through the entry gate hardware APIs.
4. Optional face enrolment is completed using the ESP32-CAM live preview and auto-capture.
5. Account is created; a wallet is created separately from the dashboard.

### 5.2 Wallet recharge
1. Passenger chooses an amount (₹100 / ₹500 / ₹1000 supported by payment helpers).
2. The current UI simulates UPI selection and confirms completion.
3. The browser posts to `POST /wallet/recharge`.
4. `services.wallet_credit()` updates the wallet and writes a `CREDIT` transaction.

### 5.3 Entry
1. Passenger scans a fingerprint at the entry gate (or verifies by face).
2. Backend checks enrolment, wallet existence and minimum balance (₹50).
3. On success, an active travel record is created at the configured station.
4. Gate servo opens; a log entry is written.

### 5.4 Exit
1. Passenger scans a fingerprint at the exit gate.
2. Backend finds the active journey, validates travel time, and calculates the fare (including any approved concession).
3. Wallet is debited, a `DEBIT` transaction is written, and the travel is completed.
4. The gate servo opens.

### 5.5 Anomaly and penalty
- Journeys longer than one hour are blocked as anomalies.
- Operator reviews the anomaly, may record a penalty and upload a receipt, and can allow a one-time exit.
- Admin can assign anomalies to operators.

### 5.6 Concessions
- Student (20%) and senior citizen (40%) concessions require document upload.
- Operator/admin approves or rejects; only active approved concessions affect fares.

---

## 6. Technology Stack

| Layer | Technologies |
|---|---|
| Backend | Python 3, Flask, Flask-Mail, Werkzeug, Jinja2 |
| Frontend | HTML/Jinja templates, Tailwind CSS (CDN), vanilla JavaScript |
| Biometrics | OpenCV SFace + YuNet ONNX models, NumPy, optional `face-recognition`, encrypted fingerprint templates |
| Data | JSON files by default; optional PostgreSQL via `psycopg2-binary` |
| Payments | Razorpay helper module; simulated UPI flow in the current UI |
| Hardware | ESP8266 fingerprint gates + servo, ESP32-CAM face capture |
| Testing | pytest |
| Security | `cryptography` for biometric template encryption |

---

## 7. Setup (Windows / PowerShell)

### 7.1 Clone

```powershell
git clone https://github.com/shubhamsargar31/phase2-Final.git
cd phase2-Final
```

### 7.2 Virtual environment and dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 7.3 Configuration

```powershell
Copy-Item backend\config.example.json backend\config.json
Copy-Item .env.example .env
```

- `backend/config.json` is gitignored. Configure SMTP or leave it unset to use the demo OTP.
- `.env` is gitignored. For live Razorpay, set `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET` and `RAZORPAY_WEBHOOK_SECRET`.
- Never commit real credentials, API keys, `.env`, `config.json`, or runtime database files.

### 7.4 Optional PostgreSQL

Set `DATABASE_URL` (or the `postgres` block in `backend/config.json`), then optionally migrate existing JSON/SQLite data:

```powershell
python backend\migrate_to_postgres.py --dry-run
python backend\migrate_to_postgres.py
```

---

## 8. Run

```powershell
.\.venv\Scripts\Activate.ps1
python backend\app.py
```

The app listens on:

- `http://127.0.0.1:5000`
- `http://0.0.0.0:5000` — use your LAN IP when hardware must reach the server

For hardware, update `WIFI_SSID`, `WIFI_PASS`, `SERVER_URL`, `DEVICE_ID` and `STATION_ID` in the relevant `.ino` file, then flash the board. The demo values shipped in the firmware are placeholders and must be replaced for real use.

---

## 9. Key API Endpoints

### Authentication and pages
- `POST /send-otp`, `POST /verify-otp`
- `GET|POST /register`, `GET /login`, `GET /logout`
- `GET /dashboard`, `GET|POST /wallet/create`, `POST /wallet/recharge`
- `POST /concession/apply`

### Operator and admin
- `GET|POST /operator/login`, `GET|POST /operator/signup`, `/operator`, `/admin`
- `POST /operator/concession/<id>/<action>`
- `POST /operator/anomaly/<id>/resolve`, `GET /operator/anomaly/penalty/<id>`
- `POST /emergency/gate`

### Biometrics and hardware
- `POST /api/fingerprint/enroll`, `POST /api/fingerprint/verify`, `POST /api/fingerprint/verify_auto`
- `POST /api/face/enroll_request`, `POST /api/face/enroll_capture`, `POST /api/face/analyze_frame`, `POST /api/face/verify`
- `GET /api/hardware/ping`, `GET /api/hardware/config`, `GET /api/hardware/status`, `GET /api/hardware/gate_command`
- `POST /api/device/register`, `POST /api/entry`, `POST /api/gate/offline-sync`

### Sync and data
- `POST /api/sync/template`, `GET /api/sync/pending/<device_id>`
- `POST /api/sync/reconcile`, `POST /api/sync/report_local`, `GET /api/sync/audit`
- `GET /api/stations`, `GET /api/fare`, `GET /api/stats`
- `GET /api/user/transactions`, `GET /api/user/transactions/export`

---

## 10. Testing and Checks

```powershell
pytest -q
python -m py_compile backend\app.py backend\services.py backend\json_db.py backend\pg_store.py backend\payment_service.py
python backend\migrate_to_postgres.py --dry-run
```

Test coverage includes registration flow, biometric uniqueness, API behaviour, JSON DB core, services, i18n, face service and payment helpers.

---

## 11. Data and Security Notes

- Runtime data lives in `database/*.json` and is **gitignored**.
- `backend/config.json` and `.env` are **gitignored**; never commit secrets.
- Fingerprint records store encrypted template data, not raw fingerprint images.
- The ONNX files in `backend/models/` are public OpenCV model files, not user biometric data.
- Concession and penalty documents are stored locally under gitignored runtime folders.
- Demo Wi-Fi/server constants in the `.ino` files are placeholders; replace them before deployment.
- This prototype would need HTTPS, hardened authentication, secret management, audit controls and a reviewed payment integration before production use.

---

## 12. Repository and Release

- Default branch: `main`
- Final annotated tag: **`phase2-final`** → `f65a570862b8540810d87bb4b22eac42dc4008f6`
- Submission record: `SUBMISSION.md` (commit `0287246`)
- Existing history was preserved; no force push or history rewrite was used.
