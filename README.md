# QTICK (ABRFDS) — Smart Metro Ticketing & Passenger Flow System

QTICK is a Flask-based smart metro/ticketing prototype for passenger registration, biometric/face verification, wallet recharge, gate entry/exit handling, and operator monitoring. It is built for demo/hackathon use with ESP32 fingerprint + ESP32-CAM integration and a JSON-file database.

## Features

- **Passenger registration/login**
  - Email OTP verification (SMTP when configured)
  - Demo OTP fallback when SMTP is not configured / delivery fails (for local demo)
  - Multi-language UI support: English / Telugu / Hindi (language toggle)
- **Optional biometric registration**
  - Fingerprint registration via ESP32 hardware flow
  - Face registration via ESP32-CAM live preview + auto capture
  - **Register-page toggles** to disable fingerprint/face requirement and create account without face/fingerprint (when disabled)
- **Gate flow (entry/exit)**
  - Fingerprint/face verification APIs for hardware devices
  - Wallet balance check and minimum-balance rule on entry
  - Fare calculation and wallet debit on exit
  - Travel anomaly detection (unrealistic travel time) with denial/fraud logging
- **Passenger dashboard**
  - Wallet balance, transactions, travel history
  - Transaction/travel filters and CSV export
  - Exit-denial popup/reason display
- **Operator panel**
  - Login/logout, station/device monitoring, logs/alerts/fraud records (project APIs/UI)
- **Security-oriented biometric handling**
  - Fingerprint templates stored as encrypted template data (not raw images)
  - Biometric records linked using pseudonymous subject IDs

## Tech Stack

- **Backend:** Python, Flask, Flask-Mail, Werkzeug
- **Frontend:** HTML/Jinja templates, Tailwind CSS (CDN), vanilla JS
- **Data store:** JSON files (`database/*.json`, auto-created)
- **Hardware:** ESP32 (fingerprint), ESP32-CAM (face capture/stream)
- **Face/biometrics:** OpenCV (`opencv-contrib-python-headless`), NumPy, optional face-recognition provider

## Project Structure

```text
ABRFDS/
├── backend/
│   ├── app.py                 # Flask app, routes, OTP, APIs
│   ├── services.py            # Entry/exit business logic, fare/anomaly checks
│   ├── json_db.py             # JSON DB + biometric storage helpers
│   ├── face_service.py        # Face capture/match helpers
│   ├── i18n.py                # EN/TE/HI translations
│   ├── config.example.json    # Config template (copy to config.json)
│   └── models/                # Face detection/recognition ONNX models
├── templates/                 # Jinja HTML pages (login/register/dashboard/operator etc.)
├── static/                    # Static assets
├── esp32/                     # ESP32/ESP32-CAM related code/assets
├── tests/                     # Tests
├── requirements.txt
└── README.md
```

## Setup (Windows / PowerShell)

### 1. Clone

```powershell
git clone https://github.com/shubhamsargar31/QTICK.git
cd QTICK
```

### 2. Create virtual environment and install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Create config

Copy the example config and fill values as needed:

```powershell
Copy-Item backend\config.example.json backend\config.json
```

`backend/config.json` example fields:

```json
{
  "param": {
    "MAIL_SERVER": "smtp.gmail.com",
    "MAIL_PORT": "587",
    "gmail-user": "your-email@gmail.com",
    "gmail-password": "your-gmail-app-password",
    "face_provider": "auto",
    "face_match_threshold": 0.55,
    "face_match_margin": 0.08,
    "face_enroll_samples": 3
  }
}
```

Notes:
- `config.json` is gitignored (do not commit secrets).
- For Gmail SMTP, use an **App Password** (not your normal password).
- If SMTP is not configured, OTP endpoints return a demo OTP for local testing.

## Run

```powershell
.\.venv\Scripts\Activate.ps1
python backend\app.py
```

App runs on:
- `http://127.0.0.1:5000`
- `http://0.0.0.0:5000` (LAN/hardware access)

## Main User Flows

### Passenger Registration
1. Open Register page
2. Enter name/email/mobile
3. (Optional) Enable/disable **Require fingerprint** / **Require face** toggles
4. Complete required biometric steps (if enabled)
5. Send OTP and verify
6. Account is created and user is logged in

### Passenger Login
1. Enter registered email
2. Send OTP / verify OTP
3. Access dashboard

### Entry / Exit (System Flow)
- **Entry:** verify biometric/face + active wallet + minimum balance, then create active travel
- **Exit:** verify active travel, validate travel time, calculate fare, debit wallet, complete travel
- **Anomaly:** unrealistic travel time is denied and logged as fraud/alert (no normal completion)

## Important API Endpoints (examples)

- `POST /send-otp` — generate/send OTP (demo fallback supported)
- `POST /verify-otp` — verify OTP
- `GET|POST /register` — passenger registration
- `GET /login` — passenger login page
- `GET /dashboard` — passenger dashboard
- `POST /api/fingerprint/verify` — fingerprint verification
- `POST /api/face/verify` — face verification
- `POST /api/face/analyze_frame` — face preview/frame analysis
- `POST /api/face/enroll_capture` — face enrollment capture
- `GET /api/stations` — station list

## Data & Security Notes

- Runtime data is stored in `database/*.json` (gitignored).
- Do not commit real credentials (`backend/config.json`, `.env`, secrets).
- Fingerprint templates are intended to be stored as encrypted template data, not raw fingerprint images.
- This is a prototype/demo system; production deployment would require a proper DB, hardened auth, secret management, HTTPS, and audit controls.

## Development Notes

- If you change backend Python files, quick syntax check:

```powershell
python -m py_compile backend\app.py backend\services.py backend\json_db.py
```

- If port `5000` is already in use, stop the existing process before restarting.

## License / Demo

Hackathon/demo project repository: https://github.com/shubhamsargar31/QTICK
