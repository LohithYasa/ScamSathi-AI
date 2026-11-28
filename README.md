# ScamSathi AI — Digital Fraud Guardian

ScamSathi AI is a web-based digital-fraud awareness and screening prototype built to help users examine suspicious messages, links, QR codes, screenshots, and audio transcripts. It presents explainable warning signals and practical safety guidance through a simple dashboard.

> **Project status:** Hackathon / educational prototype. The risk score is a rule-based heuristic score, not a probability, a verified fraud verdict, or a guarantee that content is safe.

## Features

- **Account access:** User registration and sign-in, password hashing, and expiring signed session tokens.
- **Dashboard:** Scan totals, risk distribution, recent activity, and community-report counts.
- **Message scanner:** Checks text for common scam signals such as urgency, credential requests, payment requests, impersonation, prize claims, and suspicious links.
- **URL scanner:** Examines URL structure for warning signs such as HTTP usage, IP-address destinations, URL shorteners, suspicious domain endings, encoded hostnames, and other patterns. It does not visit the submitted website.
- **QR scanner:** Decodes a QR image and analyses the decoded content.
- **Screenshot scanner:** Extracts text from an uploaded image using OCR, then analyses the extracted text.
- **Audio analysis:** Accepts a transcript for text analysis. It does not directly transcribe audio or detect cloned voices.
- **AI safety assistant:** Uses the Google Gemini API when a valid API key is configured. The assistant provides general cyber-safety guidance and supports English, Hindi, and Telugu prompts.
- **Scan history and PDF reports:** Keeps account-specific scan history and allows a scan report to be generated as a PDF.
- **Community reports:** Lets signed-in users submit and view their own reports.

## Technology stack

| Layer | Technologies |
|---|---|
| Backend | Python, FastAPI, Uvicorn |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Security | PBKDF2-HMAC password hashing, HMAC-signed expiring tokens |
| AI assistant | Google Gemini API (`google-genai`) |
| Image / QR processing | Pillow, pytesseract, Tesseract OCR, OpenCV, NumPy |
| PDF reports | ReportLab |
| Charts | Chart.js |

## Project structure

```text
scamsathi_ai/
├── app/
│   ├── main.py              # FastAPI routes and application setup
│   ├── database.py          # SQLite connection and table initialization
│   ├── scanner.py           # Message and URL heuristic analysis
│   ├── security.py          # Password hashing and token utilities
│   └── static/
│       ├── index.html       # Web application interface
│       ├── styles.css       # UI styling
│       └── app.js           # Frontend interactions
├── data/
│   └── scamsathi.db         # Created automatically when the app runs
├── requirements.txt
├── run_windows.bat
├── .env                     # Create locally; do not commit
├── .gitignore
└── README.md
```

## Requirements

- Windows 10/11 (the included batch file is for Windows).
- Python 3.10 or later. Python 3.12 is a suitable choice for this project.
- Internet access to install Python packages and load the Google Fonts / Chart.js CDN assets.
- A Google Gemini API key for the AI assistant.
- Tesseract OCR installed separately for screenshot text extraction.

## Setup and run on Windows

### 1. Get the project

Clone the repository:

```bat
git clone https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
cd YOUR-REPOSITORY
```

Or download the repository as a ZIP from GitHub and extract it. Run the following commands from the folder that contains `requirements.txt`.

### 2. Create and activate a virtual environment

```bat
py -3.12 -m venv .venv
.venv\Scripts\activate
```

If the Python launcher cannot find Python 3.12, use:

```bat
python -m venv .venv
.venv\Scripts\activate
```

### 3. Install dependencies

```bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 4. Configure environment variables

Create a file named `.env` in the same folder as `requirements.txt`. Add:

```env
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-2.5-flash
SCAMSATHI_SECRET=replace_with_a_long_random_secret
```

Replace the example API key with your own key. Generate a long, random value for `SCAMSATHI_SECRET`. Keep `.env` private and never commit it to GitHub.

The application can run without a Gemini key, but the AI assistant endpoint will report that the key is not configured.

### 5. Start the application

```bat
python -m uvicorn app.main:app --reload
```

Or, on Windows, run:

```bat
run_windows.bat
```

### 6. Open the application

- Web app: <http://127.0.0.1:8000>
- API health check: <http://127.0.0.1:8000/api/health>
- Interactive API documentation: <http://127.0.0.1:8000/docs>

The SQLite database and its tables are initialized automatically when the application starts.

## Optional image and QR functionality

### Screenshot OCR

The Python package `pytesseract` is included in `requirements.txt`, but the Tesseract OCR application must also be installed separately on Windows.

The current application code is configured with this Windows executable path:

```text
C:\Program Files\Tesseract-OCR\tesseract.exe
```

If Tesseract is installed elsewhere, update `pytesseract.pytesseract.tesseract_cmd` in `app/main.py` to match your installation.

### QR decoding

OpenCV and NumPy are included in `requirements.txt`. QR scanning uses OpenCV's QR-code decoder.

## Demo walkthrough

1. Open the web app and create a user account.
2. Visit **Message scanner** and try the built-in suspicious-message sample.
3. Open **URL scanner** and analyse a sample URL.
4. Try the QR scanner with a QR-code image.
5. Try screenshot scanning after installing Tesseract OCR.
6. Submit a transcript in **Audio analysis** to run text-based checks.
7. Open the dashboard and scan history to review results.
8. Generate a PDF report for a scan.
9. Try the AI assistant after configuring `GEMINI_API_KEY`.

Use synthetic sample data for demonstrations. Do not paste real OTPs, passwords, UPI PINs, CVVs, or private banking details.

## How the risk score works

The current message and URL scanners use transparent rule-based checks. They add weighted points when configured indicators are found and cap the final score between 0 and 100. The displayed risk bands are:

- **Low:** 0–29
- **Medium:** 30–59
- **High:** 60–100

These values are heuristic indicators. They are **not calibrated probabilities** and should not be interpreted as the percentage chance that something is a scam. A low score only means that the current rules did not find many known warning signs.

## Limitations and safety notes

- This is an assistive awareness tool, not a replacement for professional security analysis or official reporting channels.
- The core message and URL risk assessments are rule-based; they are not a trained machine-learning classifier or a live threat-intelligence lookup.
- URL analysis is structural and does not establish the reputation, ownership, or safety of a domain.
- Audio analysis currently analyses text transcripts only; speech-to-text and voice-clone detection are not implemented.
- Screenshot OCR depends on a correctly installed Tesseract executable and may make extraction errors.
- QR scanning depends on a readable QR image and supported image-processing dependencies.
- Community reports are stored for the submitting account; the prototype does not automatically forward them to authorities or publish them as a shared public feed.
- Do not use the prototype to make high-stakes decisions or upload sensitive personal or financial information.

For suspected financial cyber fraud in India, contact your bank immediately and use the official national cybercrime reporting channels: <https://cybercrime.gov.in/> and helpline **1930**.

## Security before deployment

This repository is intended for local demonstration and educational use. Before any public deployment:

- Set a unique, high-entropy `SCAMSATHI_SECRET` using the hosting provider's secret manager.
- Never expose or commit API keys, `.env` files, database files, or user data.
- Use HTTPS and review the browser token-storage approach before production use.
- Add rate limiting, stronger upload validation, privacy/retention controls, monitoring, and security testing.
- Review authentication, session handling, error handling, and dependency versions.
- Use a managed database and migrations if the application needs production-scale persistence.
- Review Google Gemini API usage, privacy requirements, and applicable terms before sending user-provided content to the service.

## Contributing

1. Fork the repository.
2. Create a feature branch.
3. Make and test your changes.
4. Open a pull request describing the change.

## License

No license has been specified yet. Unless a license is added to this repository, all rights remain with the project owner and reuse is not automatically granted.
