# TapTwice

**Pause before you open.**  
Zero-execution, 100% in-memory static triage for suspicious APKs, archives, PDFs, Office documents, and shortened links.

TapTwice tackles **warning fatigue**: instead of binary OS alerts or overwhelming VirusTotal jargon, it statically reads raw bytes in RAM and explains risk in plain English—with tailored emergency recovery steps if a file was already opened.

## Run Locally

```bash
python -m pip install -r requirements.txt
uvicorn main:app --reload
```

Open `http://127.0.0.1:8000` in your browser.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | Serves the single-file offline-ready UI (`norm.html`) |
| `GET` | `/health` | Engine status & version |
| `POST` | `/scan-file` | Universal static triage for `.apk`, `.zip`, `.pdf`, `.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm` (plus double-extension & `MZ` magic-byte checks) |
| `POST` | `/scan-apk` | Alias for `/scan-file` |
| `POST` | `/unwrap-url` | Server-side HTTP redirect tracing with heuristic destination risk signals |

## Architecture Guarantees

- **Zero execution:** Uploaded files are never executed or extracted to disk.
- **100% in-memory:** APKs are parsed directly from raw bytes via `pyaxmlparser.APK(content, raw=True)`.
- **Offline-ready UI:** `norm.html` uses pure Vanilla CSS and JavaScript with zero external CDN dependencies (reliable on flaky hackathon venue Wi-Fi).
- **Stateless:** No database, no third-party API keys, and no file persistence.

## Project Structure

```text
TapTwice/
├── main.py            # FastAPI static triage backend
├── norm.html          # Single-file UI (light/dark toggle, demo presets, export)
├── requirements.txt   # Python dependencies
├── .gitignore
└── README.md
```
