# AgentShield — Enterprise Troubleshooting & Diagnostics Guide

**Document Version:** 1.0.0 (Enterprise GA)  
**Date:** November 2026  

---

## 1. Diagnostic Quick-Check Checklist

When encountering unexpected behavior, execute this initial checklist:
1. Verify the backend health endpoint: `curl http://127.0.0.1:8000/health`
2. Check backend console logs or process status.
3. Verify that SQLite is operating in WAL mode: `python -c "from app.db.database import connect; print(connect().execute('PRAGMA journal_mode').fetchone()[0])"`
4. Check if the local Ollama daemon is running: `curl http://127.0.0.1:11434/api/tags`
5. Run the automated verification test suite: `backend\.venv\Scripts\python.exe -m pytest backend/tests/test_stage20_enterprise_audit.py -v`

---

## 2. Common Issues & Solutions

### Issue 1: Backend Fails to Start (`Port 8000 already in use`)
- **Symptoms:** `ERROR: [Errno 10048] error while attempting to bind on address ('127.0.0.1', 8000)`
- **Cause:** A previous instance of Uvicorn or another service is occupying port 8000.
- **Solution:**
  - **On Windows (PowerShell):**
    ```powershell
    Get-Process -Id (Get-NetTCPConnection -LocalPort 8000).OwningProcess | Stop-Process -Force
    ```
  - **On Linux / macOS:**
    ```bash
    fuser -k 8000/tcp || lsof -ti:8000 | xargs kill -9
    ```
  - Restart the backend: `python -m uvicorn app.main:app --port 8000`

---

### Issue 2: `sqlite3.OperationalError: database is locked`
- **Symptoms:** Database queries raise a lock error during concurrent load or background telemetry sync.
- **Root Cause & Fix in Stage 20:**
  - In Stage 20, AgentShield connects with `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 5000`, and `timeout = 30.0`.
  - If a legacy process created a stale lock:
    ```bash
    # Terminate any orphaned python workers and verify agentshield.db-wal exists
    ls -l backend/agentshield.db*
    ```
  - Run database vacuum if necessary:
    ```bash
    python -c "from app.db.database import connect; connect().execute('VACUUM'); print('Database vacuumed successfully.')"
    ```

---

### Issue 3: Desktop Electron Agent Cannot Connect to Control Plane
- **Symptoms:** Desktop client tray shows "Disconnected" or console logs: `Backend connection failed: ECONNREFUSED 127.0.0.1:8000`.
- **Cause:** Backend server is not running, or Electron is dispatching to a mismatched control endpoint.
- **Resolution:**
  - Verify that `backend` is active on port 8000.
  - In Stage 20, the unified dispatcher endpoint `POST /api/endpoint/devices/{device_id}/control` handles Electron's `PAUSE`, `RESUME`, and `DISCONNECT` payloads natively.
  - Test connectivity manually:
    ```bash
    curl -X POST http://127.0.0.1:8000/api/endpoint/devices/dev-win11-workstation-01/control -H "Content-Type: application/json" -d "{\"action\":\"RESUME\"}"
    ```

---

### Issue 4: Application Firewall (WAF) Intercepting Benign Requests (HTTP 403)
- **Symptoms:** API request returns `403 Forbidden - WAF Rule Match` with a `rule_violation` field.
- **Cause:** The request contains text matching OWASP SQLi, XSS, or path traversal patterns (e.g. testing prompt injection in non-evaluation routes).
- **Resolution:**
  - Query recent WAF security events:
    ```bash
    curl http://127.0.0.1:8000/api/firewall/events/waf
    ```
  - Review the matched pattern and category.
  - If the request is for prompt evaluation, ensure it routes through `/api/actions/evaluate` or `/api/canary/evaluate`, which carry dedicated WAF exemption tuning.
  - To temporarily switch WAF to detection-only logging mode:
    ```bash
    python -c "from app.db.database import connect; connect().execute(\"UPDATE firewall_three_layer_config SET waf_mode = 'DETECTION_ONLY'\"); print('WAF mode set to DETECTION_ONLY.')"
    ```

---

### Issue 5: Zero Trust Access Denied Unexpectedly
- **Symptoms:** Device receives `"decision": "BLOCK"` when requesting access to an internal resource.
- **Cause:** One of four policy checks failed:
  1. **Posture Score:** The device's posture score is lower than the required policy minimum (e.g., score 75 vs requirement 85).
  2. **Device Group:** Device group does not match the policy's allowed groups.
  3. **Subnet / CIDR:** Client IP is outside allowed CIDR blocks.
  4. **Approval Required:** The resource requires explicit operator step-up approval.
- **Resolution:**
  - Check the device posture score and breakdown:
    ```bash
    curl http://127.0.0.1:8000/api/devices/dev-win11-workstation-01/posture
    ```
  - Resolve open critical security alerts or terminate suspicious processes to raise the score above the policy threshold.

---

### Issue 6: Local Ollama AI Connection Timeout / Fallback
- **Symptoms:** AMOJA AI queries return fallback mock responses or log: `Local Ollama connection failed. Falling back to rule-based parser.`
- **Cause:** Ollama service is stopped, or the model `dolphinlabs/qwen3.5-uncensored:latest` is not downloaded.
- **Resolution:**
  - Check Ollama status: `ollama list`
  - Pull model if missing: `ollama pull dolphinlabs/qwen3.5-uncensored:latest`
  - Start Ollama server: `ollama serve`
  - Verify environment variable `OLLAMA_BASE_URL=http://127.0.0.1:11434` in `backend/.env`.

---

### Issue 7: Database Restore Requires Confirmation Code
- **Symptoms:** Calling `POST /api/backup/restore` returns `400 Bad Request: Confirmation code 'CONFIRM_RESTORE' is strictly required`.
- **Cause:** Safety guard against accidental database overwrites.
- **Resolution:** Pass `"confirmation_code": "CONFIRM_RESTORE"` in the request body:
  ```bash
  curl -X POST http://127.0.0.1:8000/api/backup/restore -H "Content-Type: application/json" -d "{\"filename\":\"agentshield_backup_20261129_120000.db\",\"confirmation_code\":\"CONFIRM_RESTORE\"}"
  ```

---

## 3. Log Locations & Diagnostic Commands

| Component | Log Location / Command |
|:---|:---|
| **Backend API Logs** | Standard output / console where Uvicorn was launched |
| **Audit Log Ledger** | Query via `GET /api/audit` or `SELECT * FROM audit_log` |
| **WAF Security Events** | `GET /api/firewall/events/waf` or table `firewall_waf_events` |
| **Device Audit Logs** | `SELECT * FROM device_audit_logs ORDER BY timestamp DESC` |
| **Backup Catalog** | `GET /api/backup/list` or directory `backend/backups/` |
| **Frontend Production Build** | `npm run build --prefix frontend` |
| **Regression Tests** | `backend\.venv\Scripts\python.exe -m pytest backend/tests/ -q` |
