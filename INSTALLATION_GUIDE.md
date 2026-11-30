# AgentShield — Enterprise Installation & Setup Guide

**Document Version:** 1.0.0 (Enterprise GA)  
**Date:** November 2026  

---

## 1. System Requirements

### Hardware Requirements
- **CPU:** Quad-core 2.0 GHz or higher (x86_64 or ARM64)
- **RAM:** Minimum 8 GB (16 GB recommended if running local Ollama LLMs)
- **Storage:** 10 GB free disk space (SSD recommended)

### Software Prerequisites
- **Operating System:** Windows 10/11, Windows Server 2019/2022, Ubuntu 22.04+ LTS, or macOS 13+
- **Python:** Version 3.10, 3.11, 3.12, 3.13, or 3.14
- **Node.js:** Version 18.x, 20.x, or 22.x LTS (with `npm` 9+)
- **Git:** Version 2.30+
- **Ollama (Optional, for Local AI):** Version 0.3.0+

---

## 2. Step-by-Step Installation

### Step 1: Clone the Repository
```bash
git clone https://github.com/your-org/AgentShield.git
cd AgentShield
```

---

### Step 2: Backend Configuration & Installation

1. **Create and Activate a Python Virtual Environment:**
   - **On Windows (PowerShell):**
     ```powershell
     cd backend
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - **On Linux / macOS:**
     ```bash
     cd backend
     python3 -m venv .venv
     source .venv/bin/activate
     ```

2. **Install Python Dependencies:**
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

3. **Configure Environment Variables:**
   Copy the example environment template or configure `backend/.env`:
   ```ini
   ENVIRONMENT=production
   DOCS_ENABLED=false
   AGENTSHIELD_JWT_SECRET=generate-a-strong-random-32-byte-secret-key-here
   ACCESS_TOKEN_EXPIRE_MINUTES=1440

   # Local AI Configuration (Ollama)
   LLM_PROVIDER=ollama
   OLLAMA_BASE_URL=http://127.0.0.1:11434
   OLLAMA_MODEL=dolphinlabs/qwen3.5-uncensored:latest
   OLLAMA_TIMEOUT=120.0
   AI_AUTO_FALLBACK=true
   ```

4. **Initialize Database & Seed Baseline Policies:**
   ```bash
   python -c "from app.db.database import init_db; init_db(); print('Database initialized successfully with WAL mode and compound indexes.')"
   ```

---

### Step 3: Frontend Configuration & Production Build

1. **Navigate to Frontend Directory & Install Packages:**
   ```bash
   cd ../frontend
   npm install
   ```

2. **Build Production Assets:**
   ```bash
   npm run build
   ```
   *The optimized static assets will be output to `frontend/dist/` with chunk splitting for vendor libraries (`vendor-react`, `vendor-icons`).*

3. **(Development Mode):**
   To run the Vite hot-reloading development server:
   ```bash
   npm run dev
   ```
   *Dashboard will be accessible at `http://localhost:5173`.*

---

### Step 4: Desktop Endpoint Agent Setup (Optional)

If running the local Windows desktop agent for host telemetry and system tray controls:
```bash
cd ../desktop
npm install
npm start
```
*The desktop agent will minimize to the Windows system tray and begin synchronizing local health and socket observations.*

---

### Step 5: Local Ollama AI Setup (Optional)

To enable native, private, zero-data-leakage multilingual AI assistance:
1. Download and install Ollama from [https://ollama.ai](https://ollama.ai).
2. Pull the recommended local security model:
   ```bash
   ollama pull dolphinlabs/qwen3.5-uncensored:latest
   ```
3. Start the Ollama server:
   ```bash
   ollama serve
   ```

---

## 3. Verification & Health Check

1. **Run the Full Automated Test Suite:**
   From the repository root:
   ```bash
   backend\.venv\Scripts\python.exe -m pytest backend/tests/test_stage20_enterprise_audit.py -v
   ```
   *Expected output: `9 passed in ~10s`.*

2. **Verify Multi-Stage Regression:**
   ```bash
   backend\.venv\Scripts\python.exe -m pytest backend/tests/test_stage13_productivity_automation.py backend/tests/test_stage14_knowledge_learning.py backend/tests/test_stage15_autonomous_personalization.py backend/tests/test_stage16_defense_center.py backend/tests/test_stage17_behavioral_ir.py backend/tests/test_stage18_network_intelligence.py backend/tests/test_stage19_multi_device_management.py backend/tests/test_stage20_enterprise_audit.py -q
   ```
   *Expected output: `98 passed in ~24s`.*

3. **Check the Live Health Endpoint:**
   Start the backend:
   ```bash
   cd backend
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
   In a separate terminal or browser, query:
   ```bash
   curl http://127.0.0.1:8000/health
   ```
   *Response: `{"status":"ok","service":"AgentShield AI Agent Security Control Plane","version":"1.0.0","zero_trust":"ENFORCING"}`.*

---

## 4. Production Deployment Best Practices

1. **Run Behind a Reverse Proxy (Nginx / Caddy / Cloudflare):**
   - Terminate TLS/HTTPS at the reverse proxy.
   - Forward `X-Forwarded-For` and `X-Real-IP` headers from trusted proxy addresses only.
2. **System Service Configuration (Windows / Linux):**
   - On Linux, use `systemd` services to manage `agentshield-backend` and `ollama`.
   - On Windows, install Uvicorn as a Windows Service via NSSM (`nssm install AgentShieldBackend`).
3. **Automated Scheduled Backups:**
   - Configure a daily cron or Windows Task Scheduler calling `POST http://127.0.0.1:8000/api/backup/create` to capture point-in-time database snapshots.
