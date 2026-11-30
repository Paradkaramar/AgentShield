# AgentShield v1.0.0 — Release Manifest

- **Version:** `1.0.0` (Windows Release Candidate)
- **Installer Filename:** `AgentShield-Setup-1.0.0.exe`
- **SHA-256 Checksum:** `39F4108996DC1008094D9E09CA543FC748EBD85B6EB41D7D6A6967E8487EE0FF`
- **Build Date:** `2026-11-30`
- **Supported Windows Versions:**
  - Windows 10 (64-bit, Version 1909+)
  - Windows 11 (64-bit)
  - Windows Server 2022 (64-bit)
- **Code-Signing Status:** **Unsigned Release Candidate** (`Authenticode Status: NotSigned`) — must be signed via `signtool.exe` before public external distribution.
- **Known Limitations:**
  1. **Unsigned Binaries:** Windows SmartScreen may prompt on first run until signed with an Authenticode certificate.
  2. **Interactive Desktop Required for Electron GUI:** Chromium/Electron GUI initialization requires an interactive Windows desktop session (verified via `node -c` and code inspection; headless sandboxed CI terminals cannot host a WindowStation).
  3. **Local LLM Dependency:** Full generative AI chat requires Ollama at `http://127.0.0.1:11434`; deterministic natural-language command routing operates offline.
  4. **Single-Node Database:** Uses SQLite in WAL mode; multi-region distributed fleets should migrate to PostgreSQL.
