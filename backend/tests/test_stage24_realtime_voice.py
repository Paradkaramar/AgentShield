"""backend/tests/test_stage24_realtime_voice.py
Stage 24 AMOJA Real-Time Conversational Voice Intelligence Test Suite.
Tests:
- Conversation lifecycle (start, turn, end, session cleanup)
- Microphone permission enforcement
- STT and TTS integration (with mocked audio & providers)
- Barge-in interruption & stale turn/audio cancellation
- Multilingual EN, HI, MR, Hinglish & mid-session language switching
- Natural speech formatting (strips code blocks, markdown, URLs)
- ElevenLabs failure -> safe local fallback & API key non-disclosure
- Security: zero raw audio persistence, auth required
"""

import base64
import io
import wave
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db
from app.core.auth import create_access_token
from app.jarvis.speech_formatter import format_text_for_natural_speech, segment_speech_sentences
from app.jarvis.voice_session_manager import voice_conversation_manager


@pytest.fixture(scope="module", autouse=True)
def setup_db():
    init_db()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def auth_headers():
    tok = create_access_token({"sub": "admin", "username": "admin", "role": "admin"})
    return {"Authorization": f"Bearer {tok}"}


def _make_dummy_wav_b64() -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(b"\x01\x00" * 1600)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def test_01_natural_speech_formatting():
    raw = """## Security Summary
Here is the result:
```python
print("secret")
```
Check [this report](https://example.com/report) and **Action Required**: `restart`.
"""
    spoken = format_text_for_natural_speech(raw)
    assert "```" not in spoken
    assert "**" not in spoken
    assert "##" not in spoken
    assert "https://example.com" not in spoken
    assert "code details on your screen" in spoken
    segs = segment_speech_sentences(raw, max_chars=80)
    assert len(segs) >= 1


def test_02_microphone_permission_required_for_conversation(client, auth_headers):
    r = client.post(
        "/api/jarvis/voice/conversation/start",
        json={"language": "auto", "mic_permission_granted": False},
        headers=auth_headers,
    )
    assert r.status_code == 403
    assert "Microphone permission" in r.json()["detail"]


def test_03_conversation_lifecycle_multilingual_and_cleanup(client, auth_headers, monkeypatch):
    monkeypatch.delenv("ELEVENLABS_API_KEY", raising=False)

    r_start = client.post(
        "/api/jarvis/voice/conversation/start",
        json={"language": "auto", "mic_permission_granted": True},
        headers=auth_headers,
    )
    assert r_start.status_code == 200
    sid = r_start.json()["session_id"]

    # Turn 1: English
    r1 = client.post(
        "/api/jarvis/voice/conversation/turn",
        json={"session_id": sid, "text": "Hello AMOJA, check system status"},
        headers=auth_headers,
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["status"] == "OK"
    assert d1["stale_cancelled"] is False
    assert base64.b64decode(d1["audio_base64"]).startswith(b"RIFF")

    # Turn 2: Switch to Hindi / Marathi / Hinglish
    for lang, msg in [
        ("hi", "सिस्टम स्टेटस दिखाओ"),
        ("mr", "माझी सुरक्षा स्थिती दाखवा"),
        ("hinglish", "system status check karo"),
    ]:
        r_lang = client.post(
            "/api/jarvis/voice/conversation/turn",
            json={"session_id": sid, "text": msg, "language": lang},
            headers=auth_headers,
        )
        assert r_lang.status_code == 200
        assert r_lang.json()["language"] == lang

    # Turn with mocked STT audio (verify raw audio is not stored in session history)
    with patch("app.jarvis.voice_session_manager.transcribe_audio_locally", return_value={"text": "show alerts", "language": "en", "engine": "mock_whisper"}):
        r_aud = client.post(
            "/api/jarvis/voice/conversation/turn",
            json={"session_id": sid, "audio_base64": _make_dummy_wav_b64()},
            headers=auth_headers,
        )
        assert r_aud.status_code == 200
        assert r_aud.json()["transcript"] == "show alerts"

    sess_info = client.get(f"/api/jarvis/voice/conversation/{sid}", headers=auth_headers).json()
    assert "audio_base64" not in str(sess_info["history"])

    # End session & cleanup
    r_end = client.post("/api/jarvis/voice/conversation/end", json={"session_id": sid}, headers=auth_headers)
    assert r_end.status_code == 200
    assert r_end.json()["state"] == "ENDED"

    # Turn after ended must fail cleanly
    r_after = client.post(
        "/api/jarvis/voice/conversation/turn",
        json={"session_id": sid, "text": "hello"},
        headers=auth_headers,
    )
    assert r_after.status_code == 409


def test_04_barge_in_interruption_and_stale_turn_cancellation(client, auth_headers, monkeypatch):
    monkeypatch.setenv("ELEVENLABS_API_KEY", "sk-secret-key-must-never-leak")

    r_start = client.post(
        "/api/jarvis/voice/conversation/start",
        json={"language": "en", "mic_permission_granted": True, "voice_id": "RDWdsTU6N02BFftbIEAp"},
        headers=auth_headers,
    )
    sid = r_start.json()["session_id"]

    # Simulate interruption arriving while orchestrator is running
    async def interrupting_jarvis(*args, **kwargs):
        voice_conversation_manager.interrupt_session(sid, "admin")
        m = MagicMock()
        m.message = "Old stale response"
        m.speech_text = "Old stale response"
        m.action_required = None
        return m

    with patch("app.jarvis.voice_session_manager.process_jarvis_turn", side_effect=interrupting_jarvis):
        r_turn = client.post(
            "/api/jarvis/voice/conversation/turn",
            json={"session_id": sid, "text": "Long query"},
            headers=auth_headers,
        )
    assert r_turn.status_code == 200
    d = r_turn.json()
    assert d["status"] == "INTERRUPTED_STALE"
    assert d["stale_cancelled"] is True
    assert "audio_base64" not in d

    # Verify ElevenLabs failure fallback never leaks API key
    mock_fail = MagicMock()
    mock_fail.status_code = 500
    mock_fail.content = b""
    with patch("httpx.post", return_value=mock_fail):
        r_fb = client.post(
            "/api/jarvis/voice/conversation/turn",
            json={"session_id": sid, "text": "status check"},
            headers=auth_headers,
        )
    assert r_fb.status_code == 200
    assert r_fb.json()["provider_used"] == "local_fallback"
    assert r_fb.json()["fallback_used"] is True
    assert "sk-secret-key" not in r_fb.text
