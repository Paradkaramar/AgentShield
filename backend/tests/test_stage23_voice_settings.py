"""backend/tests/test_stage23_voice_settings.py
Stage 23 AMOJA Advanced Voice Settings & Provider Diagnostics Test Suite.
Tests settings persistence, EN/HI/MR/Hinglish synthesis, ElevenLabs provider success,
provider failure/rate-limit fallback, and API key non-disclosure.
"""

import base64
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db
from app.core.auth import create_access_token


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


def test_01_voice_preferences_persistence_and_key_protection(client, auth_headers, monkeypatch):
    monkeypatch.setenv("ELEVENLABS_API_KEY", "sk-secret-test-key-never-expose-999")

    # Save voice settings
    prefs_payload = {
        "voice_enabled": True,
        "default_language": "auto",
        "speech_rate": 1.15,
        "speech_pitch": 1.0,
        "auto_speak_responses": True,
        "proactive_briefings_enabled": True,
        "sound_effects_enabled": True,
        "tts_provider": "elevenlabs",
        "tts_voice_id": "RDWdsTU6N02BFftbIEAp",
        "tts_model": "eleven_multilingual_v2",
        "voice_volume": 0.9,
    }
    r_save = client.post("/api/jarvis/preferences", json=prefs_payload, headers=auth_headers)
    assert r_save.status_code == 200

    # Verify persistence and non-disclosure of API key in /voice/status
    r_status = client.get("/api/jarvis/voice/status", headers=auth_headers)
    assert r_status.status_code == 200
    body_text = r_status.text
    assert "sk-secret-test-key" not in body_text
    data = r_status.json()
    assert data["api_configured"] is True
    assert data["preferences"]["tts_voice_id"] == "RDWdsTU6N02BFftbIEAp"
    assert data["preferences"]["tts_model"] == "eleven_multilingual_v2"
    assert data["preferences"]["voice_volume"] == 0.9


def test_02_multilingual_samples_and_fallback_on_missing_key(client, auth_headers, monkeypatch):
    monkeypatch.delenv("ELEVENLABS_API_KEY", raising=False)

    samples = [
        ("en", "Hello! I am AMOJA, your personal AI assistant."),
        ("hi", "नमस्ते! मैं अमोगा हूँ, आपकी एआई सहायक।"),
        ("mr", "नमस्कार! मी अमोगा आहे, तुमची एआय सहाय्यक."),
        ("hinglish", "Hello! Main AMOJA hoon, aapki personal AI assistant."),
    ]
    for lang, text in samples:
        r = client.post(
            "/api/jarvis/voice/synthesize-json",
            json={"text": text, "language": lang, "voice_id": "RDWdsTU6N02BFftbIEAp", "provider": "elevenlabs"},
            headers=auth_headers,
        )
        assert r.status_code == 200
        d = r.json()
        assert d["provider_used"] == "local_fallback"
        assert d["fallback_used"] is True
        assert d["is_local"] is True
        wav = base64.b64decode(d["audio_base64"])
        assert wav.startswith(b"RIFF")


def test_03_elevenlabs_success_and_error_fallback(client, auth_headers, monkeypatch):
    monkeypatch.setenv("ELEVENLABS_API_KEY", "sk-secret-test-key-never-expose-999")

    # 1. Mocked ElevenLabs 200 OK PCM response
    mock_ok = MagicMock()
    mock_ok.status_code = 200
    mock_ok.content = b"\x00\x01" * 500
    with patch("httpx.post", return_value=mock_ok):
        r_ok = client.post(
            "/api/jarvis/voice/synthesize-json",
            json={"text": "Hello! I am AMOJA.", "language": "en", "voice_id": "RDWdsTU6N02BFftbIEAp", "provider": "elevenlabs"},
            headers=auth_headers,
        )
    assert r_ok.status_code == 200
    d_ok = r_ok.json()
    assert d_ok["provider_used"] == "elevenlabs"
    assert d_ok["fallback_used"] is False
    assert d_ok["is_local"] is False

    # 2. Mocked ElevenLabs 429 rate-limit -> graceful local fallback without leaking key
    mock_429 = MagicMock()
    mock_429.status_code = 429
    mock_429.content = b""
    with patch("httpx.post", return_value=mock_429):
        r_429 = client.post(
            "/api/jarvis/voice/synthesize-json",
            json={"text": "Rate limit test", "language": "en", "voice_id": "RDWdsTU6N02BFftbIEAp", "provider": "elevenlabs"},
            headers=auth_headers,
        )
    assert r_429.status_code == 200
    d_429 = r_429.json()
    assert d_429["provider_used"] == "local_fallback"
    assert d_429["fallback_used"] is True
    assert "429" in d_429["status_detail"]
    assert "sk-secret-test-key" not in r_429.text
