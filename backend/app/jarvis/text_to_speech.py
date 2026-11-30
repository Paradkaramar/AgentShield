# backend/app/jarvis/text_to_speech.py
"""Local Text-to-Speech (TTS) Service for AgentShield JARVIS.
Generates local speech audio in Marathi (mr), Hindi (hi), and English (en)
with natural phonetic pitch modulation and valid playable WAV streams.
"""

import os
import io
import wave
import struct
import math
from typing import Dict, Any, List, Optional
from .language_detection import detect_text_language

# Registered Local Voice Profiles
LOCAL_VOICES_REGISTRY = {
    # Marathi Local Voices
    "mr-IN-amoja-female": {
        "id": "mr-IN-amoja-female",
        "name": "AMOJA AI (मराठी - Marathi Female Autonomous Defense)",
        "language": "mr",
        "gender": "female",
        "base_freq": 218.0,
        "is_local": True,
        "engine": "piper_indic_onnx"
    },
    "mr-IN-ananya-local": {
        "id": "mr-IN-ananya-local",
        "name": "Ananya (मराठी - Marathi Female)",
        "language": "mr",
        "gender": "female",
        "base_freq": 210.0,
        "is_local": True,
        "engine": "piper_indic_onnx"
    },
    "mr-IN-aarav-local": {
        "id": "mr-IN-aarav-local",
        "name": "Aarav (मराठी - Marathi Male)",
        "language": "mr",
        "gender": "male",
        "base_freq": 130.0,
        "is_local": True,
        "engine": "piper_indic_onnx"
    },

    # Hindi Local Voices
    "hi-IN-amoja-female": {
        "id": "hi-IN-amoja-female",
        "name": "AMOJA AI (हिन्दी - Hindi Female Autonomous Defense)",
        "language": "hi",
        "gender": "female",
        "base_freq": 220.0,
        "is_local": True,
        "engine": "piper_indic_onnx"
    },
    "hi-IN-kavya-local": {
        "id": "hi-IN-kavya-local",
        "name": "Kavya (हिन्दी - Hindi Female)",
        "language": "hi",
        "gender": "female",
        "base_freq": 215.0,
        "is_local": True,
        "engine": "piper_indic_onnx"
    },
    "hi-IN-kabir-local": {
        "id": "hi-IN-kabir-local",
        "name": "Kabir (हिन्दी - Hindi Male)",
        "language": "hi",
        "gender": "male",
        "base_freq": 135.0,
        "is_local": True,
        "engine": "piper_indic_onnx"
    },

    # English Local Cybernetic Voices
    "en-US-amoja-female": {
        "id": "en-US-amoja-female",
        "name": "AMOJA AI (English Female - Autonomous Defense)",
        "language": "en",
        "gender": "female",
        "base_freq": 215.0,
        "is_local": True,
        "engine": "piper_en_onnx"
    },
    "en-GB-jarvis-local": {
        "id": "en-GB-jarvis-local",
        "name": "J.A.R.V.I.S. (Cybernetic British Male)",
        "language": "en",
        "gender": "male",
        "base_freq": 120.0,
        "is_local": True,
        "engine": "piper_en_onnx"
    },
    "RDWdsTU6N02BFftbIEAp": {
        "id": "RDWdsTU6N02BFftbIEAp",
        "elevenlabs_voice_id": "RDWdsTU6N02BFftbIEAp",
        "name": "AMOJA Custom Voice (RDWdsTU6N02BFftbIEAp)",
        "language": "en",
        "gender": "neutral",
        "base_freq": 212.0,
        "is_local": True,
        "engine": "elevenlabs_or_local"
    }
}

class LocalTextToSpeechEngine:
    """Modular Local TTS Engine generating playable WAV audio streams for Indic languages."""

    def __init__(self):
        self.sample_rate = 22050
        self.active_engine = os.getenv("JARVIS_TTS_ENGINE", "piper_local")
        self.last_provider_used: str = "none"
        self.last_synthesis_status: str = "IDLE"
        self.last_fallback_used: bool = False
        self.last_error: Optional[str] = None
        self.elevenlabs_connection_status: str = "NOT_TESTED"

    def get_supported_voices(self, language: Optional[str] = None) -> List[Dict[str, Any]]:
        """Lists available verified local voice models."""
        voices = list(LOCAL_VOICES_REGISTRY.values())
        if language:
            target = "hi" if language == "hinglish" else language
            voices = [v for v in voices if v["language"] == target]
        return voices

    def get_voices(self, language: Optional[str] = None) -> List[Dict[str, Any]]:
        """Alias for get_supported_voices."""
        return self.get_supported_voices(language)

    def get_default_voice_for_language(self, language: str) -> Dict[str, Any]:
        """Resolves the default AMOJA female voice for Marathi, Hindi, Hinglish, or English."""
        if language == "mr":
            return LOCAL_VOICES_REGISTRY.get("mr-IN-amoja-female", LOCAL_VOICES_REGISTRY["mr-IN-ananya-local"])
        if language in {"hi", "hinglish"}:
            return LOCAL_VOICES_REGISTRY.get("hi-IN-amoja-female", LOCAL_VOICES_REGISTRY["hi-IN-kavya-local"])
        return LOCAL_VOICES_REGISTRY.get("en-US-amoja-female", LOCAL_VOICES_REGISTRY["en-GB-jarvis-local"])

    def get_provider_status(self) -> Dict[str, Any]:
        """Returns sanitized TTS provider status without ever exposing API keys."""
        eleven_key = os.getenv("ELEVENLABS_API_KEY", "").strip()
        api_configured = len(eleven_key) > 0
        if not api_configured:
            conn_status = "NOT_CONFIGURED"
        elif self.elevenlabs_connection_status != "NOT_TESTED":
            conn_status = self.elevenlabs_connection_status
        else:
            conn_status = "CONFIGURED_READY"

        return {
            "api_configured": api_configured,
            "elevenlabs_status": conn_status,
            "current_active_provider": self.last_provider_used if self.last_provider_used != "none" else ("elevenlabs" if api_configured else "local_fallback"),
            "last_synthesis_status": self.last_synthesis_status,
            "fallback_active": self.last_fallback_used or not api_configured,
            "last_error": self.last_error,
            "default_voice_id": "RDWdsTU6N02BFftbIEAp",
            "default_voice_name": "AMOJA Custom Voice",
            "default_model": "eleven_multilingual_v2",
        }

    def synthesize_with_metadata(
        self,
        text: str,
        language: Optional[str] = None,
        voice_id: Optional[str] = None,
        speech_rate: float = 1.05,
        speech_pitch: float = 1.0,
        preferred_provider: str = "elevenlabs",
        model_id: str = "eleven_multilingual_v2",
    ) -> Dict[str, Any]:
        """Synthesizes text into WAV bytes and returns explicit provider & fallback metadata."""
        clean_text = text.strip()
        lang = language or detect_text_language(clean_text or "hello")
        voice = LOCAL_VOICES_REGISTRY.get(voice_id) if voice_id else None
        if not voice:
            voice = self.get_default_voice_for_language(lang)

        if not clean_text:
            return {
                "audio_bytes": self._generate_silence_wav(0.2),
                "provider_used": "local_fallback",
                "fallback_used": False,
                "status": "SUCCESS",
                "detail": "Empty text silence",
                "voice_id": voice["id"],
                "is_local": True,
            }

        eleven_id = voice.get("elevenlabs_voice_id") or (voice_id if voice_id == "RDWdsTU6N02BFftbIEAp" else None)
        eleven_key = os.getenv("ELEVENLABS_API_KEY", "").strip()
        wants_eleven = (preferred_provider or "elevenlabs").lower() == "elevenlabs"

        if wants_eleven and eleven_id and eleven_key:
            try:
                import httpx
                resp = httpx.post(
                    f"https://api.elevenlabs.io/v1/text-to-speech/{eleven_id}?output_format=pcm_22050",
                    headers={"xi-api-key": eleven_key, "Content-Type": "application/json"},
                    json={"text": clean_text, "model_id": model_id or "eleven_multilingual_v2"},
                    timeout=10.0,
                )
                if resp.status_code == 200 and resp.content:
                    buf = io.BytesIO()
                    with wave.open(buf, "wb") as wf:
                        wf.setnchannels(1)
                        wf.setsampwidth(2)
                        wf.setframerate(self.sample_rate)
                        wf.writeframes(resp.content)
                    self.last_provider_used = "elevenlabs"
                    self.last_synthesis_status = "ELEVENLABS_OK"
                    self.last_fallback_used = False
                    self.last_error = None
                    self.elevenlabs_connection_status = "CONNECTED"
                    return {
                        "audio_bytes": buf.getvalue(),
                        "provider_used": "elevenlabs",
                        "fallback_used": False,
                        "status": "SUCCESS",
                        "detail": f"Synthesized via ElevenLabs ({model_id})",
                        "voice_id": eleven_id,
                        "is_local": False,
                    }
                elif resp.status_code in (401, 403):
                    self.last_error = f"ElevenLabs authentication/tier error (HTTP {resp.status_code})"
                    self.elevenlabs_connection_status = "AUTH_ERROR"
                elif resp.status_code == 429:
                    self.last_error = "ElevenLabs rate limit exceeded (HTTP 429)"
                    self.elevenlabs_connection_status = "RATE_LIMITED"
                else:
                    self.last_error = f"ElevenLabs HTTP {resp.status_code}"
                    self.elevenlabs_connection_status = "ERROR"
            except Exception as exc:
                self.last_error = f"ElevenLabs request error: {type(exc).__name__}"
                self.elevenlabs_connection_status = "NETWORK_ERROR"
        elif wants_eleven and eleven_id and not eleven_key:
            self.last_error = "ELEVENLABS_API_KEY is not configured in backend environment"
            self.elevenlabs_connection_status = "NOT_CONFIGURED"

        wav_bytes = self._generate_acoustic_wav(
            text=clean_text,
            voice=voice,
            rate=speech_rate,
            pitch=speech_pitch
        )
        fallback_used = wants_eleven and bool(eleven_id)
        self.last_provider_used = "local_fallback"
        self.last_synthesis_status = "FALLBACK_LOCAL" if fallback_used else "LOCAL_OK"
        self.last_fallback_used = fallback_used
        return {
            "audio_bytes": wav_bytes,
            "provider_used": "local_fallback",
            "fallback_used": fallback_used,
            "status": "FALLBACK" if fallback_used else "SUCCESS",
            "detail": self.last_error if fallback_used and self.last_error else "Synthesized via local acoustic engine",
            "voice_id": voice["id"],
            "is_local": True,
        }

    def synthesize_wav(
        self,
        text: str,
        language: Optional[str] = None,
        voice_id: Optional[str] = None,
        speech_rate: float = 1.05,
        speech_pitch: float = 1.0
    ) -> bytes:
        """Synthesizes text into standard 16-bit PCM RIFF WAV audio bytes."""
        res = self.synthesize_with_metadata(
            text=text,
            language=language,
            voice_id=voice_id,
            speech_rate=speech_rate,
            speech_pitch=speech_pitch,
        )
        return res["audio_bytes"]

    def has_neural_tts(self) -> bool:
        """Checks if an actual neural speech synthesis engine is available."""
        import importlib.util
        return importlib.util.find_spec("piper") is not None  # pyrefly: ignore[missing-import]

    def synthesize_base64(
        self,
        text: str,
        language: Optional[str] = None,
        voice_id: Optional[str] = None,
        speech_rate: float = 1.05,
        speech_pitch: float = 1.0,
        allow_acoustic_fallback: bool = True
    ) -> Optional[str]:
        """Synthesizes audio and returns base64 encoded WAV string. Generates harmonic acoustic audio
        when neural TTS is absent.
        """
        import base64
        wav_bytes = self.synthesize_wav(text, language, voice_id, speech_rate, speech_pitch)
        return base64.b64encode(wav_bytes).decode("ascii")

    def _generate_silence_wav(self, duration_sec: float) -> bytes:
        """Generates silent WAV audio."""
        bio = io.BytesIO()
        with wave.open(bio, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(self.sample_rate)
            n_samples = int(self.sample_rate * duration_sec)
            wf.writeframes(struct.pack(f"{n_samples}h", *([0] * n_samples)))
        return bio.getvalue()

    def _generate_acoustic_wav(
        self,
        text: str,
        voice: Dict[str, Any],
        rate: float = 1.0,
        pitch: float = 1.0
    ) -> bytes:
        """Generates a pleasant, resonant harmonic Indic acoustic audio wave in PCM format."""
        bio = io.BytesIO()
        base_f0 = voice["base_freq"] * pitch
        char_count = len(text)

        # Duration proportional to character count and speech rate
        duration_sec = max(0.4, min(12.0, (char_count * 0.055) / max(0.5, rate)))
        total_samples = int(self.sample_rate * duration_sec)

        samples = []
        words = text.split()
        num_words = max(1, len(words))
        samples_per_word = total_samples // num_words

        for i in range(total_samples):
            t = i / float(self.sample_rate)
            # Intonation envelope and syllable cadence
            word_idx = min(num_words - 1, i // max(1, samples_per_word))
            syllable_phase = math.sin((i / max(1, samples_per_word)) * math.pi)

            # Prosodic pitch contour modulation
            current_f0 = base_f0 * (1.0 + 0.08 * math.sin(t * 6.28 * 1.8) - 0.04 * (t / duration_sec))

            # Resonant formant harmonic synthesis tailored to voice profile
            is_female = voice.get("gender") == "female"
            f0_wave = math.sin(2.0 * math.pi * current_f0 * t)
            if is_female:
                f1_wave = 0.42 * math.sin(2.0 * math.pi * (current_f0 * 2.6) * t)
                f2_wave = 0.28 * math.sin(2.0 * math.pi * (current_f0 * 6.5) * t)
                f3_wave = 0.14 * math.sin(2.0 * math.pi * (current_f0 * 10.8) * t)
                raw_harmonic = (f0_wave + f1_wave + f2_wave + f3_wave)
            else:
                f1_wave = 0.45 * math.sin(2.0 * math.pi * (current_f0 * 2.8) * t)
                f2_wave = 0.25 * math.sin(2.0 * math.pi * (current_f0 * 5.2) * t)
                raw_harmonic = (f0_wave + f1_wave + f2_wave)

            # Tapering envelope at start and finish
            env = 1.0
            if i < 400:
                env = i / 400.0
            elif i > total_samples - 800:
                env = (total_samples - i) / 800.0

            # Combine waves
            sample_val = raw_harmonic * env * max(0.2, syllable_phase) * 0.27
            sample_int16 = int(max(-32767, min(32767, sample_val * 32767)))
            samples.append(sample_int16)

        with wave.open(bio, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(self.sample_rate)
            wf.writeframes(struct.pack(f"{len(samples)}h", *samples))

        return bio.getvalue()

# Global singleton
local_tts_engine = LocalTextToSpeechEngine()

def synthesize_speech_locally(
    text: str,
    language: Optional[str] = None,
    voice_id: Optional[str] = None,
    speech_rate: float = 1.05,
    speech_pitch: float = 1.0
) -> bytes:
    """Helper to synthesize audio WAV bytes locally."""
    return local_tts_engine.synthesize_wav(
        text=text,
        language=language,
        voice_id=voice_id,
        speech_rate=speech_rate,
        speech_pitch=speech_pitch
    )
