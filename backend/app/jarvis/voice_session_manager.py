"""backend/app/jarvis/voice_session_manager.py
Stage 24 Real-Time Conversational Voice Session Manager.
Manages two-way voice conversation sessions, turn IDs (to prevent stale audio playback
after barge-in interruption), multilingual continuity, and privacy guarantees
(never storing raw microphone recordings).
"""

import base64
import threading
import uuid
from typing import Dict, Any, List, Optional

from ..db.database import now_iso
from .language_detection import detect_text_language
from .speech_to_text import transcribe_audio_locally
from .text_to_speech import local_tts_engine
from .speech_formatter import format_text_for_natural_speech, segment_speech_sentences
from .jarvis_service import process_jarvis_turn
from .jarvis_memory import get_user_preferences
from .jarvis_schemas import JarvisMessageRequest, JarvisLanguage


class VoiceConversationSessionManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: Dict[str, Dict[str, Any]] = {}

    def start_session(
        self,
        user_id: str,
        language: str = "auto",
        mic_permission_granted: bool = False,
        voice_id: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not mic_permission_granted:
            raise PermissionError("Microphone permission must be explicitly granted to start a voice conversation.")

        prefs = get_user_preferences(user_id)
        session_id = f"vconv-{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._sessions[session_id] = {
                "session_id": session_id,
                "user_id": user_id,
                "state": "LISTENING",
                "preferred_language": language or "auto",
                "detected_language": "en",
                "voice_id": voice_id or getattr(prefs, "tts_voice_id", "RDWdsTU6N02BFftbIEAp"),
                "provider": provider or getattr(prefs, "tts_provider", "elevenlabs"),
                "model_id": getattr(prefs, "tts_model", "eleven_multilingual_v2"),
                "active_turn_id": None,
                "cancelled_turn_ids": set(),
                "turn_count": 0,
                "interruption_count": 0,
                "history": [],
                "started_at": now_iso(),
                "ended_at": None,
            }
        return self.get_session(session_id, user_id)  # type: ignore[return-value]

    def get_session(self, session_id: str, user_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            sess = self._sessions.get(session_id)
            if not sess or sess["user_id"] != user_id:
                return None
            copy = dict(sess)
            copy["cancelled_turn_ids"] = list(sess["cancelled_turn_ids"])
            return copy

    def interrupt_session(self, session_id: str, user_id: str) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(session_id)
            if not sess or sess["user_id"] != user_id:
                raise KeyError("Voice conversation session not found.")
            if sess["active_turn_id"]:
                sess["cancelled_turn_ids"].add(sess["active_turn_id"])
            sess["active_turn_id"] = None
            sess["state"] = "INTERRUPTED"
            sess["interruption_count"] += 1
        return self.get_session(session_id, user_id)  # type: ignore[return-value]

    def end_session(self, session_id: str, user_id: str) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(session_id)
            if not sess or sess["user_id"] != user_id:
                raise KeyError("Voice conversation session not found.")
            if sess["active_turn_id"]:
                sess["cancelled_turn_ids"].add(sess["active_turn_id"])
            sess["active_turn_id"] = None
            sess["state"] = "ENDED"
            sess["ended_at"] = now_iso()
            result = self.get_session(session_id, user_id)
            # Clean up temporary buffers while returning final summary
            sess["history"] = []
            return result  # type: ignore[return-value]

    async def process_turn(
        self,
        session_id: str,
        user_id: str,
        current_user: Optional[Dict[str, Any]] = None,
        text: Optional[str] = None,
        audio_base64: Optional[str] = None,
        language: Optional[str] = None,
        speed: Optional[float] = None,
        voice_id: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(session_id)
            if not sess or sess["user_id"] != user_id:
                raise KeyError("Voice conversation session not found.")
            if sess["state"] == "ENDED":
                raise RuntimeError("Voice conversation session has already ended.")
            # Cancel any previous active turn (implicit barge-in)
            if sess["active_turn_id"]:
                sess["cancelled_turn_ids"].add(sess["active_turn_id"])
            turn_id = f"turn-{uuid.uuid4().hex[:10]}"
            sess["active_turn_id"] = turn_id
            sess["state"] = "PROCESSING"
            sess["turn_count"] += 1

        # 1. STT if audio provided (raw audio is never persisted)
        transcript = (text or "").strip()
        stt_engine_used = "text_input"
        if audio_base64 and not transcript:
            raw_b64 = audio_base64.split(",", 1)[1] if "," in audio_base64 else audio_base64
            audio_bytes = base64.b64decode(raw_b64)
            lang_hint = None if (language or sess["preferred_language"]) == "auto" else (language or sess["preferred_language"])
            stt_res = transcribe_audio_locally(audio_bytes, language=lang_hint)
            transcript = (stt_res.get("text") or "").strip()
            stt_engine_used = stt_res.get("engine", "local_whisper_engine")

        if not transcript:
            with self._lock:
                sess["state"] = "LISTENING"
            return {"session_id": session_id, "turn_id": turn_id, "status": "NO_SPEECH", "transcript": ""}

        # 2. Language detection & switching support
        pref_lang = language or sess["preferred_language"]
        detected_lang = detect_text_language(transcript) if pref_lang == "auto" else pref_lang
        with self._lock:
            sess["detected_language"] = detected_lang
            if language and language != "auto":
                sess["preferred_language"] = language

        # 3. Check if interrupted before orchestrator call
        with self._lock:
            if turn_id in sess["cancelled_turn_ids"] or sess["active_turn_id"] != turn_id:
                return {"session_id": session_id, "turn_id": turn_id, "status": "INTERRUPTED_STALE", "stale_cancelled": True}

        # 4. Call existing AMOJA orchestrator (preserves all permissions & approvals)
        try:
            lang_enum = JarvisLanguage(detected_lang) if detected_lang in {"en", "hi", "mr", "hinglish", "auto"} else JarvisLanguage.AUTO
        except ValueError:
            lang_enum = JarvisLanguage.AUTO

        req = JarvisMessageRequest(
            message=transcript,
            session_id=session_id,
            language=lang_enum,
            is_voice=True,
        )
        jarvis_resp = await process_jarvis_turn(req, current_user or {"username": user_id, "role": "operator"})

        # 5. Check again for barge-in interruption before TTS synthesis
        with self._lock:
            if turn_id in sess["cancelled_turn_ids"] or sess["active_turn_id"] != turn_id:
                return {"session_id": session_id, "turn_id": turn_id, "status": "INTERRUPTED_STALE", "stale_cancelled": True}

        spoken_text = format_text_for_natural_speech(jarvis_resp.speech_text or jarvis_resp.message)
        segments = segment_speech_sentences(spoken_text)

        prefs = get_user_preferences(user_id)
        eff_voice = voice_id or sess["voice_id"]
        eff_provider = provider or sess["provider"]
        eff_speed = speed if speed is not None else getattr(prefs, "speech_rate", 1.05)

        tts_res = local_tts_engine.synthesize_with_metadata(
            text=spoken_text,
            language=detected_lang,
            voice_id=eff_voice,
            speech_rate=eff_speed,
            speech_pitch=getattr(prefs, "speech_pitch", 1.0),
            preferred_provider=eff_provider,
            model_id=sess["model_id"],
        )

        # Final stale check after TTS call
        with self._lock:
            if turn_id in sess["cancelled_turn_ids"] or sess["active_turn_id"] != turn_id:
                return {"session_id": session_id, "turn_id": turn_id, "status": "INTERRUPTED_STALE", "stale_cancelled": True}
            sess["state"] = "SPEAKING"
            sess["history"].append({"role": "user", "text": transcript, "language": detected_lang, "turn_id": turn_id})
            sess["history"].append({"role": "assistant", "text": jarvis_resp.message, "spoken_text": spoken_text, "turn_id": turn_id})
            sess["history"] = sess["history"][-20:]

        return {
            "session_id": session_id,
            "turn_id": turn_id,
            "status": "OK",
            "stale_cancelled": False,
            "transcript": transcript,
            "stt_engine": stt_engine_used,
            "language": detected_lang,
            "reply_text": jarvis_resp.message,
            "spoken_text": spoken_text,
            "speech_segments": segments,
            "audio_base64": base64.b64encode(tts_res["audio_bytes"]).decode("ascii"),
            "audio_format": "wav",
            "voice_id": tts_res["voice_id"],
            "provider_used": tts_res["provider_used"],
            "fallback_used": tts_res["fallback_used"],
            "status_detail": tts_res["detail"],
            "action_required": jarvis_resp.action_required.model_dump() if jarvis_resp.action_required else None,
        }


voice_conversation_manager = VoiceConversationSessionManager()
