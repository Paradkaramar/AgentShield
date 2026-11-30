import React, { useEffect, useRef, useState } from "react";
import { Play, Pause, RotateCcw, Square, Volume2, RefreshCw, CheckCircle2, AlertTriangle, Radio } from "lucide-react";
import { JarvisPreferences } from "../../types";
import { getJarvisVoiceStatus, saveJarvisPreferences, synthesizeAudioJson } from "../../api";

interface Props {
  preferences: JarvisPreferences | null;
  onPreferencesChange: (updated: JarvisPreferences) => void;
}

const LANGUAGE_SAMPLES: Record<string, { label: string; lang: string; text: string }> = {
  en: { label: "English", lang: "en", text: "Hello! I am AMOJA, your personal AI assistant." },
  hi: { label: "Hindi", lang: "hi", text: "नमस्ते! मैं अमोगा हूँ, आपकी व्यक्तिगत एआई सुरक्षा सहायक।" },
  mr: { label: "Marathi", lang: "mr", text: "नमस्कार! मी अमोगा आहे, तुमची वैयक्तिक एआय सुरक्षा सहाय्यक." },
  hinglish: { label: "Hinglish", lang: "hinglish", text: "Hello! Main AMOJA hoon, aapki personal AI security assistant." },
};

export const JarvisVoiceSettingsPanel: React.FC<Props> = ({ preferences, onPreferencesChange }) => {
  const [providerStatus, setProviderStatus] = useState<any>(null);
  const [sampleLang, setSampleLang] = useState<string>("en");
  const [sampleText, setSampleText] = useState<string>(LANGUAGE_SAMPLES.en.text);
  const [isSynthesizing, setIsSynthesizing] = useState<boolean>(false);
  const [lastSynthMeta, setLastSynthMeta] = useState<{ provider_used?: string; fallback_used?: boolean; status_detail?: string } | null>(null);
  const [audioUrl, setAudioUrl] = useState<string>("");
  const [isPlaying, setIsPlaying] = useState<boolean>(false);

  const audioRef = useRef<HTMLAudioElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const ttsProvider = preferences?.tts_provider || "elevenlabs";
  const ttsVoiceId = preferences?.tts_voice_id || "RDWdsTU6N02BFftbIEAp";
  const ttsModel = preferences?.tts_model || "eleven_multilingual_v2";
  const speechRate = preferences?.speech_rate ?? 1.05;
  const volume = preferences?.voice_volume ?? 0.85;
  const voiceEnabled = preferences?.voice_enabled !== false;
  const autoSpeak = preferences?.auto_speak_responses !== false;

  async function refreshStatus() {
    try {
      const s = await getJarvisVoiceStatus();
      setProviderStatus(s);
    } catch {
      // ignore transient error
    }
  }

  useEffect(() => {
    refreshStatus();
    return () => {
      if (abortRef.current) abortRef.current.abort();
      if (audioRef.current) {
        audioRef.current.pause();
        audioRef.current.currentTime = 0;
      }
      if (audioUrl) URL.revokeObjectURL(audioUrl);
    };
  }, []);

  useEffect(() => {
    if (audioRef.current) {
      audioRef.current.volume = Math.max(0, Math.min(1, volume));
      audioRef.current.playbackRate = Math.max(0.5, Math.min(2.0, speechRate));
    }
  }, [volume, speechRate]);

  function updatePref(patch: Partial<JarvisPreferences>) {
    if (!preferences) return;
    const updated: JarvisPreferences = { ...preferences, ...patch };
    onPreferencesChange(updated);
    saveJarvisPreferences(updated).catch(() => {});
  }

  function stopAudioPlayback() {
    if (audioRef.current) {
      audioRef.current.pause();
      audioRef.current.currentTime = 0;
    }
    setIsPlaying(false);
  }

  async function handleTestVoice() {
    // Cancel any in-flight request and stop existing playback to prevent duplicate audio
    if (abortRef.current) abortRef.current.abort();
    stopAudioPlayback();

    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setIsSynthesizing(true);

    try {
      const timeoutId = setTimeout(() => ctrl.abort(), 12000);
      const res = await synthesizeAudioJson(
        sampleText,
        sampleLang,
        ttsVoiceId,
        speechRate,
        preferences?.speech_pitch ?? 1.0,
        ttsProvider,
        ttsModel,
        ctrl.signal
      );
      clearTimeout(timeoutId);

      setLastSynthMeta({
        provider_used: res.provider_used,
        fallback_used: res.fallback_used,
        status_detail: res.status_detail,
      });

      const binary = atob(res.audio_base64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      const blob = new Blob([bytes], { type: "audio/wav" });
      if (audioUrl) URL.revokeObjectURL(audioUrl);
      const nextUrl = URL.createObjectURL(blob);
      setAudioUrl(nextUrl);

      if (audioRef.current) {
        audioRef.current.src = nextUrl;
        audioRef.current.volume = Math.max(0, Math.min(1, volume));
        audioRef.current.playbackRate = Math.max(0.5, Math.min(2.0, speechRate));
        await audioRef.current.play().catch(() => {});
        setIsPlaying(true);
      }
      await refreshStatus();
    } catch (err: any) {
      if (err?.name !== "AbortError") {
        setLastSynthMeta({
          provider_used: "error",
          fallback_used: false,
          status_detail: err?.message || "Voice synthesis failed",
        });
      }
    } finally {
      setIsSynthesizing(false);
      abortRef.current = null;
    }
  }

  return (
    <div className="engine-diagnostics-box" style={{ marginTop: "16px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <h4 style={{ margin: 0 }}>AMOJA Advanced Voice Settings &amp; ElevenLabs Controls</h4>
        <button type="button" className="secondary-button" onClick={refreshStatus}>
          <RefreshCw size={13} /> Refresh Status
        </button>
      </div>

      {/* 1. Voice Settings */}
      <div className="diag-grid" style={{ marginBottom: 14 }}>
        <label className="diag-item" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span className="diag-label">TTS Provider</span>
          <select value={ttsProvider} onChange={e => updatePref({ tts_provider: e.target.value as "elevenlabs" | "local" })}>
            <option value="elevenlabs">ElevenLabs (with Local Fallback)</option>
            <option value="local">Local Acoustic Fallback</option>
          </select>
        </label>

        <div className="diag-item">
          <span className="diag-label">Current Voice:</span>
          <strong className="diag-val">AMOJA Custom Voice</strong>
        </div>

        <label className="diag-item" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span className="diag-label">Voice ID</span>
          <input value={ttsVoiceId} onChange={e => updatePref({ tts_voice_id: e.target.value })} />
        </label>

        <label className="diag-item" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span className="diag-label">Model</span>
          <input value={ttsModel} onChange={e => updatePref({ tts_model: e.target.value })} />
        </label>

        <label className="diag-item" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span className="diag-label">Speech Speed ({speechRate.toFixed(2)}x)</span>
          <input type="range" min="0.7" max="1.5" step="0.05" value={speechRate} onChange={e => updatePref({ speech_rate: parseFloat(e.target.value) })} />
        </label>

        <label className="diag-item" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span className="diag-label"><Volume2 size={12} /> Volume ({Math.round(volume * 100)}%)</span>
          <input type="range" min="0" max="1" step="0.05" value={volume} onChange={e => updatePref({ voice_volume: parseFloat(e.target.value) })} />
        </label>
      </div>

      <div style={{ display: "flex", gap: 18, marginBottom: 14, flexWrap: "wrap" }}>
        <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
          <input type="checkbox" checked={voiceEnabled} onChange={e => updatePref({ voice_enabled: e.target.checked })} />
          Enable Voice Output
        </label>
        <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13 }}>
          <input type="checkbox" checked={autoSpeak} onChange={e => updatePref({ auto_speak_responses: e.target.checked })} />
          Auto-Speak AI Responses
        </label>
      </div>

      {/* 2. Voice Provider Status */}
      <div className="diag-grid" style={{ marginBottom: 14, padding: 10, background: "rgba(15,23,42,0.55)", borderRadius: 6 }}>
        <div className="diag-item">
          <span className="diag-label">ElevenLabs Connection:</span>
          <strong className={`diag-val ${providerStatus?.elevenlabs_status === "CONNECTED" ? "success" : ""}`}>
            {providerStatus?.elevenlabs_status || "CHECKING"}
          </strong>
        </div>
        <div className="diag-item">
          <span className="diag-label">API Key Status:</span>
          <strong className="diag-val">
            {providerStatus?.api_configured ? "Configured (Secure Env)" : "Not Configured (Env Missing)"}
          </strong>
        </div>
        <div className="diag-item">
          <span className="diag-label">Current Active Provider:</span>
          <strong className="diag-val">
            {lastSynthMeta?.provider_used || providerStatus?.current_active_provider || "local_fallback"}
          </strong>
        </div>
        <div className="diag-item">
          <span className="diag-label">Last Synthesis Status:</span>
          <strong className="diag-val">
            {lastSynthMeta?.fallback_used ? (
              <span style={{ color: "#f59e0b" }}><AlertTriangle size={12} /> Local Fallback ({lastSynthMeta.status_detail})</span>
            ) : lastSynthMeta?.provider_used === "elevenlabs" ? (
              <span style={{ color: "#10b981" }}><CheckCircle2 size={12} /> ElevenLabs Verified</span>
            ) : (
              providerStatus?.last_synthesis_status || "IDLE"
            )}
          </strong>
        </div>
      </div>

      {/* 3. Voice Testing & Audio Player */}
      <div style={{ display: "flex", gap: 6, marginBottom: 8, flexWrap: "wrap" }}>
        {Object.entries(LANGUAGE_SAMPLES).map(([k, item]) => (
          <button
            key={k}
            type="button"
            className={sampleLang === k ? "primary-button" : "secondary-button"}
            onClick={() => {
              setSampleLang(item.lang);
              setSampleText(item.text);
            }}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 10 }}>
        <input
          style={{ flex: 1 }}
          value={sampleText}
          onChange={e => setSampleText(e.target.value)}
          placeholder="Enter sample text to synthesize..."
        />
        <button type="button" className="primary-button" onClick={handleTestVoice} disabled={isSynthesizing}>
          <Radio size={14} /> {isSynthesizing ? "Synthesizing..." : "Test Voice"}
        </button>
        {isSynthesizing && (
          <button type="button" className="secondary-button" onClick={() => abortRef.current?.abort()}>
            Cancel
          </button>
        )}
      </div>

      <audio
        ref={audioRef}
        onEnded={() => setIsPlaying(false)}
        onPause={() => setIsPlaying(false)}
        onPlay={() => setIsPlaying(true)}
        controls
        style={{ width: "100%", marginBottom: 8 }}
      />

      <div style={{ display: "flex", gap: 8 }}>
        <button type="button" className="secondary-button" disabled={!audioUrl} onClick={() => audioRef.current?.play()}>
          <Play size={13} /> Play
        </button>
        <button type="button" className="secondary-button" disabled={!audioUrl || !isPlaying} onClick={() => audioRef.current?.pause()}>
          <Pause size={13} /> Pause
        </button>
        <button
          type="button"
          className="secondary-button"
          disabled={!audioUrl}
          onClick={() => {
            if (audioRef.current) {
              audioRef.current.currentTime = 0;
              audioRef.current.play();
            }
          }}
        >
          <RotateCcw size={13} /> Replay
        </button>
        <button type="button" className="secondary-button" disabled={!audioUrl} onClick={stopAudioPlayback}>
          <Square size={13} /> Stop
        </button>
      </div>
    </div>
  );
};
