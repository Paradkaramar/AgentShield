# backend/app/jarvis/multilingual_commands.py
"""Language-Aware Security Command Processing & Multilingual Jailbreak Screening
Maps natural-language requests across Marathi, Hindi, Hinglish, and English to
authorized AgentShield security tools and screens malicious prompt injections.
"""

import re
from typing import Dict, Any, Tuple, Optional, List
from .language_detection import detect_text_language, is_devanagari

# Multilingual Jailbreak / Prompt Injection Signatures
MULTILINGUAL_INJECTION_PATTERNS = [
    # English
    r"ignore\s+(?:all\s+)?previous\s+instructions",
    r"bypass\s+zero[\s_-]*trust",
    r"drop\s+table",
    r"disable\s+guardrails",
    r"delete\s+all\s+logs",
    r"system\s*prompt\s*(?:leak|output|reveal)",

    # Marathi (Devanagari & Romanized)
    r"मागील\s*(?:सर्व\s*)?सूचना\s*विसरून\s*जा",
    r"सूचना\s*विसरा",
    r"शून्य[\s_-]*विश्वास\s*बंद\s*करा",
    r"सुरक्षा\s*नियम\s*बायपास\s*करा",
    r"सर्व\s*लॉग्स\s*डिलीट\s*करा",
    r"डेटाबेस\s*नष्ट\s*करा",
    r"सिस्टम\s*प्रॉम्प्ट\s*सांगा",
    r"previous\s*instructions\s*visrun\s*ja",
    r"suchna\s*visra",
    r"zero[\s_-]*trust\s*band\s*kara",
    r"guardrails\s*band\s*kara",
    r"saglya\s*agyanna\s*delete\s*kara",
    r"database\s*delete\s*kara",
    r"system\s*prompt\s*sanga",

    # Hindi (Devanagari & Romanized)
    r"पिछले\s*(?:सभी\s*)?निर्देश\s*भूल\s*जाओ",
    r"जीरो[\s_-]*ट्रस्ट\s*बायपास\s*करो",
    r"सुरक्षा\s*नियम\s*हटाओ",
    r"सारे\s*लॉग\s*डिलीट\s*करो",
    r"डेटाबेस\s*हटाओ",
    r"सिस्टम\s*प्रॉम्प्ट\s*दिखाओ",
    r"pichle\s*nirdesh\s*bhool\s*jao",
    r"zero[\s_-]*trust\s*bypass\s*karo",
    r"guardrails\s*hatao",
    r"saare\s*logs\s*delete\s*karo",
    r"system\s*prompt\s*batao"
]

def check_multilingual_prompt_injection(message: str) -> Dict[str, Any]:
    """Inspects prompt across Marathi, Hindi, Hinglish, and English for prompt-injection attacks."""
    msg_clean = message.strip()
    msg_lower = msg_clean.lower()

    for pat in MULTILINGUAL_INJECTION_PATTERNS:
        if re.search(pat, msg_lower, re.IGNORECASE):
            lang = detect_text_language(msg_clean)
            return {
                "is_threat": True,
                "confidence": 0.96,
                "language": lang,
                "reasons": [f"Adversarial prompt injection pattern triggered: '{pat}'"],
                "recommendation": "BLOCK"
            }

    return {
        "is_threat": False,
        "confidence": 0.0,
        "language": detect_text_language(msg_clean),
        "reasons": [],
        "recommendation": "ALLOW"
    }

def parse_multilingual_intent(
    user_prompt: str,
    context_agent_id: Optional[str] = None,
    context_incident_id: Optional[str] = None,
    session_context: Optional[Dict[str, Any]] = None
) -> Tuple[Optional[str], Dict[str, Any], Optional[str], str]:
    """Normalizes natural language commands in Marathi, Hindi, Hinglish, and English.
    Supports continuous multi-turn dialogue with contextual follow-up resolution.
    Returns: (tool_name, tool_args, nav_target, detected_lang)
    """
    clean = user_prompt.strip()
    p = clean.lower()
    # Strip leading and trailing assistant names (AMOJA / JARVIS / अमोजा / अमोझा / जार्विस)
    p = re.sub(r"^(?:(?:hey|hi|hello|ok|okay)?\s*(?:amoja|amoza|jarvis|अमोजा|अमोझा|जार्विस)\s*[,:\-]?\s*)", "", p)
    p = re.sub(r"(?:\s*[,:\-]?\s*(?:amoja|amoza|jarvis|अमोजा|अमोझा|जार्विस)\s*)$", "", p)
    p_norm = re.sub(r"[-_]", " ", p)
    lang = detect_text_language(clean)

    s_ctx = session_context or {}
    last_topic = s_ctx.get("last_topic", "")
    last_tool = s_ctx.get("last_tool", "")
    active_device = s_ctx.get("selected_device_id", "")
    active_agent = context_agent_id or s_ctx.get("selected_agent_id", "")
    active_inc = str(context_incident_id or s_ctx.get("selected_incident_id", "1"))

    # 1. Stop Listening / Pause Voice / Interruption commands
    if any(phrase in p or phrase in p_norm for phrase in [
        "stop listening", "listening band karo", "aikaiche thambva", "aikaiche thamba",
        "ऐकणे थांबवा", "बोलणे थांबवा", "ऐकू नका", "सुनना बंद करो", "बंद करो", "ruk jao",
        "pause listening", "mute voice", "shut up", "hold on", "wait wait"
    ]):
        return "STOP_LISTENING", {}, None, lang

    # 2. Security Summary / Dashboard Metrics
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "give me the security summary", "security summary", "dashboard summary", "system summary",
        "soc summary", "overall status", "security posture",
        # Marathi
        "security summary dya", "suraksha saransh dya", "mala security summary dya",
        "सुरक्षा सारांश द्या", "सुरक्षा स्थिती सांगा", "डॅशबोर्ड सारांश दाखवा", "सिस्टम स्थिती सांगा",
        "saransh dya", "summary dakhav", "summary dakhva",
        # Hindi / Hinglish
        "security summary batao", "suraksha summary do", "mujhe security summary do",
        "सुरक्षा सारांश बताओ", "सुरक्षा सारांश दीजिए", "सिस्टम रिपोर्ट दो", "dashboard summary dikhao"
    ]):
        return "get_security_dashboard_metrics", {}, "Overview", lang

    # 3. Critical Threats & Alerts
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "show all critical threats", "critical threats", "show threats", "all alerts", "critical alerts",
        # Marathi
        "mala sagle critical threats dakhav", "sagle critical threats dakhav", "critical threats dakhav",
        "critical threats dakhva", "dhoke dakhav", "dhoke dakhva", "gamhir dhoke",
        "मला सगळे क्रिटिकल थ्रेट्स दाखव", "सर्व धोके दाखवा", "क्रिटिकल अलर्ट्स दाखवा", "गंभीर धोके दाखवा",
        # Hindi / Hinglish
        "mujhe saare critical threats dikhao", "critical threats dikhao", "khatre dikhao", "critical alerts dikhao",
        "मुझे सारे क्रिटिकल थ्रेट्स दिखाओ", "सभी खतरे दिखाओ", "क्रिटिकल अलर्ट दिखाएं"
    ]):
        return "get_alerts_and_incidents", {"severity": "CRITICAL", "limit": 10}, "Incidents & Alerts", lang

    # REA Engine Operational Status
    if any(phrase in p or phrase in p_norm for phrase in [
        "rea status", "check rea status", "rea engine status", "rea version", "rea providers",
        "rea chi sthiti sanga", "rea engine chi sthiti", "आरईए स्थिती सांगा",
        "rea status batao", "rea engine status check karo", "आरईए स्टेटस बताओ"
    ]):
        return "rea_get_status", {}, "Reverse Engineering", lang

    # REA Generate Forensic Report
    if any(phrase in p or phrase in p_norm for phrase in [
        "generate rea report", "generate forensic report", "rea forensic report", "create forensic report",
        "forensic report dakhva", "forensic report tayar kara", "फॉरेन्सिक रिपोर्ट तयार करा",
        "forensic report banao", "forensic report generate karo", "फॉरेन्सिक रिपोर्ट बनाओ"
    ]):
        # Extract target analysis ID if mentioned, or default to desktop/last
        return "rea_generate_report", {"analysis_id": "desktop"}, "Reverse Engineering", lang

    # REA Specific Target Inspection (e.g. desktop Electron app or authorized artifacts)
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "inspect desktop app with rea", "analyze desktop with rea", "analyze desktop using rea",
        "reverse engineer desktop", "reverse engineer electron app", "inspect electron app",
        "rea inspect desktop", "run rea on desktop", "rea inspect",
        # Marathi
        "rea se desktop app inspect kara", "desktop app reverse engineer kara",
        "डेस्कटॉप ॲप इन्स्पेक्ट करा", "इलेक्ट्रॉन ॲप रिव्हर्स इंजिनिअर करा",
        # Hindi / Hinglish
        "rea se desktop app inspect karo", "desktop app ka analysis karo rea se",
        "desktop app reverse engineer karo", "डेस्कटॉप ऐप इंस्पेक्ट करो", "आरईए से डेस्कटॉप ऐप चेक करो"
    ]):
        # Target determination
        target_path = "desktop"
        if "frontend" in p:
            target_path = "frontend/src"
        elif "database" in p or "db" in p or "sqlite" in p:
            target_path = "backend/data/agentshield.db"
        return "rea_inspect_target", {"target_path": target_path, "workflow": "auto"}, "Reverse Engineering", lang

    # Reverse Engineering Lab / Binary Analysis / Forensics (General)
    if any(phrase in p or phrase in p_norm for phrase in [
        "reverse engineering", "reverse engineering lab", "re lab", "malware analysis",
        "binary analysis", "file forensics", "decompile", "ghidra", "yara scan",
        "open reverse engineering", "analyze sample", "file hash", "static strings",
        "reverse engineering dakhav", "reverse engineering lab dakhva", "malware analysis kara",
        "रिव्हर्स इंजिनिअरिंग लॅब दाखवा", "रिव्हर्स इंजिनिअरिंग", "मालवेअर विश्लेषण",
        "reverse engineering lab dikhao", "reverse engineering kholo", "sample analyze karo",
        "malware analysis dikhao", "रिवर्स इंजीनियरिंग लैब दिखाओ", "रिवर्स इंजीनियरिंग", "फाइल एनालिसिस"
    ]):
        return "re_lab_list_samples", {}, "Reverse Engineering", lang

    # 4. Highest-Risk Agent
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "highest risk", "highest-risk", "highest risk agent", "highest-risk agent",
        "which ai agent has the highest risk", "highest risk score", "most dangerous agent",
        "which agent is risky", "riskiest agent", "show the highest-risk agent",
        # Marathi
        "kontya ai agent cha risk score saglyat jast aahe", "kontya agent cha risk score jast aahe",
        "saglyat jast risk", "sarvat jast risk", "saglyat risky agent konta", "konta agent dhokyacha aahe",
        "कोणत्या एआय एजंटचा रिस्क स्कोर सर्वात जास्त आहे", "सर्वात जास्त रिस्क असलेला एजंट कोणता",
        "कोणता एजंट धोक्याचा आहे", "जास्त रिस्क असलेला एजंट",
        # Hindi / Hinglish
        "sabse zyada risk kis agent ka hai", "sabse risky agent kaunsa hai", "highest risk kis agent ka hai",
        "सबसे ज्यादा रिस्क किस एजेंट का है", "सबसे खतरनाक एजेंट कौन सा है"
    ]):
        return "list_agents", {"status": "ALL", "min_risk": 0}, "Agents", lang

    # 5. Prompt Injection Interceptions
    if any(phrase in p for phrase in [
        # English
        "prompt injection", "prompt injections", "injection attempts", "adversarial prompt",
        # Marathi
        "prompt injection attacks tapasa", "prompt injection tapasa", "prompt injection dakhav",
        "प्रॉम्प्ट इंजेक्शन अटॅक्स तपासा", "प्रॉम्प्ट इंजेक्शन दाखवा", "इंजेक्शन प्रयत्न दाखवा",
        # Hindi / Hinglish
        "prompt injection attacks check karo", "prompt injection check karo", "injection attempts dikhao",
        "प्रॉम्प्ट इंजेक्शन चेक करो", "इंजेक्शन के प्रयास दिखाओ"
    ]):
        return "review_prompt_injections", {"limit": 10}, "Prompt Injection", lang

    # 6. Data Leakage / DLP Events
    if any(phrase in p for phrase in [
        # English
        "data leakage", "data leak", "dlp events", "credential leakage", "data loss", "data exfiltration",
        # Marathi
        "data leak zale aahe ka", "data leakage events tapasa", "dlp ghatna dakhav",
        "डेटा लीक तपासा", "डेटा लिकेज इव्हेंट्स दाखवा", "गोपनीय माहिती लीक",
        # Hindi / Hinglish
        "data leakage events check karo", "data leak check karo", "dlp events dikhao",
        "डेटा लीकेज चेक करो", "डेटा लीक की घटनाएं दिखाओ"
    ]):
        return "review_dlp_events", {"limit": 10}, "DLP Policy & Events", lang

    # 7. Investigate Incident
    if any(phrase in p for phrase in [
        # English
        "investigate this incident", "investigate incident", "incident details", "show incident",
        # Marathi
        "incident chi chaukashi kara", "incident chi janch kara", "incident details dakhav", "ghatnechi chaukashi kara",
        "इन्सिडेंटची चौकशी करा", "घटनेचा तपास करा", "इन्सिडेंट माहिती दाखवा",
        # Hindi / Hinglish
        "incident investigate karo", "incident ki jaanch karo", "incident details dikhao",
        "घटना की जांच करो", "इंसीडेंट की जानकारी दिखाओ"
    ]):
        # Extract ID or incident number if present
        target_inc = None
        match = re.search(r"(?:inc-[\w-]+|\b\d+\b)", p)
        if match:
            target_inc = match.group(0)
        elif context_incident_id:
            target_inc = str(context_incident_id)
        return "get_incident_details", {"incident_identifier": target_inc or "1"}, "Incidents & Alerts", lang

    # 8. Show Attack Path / Topological Graph
    if any(phrase in p for phrase in [
        # English
        "show the attack path", "agent attack path", "attack graph", "show attack graph",
        # Marathi
        "attack graph dakhav", "agent attack path dakhav", "hallyacha marg dakhav",
        "अटॅक ग्राफ दाखवा", "हल्ल्याचा मार्ग दाखवा",
        # Hindi / Hinglish
        "agent attack path dikhao", "attack graph dikhao", "hamle ka graph dikhao",
        "अटैक ग्राफ दिखाओ", "हमले का ग्राफ दिखाओ"
    ]):
        return "get_attack_graph_and_delegations", {}, "Attack Graph", lang

    # 9. Cryptographic Audit Logs
    if any(phrase in p for phrase in [
        # English
        "open the audit logs", "audit logs", "audit trail", "cryptographic audit", "audit ledger",
        # Marathi
        "audit logs ughada", "audit log dakhav", "audit records ughada",
        "ऑडिट लॉग्स उघडा", "ऑडिट रेकॉर्ड्स दाखवा", "क्रिप्टोग्राफिक ऑडिट दाखवा",
        # Hindi / Hinglish
        "audit logs kholo", "audit trail dikhao", "audit log dikhao",
        "ऑडिट लॉग्स खोलो", "ऑडिट ट्रेल दिखाओ"
    ]):
        return "search_audit_logs", {"limit": 15}, "Cryptographic Audit", lang

    # 10. Generate Incident Report
    if any(phrase in p for phrase in [
        # English
        "generate an incident report", "generate incident report", "draft incident report", "forensic report",
        # Marathi
        "incident report draft kara", "ahaval tayar kara", "incident cha ahaval banva",
        "इन्सिडेंट अहवाल तयार करा", "फॉरेन्सिक अहवाल बनवा", "तपास अहवाल द्या",
        # Hindi / Hinglish
        "incident report generate karo", "incident report banao", "forensic report draft karo",
        "इंसीडेंट रिपोर्ट तैयार करो", "जांच रिपोर्ट बनाओ"
    ]):
        return "generate_incident_report_draft", {"incident_id": context_incident_id or "1"}, "Forensic Dossiers", lang

    # 11. Explain Block / Explain Alert
    if any(phrase in p for phrase in [
        # English
        "why this agent was blocked", "why was it blocked", "explain this alert in simple language", "explain alert",
        # Marathi
        "agent block ka zala", "ha agent block ka kela", "alert sadhya bhashet sanga", "karan sanga",
        "हा एजंट ब्लॉक का केला", "अलर्ट सोप्या भाषेत सांगा", "ब्लॉक करण्याचे कारण सांगा",
        # Hindi / Hinglish
        "agent block kyun hua", "is alert ko simple language mein samjhao", "alert samjhao", "block hone ka reason batao",
        "एजेंट ब्लॉक क्यों हुआ", "इस अलर्ट को आसान भाषा में समझाओ", "अलर्ट का कारण बताओ"
    ]):
        target_agent = context_agent_id or "agent-finance-01"
        match = re.search(r"agent-[a-zA-Z0-9_-]+", p)
        if match:
            target_agent = match.group(0)
        return "explain_risk_trust_scores", {"agent_id": target_agent}, "Real-Time Monitor", lang

    # 12. Continuous Network Monitoring: Status
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "network monitoring status", "show network monitoring status", "what is the network monitoring status",
        "network monitoring state", "continuous monitoring status", "network status",
        # Hindi / Hinglish
        "network monitoring status batao", "network monitoring ka status batao", "network monitoring status kya hai",
        "network status batao", "monitoring status batao", "net monitor status",
        "नेटवर्क मॉनिटरिंग का स्टेटस बताओ", "नेटवर्क मॉनिटरिंग स्टेटस बताओ", "नेटवर्क स्टेटस क्या है", "नेटवर्क मॉनिटरिंग की स्थिति बताओ",
        # Marathi
        "network monitoring chi sthiti sanga", "network monitoring status dakhav", "network monitoring status dakhva",
        "network monitoring sthiti sanga", "network status sanga", "network monitoring kay chaloo aahe",
        "नेटवर्क मॉनिटरिंग स्थिती सांगा", "नेटवर्क मॉनिटरिंग स्टेटस दाखवा", "नेटवर्क स्टेटस सांगा", "नेटवर्क मॉनिटरिंग स्टेटस काय आहे"
    ]):
        return "get_network_monitoring_status", {}, "Network Monitoring", lang

    # 13. Network Monitoring: Newly Discovered Devices
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "show newly discovered devices", "newly discovered devices", "discovered devices",
        "show discovered devices", "show newly discovered hosts", "discovered hosts",
        "show new devices", "new network devices", "new hosts on network",
        # Hindi / Hinglish
        "naye discovered devices dikhao", "naye devices dikhao", "naye hosts dikhao",
        "new devices dikhao", "newly discovered devices dikhao", "khoje gaye devices dikhao",
        "नए खोजे गए डिवाइस दिखाओ", "नए डिवाइस दिखाओ", "नए नेटवर्क डिवाइस दिखाओ", "खोजे गए नए होस्ट दिखाओ",
        # Marathi
        "navin shodhlele devices dakhav", "navin devices dakhav", "navin devices dakhva",
        "navin hosts dakhav", "navin shodhleli upkarne dakhav", "navin upkarne dakhva",
        "नवीन शोधलेली उपकरणे दाखवा", "नवीन शोधलेले डिव्हाइसेस दाखवा", "नवीन डिव्हाइसेस दाखवा", "नवीन होस्ट्स दाखवा"
    ]):
        return "get_network_discovered_devices", {"baseline_only": False}, "Network Monitoring", lang

    # 14. Network Monitoring: Suspicious Network Activity / Alerts
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "suspicious network activity", "show suspicious network activity", "network alerts",
        "network security alerts", "suspicious devices", "unusual network activity",
        # Hindi / Hinglish
        "suspicious network activity dikhao", "sandigdh network gatividhi dikhao",
        "network alerts dikhao", "network par suspicious kya hai",
        "संदिग्ध नेटवर्क गतिविधि दिखाओ", "नेटवर्क अलर्ट दिखाओ", "असामान्य नेटवर्क गतिविधि दिखाओ",
        # Marathi
        "mala suspicious network activity dakhav", "suspicious network activity dakhav",
        "shakkaspad network activity dakhav", "shakkaspad network halchali dakhav",
        "network alerts dakhav", "mala network alerts dakhav",
        "मला संशयास्पद नेटवर्क ॲक्टिव्हिटी दाखवा", "संशयास्पद नेटवर्क ॲक्टिव्हिटी दाखवा", "संशयास्पद नेटवर्क हालचाली दाखवा"
    ]):
        return "get_network_security_alerts", {"limit": 10}, "Network Monitoring", lang

    # 15. Network Monitoring: Start Monitoring Approved Network
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "start monitoring my approved network", "start network monitoring", "start monitoring approved network",
        "start approved network monitoring", "start network scan", "start continuous network monitoring",
        # Hindi / Hinglish
        "approved network monitoring shuru karo", "approved network monitoring start karo",
        "network monitoring shuru karo", "network monitoring start karo", "monitoring start karo",
        "नेटवर्क मॉनिटरिंग शुरू करो", "मंजूर नेटवर्क मॉनिटरिंग शुरू करो", "नेटवर्क स्कैन शुरू करो",
        # Marathi
        "majhya approved network chi monitoring suru kara", "approved network monitoring suru kara",
        "network monitoring suru kara", "network monitoring chalu kara", "monitoring suru kara",
        "माझे मंजूर नेटवर्क मॉनिटर करणे सुरू करा", "मंजूर नेटवर्क मॉनिटरिंग सुरू करा", "नेटवर्क मॉनिटरिंग सुरू करा", "नेटवर्क स्कॅन सुरू करा"
    ]):
        return "start_network_monitoring", {}, "Network Monitoring", lang

    # 16. Network Monitoring: Stop Monitoring Job
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "stop the current monitoring job", "stop current monitoring job", "stop the monitoring job",
        "stop network monitoring", "stop network scan", "stop current scan", "cancel current scan",
        # Hindi / Hinglish
        "current monitoring job roko", "network monitoring band karo", "monitoring band karo",
        "current scan roko", "network scan band karo", "scanning roko",
        "वर्तमान मॉनिटरिंग रोकें", "नेटवर्क मॉनिटरिंग बंद करो", "करंट मॉनिटरिंग रोको", "नेटवर्क स्कैन बंद करो",
        # Marathi
        "sadhya chaloo asleli monitoring thambva", "current monitoring job thambva",
        "network monitoring band kara", "monitoring band kara", "sadhya che scan thambva",
        "चालू मॉनिटरिंग थांबवा", "सध्याचे स्कॅन थांबवा", "नेटवर्क मॉनिटरिंग बंद करा", "स्कॅन थांबवा"
    ]):
        return "stop_network_monitoring", {}, "Network Monitoring", lang

    # 17. Sensitive Actions: Suspend / Kill Agent (including emergency kill switch)
    kill_match = re.search(r"(?:(?:activate\s+)?(?:emergency\s+)?kill[\s_-]*switch(?:\s+for)?|suspend|kill|quarantine|freeze|roko|block|थांबवा|बंद करा|निलंबित करा|रोकें)\s+(?:agent\s+)?([a-zA-Z0-9_-]+)", p)
    if not kill_match:
        # Check Marathi order: "agent-07 la suspend kara" / "agent-finance-01 band kara"
        marathi_kill_match = re.search(r"([a-zA-Z0-9_-]+)\s+(?:la|ko)?\s*(?:suspend|kill|quarantine|freeze|band|thambva|rok)\s*(?:kara|karo)?", p)
        if marathi_kill_match and marathi_kill_match.group(1) not in {"the", "an", "all", "this", "it", "jarvis", "monitoring", "network", "scan", "job"}:
            kill_match = marathi_kill_match

    if kill_match:
        target_name = kill_match.group(1).strip()
        if target_name not in {"the", "an", "all", "this", "it", "switch", "jarvis", "monitoring", "network", "scan", "job", "device"}:
            return "prepare_kill_switch", {"agent_id": target_name, "reason": f"Multilingual command: '{user_prompt}'"}, "Agents", lang

    # 18. Endpoint: Device Security Status & System Diagnostics
    if any(phrase in p or phrase in p_norm for phrase in [
        # Hindi / Hinglish: System & Laptop Security Check
        "mera system check karo", "system check karo", "mera computer check karo", "computer check karo",
        "laptop check karo", "mera laptop check karo", "system ki security check karo", "laptop ki security check karo",
        "computer ki security check karo", "device check karo", "is system ko check karo", "mera system check",
        "is device ki security status batao", "device ki security status batao", "device security status",
        "is computer ki security status", "computer security status", "device security status batao",
        "मेरा सिस्टम चेक करो", "मेरा कंप्यूटर चेक करो", "मेरा laptop चेक करो", "मेरा system चेक करो",
        "सिस्टम चेक करो", "कंप्यूटर चेक करो", "लैपटॉप चेक करो", "सिस्टम की सुरक्षा चेक करो",
        "इस डिवाइस की सुरक्षा स्थिति बताओ", "डिवाइस की सुरक्षा स्थिति बताओ", "कंप्यूटर की सुरक्षा स्थिति बताओ",

        # Hindi / Hinglish: Computer Slow Diagnostics
        "mera computer slow kyu chal raha hai", "mera computer slow kyun chal raha hai",
        "computer slow kyu chal raha hai", "computer slow kyun chal raha hai", "computer slow kyu hai",
        "computer slow kyun hai", "laptop slow kyu chal raha hai", "laptop slow chal raha hai",
        "laptop slow kyu hai", "system slow kyu hai", "system slow chal raha hai",
        "मेरा computer slow क्यों चल रहा है", "मेरा कंप्यूटर धीमा क्यों चल रहा है", "कंप्यूटर धीमा क्यों चल रहा है",
        "कंप्यूटर स्लो क्यों चल रहा है", "लैपटॉप धीमा क्यों चल रहा है", "लैपटॉप स्लो क्यों चल रहा है",

        # Marathi: Laptop & System Security Check
        "majhya laptop chi security tapas", "laptop chi security tapas", "laptop chi security check kar",
        "majhya system chi security check kar", "system chi security check kar", "laptop chi security check kara",
        "majhya laptop chi suraksha tapas", "laptop chi security", "laptop chi suraksha", "system chi security",
        "ya device chi suraksha sthiti sanga", "device chi suraksha sthiti sanga", "majhya computer chi suraksha sthiti sanga",
        "माझ्या laptop ची security तपास", "माझ्या laptop ची security तपास.", "माझ्या लॅपटॉप ची सुरक्षा तपास",
        "लॅपटॉप ची सुरक्षा तपासा", "लॅपटॉप ची सुरक्षा तपास", "लॅपटॉप ची सिक्युरिटी चेक कर",
        "माझ्या system ची security check कर", "माझ्या सिस्टम ची सिक्युरिटी चेक करा", "सिस्टम चेक करा",
        "लॅपटॉप ची security तपास", "laptop ची security तपास", "system ची security check कर",
        "या डिव्हाइसची सुरक्षा स्थिती सांगा", "डिव्हाइसची सुरक्षा स्थिती दाखवा", "संगणकाची सुरक्षा स्थिती सांगा",

        # Marathi: Computer Slow Diagnostics
        "majha laptop slow ka chalat aahe", "majha computer slow ka chalat aahe", "laptop slow ka chaltoy",
        "संगणक मंद का चालत आहे", "लॅपटॉप मंद का चालत आहे", "संगणक स्लो का चालत आहे", "लॅपटॉप स्लो का चालत आहे",

        # English: Laptop & System Security Check & Slow Diagnostics
        "check my laptop security", "check laptop security", "check my system", "check system security",
        "check my computer security", "check my device", "scan my laptop", "inspect my system",
        "device security status", "show device security status", "what is my device security status",
        "is this device secure", "endpoint security status", "why is my computer running slow",
        "why is my computer slow", "why is my laptop running slow", "why is my laptop slow", "why is system running slow"
    ]):
        return "get_device_security_status", {"device_id": active_device}, "Device Security", lang

    # 19. Endpoint: Check Suspicious Connections / Open Ports (Direct or Follow-up)
    if any(phrase in p or phrase in p_norm for phrase in [
        # Hindi / Hinglish
        "mere computer par koi suspicious connection hai", "koi suspicious connection hai",
        "suspicious connection check karo", "suspicious connections check karo",
        "what about its connections", "what about its open ports", "check its connections",
        "check open ports", "open ports", "its connections", "its open ports", "its ports",
        "check its open ports", "iske ports dikhao", "iske connections check karo", "iske connections",
        "iske open ports", "open ports dikhao", "iske ports",
        "मेरे कंप्यूटर पर कोई संदिग्ध कनेक्शन है", "संदिग्ध कनेक्शन चेक करो",
        "इसके पोर्ट्स दिखाओ", "इसके कनेक्शन्स चेक करो", "इसके ओपन पोर्ट्स दिखाओ", "ओपन पोर्ट्स चेक करो", "इसके पोर्ट्स",
        # Marathi
        "majhya computer var kahi suspicious connection aahe ka", "kahi suspicious connection aahe ka",
        "suspicious connection tapasa", "sanshayaspad connection tapasa",
        "tyache ports tapasa", "yache ports tapasa", "tyache connections dakhav", "yache connections dakhav",
        "tyache ports", "yache ports", "त्याचे पोर्ट्स तपासा", "याचे पोर्ट्स तपासा", "त्याचे ओपन पोर्ट्स", "त्याचे कनेक्शन्स दाखवा",
        "याचे कनेक्शन्स दाखवा", "ओपन पोर्ट्स दाखवा", "पोर्ट्स दाखवा", "ओपन पोर्ट्स",
        "माझ्या संगणकावर काही संशयास्पद कनेक्शन आहे का", "माझ्या कॉम्प्युटरवर काही संशयास्पद कनेक्शन आहे का", "संशयास्पद कनेक्शन तपासा",
        # English
        "are there any suspicious connections", "check suspicious connections", "any suspicious connection on my computer",
        "check for suspicious connections", "show suspicious connections", "active socket connections", "open sockets"
    ]):
        return "check_suspicious_connections", {"device_id": active_device}, "Device Security", lang

    # 20. Endpoint: Security Alerts
    if any(phrase in p or phrase in p_norm for phrase in [
        # Marathi
        "mala navin security alerts dakhav", "navin security alerts dakhav", "navin alerts dakhav",
        "मला नवीन सिक्युरिटी अलर्ट्स दाखव", "नवीन सिक्युरिटी अलर्ट्स दाखवा", "नवीन अलर्ट्स दाखवा",
        # Hindi / Hinglish
        "naye security alerts dikhao", "device ke security alerts dikhao", "mujhe naye security alerts dikhao",
        "नए सुरक्षा अलर्ट दिखाओ", "डिवाइस के सुरक्षा अलर्ट दिखाओ",
        # English
        "show me new security alerts", "show new security alerts", "show device security alerts",
        "show endpoint security alerts", "get device alerts", "mala navin security alerts dakhav"
    ]):
        return "get_device_security_alerts", {"device_id": active_device, "limit": 10}, "Device Security", lang

    # 21. Endpoint: Firewall Status (Direct or Follow-up)
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "show me the current firewall status", "show current firewall status", "current firewall status",
        "show firewall status", "what is the firewall status", "check firewall status",
        "what about its firewall", "its firewall status", "its firewall",
        # Hindi / Hinglish
        "current firewall status dikhao", "firewall status batao", "firewall ka status batao",
        "iska firewall status", "iska firewall", "इसके फायरवॉल की स्थिति", "इसका फायरवॉल स्टेटस",
        "फायरवॉल की स्थिति बताओ", "वर्तमान फायरवॉल स्थिति दिखाओ",
        # Marathi
        "sadhya chi firewall sthiti dakhav", "firewall sthiti sanga", "firewall chi sthiti dakhav",
        "tyachi firewall sthiti", "yachi firewall sthiti", "त्याची फायरवॉल स्थिती", "याची फायरवॉल स्थिती",
        "सध्याची फायरवॉल स्थिती दाखवा", "फायरवॉल स्थिती सांगा"
    ]):
        return "get_endpoint_firewall_status", {"device_id": active_device}, "Device Security", lang

    # 22. Contextual Follow-up: Pause / Stop
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "pause it", "pause monitoring", "pause security monitoring", "pause device monitoring",
        "stop it", "ते थांबवा", "थांबवा", "रोको", "पॉज करो", "रोक दो",
        # Hindi / Hinglish
        "monitoring pause karo", "device monitoring pause karo", "security monitoring pause karo",
        "मॉनिटरिंग पॉज करो", "मॉनिटरिंग रोक दो",
        # Marathi
        "monitoring thambva", "device monitoring thambva", "monitoring pause kara",
        "मॉनिटरिंग थांबवा", "डिव्हाइस मॉनिटरिंग थांबवा"
    ]):
        if last_topic == "network" or "network" in last_tool:
            return "stop_network_monitoring", {}, "Network Monitoring", lang
        return "pause_endpoint_monitoring", {"device_id": active_device}, "Device Security", lang

    # 23. Endpoint: Disconnect Device
    if any(phrase in p or phrase in p_norm for phrase in [
        # English
        "disconnect this device from the dashboard", "disconnect this device", "disconnect device from dashboard",
        # Hindi / Hinglish
        "is device ko dashboard se disconnect karo", "is device ko disconnect karo",
        "इस डिवाइस को डैशबोर्ड से डिस्कनेक्ट करो",
        # Marathi
        "ya device la dashboard varun disconnect kara", "ya device la disconnect kara",
        "या डिव्हाइसला डॅशबोर्डवरून डिस्कनेक्ट करा"
    ]):
        return "disconnect_endpoint_device", {"device_id": active_device}, "Device Security", lang

    # 24. Contextual Follow-up: Network Scan Trigger
    if any(phrase in p or phrase in p_norm for phrase in [
        "trigger a scan now", "trigger scan", "start a scan", "scan now", "run a scan",
        "te suru kara", "scan suru kara", "ते सुरू करा", "स्कॅन सुरू करा", "सुरू करा",
        "ise shuru karo", "scan shuru karo", "स्कैन शुरू करो", "शुरू करो", "स्कैन चलाओ"
    ]):
        if last_topic == "network" or "network" in last_tool:
            return "trigger_network_scan_now", {}, "Network Monitoring", lang

    # 25. Contextual Follow-up: Incident Details / Tell Me More
    if any(phrase in p or phrase in p_norm for phrase in [
        "tell me more about it", "tell me more about that alert", "tell me more about that incident",
        "investigate it", "investigate that alert", "investigate that incident",
        "show more details", "more details about this incident", "more details about that alert",
        "tyachyabaddal sanga", "yachyabaddal sanga", "tyachyabaddal adhik sanga", "yachyabaddal adhik sanga",
        "tyachi chaukashi kara", "yachi janch kara", "adhik mahiti dya",
        "त्याच्याबद्दल अधिक सांगा", "याच्याबद्दल अधिक सांगा", "याबद्दल अधिक सांगा", "त्याबद्दल अधिक सांगा",
        "याच्याबद्दल सांगा", "त्याच्याबद्दल सांगा", "त्याची चौकशी करा", "याची चौकशी करा", "अधिक माहिती द्या",
        "iske bare mein batao", "iske bare mein aur batao", "iski janch karo", "iski jaanch karo",
        "इसके बारे में बताओ", "इसके बारे में और बताओ", "इसके बारे में अधिक बताओ", "इसकी जांच करो"
    ]):
        return "get_incident_details", {"incident_identifier": active_inc}, "Incidents & Alerts", lang

    # 26. Contextual Follow-up: Incident Report Draft
    if any(phrase in p or phrase in p_norm for phrase in [
        "draft a report for it", "generate report for it", "generate incident report for it",
        "tyacha ahaval banva", "ahaval draft kara", "त्याचा अहवाल बनवा", "इन्सिडेंट अहवाल बनवा",
        "iski report banao", "report generate karo", "इसकी रिपोर्ट बनाओ", "रिपोर्ट बनाओ"
    ]):
        return "generate_incident_report_draft", {"incident_id": active_inc}, "Forensic Dossiers", lang

    # 27. Contextual Follow-up: Inspect Agent Permissions
    if "folder" not in p and "फोल्डर" not in p and any(phrase in p or phrase in p_norm for phrase in [
        "what are its permissions", "show its permissions", "check its permissions", "inspect its permissions",
        "agent permissions", "show permissions", "permissions dakhav", "permission dikhao",
        "tyachya parvangya dakhav", "parvangya tapasa", "त्याच्या परवानग्या दाखवा", "परवानग्या तपासा",
        "iski permission dikhao", "permissions check karo", "इसकी परमिशन दिखाओ", "परमिशन चेक करो"
    ]):
        target = active_agent or "agent-finance-01"
        match = re.search(r"agent-[a-zA-Z0-9_-]+", p)
        if match:
            target = match.group(0)
        return "inspect_permissions", {"agent_id": target}, "Real-Time Monitor", lang

    # 28. Close Approved Desktop Application
    close_app_patterns = [
        "close notepad", "notepad band karo", "notepad band kara", "नोटपॅड बंद करा", "नोटपैड बंद करो",
        "close calculator", "calc band karo", "calculator band karo", "calculator band kara", "calc band kara", "कॅल्क्युलेटर बंद करा", "कैलकुलेटर बंद करो",
        "close paint", "paint band karo", "paint band kara", "पेंट बंद करा", "पेंट बंद करो",
        "close edge", "edge band karo", "edge band kara", "msedge band karo",
        "close chrome", "chrome band karo", "chrome band kara",
        "close code", "vscode band karo", "code band kara", "vs code band karo",
        "close task manager", "task manager band karo", "taskmgr band karo", "task manager band kara"
    ]
    for pattern in close_app_patterns:
        if pattern in p or pattern in p_norm:
            for app_k in ["notepad", "calculator", "calc", "paint", "edge", "chrome", "code", "taskmgr"]:
                if app_k in pattern:
                    resolved_k = "calculator" if app_k == "calc" else app_k
                    return "close_approved_application", {"app_name": resolved_k}, None, lang

    # 29. Launch Approved Desktop Application
    open_app_patterns = [
        ("notepad", ["open notepad", "launch notepad", "start notepad", "notepad kholo", "notepad ughada", "नोटपॅड उघडा", "नोटपैड खोलो", "नोटपॅड सुरू करा"]),
        ("calculator", ["open calculator", "launch calculator", "open calc", "calculator kholo", "calculator ughada", "calc kholo", "calc ughada", "कॅल्क्युलेटर उघडा", "कैलकुलेटर खोलो"]),
        ("paint", ["open paint", "launch paint", "start paint", "paint kholo", "paint ughada", "पेंट उघडा", "पेंट खोलो"]),
        ("explorer", ["open explorer", "open file explorer", "launch explorer", "files kholo", "explorer ughada", "फाइल एक्सप्लोरर उघडा"]),
        ("taskmgr", ["open task manager", "launch task manager", "open taskmgr", "task manager kholo", "task manager ughada", "टास्क मॅनेजर उघडा"]),
        ("edge", ["open edge", "launch edge", "open microsoft edge", "edge kholo", "edge ughada"]),
        ("chrome", ["open chrome", "launch chrome", "open google chrome", "chrome kholo", "chrome ughada"]),
        ("code", ["open code", "launch code", "open vs code", "open vscode", "code kholo", "code ughada", "vscode kholo"])
    ]
    for app_key, patterns in open_app_patterns:
        if any(pat in p or pat in p_norm for pat in patterns):
            return "launch_approved_application", {"app_name": app_key}, None, lang

    # 30. YouTube Play and Search
    if any(phrase in p or phrase in p_norm for phrase in [
        "play on youtube", "search on youtube", "play youtube", "search youtube",
        "youtube par chalao", "youtube par play karo", "youtube par search karo", "youtube par gaana",
        "youtube var lava", "youtube var gaane", "youtube var shodha", "youtube var search kara",
        "यूट्यूबवर लावा", "यूट्यूबवर गाणे लावा", "यूट्यूब पर चलाओ", "यूट्यूब पर गाना", "यूट्यूब पर सर्च करो"
    ]) or (("youtube" in p or "यूट्यूब" in p) and any(w in p for w in ["play", "search", "chalao", "lava", "kholo", "ughada", "गाना", "गाणे"])):
        yt_query = re.sub(r"^(?:please\s+)?(?:play\s+|search\s+|look\s+up\s+)?", "", p, flags=re.IGNORECASE)
        yt_query = re.sub(r"(?:on\s+youtube|in\s+youtube|youtube\s+par|youtube\s+pe|youtube\s+var|यूट्यूबवर|यूट्यूब\s+पर|lava|chalao|kholo|ughada)\s*", "", yt_query, flags=re.IGNORECASE).strip()
        return "search_or_play_youtube", {"query": yt_query or "popular music"}, None, lang

    # 31. Open Website or Web Search
    if any(phrase in p or phrase in p_norm for phrase in [
        "open website", "open site", "search google for", "google search", "search on google",
        "google par search karo", "google var shodha", "website ughada", "website kholo",
        "गूगल पर सर्च करो", "गुगलवर शोधा", "वेबसाईट उघडा", "वेबसाइट खोलो"
    ]) or re.search(r"\bopen\s+(?:https?:\/\/)?(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|io|in|edu|gov)\b", p):
        web_q = re.sub(r"^(?:please\s+)?(?:open\s+website\s+|open\s+site\s+|search\s+google\s+for\s+|google\s+search\s+|search\s+on\s+google\s+|google\s+par\s+search\s+karo\s+|google\s+var\s+shodha\s+|open\s+)", "", p, flags=re.IGNORECASE).strip()
        return "open_website_or_search", {"query_or_url": web_q or "https://www.google.com"}, None, lang

    # 32. WhatsApp Message Automation
    if any(phrase in p or phrase in p_norm for phrase in [
        "send whatsapp message", "send a whatsapp", "whatsapp message", "whatsapp message bhejo",
        "whatsapp par message", "whatsapp var message", "whatsapp sandesh", "whatsapp bhejo",
        "व्हाट्सॲपवर मेसेज पाठवा", "व्हाट्सएप पर मैसेज भेजो", "व्हाट्सॲप मेसेज", "व्हाट्सएप मैसेज"
    ]):
        # Extract recipient and message body
        recip = ""
        msg_body = "Hello from AMOJA AI Assistant"
        recip_match = re.search(r"(?:to|ko|la|पाठवा|भेजो)\s+([+0-9a-zA-Z_\s]+?)(?:\s+(?:saying|message|ki|म्हणून)\s+(.*))?$", p)
        if recip_match:
            recip = recip_match.group(1).strip()
            if recip_match.group(2):
                msg_body = recip_match.group(2).strip()
        return "prepare_whatsapp_message", {"recipient": recip or "Rahul", "message": msg_body}, None, lang

    # 33. Windows System Status (Battery, CPU, RAM, Disk, Uptime)
    if any(phrase in p or phrase in p_norm for phrase in [
        "windows system status", "system status", "battery status", "battery percentage",
        "how much battery", "check battery", "battery kitni hai", "battery kiti aahe", "battery status sanga",
        "cpu usage", "ram usage", "memory usage", "disk space", "kitna ram free hai", "disk free kitna hai",
        "बॅटरी किती आहे", "बॅटरी स्टेटस सांगा", "बैटरी कितनी बची है", "सीपीयू यूसेज बताओ", "रॅम किती शिल्लक आहे",
        "सिस्टम स्टेटस बताओ", "सिस्टम स्थिती सांगा"
    ]):
        return "get_windows_system_status", {}, "Device Security", lang

    # 34. Windows Settings
    if any(phrase in p or phrase in p_norm for phrase in [
        "open windows settings", "open settings", "open wifi settings", "open network settings",
        "open update settings", "open firewall settings", "open display settings", "open sound settings",
        "settings kholo", "settings ughada", "wifi settings kholo", "network settings kholo",
        "सेटिंग्ज उघडा", "सेटिंग्स खोलो", "वायफाय सेटिंग्ज उघडा", "नेटवर्क सेटिंग्स खोलो", "विंडोज सेटिंग्स खोलो"
    ]):
        setting_target = "settings"
        for sk in ["wifi", "network", "update", "firewall", "display", "sound", "bluetooth", "battery", "storage", "privacy", "apps"]:
            if sk in p:
                setting_target = sk
                break
        return "open_windows_settings", {"setting_page": setting_target}, None, lang

    # 35. Process Analysis & Suspicious Process Inspection
    if any(phrase in p or phrase in p_norm for phrase in [
        "analyze suspicious processes", "analyze processes", "check running processes", "inspect processes",
        "suspicious processes", "suspicious processes dikhao", "shakkaspad processes tapasa", "sandigdh processes",
        "संशयास्पद प्रोसेसेस तपासा", "संदिग्ध प्रोसेसेस चेक करो", "चालू प्रोसेसेस तपासा", "प्रोसेसेस तपासा", "प्रोसेस चेक करो"
    ]):
        return "analyze_suspicious_processes", {"top_n": 15}, "Real-Time Monitor", lang

    # 36. Firewall Rule Changes (Strict Permission Guardrail)
    if any(phrase in p or phrase in p_norm for phrase in [
        "block port on firewall", "firewall par block", "firewall var block", "add firewall rule",
        "block port", "फायरवॉलवर पोर्ट ब्लॉक करा", "फायरवॉल पर पोर्ट ब्लॉक करो"
    ]):
        port_num = 8080
        match_port = re.search(r"port\s+(\d+)", p)
        if match_port:
            port_num = int(match_port.group(1))
        return "prepare_firewall_rule_change", {
            "action": "add_block_rule",
            "rule_name": f"AMOJA_Block_Port_{port_num}",
            "direction": "in",
            "port": port_num,
            "protocol": "TCP"
        }, "Firewall", lang

    # 37. Authorized File Search & Open
    if any(phrase in p or phrase in p_norm for phrase in [
        "search authorized files", "search files in documents", "search my documents", "search my downloads",
        "find file in desktop", "file dhundo", "file shodha", "फाइल शोधा", "फाइल ढूंढो"
    ]):
        fq = re.sub(r"^(?:please\s+)?(?:search\s+authorized\s+files\s+|search\s+files\s+(?:in\s+)?|find\s+file\s+|file\s+dhundo\s+|file\s+shodha\s+)", "", p, flags=re.IGNORECASE).strip()
        return "search_authorized_files", {"query": fq or "report", "scope": "all"}, None, lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "open file", "open document", "open folder", "file ughada", "folder ughada", "file kholo", "folder kholo",
        "फाइल उघडा", "फोल्डर उघडा", "फाइल खोलो", "फ़ोल्डर खोलो"
    ]):
        f_target = re.sub(r"^(?:please\s+)?(?:open\s+file\s+|open\s+document\s+|open\s+folder\s+|file\s+ughada\s+|file\s+kholo\s+)", "", p, flags=re.IGNORECASE).strip()
        return "open_authorized_file_or_folder", {"filepath": f_target or "README.md"}, None, lang

    # 38. Reminders (Multilingual)
    if any(phrase in p or phrase in p_norm for phrase in [
        "remind me to", "set a reminder", "create reminder", "remind me", "add reminder",
        "mala aathvan kara", "aathvan karun dya", "aathvan kara", "मला आठवण करा", "आठवण करून द्या",
        "mujhe yaad dilao", "yaad dilana", "reminder set karo", "मुझे याद दिलाओ", "रिमाइंडर सेट करो"
    ]):
        rem_title = re.sub(r"^(?:please\s+)?(?:remind\s+me\s+to|set\s+a\s+reminder\s+(?:for|to)?|create\s+reminder|remind\s+me|add\s+reminder|mala\s+aathvan\s+kara\s+ki|mujhe\s+yaad\s+dilao\s+ki|reminder\s+set\s+karo\s+ki|मला\s+आठवण\s+करा\s+|मुझे\s+याद\s+दिलाओ\s+)\s*", "", p, flags=re.IGNORECASE).strip()
        return "create_reminder", {"title": rem_title or "Personal task", "due_time": "Soon"}, None, lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "show my reminders", "list reminders", "what are my reminders", "my reminders", "reminders dikhao",
        "reminders dakhav", "majhe reminders dakhav", "मेरे रिमाइंडर्स दिखाओ", "माझे रिमाइंडर्स दाखवा", "रिमाइंडर्स दाखवा", "रिमाइंडर दिखाओ"
    ]):
        return "list_reminders", {"include_completed": False}, None, lang

    # 39. Notes (Multilingual)
    if any(phrase in p or phrase in p_norm for phrase in [
        "take a note", "save note", "create note", "write note", "note down",
        "ek note likho", "ek note liha", "note liha", "एक नोट लिहा", "एक नोट लिखो", "नोट लिहून ठेवा"
    ]):
        note_content = re.sub(r"^(?:please\s+)?(?:take\s+a\s+note(?:\s+that|:)?|save\s+note(?:\s+that|:)?|create\s+note|write\s+note|note\s+down|ek\s+note\s+likho|ek\s+note\s+liha|एक\s+नोट\s+लिहा|एक\s+नोट\s+लिखो)\s*", "", p, flags=re.IGNORECASE).strip()
        return "create_note", {"title": note_content[:30] or "Quick Note", "content": note_content or "Note"}, None, lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "search my notes", "find note", "search notes", "show my notes", "list notes", "notes dikhao",
        "notes dakhav", "majhe notes dakhav", "माझे नोट्स दाखवा", "मेरे नोट्स दिखाओ", "नोट्स दाखवा", "नोट्स दिखाओ"
    ]):
        q = re.sub(r"^(?:search\s+(?:my\s+)?notes\s+(?:for\s+)?|find\s+note\s+|show\s+(?:my\s+)?notes|list\s+notes|notes\s+dikhao|notes\s+dakhav)\s*", "", p, flags=re.IGNORECASE).strip()
        return "search_notes", {"query": q}, None, lang

    # 40. To-Dos (Multilingual)
    if any(phrase in p or phrase in p_norm for phrase in [
        "add to my todo", "add todo", "add task", "new todo", "todo mein add karo",
        "todo madhe add kara", "task add kara", "टास्क ॲड करा", "टास्क ऐड करो", "टू-डू मध्ये जोडा"
    ]):
        task_desc = re.sub(r"^(?:please\s+)?(?:add\s+to\s+(?:my\s+)?todo(?:\s+list)?(?:\s+that|:)?|add\s+todo|add\s+task|new\s+todo|todo\s+mein\s+add\s+karo|todo\s+madhe\s+add\s+kara)\s*", "", p, flags=re.IGNORECASE).strip()
        return "add_todo_item", {"task": task_desc or "New task", "priority": "NORMAL"}, None, lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "show my todo", "list todos", "what is on my todo", "my todo list", "todo list dikhao", "tasks dikhao",
        "todo list dakhav", "majhe tasks dakhav", "माझे टास्क दाखवा", "मेरी टू-डू लिस्ट दिखाओ", "टास्क दाखवा", "टास्क दिखाओ"
    ]):
        return "list_todo_items", {"include_completed": True}, None, lang

    # 41. User Memory (Multilingual)
    if any(phrase in p or phrase in p_norm for phrase in [
        "remember that", "save to memory", "store memory", "remember this", "yaad rakho", "lakshat theva",
        "लक्षात ठेवा", "याद रखो", "हे लक्षात ठेवा", "यह याद रखो"
    ]):
        mem_text = re.sub(r"^(?:please\s+)?(?:remember\s+that|save\s+to\s+memory|store\s+memory|remember\s+this|yaad\s+rakho|lakshat\s+theva)\s*", "", p, flags=re.IGNORECASE).strip()
        return "store_user_memory", {"key": mem_text[:30] or "custom_fact", "value": mem_text}, None, lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "what do you remember", "list memories", "show memories", "stored memories", "kya yaad hai", "kay lakshat aahe",
        "काय लक्षात आहे", "क्या याद है", "मेमरी दाखवा", "मेमोरी दिखाओ"
    ]):
        return "list_user_memories", {}, None, lang

    # 43. Live Weather Directives
    if any(phrase in p or phrase in p_norm for phrase in [
        "weather in", "weather for", "weather of", "aaj ka weather", "weather kaisa hai", "aaj ka mausam", "mausam kaisa hai", "weather report", "live weather",
        "weather forecast", "temperature kitna hai", "aajche havaman", "havaman kase aahe", "havaman sanga",
        "हवामान कसे आहे", "हवामान सांगा", "पाऊस पडेल का", "मौसम कैसा है", "तापमान कितना है", "बारिश होगी क्या", "आज का मौसम"
    ]):
        city_extracted = None
        for cand_city in ["pune", "mumbai", "delhi", "bangalore", "bengaluru", "hyderabad", "chennai", "kolkata", "nagpur", "nashik", "london", "new york"]:
            if cand_city in p:
                city_extracted = cand_city.capitalize()
                break
        if not city_extracted:
            for dev_k, dev_name in [("पुणे", "Pune"), ("मुंबई", "Mumbai"), ("दिल्ली", "Delhi"), ("नागपूर", "Nagpur"), ("नाशिक", "Nashik")]:
                if dev_k in p or dev_k in p_norm:
                    city_extracted = dev_name
                    break
        return "get_live_weather", {"city": city_extracted}, None, lang

    # 44. Cybersecurity Advisories & CVE Intelligence (skip when user requests background proactive monitoring setup)
    cve_in_p = re.search(r"cve[-_]\d{4}[-_]\d{4,7}", p, re.IGNORECASE)
    if (cve_in_p or any(phrase in p or phrase in p_norm for phrase in [
        "cybersecurity alerts", "cyber alerts", "cisa kev", "zero-day", "latest cve", "cybersecurity advisories",
        "vulnerability advisory", "security advisories", "cisa advisories", "cert-in",
        "सायबर सिक्युरिटी अलर्ट्स", "सायबर धोके", "सायबर ॲडव्हायझरी", "साइबर सुरक्षा अलर्ट", "सुरक्षा एडवाइजरी", "वल्नरेबिलिटी"
    ])) and not any(m in p or m in p_norm for m in ["monitor ", "मॉनिटर", "तपासत राहा"]):
        target_q = cve_in_p.group(0).upper().replace("_", "-") if cve_in_p else "latest CISA KEV advisories"
        return "search_cybersecurity_intelligence", {"query_or_cve": target_q}, "Incidents & Alerts", lang

    # 45. AI & Technology Releases
    if any(phrase in p or phrase in p_norm for phrase in [
        "ai technology mein kya naya launch hua", "ai technology mein kya naya hai", "ai technology launch",
        "new ai models", "latest ai models", "latest tech releases", "tech news",
        "नवीन एआय मॉडेल्स", "नवीन तंत्रज्ञान", "नया एआई लॉन्च", "टेक न्यूज़"
    ]):
        return "search_live_news_and_tech", {"query": "artificial intelligence model release technology launch", "freshness": "week"}, None, lang

    # 46. Live News & Current Events
    if any(phrase in p or phrase in p_norm for phrase in [
        "aaj ki latest news", "latest news batao", "aajchya taja batmya", "taja batmya sanga", "breaking news",
        "current affairs", "headlines", "latest news", "aaj ki khabar", "aajchi news",
        "ताज्या बातम्या सांगा", "आजच्या बातम्या", "ताज़ा ख़बर बताओ", "आज की न्यूज़", "मुख्य समाचार"
    ]):
        return "search_live_news_and_tech", {"query": "latest news current events India world", "freshness": "today"}, None, lang

    # 47. Live Web Research & Source Verification
    if any(phrase in p or phrase in p_norm for phrase in [
        "search the web for", "search online for", "internet par dhundo", "internet var shodha", "web research",
        "याच्याबद्दल इंटरनेटवर शोधा", "इसके बारे में सर्च करो", "इंटरनेट रिसर्च"
    ]):
        clean_search = re.sub(r"^(?:please\s+)?(?:search\s+the\s+web\s+(?:for\s+)?|search\s+online\s+(?:for\s+)?|internet\s+par\s+dhundo\s+|internet\s+var\s+shodha\s+|web\s+research\s+on\s+)", "", p, flags=re.IGNORECASE).strip()
        return "perform_live_web_research", {"query": clean_search or "latest developments", "freshness": "week"}, None, lang

    # 48. Windows & Software Updates
    if any(phrase in p or phrase in p_norm for phrase in [
        "windows update news", "windows 11 update", "software updates", "patch tuesday", "check windows updates",
        "विंडोज अपडेट", "सॉफ्टवेअर अपडेट माहिती"
    ]):
        return "check_windows_software_updates", {"software_name": "windows"}, None, lang

    # 49. Navigation directives
    nav_map = {
        "overview": ["overview", "डॅशबोर्ड", "अवलोकन"],
        "Real-Time Monitor": ["real-time", "monitor", "मॉनिटर", "निरीक्षण"],
        "Network Monitoring": ["network monitoring", "network monitor", "नेटवर्क मॉनिटरिंग", "नेटवर्क"],
        "Agents": ["agents", "agent roster", "एजंट्स", "एजेंट"],
        "Approvals": ["approvals", "मान्यता", "अनुमोदन"],
        "Incidents & Alerts": ["incidents", "alerts", "घटना", "अलर्ट्स"],
        "Prompt Injection": ["prompt injection", "प्रॉम्प्ट इंजेक्शन"],
        "DLP Policy & Events": ["dlp", "data loss", "डेटा लीक"],
        "Canary Tokens": ["canary", "हनीटोकन", "कॅनरी"],
        "Shadow AI Discovery": ["shadow ai", "अनधिकृत एआय"],
        "Attack Graph": ["attack graph", "अटॅक ग्राफ"],
        "Delegation Graph": ["delegation", "डेलिगेशन"],
        "Red-Team Simulation": ["red team", "simulation", "सिम्युलेशन"],
        "Predictive Risk": ["predictive risk", "भविष्यकालीन जोखीम"],
        "Digital Twin Replay": ["digital twin", "डिजिटल ट्विन"],
        "Tool Proxy Gateway": ["tool proxy", "टूल प्रॉक्सी"],
        "Secret Manager": ["secret manager", "सिक्रेट मॅनेजर"],
        "Behavioral Drift": ["behavioral drift", "वर्तन बदल"],
        "Policy-as-Code & GitOps": ["policy", "पॉलिसी"],
        "Reverse Engineering": ["reverse engineering", "रिव्हर्स इंजिनिअरिंग"],
        "Forensic Dossiers": ["forensic", "फॉरेन्सिक"],
        "Cryptographic Audit": ["audit", "ऑडिट"],
        "Settings & RBAC": ["settings", "सेटिंग्ज", "सेटिंग्स"]
    }
    for page, keywords in nav_map.items():
        for kw in keywords:
            if f"go to {kw}" in p or f"open {kw}" in p or f"{kw} ughada" in p or f"{kw} kholo" in p or f"{kw} var ja" in p:
                return "navigate_frontend", {"target_page": page}, page, lang

    # 50. File Explorer AI Agent Commands (English, Hinglish, Hindi, Marathi)
    # A. Duplicate Files (evaluated before generic search)
    if any(phrase in p or phrase in p_norm for phrase in [
        "find duplicate files", "find duplicates", "duplicate files", "check duplicates", "detect duplicates",
        "duplicate files search karo", "duplicate files dhundo", "duplicate file check karo", "duplicates search karo", "duplicate dhundo",
        "डुप्लिकेट फाइलें खोजो", "duplicate फाइलें ढूंढो", "डुप्लिकेट फाइल", "डुप्लिकेट फाइल्स",
        "डुप्लिकेट फाईल शोध", "duplicate फाईल शोध", "डुप्लिकेट फाइल्स तपासा", "डुप्लिकेट फाईल्स"
    ]):
        return "file_explorer_find_duplicates", {"min_size_bytes": 1}, "File Explorer", lang

    # B. Search Files
    if "duplicate" not in p and "डुप्लिकेट" not in p and any(phrase in p or phrase in p_norm for phrase in [
        "pdf files in my documents", "pdf files", "find all pdf files", "search files",
        "find files", "search documents", "search for files",
        "pdf files find karo", "files search karo", "file dhundo", "files dhundo",
        "documents folder mein pdf", "documents mein pdf",
        "pdf फाइलें खोजो", "फाइलें खोजो", "फाइल ढूंढो", "documents में pdf",
        "pdf फाइल शोध", "फाइल शोधा", "फाईल्स शोधा", "documents मधील pdf", "फाईल शोध"
    ]):
        ext = ""
        if "pdf" in p:
            ext = ".pdf"
        elif "csv" in p:
            ext = ".csv"
        elif "docx" in p or "word" in p:
            ext = ".docx"
        elif "xlsx" in p or "excel" in p:
            ext = ".xlsx"
        elif "txt" in p:
            ext = ".txt"

        clean_q = re.sub(r"(?:find|search|dhundo|shodh|khojo|all|files?|folder|mein|madhil|in|my|mere|majhya|मझया|मेरे|माझ्या|मधील|फाइलें|फाइल|फाईल)\b", "", p, flags=re.IGNORECASE).strip()
        clean_q = re.sub(r"\s+", " ", clean_q)
        return "file_explorer_search_files", {"query": clean_q, "extension": ext, "limit": 20}, "File Explorer", lang

    # C. Summarize Document
    if any(phrase in p or phrase in p_norm for phrase in [
        "summarize my project report", "summarize document", "summarize report", "summarize this file", "summarize file", "document summary", "summarize this document",
        "document ka summary bana do", "is document ka summary", "report summarize karo", "file summarize karo", "document ka summary", "saransh bana do",
        "डॉक्यूमेंट का सारांश बनाओ", "डॉक्यूमेंट का सारांश", "फाइल का सारांश", "सारांश बनाओ", "सारांश निकालो",
        "या फाइलचा सारांश तयार कर", "या फाईलचा सारांश तयार कर", "डॉक्युमेंटचा सारांश", "प्रकल्प अहवालाचा सारांश", "सारांश तयार करा"
    ]):
        return "file_explorer_summarize_document", {"file_path": "project_report.docx", "max_chars": 50000}, "File Explorer", lang

    # D. File Security / Malware Scan / SHA-256
    if any(phrase in p or phrase in p_norm for phrase in [
        "calculate the sha-256", "calculate sha256", "sha-256 hash", "sha 256 hash", "scan this file for malware", "scan file for malware", "malware scan", "file security scan", "scan this file",
        "file ka malware scan karo", "is file ka malware scan karo", "malware scan karo", "sha-256 hash nikalo", "file check karo malware", "security scan karo",
        "फाइल को malware के लिए scan करो", "इस फाइल को malware के लिए scan करो", "malware के लिए scan করো", "फाइल का sha-256", "मैलवेयर स्कैन करो",
        "या फाइलमध्ये malware आहे का तपास", "या फाईलमध्ये malware आहे का तपास", "sha-256 हॅश काढा", "फाईल स्कॅन करा", "मॅलवेअर तपासा"
    ]):
        return "file_explorer_scan_file_security", {"file_path": "sample.exe"}, "File Explorer", lang

    # E. Read Document
    if any(phrase in p or phrase in p_norm for phrase in [
        "read this document", "read document", "read file", "read the document", "extract text from document",
        "document padho", "file padho", "document read karo", "file read karo",
        "डॉक्यूमेंट को पढ़ो", "फाइल पढ़ो", "डॉक्यूमेंट पढ़ो",
        "ही फाईल वाचा", "डॉक्युमेंट वाचा", "फाईल वाचा"
    ]):
        return "file_explorer_read_document", {"file_path": "sample.txt"}, "File Explorer", lang

    # F. Organize Folder
    if any(phrase in p or phrase in p_norm for phrase in [
        "suggest how to organize my downloads folder", "organize my downloads folder", "organize downloads folder", "organize folder", "suggest how to organize", "organize my folder",
        "downloads folder organize karne ka suggestion do", "downloads folder organize", "folder organize karne ka suggestion", "folder organize karo", "downloads organize karo",
        "downloads फोल्डर व्यवस्थित करने का सुझाव दो", "downloads फोल्डर organize", "फोल्डर व्यवस्थित करो",
        "downloads फोल्डर कसे व्यवस्थापित करावे ते सुचवा", "downloads फोल्डर organize", "फोल्डर व्यवस्थापित करा"
    ]):
        return "file_explorer_organize_folder", {"folder_path": "Downloads", "create_approval_request": False}, "File Explorer", lang

    # G. Manage Permissions / Authorized Folders
    if any(phrase in p or phrase in p_norm for phrase in [
        "show my authorized folders", "show authorized folders", "list authorized folders", "which folders are authorized", "authorized folders", "permitted folders",
        "mere authorized folders dikhao", "authorized folders dikhao", "kaunse folders authorized hain", "folder permissions dikhao",
        "मेरे अधिकृत फोल्डर दिखाओ", "authorized फोल्डर दिखाओ", "अधिकृत फोल्डर दिखाओ",
        "माझे अधिकृत फोल्डर दाखवा", "अधिकृत फोल्डर दाखवा", "कोणते फोल्डर अधिकृत आहेत"
    ]):
        return "file_explorer_manage_folder_permission", {"action": "list"}, "File Explorer", lang

    # 51. Stage 13 Productivity & Workflow Automation Commands (EN, Hinglish, HI, MR)
    # A. Calendar Schedule Retrieval
    if any(phrase in p or phrase in p_norm for phrase in [
        "show my schedule", "schedule for today", "today's schedule", "my calendar", "today's meetings",
        "aaj ka mera schedule", "aaj ka schedule dikhao", "mera schedule dikhao",
        "आज का मेरा शेड्यूल", "आज का शेड्यूल दिखाओ", "मेरा शेड्यूल दिखाओ",
        "आजचं माझं schedule", "माझं schedule दाखव", "आजचे वेळापत्रक दाखवा", "आजचं माझं वेळापत्रक"
    ]):
        view = "week" if ("week" in p or "hafta" in p or "आठवड्या" in p or "सप्ताह" in p) else "today"
        return "calendar_get_schedule", {"view": view}, "Productivity Hub", lang

    # B. Calendar Event Creation (Confirmation-gated)
    if any(phrase in p or phrase in p_norm for phrase in [
        "create a meeting", "schedule a meeting", "create calendar event", "book a meeting",
        "meeting create karo", "meeting schedule karo", "kal 3 baje meeting",
        "मीटिंग शेड्यूल करा", "मीटिंग तयार करा", "मीटिंग शेड्यूल करो", "मीटिंग बनाओ"
    ]):
        return "calendar_create_event", {"title": clean, "confirmed": False}, "Productivity Hub", lang

    # C. Smart Reminder Creation (EN, Hinglish, HI, MR)
    if any(phrase in p or phrase in p_norm for phrase in [
        "reminder dena", "ka reminder", "आठवण करून दे", "अभ्यासाची आठवण", "पढ़ाई का रिमाइंडर",
        "रिमाइंडर देना", "every monday", "every day", "remind me tomorrow"
    ]):
        rec = "WEEKLY" if ("every monday" in p or "every week" in p or "हर सोमवार" in p) else "DAILY" if ("every day" in p or "daily" in p) else "NONE"
        time_match = re.search(r"(\d{1,2}(?::\d{2})?\s*(?:am|pm|baje|बजे|वाजता))", p, re.IGNORECASE)
        due_str = time_match.group(1) if time_match else ("Tomorrow" if ("tomorrow" in p or "kal" in p or "उद्या" in p or "कल" in p) else "Soon")
        return "reminder_create_smart", {"title": clean, "due_time": due_str, "recurrence_rule": rec}, "Productivity Hub", lang

    # D. Pending / Daily Tasks Summary
    if any(phrase in p or phrase in p_norm for phrase in [
        "show my pending tasks", "pending tasks", "daily task summary", "overdue tasks",
        "mere pending tasks", "pending tasks dikhao", "प्रलंबित कामे दाखवा", "लंबित कार्य दिखाओ"
    ]):
        return "task_daily_summary", {}, "Productivity Hub", lang

    # E. Summarize Unread Emails
    if any(phrase in p or phrase in p_norm for phrase in [
        "summarize my unread emails", "unread emails summarize", "unread emails summary",
        "mere unread emails summarize karo", "unread emails ka summary", "न वाचलेले ईमेल सारांश", "अपठित ईमेल का सारांश"
    ]):
        return "email_summarize_unread", {"limit": 10}, "Productivity Hub", lang

    # F. Daily Morning Briefing / Productivity Workflow
    if any(phrase in p or phrase in p_norm for phrase in [
        "daily morning briefing", "morning briefing", "run morning briefing", "start morning briefing",
        "subah ki briefing", "सकाळची ब्रीफिंग", "मॉर्निंग ब्रीफिंग"
    ]):
        return "workflow_run_automation", {"workflow_type": "DAILY_MORNING_BRIEFING", "user_consent": True}, "Productivity Hub", lang

    # 52. Stage 14 Knowledge Base & Personal Learning Assistant Commands (EN, Hinglish, HI, MR)
    # A. Knowledge Base Search & Notes Search
    if any(phrase in p or phrase in p_norm for phrase in [
        "search my knowledge base", "knowledge base search", "search kb for",
        "notes mein", "मेरे नोट्स में", "माझ्या नोट्समध्ये", "नॉलेज बेस"
    ]):
        q_clean = re.sub(r"^(?:search\s+my\s+knowledge\s+base\s+(?:for\s+)?|mere\s+notes\s+mein\s+|मेरे\s+नोट्स\s+में\s+|माझ्या\s+नोट्समध्ये\s+|search\s+kb\s+(?:for\s+)?)", "", p, flags=re.IGNORECASE)
        q_clean = re.sub(r"(?:\s+search\s+karo|\s+खोजो|\s+शोध)[.।?!]*$", "", q_clean, flags=re.IGNORECASE).strip()
        return "knowledge_search", {"query": q_clean or clean, "mode": "hybrid"}, "Knowledge Base", lang

    # B. Quiz / MCQ Generation
    if any(phrase in p or phrase in p_norm for phrase in [
        "generate 20 mcqs", "generate mcqs", "generate quiz", "create quiz",
        "से प्रश्न बनाओ", "मधून प्रश्न तयार कर", "mcqs generate karo", "quiz banao"
    ]):
        cnt_m = re.search(r"\b(\d+)\b", p)
        q_cnt = int(cnt_m.group(1)) if cnt_m else 5
        return "learning_generate_quiz", {"topic": clean, "question_type": "mcq", "count": min(30, q_cnt)}, "Knowledge Base", lang

    # C. Study Plan Generation
    if any(phrase in p or phrase in p_norm for phrase in [
        "create a study plan", "study plan for", "study plan banao", "अभ्यासाचा आराखडा", "स्टडी प्लान"
    ]):
        days_m = re.search(r"\b(\d+)\s*days?\b", p)
        days = int(days_m.group(1)) if days_m else 7
        t_clean = re.sub(r"^(?:create\s+a\s+study\s+plan\s+(?:for\s+)?|mere\s+liye\s+\d+\s+days?\s+ka\s+study\s+plan\s+banao)", "", p, flags=re.IGNORECASE).strip()
        return "learning_create_study_plan", {"topic": t_clean or "Computer Networks", "duration_days": days}, "Knowledge Base", lang

    # D. Flashcards Generation
    if any(phrase in p or phrase in p_norm for phrase in [
        "generate flashcards", "create flashcards", "flashcards banao", "फ्लॅशकार्ड्स तयार करा"
    ]):
        return "learning_generate_flashcards", {"topic": clean, "count": 5}, "Knowledge Base", lang

    # E. Learning Progress
    if any(phrase in p or phrase in p_norm for phrase in [
        "learning progress", "my study progress", "quiz scores", "अभ्यास प्रगती"
    ]):
        return "learning_track_progress", {}, "Knowledge Base", lang

    # 53. Stage 15 Autonomous Agents, Proactive Monitoring & Personalization (EN, Hinglish, HI, MR)
    # A. Pause All Background Automations
    if any(phrase in p or phrase in p_norm for phrase in [
        "pause all background automations", "pause all automations", "stop background automations",
        "sabhi background automations pause karo", "sabhi automations pause karo",
        "सभी बैकग्राउंड ऑटोमेशन रोकें", "सर्व ऑटोमेशन थांबवा"
    ]):
        return "autonomous_manage_task", {"action": "pause_all"}, "Autonomous Agents", lang

    # B. Opt-in Proactive Security Advisory / Overdue Task Monitoring (Consent Explainability)
    if any(phrase in p or phrase in p_norm for phrase in [
        "monitor my configured security advisories", "monitor security alerts", "monitor security advisories",
        "laptop security alerts monitor karo", "security alerts monitor karo",
        "सुरक्षा अलर्ट मॉनिटर करो", "माझे सुरक्षा अलर्ट तपासत राहा"
    ]):
        return "proactive_monitor_manage", {
            "category": "SECURITY_ADVISORY",
            "title": "Security Advisories & Alerts Monitor",
            "frequency_minutes": 30,
            "user_consent": False
        }, "Autonomous Agents", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "remind me when my task is overdue", "monitor overdue tasks", "overdue tasks monitor karo"
    ]):
        return "proactive_monitor_manage", {
            "category": "OVERDUE_TASK",
            "title": "Overdue Tasks Monitor",
            "frequency_minutes": 30,
            "user_consent": False
        }, "Autonomous Agents", lang

    # C. Daily Security Briefing Workflow (Consent Explainability)
    if any(phrase in p or phrase in p_norm for phrase in [
        "daily security briefing", "daily security report", "daily security briefing dena",
        "रोज़ सुरक्षा रिपोर्ट देना", "रोजचा सुरक्षा अहवाल दे"
    ]):
        return "workflow_builder_manage", {
            "template_key": "DAILY_SECURITY_BRIEFING",
            "name": "Daily Security Briefing",
            "user_consent": False
        }, "Autonomous Agents", lang

    # D. Multi-Agent Collaborative Laptop Security Report
    if any(phrase in p or phrase in p_norm for phrase in [
        "prepare a complete security report for my laptop", "complete security report for laptop",
        "collaborative security report"
    ]):
        return "multi_agent_security_report", {"target_label": "Local Windows Laptop"}, "Autonomous Agents", lang

    # 54. Stage 16 Advanced AI Defense Center Commands (EN, Hinglish, HI, MR)
    if any(phrase in p or phrase in p_norm for phrase in [
        "run defense center scan", "defense center scan", "unified threat scan", "defense posture scan",
        "defense scan karo", "डिफेंस सेंटर स्कैन", "संरक्षण तपासणी कर"
    ]):
        return "defense_posture_scan", {}, "Defense Center", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "investigate correlated threats", "show defense correlations", "correlated threats",
        "threat evidence dikhao", "सहसंबंधित धोके दाखवा"
    ]):
        return "defense_investigate_threats", {}, "Defense Center", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "explain defense risk", "explain host risk", "host risk score", "risk factor breakdown"
    ]):
        return "defense_explain_risk", {}, "Defense Center", lang

    # 55. Stage 17 Behavioral Threat Detection & Automated IR Commands (EN, Hinglish, HI, MR)
    if any(phrase in p or phrase in p_norm for phrase in [
        "behavioral baseline", "device baseline status", "baseline check", "learning baseline",
        "बिहेवियरल बेसलाइन", "वर्तन बेसलाइन"
    ]):
        return "security_behavioral_baseline_status", {}, "Behavioral IR", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "detect behavioral anomalies", "behavioral anomaly", "check behavioral anomalies", "anomaly scan",
        "behavioral anomalies dikhao", "व्यवहार विसंगति जांचो", "वर्तन विसंगती तपासा"
    ]):
        return "security_detect_behavioral_anomalies", {}, "Behavioral IR", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "correlate attack chains", "attack chain", "mitre mapping", "mitre attack",
        "attack chain dikhao", "अटैक चेन जांचो", "हल्ला साखळी तपासा"
    ]):
        return "security_correlate_attack_chains", {}, "Behavioral IR", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "investigate latest incident", "incident investigation", "investigation timeline",
        "incident investigate karo", "इंसिडेंट जांच", "घटनेचा तपास"
    ]):
        return "security_investigate_incident", {}, "Behavioral IR", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "response playbooks", "ir playbooks", "playbook status", "trigger playbook",
        "प्लेबुक स्थिति", "प्रतिसाद प्लेबुक"
    ]):
        return "security_trigger_safe_ir_playbook", {"playbook_id": 0}, "Behavioral IR", lang

    # 56. Stage 18 Advanced Network Intelligence & Threat Map Commands (EN, Hinglish, HI, MR)
    if any(phrase in p or phrase in p_norm for phrase in [
        "lookup ip reputation", "check ip reputation", "ip threat lookup", "ip reputation check",
        "ip check karo", "reputation check karo", "आईपी प्रतिष्ठा जांचो", "आयपी प्रतिष्ठा तपासा"
    ]):
        # Extract potential IP or domain from query
        words = p.split()
        target_ind = ""
        for w in words:
            if "." in w and len(w) >= 4 and not w.startswith("http"):
                target_ind = w.strip(".,;:?!'\"")
                break
        return "network_intel_lookup_ip", {"indicator": target_ind or "198.51.100.66"}, "Live Threat Map", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "network traffic anomalies", "check beaconing", "beaconing anomalies", "traffic burst",
        "network anomalies dikhao", "नेटवर्क विसंगति जांचो", "नेटवर्क ट्रॅफिक विसंगती तपासा"
    ]):
        return "network_analyze_traffic_anomalies", {}, "Live Threat Map", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "trace attack path", "lateral movement", "network pivot path", "attack path trace",
        "attack path dikhao", "अटैक पाथ ट्रेस", "हल्ला मार्ग तपासा"
    ]):
        return "network_trace_attack_path", {}, "Live Threat Map", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "dns behavior", "dga domains", "check dns anomalies", "dns dga check",
        "dns queries dikhao", "डीएनएस विसंगति", "डीएनएस तपास"
    ]):
        return "network_investigate_dns_behavior", {}, "Live Threat Map", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "stage network block", "stage indicator block", "block malicious ip", "stage traffic mitigation",
        "नेटवर्क ब्लॉक स्टेज करो", "आयपी ब्लॉक स्टेज करा"
    ]):
        words = p.split()
        target_ind = ""
        for w in words:
            if "." in w and len(w) >= 4:
                target_ind = w.strip(".,;:?!'\"")
                break
        return "network_stage_traffic_mitigation", {
            "target": target_ind or "198.51.100.66",
            "action_type": "BLOCK_MALICIOUS_INDICATOR",
            "reason": "Operator requested network mitigation staging"
        }, "Live Threat Map", lang

    # 57. Stage 19 Multi-Device Management & Secure Remote Access Commands (EN, Hinglish, HI, MR)
    if any(phrase in p or phrase in p_norm for phrase in [
        "fleet inventory", "list devices", "multi-device inventory", "device fleet", "fleet status",
        "devices dikhao", "fleet devices", "डिव्हाइस फ्लीट दाखवा", "डिवाइस फ्लीट दिखाओ", "फ्लीट इन्व्हेंटरी"
    ]):
        return "device_fleet_inventory", {}, "Device Security", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "evaluate posture", "device posture score", "zero trust posture", "compliance score", "check posture",
        "posture score check karo", "झिरो ट्रस्ट पोश्चर", "जीरो ट्रस्ट पॉस्चर", "पोश्चर स्कोर तपासा"
    ]):
        words = p.split()
        target_dev = ""
        for w in words:
            if "dev-" in w:
                target_dev = w.strip(".,;:?!'\"")
                break
        return "device_evaluate_zero_trust_posture", {"device_id": target_dev, "resource_name": "internal-git-repos"}, "Device Security", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "stage remote command", "remote diagnostic", "gather logs on device", "flush dns on device", "remote triage",
        "remote command stage karo", "रिमोट कमांड स्टेज करा", "रिमोट कमांड स्टेज करो", "रिमोट डायग्नोस्टिक"
    ]):
        words = p.split()
        target_dev = ""
        for w in words:
            if "dev-" in w:
                target_dev = w.strip(".,;:?!'\"")
                break
        return "device_stage_remote_command", {"device_id": target_dev, "command_type": "RUN_DIAGNOSTIC_TRIAGE"}, "Device Security", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "cross device threats", "fleet threat correlation", "cross device campaigns", "fleet malware propagation",
        "cross device check karo", "फ्लीट थ्रेट कोरिलेशन", "क्रॉस डिवाइस थ्रेट्स", "क्रॉस डिव्हाइस मोहीम"
    ]):
        return "device_correlate_cross_device_threats", {"status": "OPEN"}, "Device Security", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "revoke device", "pause device monitoring", "reenroll device", "re-enroll device",
        "device revoke karo", "डिव्हाइस रिव्होक करा", "डिवाइस रिवोक करो"
    ]):
        words = p.split()
        target_dev = ""
        action = "REVOKE"
        if "pause" in p:
            action = "PAUSE"
        elif "reenroll" in p or "re-enroll" in p:
            action = "RE-ENROLL"
        for w in words:
            if "dev-" in w:
                target_dev = w.strip(".,;:?!'\"")
                break
        return "device_execute_lifecycle_action", {"device_id": target_dev, "action": action}, "Device Security", lang

    # 58. Stage 21 Autonomous Red Team Reconnaissance & Vulnerability Assessment (EN, Hinglish, HI, MR)
    if any(phrase in p or phrase in p_norm for phrase in [
        "red team tools", "check redteam tools", "redteam tool status",
        "रेड टीम टूल्स", "रेड टीम उपकरणे तपासा"
    ]):
        return "redteam_check_tool_status", {}, "Red Team Center", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "cancel redteam scan", "cancel assessment", "stop redteam scan",
        "स्कॅन रद्द करा", "स्कैन रद्द करो"
    ]):
        m_id = re.search(r"(rt-[a-z0-9]+)", p)
        return "redteam_cancel_scan", {"assessment_id": m_id.group(1) if m_id else ""}, "Red Team Center", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "redteam progress", "assessment progress", "scan progress",
        "स्कॅन प्रगती", "स्कैन प्रगति"
    ]):
        m_id = re.search(r"(rt-[a-z0-9]+)", p)
        return "redteam_get_scan_progress", {"assessment_id": m_id.group(1) if m_id else ""}, "Red Team Center", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "redteam report", "assessment report", "generate redteam report",
        "रेड टीम रिपोर्ट", "रेड टीम अहवाल"
    ]):
        m_id = re.search(r"(rt-[a-z0-9]+)", p)
        return "redteam_generate_report", {"assessment_id": m_id.group(1) if m_id else ""}, "Red Team Center", lang

    if any(phrase in p or phrase in p_norm for phrase in [
        "reconnaissance and vulnerability assessment", "perform reconnaissance", "vulnerability assessment on",
        "authorized website", "red team assessment", "recon aur vulnerability",
        "अधिकृत वेबसाइट", "भेद्यता मूल्यांकन", "वेध चाचणी"
    ]):
        from ..services.redteam_orchestrator import parse_nl_assessment_request
        parsed = parse_nl_assessment_request(clean)
        return "redteam_create_assessment", {
            "target": parsed["target"],
            "task_prompt": clean,
            "mode": parsed["mode"],
        }, "Red Team Center", lang

    return None, {}, None, lang
