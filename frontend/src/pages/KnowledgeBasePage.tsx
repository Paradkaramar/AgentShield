import React, { useState, useEffect } from "react";
import {
  BookOpen, FolderPlus, Search, FileText, GraduationCap, RefreshCw,
  Trash2, CheckCircle2, Sparkles, GitCompare, Brain, Award, Plus
} from "lucide-react";
import {
  getKbOverview,
  getKbCollections,
  getKbDocuments,
  ingestKbDocument,
  reindexKbDocument,
  removeKbDocument,
  searchKb,
  askKbQuestion,
  compareKbDocuments,
  getKbNotes,
  saveKbNote,
  deleteKbNote,
  explainConcept,
  getStudyPlans,
  createStudyPlan,
  generateQuiz,
  submitQuizAnswers,
  getFlashcards,
  generateFlashcards,
  reviewFlashcard,
  getLearningProgress
} from "../api";

type KbTab = "overview" | "library" | "research" | "notes" | "learning";

export const KnowledgeBasePage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<KbTab>("overview");
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState("");
  const [errorMsg, setErrorMsg] = useState("");

  // Data
  const [overview, setOverview] = useState<any>(null);
  const [collections, setCollections] = useState<any[]>([]);
  const [documents, setDocuments] = useState<any[]>([]);
  const [notes, setNotes] = useState<any[]>([]);
  const [studyPlans, setStudyPlans] = useState<any[]>([]);
  const [flashcards, setFlashcards] = useState<any[]>([]);
  const [progress, setProgress] = useState<any>(null);

  // Document Ingest Form
  const [docTitle, setDocTitle] = useState("");
  const [sourceType, setSourceType] = useState<"TEXT" | "FILE" | "NOTE">("TEXT");
  const [sourcePath, setSourcePath] = useState("");
  const [rawContent, setRawContent] = useState("");
  const [colName, setColName] = useState("Cybersecurity");
  const [tagsInput, setTagsInput] = useState("");
  const [selectedCollectionFilter, setSelectedCollectionFilter] = useState("");

  // AI Research & Compare
  const [askQuery, setAskQuery] = useState("");
  const [searchMode, setSearchMode] = useState<"hybrid" | "semantic" | "keyword">("hybrid");
  const [qaResult, setQaResult] = useState<any>(null);
  const [searchHits, setSearchHits] = useState<any[]>([]);
  const [cmpDoc1, setCmpDoc1] = useState("");
  const [cmpDoc2, setCmpDoc2] = useState("");
  const [compareResult, setCompareResult] = useState<any>(null);

  // Notes
  const [noteTitle, setNoteTitle] = useState("");
  const [noteContent, setNoteContent] = useState("");
  const [editingNoteId, setEditingNoteId] = useState<number | undefined>(undefined);
  const [noteSearchQ, setNoteSearchQ] = useState("");

  // Learning Center
  const [learnTopic, setLearnTopic] = useState("");
  const [explainLang, setExplainLang] = useState("en");
  const [conceptRes, setConceptRes] = useState<any>(null);
  const [planDays, setPlanDays] = useState(7);
  const [activeQuiz, setActiveQuiz] = useState<any>(null);
  const [quizAnswers, setQuizAnswers] = useState<Record<string, string>>({});
  const [quizGrade, setQuizGrade] = useState<any>(null);

  const refreshAll = async () => {
    setLoading(true);
    try {
      const [ov, cols, docs, nts, pls, fcs, prog] = await Promise.all([
        getKbOverview().catch(() => null),
        getKbCollections().catch(() => ({ collections: [] })),
        getKbDocuments(selectedCollectionFilter || undefined).catch(() => ({ documents: [] })),
        getKbNotes(noteSearchQ || undefined).catch(() => ({ notes: [] })),
        getStudyPlans().catch(() => ({ plans: [] })),
        getFlashcards().catch(() => ({ flashcards: [] })),
        getLearningProgress().catch(() => null)
      ]);
      setOverview(ov);
      setCollections(cols.collections || []);
      setDocuments(docs.documents || []);
      setNotes(nts.notes || []);
      setStudyPlans(pls.plans || []);
      setFlashcards(fcs.flashcards || []);
      setProgress(prog);
      setErrorMsg("");
    } catch (e: any) {
      setErrorMsg(e.message || "Error loading Knowledge Base");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refreshAll();
  }, [selectedCollectionFilter]);

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const tags = tagsInput.split(",").map(s => s.trim()).filter(Boolean);
      const res = await ingestKbDocument({
        title: docTitle || undefined,
        source_type: sourceType,
        source_path: sourceType === "FILE" ? sourcePath : undefined,
        raw_content: sourceType !== "FILE" ? rawContent : undefined,
        collection_name: colName || "General",
        tags
      });
      setNotice(`Indexed '${res.title}' v${res.version} (${res.chunk_count} chunks, ${res.dlp_redactions_count} secrets redacted).`);
      setDocTitle("");
      setSourcePath("");
      setRawContent("");
      refreshAll();
    } catch (e: any) {
      setErrorMsg(e.message || "Ingestion failed");
    }
  };

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!askQuery.trim()) return;
    try {
      const [ans, hits] = await Promise.all([
        askKbQuestion(askQuery.trim(), selectedCollectionFilter || undefined),
        searchKb(askQuery.trim(), searchMode, 5)
      ]);
      setQaResult(ans);
      setSearchHits(hits.results || []);
      refreshAll();
    } catch (e: any) {
      setErrorMsg(e.message);
    }
  };

  const handleSaveNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteContent.trim()) return;
    const res = await saveKbNote({
      note_id: editingNoteId,
      title: noteTitle || "Research Note",
      content: noteContent,
      overwrite_confirmed: false
    });
    if (res.requires_confirmation) {
      if (!window.confirm(res.message)) return;
      await saveKbNote({
        note_id: editingNoteId,
        title: noteTitle || "Research Note",
        content: noteContent,
        overwrite_confirmed: true
      });
    }
    setEditingNoteId(undefined);
    setNoteTitle("");
    setNoteContent("");
    setNotice("Note saved safely with DLP sanitization.");
    refreshAll();
  };

  const tabBtn = (id: KbTab) => ({
    padding: "8px 14px",
    borderRadius: "6px",
    border: activeTab === id ? "1px solid #a855f7" : "1px solid rgba(255,255,255,0.12)",
    background: activeTab === id ? "rgba(168, 85, 247, 0.2)" : "rgba(15, 23, 42, 0.5)",
    color: activeTab === id ? "#c084fc" : "#cbd5e1",
    fontWeight: 600,
    fontSize: "12px",
    cursor: "pointer",
    display: "inline-flex",
    alignItems: "center",
    gap: "6px"
  });

  return (
    <div style={{ padding: "20px", color: "#e2e8f0", display: "flex", flexDirection: "column", gap: "18px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>
        <div>
          <h2 style={{ margin: 0, fontSize: "20px", fontWeight: 700, color: "#fff" }}>
            Knowledge Base & Personal Learning Assistant (Hybrid RAG)
          </h2>
          <p style={{ margin: "4px 0 0", fontSize: "12px", color: "#94a3b8" }}>
            Zero-Trust Scoped Indexing • DLP Secret Redaction • Document Prompt-Injection Defense • Adaptive Study & Quizzes
          </p>
        </div>
        <button onClick={refreshAll} disabled={loading} style={tabBtn("overview")}>
          <RefreshCw size={14} /> <span>{loading ? "Loading..." : "Refresh"}</span>
        </button>
      </div>

      {notice && (
        <div style={{ padding: "10px 14px", borderRadius: "6px", background: "rgba(16,185,129,0.15)", border: "1px solid rgba(16,185,129,0.4)", color: "#34d399", fontSize: "12px", display: "flex", justifyContent: "space-between" }}>
          <span>{notice}</span>
          <button onClick={() => setNotice("")} style={{ background: "none", border: "none", color: "#34d399", cursor: "pointer" }}>×</button>
        </div>
      )}
      {errorMsg && (
        <div style={{ padding: "10px 14px", borderRadius: "6px", background: "rgba(239,68,68,0.15)", border: "1px solid rgba(239,68,68,0.4)", color: "#f87171", fontSize: "12px", display: "flex", justifyContent: "space-between" }}>
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg("")} style={{ background: "none", border: "none", color: "#f87171", cursor: "pointer" }}>×</button>
        </div>
      )}

      {/* Tabs */}
      <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
        <button onClick={() => setActiveTab("overview")} style={tabBtn("overview")}><BookOpen size={14} /> Knowledge Overview</button>
        <button onClick={() => setActiveTab("library")} style={tabBtn("library")}><FolderPlus size={14} /> Document Library</button>
        <button onClick={() => setActiveTab("research")} style={tabBtn("research")}><Search size={14} /> AI Research</button>
        <button onClick={() => setActiveTab("notes")} style={tabBtn("notes")}><FileText size={14} /> Notes</button>
        <button onClick={() => setActiveTab("learning")} style={tabBtn("learning")}><GraduationCap size={14} /> Learning Center</button>
      </div>

      {/* TAB 1: OVERVIEW */}
      {activeTab === "overview" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: "14px" }}>
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
              <div style={{ fontSize: "11px", color: "#94a3b8" }}>INDEXED DOCUMENTS</div>
              <div style={{ fontSize: "26px", fontWeight: 700, color: "#c084fc", marginTop: "6px" }}>{overview?.indexed_documents ?? 0}</div>
              <div style={{ fontSize: "11px", color: "#64748b" }}>Total Chunks: {overview?.total_chunks ?? 0}</div>
            </div>
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
              <div style={{ fontSize: "11px", color: "#94a3b8" }}>COLLECTIONS</div>
              <div style={{ fontSize: "26px", fontWeight: 700, color: "#38bdf8", marginTop: "6px" }}>{overview?.total_collections ?? 0}</div>
            </div>
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
              <div style={{ fontSize: "11px", color: "#94a3b8" }}>NOTES CREATED</div>
              <div style={{ fontSize: "26px", fontWeight: 700, color: "#10b981", marginTop: "6px" }}>{overview?.notes_created ?? 0}</div>
            </div>
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
              <div style={{ fontSize: "11px", color: "#94a3b8" }}>AVG QUIZ SCORE</div>
              <div style={{ fontSize: "26px", fontWeight: 700, color: "#f59e0b", marginTop: "6px" }}>{progress?.average_quiz_score ?? 0}%</div>
            </div>
          </div>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <h4 style={{ margin: "0 0 10px", color: "#fff" }}>Recent Knowledge Searches</h4>
            {overview?.recent_searches?.length ? overview.recent_searches.map((s: any, idx: number) => (
              <div key={idx} style={{ padding: "6px 0", borderBottom: "1px solid rgba(255,255,255,0.05)", fontSize: "12px", display: "flex", justifyContent: "space-between" }}>
                <span>"{s.query}" ({s.search_mode})</span>
                <span style={{ color: "#94a3b8" }}>{s.results_count} matches</span>
              </div>
            )) : <div style={{ fontSize: "12px", color: "#94a3b8" }}>No recent searches recorded.</div>}
          </div>
        </div>
      )}

      {/* TAB 2: DOCUMENT LIBRARY */}
      {activeTab === "library" && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1.2fr", gap: "16px" }}>
          <form onSubmit={handleIngest} style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)", display: "flex", flexDirection: "column", gap: "10px" }}>
            <h4 style={{ margin: 0, color: "#c084fc" }}>Add Authorized Knowledge Source</h4>
            <select value={sourceType} onChange={e => setSourceType(e.target.value as any)} style={{ padding: "7px", borderRadius: "4px", background: "#0f172a", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }}>
              <option value="TEXT">Research Text / Study Material</option>
              <option value="FILE">Authorized File Path (PDF, DOCX, TXT, MD, CSV, XLSX)</option>
              <option value="NOTE">Note Knowledge Entry</option>
            </select>
            <input value={docTitle} onChange={e => setDocTitle(e.target.value)} placeholder="Document Title" style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            <div style={{ display: "flex", gap: "8px" }}>
              <input value={colName} onChange={e => setColName(e.target.value)} placeholder="Collection (e.g. Networks)" style={{ flex: 1, padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
              <input value={tagsInput} onChange={e => setTagsInput(e.target.value)} placeholder="Tags (comma-sep)" style={{ flex: 1, padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            </div>
            {sourceType === "FILE" ? (
              <input value={sourcePath} onChange={e => setSourcePath(e.target.value)} placeholder="Authorized file path..." style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            ) : (
              <textarea value={rawContent} onChange={e => setRawContent(e.target.value)} rows={5} placeholder="Paste document content (automatically DLP scrubbed & injection filtered)..." style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            )}
            <button type="submit" style={{ padding: "8px", borderRadius: "5px", border: "none", background: "#a855f7", color: "#fff", fontWeight: 700, cursor: "pointer" }}>
              Ingest & Index Document
            </button>
          </form>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
              <h4 style={{ margin: 0, color: "#fff" }}>Indexed Documents ({documents.length})</h4>
              <select value={selectedCollectionFilter} onChange={e => setSelectedCollectionFilter(e.target.value)} style={{ padding: "4px 8px", borderRadius: "4px", background: "#0f172a", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "11px" }}>
                <option value="">All Collections</option>
                {collections.map(c => <option key={c.collection_id} value={c.collection_id}>{c.name}</option>)}
              </select>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {documents.map(d => (
                <div key={d.doc_id} style={{ padding: "10px", background: "rgba(0,0,0,0.3)", borderRadius: "6px", display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: "12px" }}>
                  <div>
                    <strong>{d.title}</strong> <span style={{ color: "#38bdf8" }}>v{d.version}</span>
                    <div style={{ fontSize: "10px", color: "#94a3b8" }}>
                      {d.chunk_count} chunks • DLP Redactions: {d.dlp_redactions_count} • Injection Flags: {d.injection_flags_count}
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: "6px" }}>
                    <button onClick={() => reindexKbDocument(d.doc_id).then(() => { setNotice("Reindexed."); refreshAll(); })} style={{ fontSize: "10px", padding: "4px 8px", background: "rgba(56,189,248,0.15)", border: "1px solid rgba(56,189,248,0.3)", color: "#38bdf8", borderRadius: "4px", cursor: "pointer" }}>Reindex</button>
                    <button onClick={() => removeKbDocument(d.doc_id).then(() => { setNotice("Document and vector index removed."); refreshAll(); })} style={{ background: "none", border: "none", color: "#f87171", cursor: "pointer" }}><Trash2 size={14} /></button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: AI RESEARCH */}
      {activeTab === "research" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <form onSubmit={handleAsk} style={{ display: "flex", gap: "8px" }}>
            <input value={askQuery} onChange={e => setAskQuery(e.target.value)} placeholder="Ask your Knowledge Base (e.g., What does my report say about authentication?)" style={{ flex: 1, padding: "9px", borderRadius: "6px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "13px" }} />
            <select value={searchMode} onChange={e => setSearchMode(e.target.value as any)} style={{ padding: "8px", borderRadius: "6px", background: "#0f172a", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }}>
              <option value="hybrid">Hybrid Search</option>
              <option value="semantic">Semantic Vector</option>
              <option value="keyword">Keyword</option>
            </select>
            <button type="submit" style={{ padding: "8px 16px", borderRadius: "6px", border: "none", background: "#38bdf8", color: "#000", fontWeight: 700, cursor: "pointer" }}>Ask & Cite</button>
          </form>

          {qaResult && (
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(56,189,248,0.3)" }}>
              <div style={{ fontSize: "11px", fontWeight: 700, color: qaResult.grounded ? "#10b981" : "#fbbf24", marginBottom: "6px" }}>
                {qaResult.grounded ? "GROUNDED IN AUTHORIZED KNOWLEDGE BASE" : "NOT FOUND IN KNOWLEDGE BASE"}
              </div>
              <pre style={{ whiteSpace: "pre-wrap", margin: 0, fontSize: "13px", fontFamily: "inherit", color: "#e2e8f0" }}>{qaResult.answer}</pre>
              {qaResult.citations?.length > 0 && (
                <div style={{ marginTop: "10px", display: "flex", gap: "8px", flexWrap: "wrap" }}>
                  {qaResult.citations.map((c: any) => (
                    <span key={c.citation_index} style={{ fontSize: "11px", padding: "3px 8px", borderRadius: "4px", background: "rgba(168,85,247,0.2)", color: "#d8b4fe" }}>
                      [{c.citation_index}] {c.doc_title} ({c.section_ref}) • Score: {c.relevance_score}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Compare Documents */}
          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <h4 style={{ margin: "0 0 10px", color: "#fff" }}><GitCompare size={14} /> Compare Two Documents</h4>
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <select value={cmpDoc1} onChange={e => setCmpDoc1(e.target.value)} style={{ flex: 1, padding: "7px", borderRadius: "4px", background: "#0f172a", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }}>
                <option value="">Select Document 1</option>
                {documents.map(d => <option key={d.doc_id} value={d.doc_id}>{d.title}</option>)}
              </select>
              <select value={cmpDoc2} onChange={e => setCmpDoc2(e.target.value)} style={{ flex: 1, padding: "7px", borderRadius: "4px", background: "#0f172a", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }}>
                <option value="">Select Document 2</option>
                {documents.map(d => <option key={d.doc_id} value={d.doc_id}>{d.title}</option>)}
              </select>
              <button onClick={() => cmpDoc1 && cmpDoc2 && compareKbDocuments(cmpDoc1, cmpDoc2).then(setCompareResult)} style={{ padding: "7px 14px", borderRadius: "4px", border: "none", background: "#a855f7", color: "#fff", fontWeight: 700, cursor: "pointer" }}>Compare</button>
            </div>
            {compareResult?.status === "SUCCESS" && (
              <div style={{ marginTop: "10px", fontSize: "12px" }}>
                <div><strong>Shared Concepts:</strong> {compareResult.shared_concepts.join(", ") || "None"}</div>
                <div><strong>Unique to {compareResult.document_1.title}:</strong> {compareResult.unique_to_doc_1.join(", ")}</div>
                <div><strong>Unique to {compareResult.document_2.title}:</strong> {compareResult.unique_to_doc_2.join(", ")}</div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: INTELLIGENT NOTES */}
      {activeTab === "notes" && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
          <form onSubmit={handleSaveNote} style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)", display: "flex", flexDirection: "column", gap: "8px" }}>
            <h4 style={{ margin: 0, color: "#10b981" }}>{editingNoteId ? `Edit Note #${editingNoteId} (Confirmation Protected)` : "Create Intelligent Note"}</h4>
            <input value={noteTitle} onChange={e => setNoteTitle(e.target.value)} placeholder="Note Title" style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            <textarea value={noteContent} onChange={e => setNoteContent(e.target.value)} rows={6} placeholder="Write study notes..." style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            <div style={{ display: "flex", gap: "8px" }}>
              <button type="submit" style={{ flex: 1, padding: "8px", borderRadius: "5px", border: "none", background: "#10b981", color: "#000", fontWeight: 700, cursor: "pointer" }}>Save Note</button>
              {editingNoteId && <button type="button" onClick={() => { setEditingNoteId(undefined); setNoteTitle(""); setNoteContent(""); }} style={{ padding: "8px", borderRadius: "5px", background: "rgba(255,255,255,0.1)", border: "none", color: "#fff", cursor: "pointer" }}>Cancel</button>}
            </div>
          </form>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <div style={{ display: "flex", gap: "8px", marginBottom: "10px" }}>
              <input value={noteSearchQ} onChange={e => setNoteSearchQ(e.target.value)} placeholder="Search notes..." style={{ flex: 1, padding: "6px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
              <button onClick={refreshAll} style={{ padding: "6px 10px", borderRadius: "4px", border: "none", background: "#38bdf8", color: "#000", fontWeight: 700, cursor: "pointer" }}>Filter</button>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {notes.map(n => (
                <div key={n.id} style={{ padding: "10px", background: "rgba(0,0,0,0.3)", borderRadius: "6px", fontSize: "12px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontWeight: 700 }}>
                    <span>{n.title}</span>
                    <div style={{ display: "flex", gap: "8px" }}>
                      <button onClick={() => { setEditingNoteId(n.id); setNoteTitle(n.title); setNoteContent(n.content); }} style={{ fontSize: "10px", color: "#38bdf8", background: "none", border: "none", cursor: "pointer" }}>Edit</button>
                      <button onClick={() => window.confirm(`Delete note '${n.title}'?`) && deleteKbNote(n.id, true).then(refreshAll)} style={{ color: "#f87171", background: "none", border: "none", cursor: "pointer" }}><Trash2 size={13} /></button>
                    </div>
                  </div>
                  <div style={{ color: "#cbd5e1", marginTop: "4px" }}>{n.content.slice(0, 180)}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: LEARNING CENTER */}
      {activeTab === "learning" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)", display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
            <input value={learnTopic} onChange={e => setLearnTopic(e.target.value)} placeholder="Topic (e.g., TCP Handshake, SQL Injection, Zero-Trust)" style={{ flex: 1, minWidth: "200px", padding: "8px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            <select value={explainLang} onChange={e => setExplainLang(e.target.value)} style={{ padding: "8px", borderRadius: "4px", background: "#0f172a", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }}>
              <option value="en">English</option>
              <option value="hi">Hindi (हिन्दी)</option>
              <option value="mr">Marathi (मराठी)</option>
              <option value="hinglish">Hinglish</option>
            </select>
            <button onClick={() => learnTopic && explainConcept(learnTopic, explainLang).then(setConceptRes)} style={{ padding: "8px 12px", borderRadius: "5px", border: "none", background: "#38bdf8", color: "#000", fontWeight: 700, cursor: "pointer" }}>Explain Concept</button>
            <button onClick={() => learnTopic && createStudyPlan({ topic: learnTopic, duration_days: planDays }).then(() => { setNotice("Study plan created."); refreshAll(); })} style={{ padding: "8px 12px", borderRadius: "5px", border: "none", background: "#10b981", color: "#000", fontWeight: 700, cursor: "pointer" }}>+ {planDays}-Day Plan</button>
            <button onClick={() => generateQuiz({ topic: learnTopic || "Security", count: 5 }).then(q => { setActiveQuiz(q); setQuizGrade(null); setQuizAnswers({}); })} style={{ padding: "8px 12px", borderRadius: "5px", border: "none", background: "#f59e0b", color: "#000", fontWeight: 700, cursor: "pointer" }}>Generate Quiz</button>
            <button onClick={() => generateFlashcards({ topic: learnTopic || "Security", count: 5 }).then(() => { setNotice("Flashcards generated."); refreshAll(); })} style={{ padding: "8px 12px", borderRadius: "5px", border: "none", background: "#a855f7", color: "#fff", fontWeight: 700, cursor: "pointer" }}>+ Flashcards</button>
          </div>

          {conceptRes && (
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "14px", borderRadius: "8px", border: "1px solid rgba(56,189,248,0.3)", fontSize: "13px" }}>
              <pre style={{ whiteSpace: "pre-wrap", margin: 0, fontFamily: "inherit" }}>{conceptRes.explanation}</pre>
            </div>
          )}

          {activeQuiz && (
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(245,158,11,0.3)" }}>
              <h4 style={{ margin: "0 0 10px", color: "#fbbf24" }}>Quiz: {activeQuiz.topic} ({activeQuiz.total_questions} Questions)</h4>
              {activeQuiz.questions.map((q: any) => (
                <div key={q.index} style={{ marginBottom: "10px", fontSize: "12px" }}>
                  <div style={{ fontWeight: 700 }}>{q.index}. {q.question}</div>
                  {q.options && (
                    <div style={{ display: "flex", gap: "10px", flexWrap: "wrap", marginTop: "4px" }}>
                      {q.options.map((opt: string) => {
                        const letter = opt[0];
                        return (
                          <label key={letter} style={{ cursor: "pointer" }}>
                            <input type="radio" name={`q_${q.index}`} value={letter} onChange={() => setQuizAnswers(prev => ({ ...prev, [String(q.index)]: letter }))} /> {opt}
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>
              ))}
              <button onClick={() => submitQuizAnswers(activeQuiz.quiz_id, quizAnswers).then(g => { setQuizGrade(g); refreshAll(); })} style={{ padding: "7px 14px", borderRadius: "4px", border: "none", background: "#f59e0b", color: "#000", fontWeight: 700, cursor: "pointer" }}>Submit & Grade</button>
              {quizGrade && <span style={{ marginLeft: "12px", fontWeight: 700, color: "#10b981" }}>Score: {quizGrade.score_percent}% ({quizGrade.correct}/{quizGrade.total})</span>}
            </div>
          )}

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
              <h4 style={{ margin: "0 0 10px", color: "#10b981" }}>Study Plans ({studyPlans.length})</h4>
              {studyPlans.map(p => (
                <div key={p.plan_id} style={{ padding: "8px", background: "rgba(0,0,0,0.3)", borderRadius: "6px", marginBottom: "8px", fontSize: "12px" }}>
                  <strong>{p.topic}</strong> ({p.duration_days} Days) — Progress: {p.progress_percent}%
                </div>
              ))}
            </div>

            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
              <h4 style={{ margin: "0 0 10px", color: "#c084fc" }}>Flashcards ({flashcards.length})</h4>
              {flashcards.slice(0, 4).map(fc => (
                <div key={fc.card_id} style={{ padding: "8px", background: "rgba(0,0,0,0.3)", borderRadius: "6px", marginBottom: "8px", fontSize: "12px" }}>
                  <div><strong>Q:</strong> {fc.front_question}</div>
                  <div style={{ color: "#94a3b8", fontSize: "11px" }}><strong>A:</strong> {fc.back_answer}</div>
                  <div style={{ display: "flex", gap: "6px", marginTop: "4px" }}>
                    <button onClick={() => reviewFlashcard(fc.card_id, 2).then(refreshAll)} style={{ fontSize: "10px", padding: "2px 6px", background: "rgba(239,68,68,0.2)", color: "#f87171", border: "none", borderRadius: "3px", cursor: "pointer" }}>Hard (Revise)</button>
                    <button onClick={() => reviewFlashcard(fc.card_id, 5).then(refreshAll)} style={{ fontSize: "10px", padding: "2px 6px", background: "rgba(16,185,129,0.2)", color: "#34d399", border: "none", borderRadius: "3px", cursor: "pointer" }}>Easy (Interval {fc.interval_days}d)</button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
