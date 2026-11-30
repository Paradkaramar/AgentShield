"""backend/app/api/knowledge_routes.py
Stage 14 REST API Router for Knowledge Base (Hybrid RAG) & Personal Learning Assistant:
- Document ingestion, collection organization, tagging, versioning, reindexing & deletion
- Hybrid / Semantic / Keyword search & Source-Cited AI Q&A
- Side-by-side document comparison & summarization
- Intelligent notes (overwrite/delete confirmation gates) & revision notes
- Multilingual Concept Explainer, Study Planner, Quiz Generator, SM-2 Flashcards & Progress
"""

from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel, Field

from ..core.auth import get_current_user
from ..engines.knowledge_rag import (
    ensure_collection,
    list_collections,
    ingest_document,
    list_kb_documents,
    remove_document,
    reindex_document,
    search_knowledge_base,
    answer_from_knowledge_base,
    summarize_kb_document,
    compare_kb_documents,
    get_kb_overview_stats
)
from ..services.learning_service import (
    create_or_edit_intelligent_note,
    generate_revision_notes,
    explain_concept_multilingual,
    create_study_plan,
    update_study_plan_progress,
    list_study_plans,
    generate_quiz,
    submit_quiz_answers,
    generate_flashcards,
    review_flashcard_sm2,
    list_flashcards,
    get_learning_progress
)
from ..jarvis.personal_assistant import list_notes, search_notes, delete_note

router = APIRouter(prefix="/api/knowledge", tags=["Knowledge Base & Learning"])


# ==========================================
# Pydantic Schemas
# ==========================================

class CollectionCreateRequest(BaseModel):
    name: str
    description: str = ""


class DocumentIngestRequest(BaseModel):
    title: Optional[str] = None
    source_type: str = "TEXT"  # FILE, NOTE, WEB_ARTICLE, TEXT
    source_path: Optional[str] = None
    raw_content: Optional[str] = None
    collection_name: str = "General"
    tags: List[str] = Field(default_factory=list)
    embedding_provider: Optional[str] = None
    consent_external_ai: bool = False


class KnowledgeSearchRequest(BaseModel):
    query: str
    mode: str = "hybrid"  # semantic, keyword, hybrid
    collection_id: Optional[str] = None
    top_k: int = 5


class KnowledgeAskRequest(BaseModel):
    query: str
    collection_id: Optional[str] = None


class DocumentCompareRequest(BaseModel):
    doc_id_1: str
    doc_id_2: str


class IntelligentNoteRequest(BaseModel):
    note_id: Optional[int] = None
    title: str
    content: str
    tags: List[str] = Field(default_factory=list)
    overwrite_confirmed: bool = False


class RevisionNotesRequest(BaseModel):
    doc_id: Optional[str] = None
    topic: Optional[str] = None


class ConceptExplainRequest(BaseModel):
    topic: str
    language: str = "en"


class StudyPlanCreateRequest(BaseModel):
    topic: str
    duration_days: int = 7
    goal: str = "Master core principles"
    doc_id: Optional[str] = None


class StudyPlanProgressRequest(BaseModel):
    completed_day: int
    feedback: Optional[str] = None


class QuizGenerateRequest(BaseModel):
    topic: Optional[str] = None
    doc_id: Optional[str] = None
    question_type: str = "mcq"
    count: int = 5


class QuizSubmitRequest(BaseModel):
    answers: Dict[str, str] = Field(default_factory=dict)


class FlashcardGenerateRequest(BaseModel):
    topic: Optional[str] = None
    doc_id: Optional[str] = None
    count: int = 5


class FlashcardReviewRequest(BaseModel):
    quality: int = Field(..., ge=0, le=5)


# ==========================================
# 1. Knowledge Overview, Collections & Documents
# ==========================================

@router.get("/overview")
def api_kb_overview(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return get_kb_overview_stats(user_id)


@router.get("/collections")
def api_list_collections(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    cols = list_collections(user_id)
    return {"count": len(cols), "collections": cols}


@router.post("/collections")
def api_create_collection(payload: CollectionCreateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    col_id = ensure_collection(user_id, payload.name, payload.description)
    return {"status": "READY", "collection_id": col_id, "name": payload.name}


@router.get("/documents")
def api_list_documents(
    collection_id: Optional[str] = Query(default=None),
    tag: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    docs = list_kb_documents(user_id, collection_id=collection_id, tag=tag)
    return {"count": len(docs), "documents": docs}


@router.post("/documents/ingest")
def api_ingest_document(payload: DocumentIngestRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    res = ingest_document(
        user_id=user_id,
        title=payload.title,
        source_type=payload.source_type,
        source_path=payload.source_path,
        raw_content=payload.raw_content,
        collection_name=payload.collection_name,
        tags=payload.tags,
        embedding_provider=payload.embedding_provider,
        consent_external_ai=payload.consent_external_ai
    )
    if res.get("status") == "ACCESS_DENIED":
        raise HTTPException(status_code=403, detail=res.get("message"))
    if res.get("status") in {"ERROR", "UNSUPPORTED_FORMAT", "EXTRACTION_ERROR"}:
        raise HTTPException(status_code=400, detail=res.get("message"))
    return res


@router.post("/documents/{doc_id}/reindex")
def api_reindex_document(doc_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    res = reindex_document(doc_id, user_id)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail=res.get("message"))
    return res


@router.delete("/documents/{doc_id}")
def api_remove_document(doc_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    res = remove_document(doc_id, user_id)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail=res.get("message"))
    return res


@router.get("/documents/{doc_id}/summary")
def api_summarize_document(doc_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    res = summarize_kb_document(user_id, doc_id)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail=res.get("message"))
    return res


# ==========================================
# 2. Hybrid Search, Source-Cited Q&A & Compare
# ==========================================

@router.post("/search")
def api_search_kb(payload: KnowledgeSearchRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return search_knowledge_base(
        user_id=user_id,
        query=payload.query,
        mode=payload.mode,
        collection_id=payload.collection_id,
        top_k=payload.top_k
    )


@router.post("/ask")
def api_ask_kb(payload: KnowledgeAskRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return answer_from_knowledge_base(user_id=user_id, query=payload.query, collection_id=payload.collection_id)


@router.post("/compare")
def api_compare_documents(payload: DocumentCompareRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return compare_kb_documents(user_id, payload.doc_id_1, payload.doc_id_2)


# ==========================================
# 3. Intelligent Notes & Revision
# ==========================================

@router.get("/notes")
def api_get_notes(
    query: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    items = search_notes(user_id, query) if query else list_notes(user_id, limit=50)
    return {"count": len(items), "notes": items}


@router.post("/notes")
def api_save_note(payload: IntelligentNoteRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return create_or_edit_intelligent_note(
        user_id=user_id,
        title=payload.title,
        content=payload.content,
        tags=payload.tags,
        note_id=payload.note_id,
        overwrite_confirmed=payload.overwrite_confirmed
    )


@router.delete("/notes/{note_id}")
def api_delete_note(
    note_id: int,
    confirmed: bool = Query(default=False),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    if not confirmed:
        return {"status": "CONFIRMATION_REQUIRED", "requires_confirmation": True, "note_id": note_id}
    if not delete_note(note_id, user_id):
        raise HTTPException(status_code=404, detail="Note not found")
    return {"status": "DELETED", "note_id": note_id}


@router.post("/notes/revision")
def api_generate_revision_notes(payload: RevisionNotesRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return generate_revision_notes(user_id, doc_id=payload.doc_id, topic=payload.topic)


# ==========================================
# 4. Personal Learning Assistant Endpoints
# ==========================================

@router.post("/learning/explain")
def api_explain_concept(payload: ConceptExplainRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return explain_concept_multilingual(user_id, payload.topic, lang=payload.language)


@router.get("/learning/study-plans")
def api_list_study_plans(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    plans = list_study_plans(user_id)
    return {"count": len(plans), "plans": plans}


@router.post("/learning/study-plans")
def api_create_study_plan(payload: StudyPlanCreateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return create_study_plan(
        user_id=user_id,
        topic=payload.topic,
        duration_days=payload.duration_days,
        goal=payload.goal,
        doc_id=payload.doc_id
    )


@router.post("/learning/study-plans/{plan_id}/progress")
def api_update_study_plan(plan_id: str, payload: StudyPlanProgressRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return update_study_plan_progress(plan_id, user_id, completed_day=payload.completed_day, feedback=payload.feedback)


@router.post("/learning/quiz/generate")
def api_generate_quiz(payload: QuizGenerateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return generate_quiz(
        user_id=user_id,
        topic=payload.topic,
        doc_id=payload.doc_id,
        question_type=payload.question_type,
        count=payload.count
    )


@router.post("/learning/quiz/{quiz_id}/submit")
def api_submit_quiz(quiz_id: str, payload: QuizSubmitRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return submit_quiz_answers(quiz_id, user_id, payload.answers)


@router.get("/learning/flashcards")
def api_list_flashcards(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    cards = list_flashcards(user_id)
    return {"count": len(cards), "flashcards": cards}


@router.post("/learning/flashcards/generate")
def api_generate_flashcards(payload: FlashcardGenerateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return generate_flashcards(user_id, topic=payload.topic, doc_id=payload.doc_id, count=payload.count)


@router.post("/learning/flashcards/{card_id}/review")
def api_review_flashcard(card_id: str, payload: FlashcardReviewRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return review_flashcard_sm2(card_id, user_id, quality=payload.quality)


@router.get("/learning/progress")
def api_learning_progress(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return get_learning_progress(user_id)
