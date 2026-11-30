from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from .core.config import CORS_ORIGINS, DOCS_ENABLED
from .db.database import init_db
from .api import (
    auth_routes,
    agents_routes,
    action_routes,
    approvals_routes,
    events_routes,
    incidents_routes,
    audit_routes,
    analytics_routes,
    policy_routes,
    shadow_ai_routes,
    canary_routes,
    simulation_routes,
    digital_twin_routes,
    forensics_routes,
    jarvis_routes,
    network_routes,
    firewall_routes,
    endpoint_routes,
    rea_routes,
    ai_routes,
    globe_routes,
    browser_routes,
    gmail_routes,
    file_explorer_routes,
    orchestrator_routes,
    productivity_routes,
    knowledge_routes,
    autonomous_routes,
    defense_routes,
    behavioral_ir_routes,
    network_intel_routes,
    multi_device_routes,
    backup_routes,
    redteam_center_routes,
    intelligence_center_routes
)
from .services.network_monitor import network_monitoring_service
from .services.autonomous_manager import recover_autonomous_tasks_on_startup
from .firewall.app_firewall import AppFirewallMiddleware

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize database tables and seed baseline data
    init_db()
    # Recover safe idempotent autonomous tasks after restart
    recover_autonomous_tasks_on_startup()
    # Start continuous background network monitoring service
    network_monitoring_service.start_background_service()
    yield
    # Graceful shutdown of network monitoring service
    await network_monitoring_service.stop_background_service()

app = FastAPI(
    title="AgentShield — AI Agent Security Platform",
    description="Who Controls the AI? — Zero-Trust Security Control Plane for Autonomous AI Agents.",
    version="1.0.0",
    docs_url="/docs" if DOCS_ENABLED else None,
    redoc_url="/redoc" if DOCS_ENABLED else None,
    openapi_url="/openapi.json" if DOCS_ENABLED else None,
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_origin_regex=r"^chrome-extension://.*$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# Layer 2: Application Firewall Middleware (OWASP inspection, rate limiting, secure headers)
app.add_middleware(AppFirewallMiddleware)

# Register all modular API routers
app.include_router(analytics_routes.router)
app.include_router(auth_routes.router)
app.include_router(agents_routes.router)
app.include_router(action_routes.router)
app.include_router(approvals_routes.router)
app.include_router(events_routes.router)
app.include_router(incidents_routes.router)
app.include_router(audit_routes.router)
app.include_router(policy_routes.router)
app.include_router(shadow_ai_routes.router)
app.include_router(canary_routes.router)
app.include_router(simulation_routes.router)
app.include_router(digital_twin_routes.router)
app.include_router(forensics_routes.router)
app.include_router(jarvis_routes.router)
app.include_router(network_routes.router)
app.include_router(firewall_routes.router)
app.include_router(endpoint_routes.router)
app.include_router(rea_routes.router)
app.include_router(ai_routes.router)
app.include_router(globe_routes.router)
app.include_router(browser_routes.router)
app.include_router(gmail_routes.router)
app.include_router(file_explorer_routes.router)
app.include_router(orchestrator_routes.router)
app.include_router(productivity_routes.router)
app.include_router(knowledge_routes.router)
app.include_router(autonomous_routes.router)
app.include_router(defense_routes.router)
app.include_router(behavioral_ir_routes.router)
app.include_router(network_intel_routes.router)
app.include_router(multi_device_routes.router)
app.include_router(backup_routes.router)
app.include_router(redteam_center_routes.router)
app.include_router(intelligence_center_routes.router)

@app.get("/", tags=["Health & Status"])
@app.head("/", include_in_schema=False)
def root_endpoint():
    """Root endpoint: lightweight health confirmation for load balancers, scanners, and monitors."""
    return {
        "status": "ok",
        "service": "AgentShield AI Agent Security Control Plane",
        "version": "1.0.0",
        "tagline": "Who Controls the AI?",
        "zero_trust": "ENFORCING"
    }

@app.get("/health", tags=["Health & Status"])
@app.head("/health", include_in_schema=False)
def health_check():
    """Lightweight zero-dependency health check that never initiates background scans."""
    return {
        "status": "ok",
        "service": "AgentShield AI Agent Security Control Plane",
        "version": "1.0.0",
        "tagline": "Who Controls the AI?",
        "zero_trust": "ENFORCING"
    }
