"""FastAPI entry point for the recon suite backend."""
from __future__ import annotations

import logging
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

import scope as scope_mod
from llm import backend_label

logger = logging.getLogger("recon_suite")
logging.basicConfig(level=logging.INFO)

import os as _os
_PROJ = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
FRONTEND_DIR = _os.environ.get("RECON_FRONTEND_DIR") or _os.path.join(_PROJ, "frontend")
DEFAULT_SCOPE_PATH = _os.environ.get("RECON_SCOPE_PATH") or _os.path.join(_PROJ, "scope", "current.json")

app = FastAPI(title="Recon Suite", version="0.1.0")

# CORS: allow any localhost / 127.0.0.1 origin (any port) via regex.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- Core routers (owned by this agent) ---
from routes.chat import router as chat_router  # noqa: E402
from routes.jobs import router as jobs_router  # noqa: E402
from routes.scope import router as scope_router  # noqa: E402

app.include_router(chat_router)
app.include_router(jobs_router)
app.include_router(scope_router)

# --- Optional routers from other agents (land later) ---
try:
    from routes.recon import router as recon_router  # type: ignore

    app.include_router(recon_router)
    logger.info("mounted routes.recon")
except ImportError:
    logger.info("routes.recon not present yet; skipping")

try:
    from routes.reports import router as reports_router  # type: ignore

    app.include_router(reports_router)
    logger.info("mounted routes.reports")
except ImportError:
    logger.info("routes.reports not present yet; skipping")

try:
    from routes.scanners import router as scanners_router  # type: ignore

    app.include_router(scanners_router)
    logger.info("mounted routes.scanners")
except ImportError:
    logger.info("routes.scanners not present yet; skipping")

try:
    from routes.fuzzer import router as fuzzer_router  # type: ignore

    app.include_router(fuzzer_router)
    logger.info("mounted routes.fuzzer")
except ImportError:
    logger.info("routes.fuzzer not present yet; skipping")

try:
    from routes.dorks import router as dorks_router  # type: ignore

    app.include_router(dorks_router)
    logger.info("mounted routes.dorks")
except ImportError:
    logger.info("routes.dorks not present yet; skipping")

try:
    from routes.owasp import router as owasp_router  # type: ignore

    app.include_router(owasp_router)
    logger.info("mounted routes.owasp")
except ImportError:
    logger.info("routes.owasp not present yet; skipping")

try:
    from routes.versions import router as versions_router  # type: ignore

    app.include_router(versions_router)
    logger.info("mounted routes.versions")
except ImportError:
    logger.info("routes.versions not present yet; skipping")

try:
    from routes.search import router as search_router  # type: ignore

    app.include_router(search_router)
    logger.info("mounted routes.search")
except ImportError:
    logger.info("routes.search not present yet; skipping")

try:
    from routes.audit import router as audit_router  # type: ignore

    app.include_router(audit_router)
    logger.info("mounted routes.audit")
except ImportError:
    logger.info("routes.audit not present yet; skipping")

try:
    from routes.engagements import router as engagements_router  # type: ignore

    app.include_router(engagements_router)
    logger.info("mounted routes.engagements")
except ImportError:
    logger.info("routes.engagements not present yet; skipping")

try:
    from routes.workspaces import router as workspaces_router  # type: ignore

    app.include_router(workspaces_router)
    logger.info("mounted routes.workspaces")
except ImportError:
    logger.info("routes.workspaces not present yet; skipping")

try:
    from routes.assets import router as assets_router  # type: ignore

    app.include_router(assets_router)
    logger.info("mounted routes.assets")
except ImportError:
    logger.info("routes.assets not present yet; skipping")

try:
    from routes.notifications import router as notifications_router  # type: ignore

    app.include_router(notifications_router)
    logger.info("mounted routes.notifications")
except ImportError:
    logger.info("routes.notifications not present yet; skipping")

try:
    from routes.skills_api import router as skills_router  # type: ignore

    app.include_router(skills_router)
    logger.info("mounted routes.skills_api")
except ImportError:
    logger.info("routes.skills_api not present yet; skipping")

try:
    from routes.settings_api import router as settings_router  # type: ignore

    app.include_router(settings_router)
    logger.info("mounted routes.settings_api")
except ImportError:
    logger.info("routes.settings_api not present yet; skipping")

try:
    from routes.repeater import router as repeater_router  # type: ignore

    app.include_router(repeater_router)
    logger.info("mounted routes.repeater")
except ImportError:
    logger.info("routes.repeater not present yet; skipping")

try:
    from routes.modkit import router as modkit_router  # type: ignore

    app.include_router(modkit_router)
    logger.info("mounted routes.modkit")
except ImportError:
    logger.info("routes.modkit not present yet; skipping")

try:
    # AI Engagement Runner: exposes two routers (ai_runner control + the
    # per-engagement verbs). Both are mounted here; see routes/ai_runner.py.
    from routes.ai_runner import router as ai_runner_router  # type: ignore
    from routes.ai_runner import engagement_router as ai_runner_eng_router  # type: ignore

    app.include_router(ai_runner_router)
    app.include_router(ai_runner_eng_router)
    logger.info("mounted routes.ai_runner")
except ImportError:
    logger.info("routes.ai_runner not present yet; skipping")


@app.on_event("startup")
def _load_default_scope() -> None:
    if os.path.exists(DEFAULT_SCOPE_PATH):
        try:
            sc = scope_mod.load_scope(DEFAULT_SCOPE_PATH)
            scope_mod.set_current_scope(sc)
            logger.info("loaded default scope from %s (owner=%s)", DEFAULT_SCOPE_PATH, sc.owner)
        except Exception as exc:  # noqa: BLE001
            logger.warning("failed to load default scope: %s", exc)
    else:
        logger.info("no scope loaded")


@app.get("/api/health")
def health() -> dict:
    sc = scope_mod.get_current_scope()
    backend = backend_label()
    llm_status = "ok" if backend in ("openai", "mcp") else "down"
    model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini") if backend == "openai" else ""
    bypass_info = scope_mod.get_bypass_info()
    resp = {
        # original keys (kept for backward compatibility)
        "status": "ok",
        "scope_loaded": sc is not None,
        "llm_backend": backend,
        "scope_bypass": bypass_info["enabled"],  # flat convenience flag for CLI/MCP
        # nested objects the frontend top bar reads
        "scope": ({"owner": sc.owner, "engagement": sc.notes} if sc is not None else None),
        "llm": {"backend": backend, "status": llm_status, "model": model},
        "bypass": bypass_info,
    }
    # Optional: surface the current workspace if the module is available.
    try:
        from modules.workspaces import store as _ws_store  # type: ignore

        resp["workspace"] = _ws_store.get_current_workspace()
    except Exception:  # noqa: BLE001
        pass
    return resp


# --- Static frontend mounted at / (registered last so /api/* wins) ---
os.makedirs(FRONTEND_DIR, exist_ok=True)
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
