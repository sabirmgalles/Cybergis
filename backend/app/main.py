import asyncio
import os
import random
import sys
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app import crud, models
from app.database import Base, DATABASE_URL, SessionLocal, engine, get_settings
from app.rate_limit import limiter
from app.routers import auth as auth_router
from app.routers import ingest as ingest_router
from app.routers import sites as sites_router
from app.routers import ws as ws_router
from app.ws_manager import manager

app = FastAPI(
    title="CyberGIS Telecom API",
    description=(
        "API pour la plateforme de supervision GIS + Telecom + "
        "Cybersecurite + IA. Expose les sites, leurs KPI, leur trafic, "
        "leurs vulnerabilites, leur historique d'attaques et un score "
        "de risque calcule par un modele de machine learning."
    ),
    version="1.1.0",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings["cors_origins"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router.router)
app.include_router(sites_router.router)
app.include_router(ingest_router.router)
app.include_router(ws_router.router)


@app.on_event("startup")
def on_startup():
    # SQLite (dev): creation directe. PostgreSQL (prod): le schema est gere
    # par Alembic ("alembic upgrade head"), on ne contourne pas les migrations.
    if DATABASE_URL.startswith("sqlite"):
        Base.metadata.create_all(bind=engine)


@app.get("/api/health")
def health():
    return {"status": "ok"}


LIVE_SCAN_NAMES = [
    "Scan de ports externe",
    "Requete DNS anormale",
    "Pic de connexions simultanees",
    "Authentification echouee repetee",
    "Trafic sortant inhabituel",
]


async def _simulate_live_feed():
    """Simule un flux telemetrique/SIEM continu: fait varier legerement la
    latence et le score de risque des sites, et injecte occasionnellement
    un evenement de faible severite. A remplacer par de vraies sondes
    reseau / un vrai connecteur SIEM (QRadar, etc.) en production."""
    if not settings.get("simulate_live_feed", True):
        return
    await asyncio.sleep(3)
    while True:
        await asyncio.sleep(random.uniform(12, 25))
        db = SessionLocal()
        try:
            sites = db.query(models.Site).all()
            if not sites:
                continue
            site = random.choice(sites)

            site.latency_ms = max(2.0, site.latency_ms + random.uniform(-2, 3))
            db.add(site)
            db.commit()

            if random.random() < 0.35:
                event = models.AttackEvent(
                    site_id=site.id,
                    name=random.choice(LIVE_SCAN_NAMES),
                    severity=random.choice(
                        [models.Severity.low, models.Severity.low, models.Severity.medium]
                    ),
                )
                db.add(event)
                db.commit()

            site = crud.recompute_risk(db, site)
            await manager.broadcast(
                {
                    "type": "telemetry",
                    "site_id": site.id,
                    "site_name": site.name,
                    "risk_score": site.risk_score,
                    "latency_ms": round(site.latency_ms, 1),
                }
            )
        finally:
            db.close()


@app.on_event("startup")
async def start_background_tasks():
    asyncio.create_task(_simulate_live_feed())


def _frontend_dir() -> Path | None:
    """Dossier du frontend: FRONTEND_DIR, sinon celui embarque dans l'exe
    (PyInstaller), sinon ../frontend en developpement."""
    candidates = []
    if os.getenv("FRONTEND_DIR"):
        candidates.append(Path(os.environ["FRONTEND_DIR"]))
    if getattr(sys, "frozen", False):
        candidates.append(Path(getattr(sys, "_MEIPASS", ".")) / "frontend")
    candidates.append(Path(__file__).resolve().parents[2] / "frontend")
    return next((c for c in candidates if (c / "index.html").exists()), None)


# Monte en dernier: les routes /api et /ws gardent la priorite. Permet de
# servir dashboard + API depuis un seul processus (application .exe).
_fe = _frontend_dir()
if _fe is not None:
    app.mount("/", StaticFiles(directory=str(_fe), html=True), name="frontend")
