"""Point d'entree Vercel (FastAPI). Variables obligatoires dans Vercel:
SECRET_KEY et SEED_ADMIN_PASSWORD. DATABASE_URL (PostgreSQL) optionnelle:
sans elle, SQLite dans /tmp (donnees de demo, reinitialisees regulierement)."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "backend"))

for name in ("SECRET_KEY", "SEED_ADMIN_PASSWORD"):
    if not os.getenv(name):
        raise RuntimeError(f"Variable d'environnement manquante: {name}")

os.environ.setdefault("DATABASE_URL", "sqlite:////tmp/cybergis.db")
os.environ.setdefault("RISK_MODEL_PATH", "/tmp/risk_model.joblib")
os.environ.setdefault("SIMULATE_LIVE_FEED", "false")
os.environ.setdefault("SEED_DEMO", "false")
os.environ["FRONTEND_DIR"] = str(ROOT / "frontend")

from app import seed  # noqa: E402
from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402,F401

Base.metadata.create_all(bind=engine)
seed.run()
