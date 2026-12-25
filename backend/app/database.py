import os
from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg2://cybergis:changeme@localhost:5432/cybergis",
)

connect_args = {}
if DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@lru_cache
def get_settings():
    return {
        "secret_key": os.getenv("SECRET_KEY", "dev-secret-change-me"),
        "algorithm": os.getenv("ALGORITHM", "HS256"),
        "access_token_expire_minutes": int(
            os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "120")
        ),
        "seed_admin_username": os.getenv("SEED_ADMIN_USERNAME", "admin"),
        "seed_admin_password": os.getenv("SEED_ADMIN_PASSWORD", "admin123"),
        "cors_origins": os.getenv("CORS_ORIGINS", "*").split(","),
        "simulate_live_feed": os.getenv("SIMULATE_LIVE_FEED", "true").lower() != "false",
    }
