from datetime import datetime, timedelta, timezone

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app import models
from app.database import get_db, get_settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_access_token(subject: str) -> str:
    settings = get_settings()
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings["access_token_expire_minutes"])
    return jwt.encode({"sub": subject, "exp": expire}, settings["secret_key"], algorithm=settings["algorithm"])


def authenticate_user(db: Session, username: str, password: str) -> models.User | None:
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user or not verify_password(password, user.hashed_password):
        return None
    return user


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> models.User:
    settings = get_settings()
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Identifiants invalides ou session expiree",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings["secret_key"], algorithms=[settings["algorithm"]])
        username = payload.get("sub")
        if username is None:
            raise credentials_error
    except JWTError:
        raise credentials_error
    user = db.query(models.User).filter(models.User.username == username).first()
    if user is None:
        raise credentials_error
    return user


def require_role(*roles: str):
    """Usage: Depends(require_role("admin", "operator"))."""

    def _check(user: models.User = Depends(get_current_user)) -> models.User:
        if user.role.value not in roles:
            raise HTTPException(status_code=403, detail=f"Role insuffisant. Requis: {', '.join(roles)}.")
        return user

    return _check


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> models.ApiKey:
    """Auth par cle d'API pour les connecteurs externes (SIEM, sondes)."""
    if not x_api_key:
        raise HTTPException(status_code=401, detail="En-tete X-API-Key manquant")
    api_key = (
        db.query(models.ApiKey)
        .filter(models.ApiKey.key == x_api_key, models.ApiKey.active == True)  # noqa: E712
        .first()
    )
    if not api_key:
        raise HTTPException(status_code=401, detail="Cle d'API invalide ou desactivee")
    api_key.last_used_at = datetime.now(timezone.utc)
    db.add(api_key)
    db.commit()
    return api_key
