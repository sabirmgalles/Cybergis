import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app import auth, models, schemas
from app.database import get_db
from app.rate_limit import limiter

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=schemas.Token)
@limiter.limit("10/minute")
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = auth.authenticate_user(db, form.username, form.password)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Nom d'utilisateur ou mot de passe incorrect")
    return schemas.Token(access_token=auth.create_access_token(subject=user.username))


@router.get("/me")
def me(current_user: models.User = Depends(auth.get_current_user)):
    return {"username": current_user.username, "role": current_user.role.value}


@router.post("/users", response_model=schemas.UserOut, status_code=201)
def create_user(payload: schemas.UserCreate, db: Session = Depends(get_db),
                _admin: models.User = Depends(auth.require_role("admin"))):
    if payload.role not in [r.value for r in models.Role]:
        raise HTTPException(status_code=400, detail="Role invalide")
    if db.query(models.User).filter(models.User.username == payload.username).first():
        raise HTTPException(status_code=409, detail="Ce nom d'utilisateur existe deja")
    user = models.User(username=payload.username,
                       hashed_password=auth.hash_password(payload.password),
                       role=models.Role(payload.role))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.get("/users", response_model=list[schemas.UserOut])
def list_users(db: Session = Depends(get_db), _admin: models.User = Depends(auth.require_role("admin"))):
    return db.query(models.User).all()


@router.post("/api-keys", response_model=schemas.ApiKeyOut, status_code=201)
def create_api_key(label: str, db: Session = Depends(get_db),
                   _admin: models.User = Depends(auth.require_role("admin"))):
    key = models.ApiKey(key=secrets.token_urlsafe(32), label=label)
    db.add(key)
    db.commit()
    db.refresh(key)
    return key


@router.get("/api-keys", response_model=list[schemas.ApiKeyOut])
def list_api_keys(db: Session = Depends(get_db), _admin: models.User = Depends(auth.require_role("admin"))):
    return db.query(models.ApiKey).all()
