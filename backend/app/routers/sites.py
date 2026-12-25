from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session, joinedload

from app import auth, crud, models, report, schemas
from app.database import get_db
from app.ws_manager import manager

router = APIRouter(prefix="/api", tags=["sites"])


@router.get("/sites", response_model=list[schemas.SiteSummary])
def list_sites(
    status: Optional[str] = None,
    q: Optional[str] = None,
    db: Session = Depends(get_db),
    _user=Depends(auth.get_current_user),
):
    query = db.query(models.Site)
    if status:
        query = query.filter(models.Site.status == status)
    if q:
        like = f"%{q.lower()}%"
        query = query.filter(
            (models.Site.name.ilike(like)) | (models.Site.code.ilike(like))
        )
    return query.order_by(models.Site.risk_score.desc()).all()


@router.get("/sites/{site_id}", response_model=schemas.SiteDetail)
def get_site(
    site_id: str,
    db: Session = Depends(get_db),
    _user=Depends(auth.get_current_user),
):
    site = (
        db.query(models.Site)
        .options(
            joinedload(models.Site.vulnerabilities),
            joinedload(models.Site.attacks),
            joinedload(models.Site.risk_history),
        )
        .filter(models.Site.id == site_id)
        .first()
    )
    if not site:
        raise HTTPException(status_code=404, detail="Site introuvable")
    site.attacks.sort(key=lambda a: a.occurred_at, reverse=True)
    site.risk_history.sort(key=lambda r: r.recorded_at)
    return site


@router.get("/sites/{site_id}/report.pdf")
def site_report(site_id: str, db: Session = Depends(get_db), _user=Depends(auth.get_current_user)):
    """Rapport PDF telechargeable d'un site (tous roles authentifies)."""
    site = (db.query(models.Site)
            .options(joinedload(models.Site.vulnerabilities), joinedload(models.Site.attacks))
            .filter(models.Site.id == site_id).first())
    if not site:
        raise HTTPException(status_code=404, detail="Site introuvable")
    return Response(content=report.build_site_report(site), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="rapport-{site.code}.pdf"'})


@router.post("/sites", response_model=schemas.SiteDetail, status_code=201)
def create_site(
    payload: schemas.SiteCreate,
    db: Session = Depends(get_db),
    _user=Depends(auth.require_role("admin", "operator")),
):
    if db.query(models.Site).filter(models.Site.code == payload.code).first():
        raise HTTPException(status_code=409, detail="Ce code de site existe deja")
    site = models.Site(**payload.model_dump())
    db.add(site)
    db.commit()
    db.refresh(site)
    site = crud.recompute_risk(db, site)
    return site


@router.post("/sites/{site_id}/vulnerabilities", response_model=schemas.SiteDetail)
async def add_vulnerability(
    site_id: str,
    payload: schemas.VulnerabilityCreate,
    db: Session = Depends(get_db),
    _user=Depends(auth.require_role("admin", "operator")),
):
    site = db.query(models.Site).filter(models.Site.id == site_id).first()
    if not site:
        raise HTTPException(status_code=404, detail="Site introuvable")
    vuln = models.Vulnerability(site_id=site.id, **payload.model_dump())
    db.add(vuln)
    db.commit()
    site = crud.recompute_risk(db, site)
    await manager.broadcast({"type": "site_update", "site_id": site.id, "risk_score": site.risk_score})
    return get_site(site_id, db, _user)


@router.post("/sites/{site_id}/attacks", response_model=schemas.SiteDetail)
async def add_attack(
    site_id: str,
    payload: schemas.AttackEventCreate,
    db: Session = Depends(get_db),
    _user=Depends(auth.require_role("admin", "operator")),
):
    site = db.query(models.Site).filter(models.Site.id == site_id).first()
    if not site:
        raise HTTPException(status_code=404, detail="Site introuvable")
    attack = models.AttackEvent(site_id=site.id, **payload.model_dump())
    db.add(attack)
    if payload.severity == "high":
        site.status = models.SiteStatus.under_attack
        db.add(site)
    db.commit()
    site = crud.recompute_risk(db, site)
    await manager.broadcast(
        {
            "type": "new_attack",
            "site_id": site.id,
            "site_name": site.name,
            "attack": payload.name,
            "severity": payload.severity,
            "risk_score": site.risk_score,
        }
    )
    return get_site(site_id, db, _user)


@router.get("/stats", response_model=schemas.FleetStats)
def stats(db: Session = Depends(get_db), _user=Depends(auth.get_current_user)):
    return crud.fleet_stats(db)
