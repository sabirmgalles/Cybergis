from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app import auth, crud, models, schemas
from app.database import get_db
from app.ws_manager import manager

router = APIRouter(prefix="/api", tags=["ingestion"])


def _site_by_code(db: Session, code: str) -> models.Site:
    site = db.query(models.Site).filter(models.Site.code == code).first()
    if not site:
        raise HTTPException(status_code=404, detail=f"Site inconnu: {code}")
    return site


@router.post("/ingest/telemetry", status_code=202)
async def ingest_telemetry(payload: schemas.TelemetryIngest, db: Session = Depends(get_db),
                           _key: models.ApiKey = Depends(auth.require_api_key)):
    """Point d'entree pour une sonde reseau / collecteur SNMP-NetFlow reel."""
    site = _site_by_code(db, payload.site_code)
    for f in ("latency_ms", "uptime_pct", "throughput_gbps", "traffic_in_gbps",
              "traffic_out_gbps", "users_connected"):
        v = getattr(payload, f)
        if v is not None:
            setattr(site, f, v)
    db.add(site)
    db.commit()
    site = crud.recompute_risk(db, site)
    await manager.broadcast({"type": "telemetry", "site_id": site.id, "site_name": site.name,
                             "risk_score": site.risk_score, "latency_ms": site.latency_ms})
    return {"status": "ok", "site_id": site.id, "risk_score": site.risk_score}


@router.post("/ingest/siem-event", status_code=202)
async def ingest_siem_event(payload: schemas.SiemEventIngest, db: Session = Depends(get_db),
                            _key: models.ApiKey = Depends(auth.require_api_key)):
    """Webhook generique pour un SIEM (QRadar, NetGuard...)."""
    if payload.severity not in ("low", "medium", "high"):
        raise HTTPException(status_code=400, detail="severity doit etre low, medium ou high")
    site = _site_by_code(db, payload.site_code)
    if payload.event_type == "vulnerability":
        db.add(models.Vulnerability(site_id=site.id, name=payload.name,
                                    severity=payload.severity, detail=payload.detail))
    elif payload.event_type == "attack":
        db.add(models.AttackEvent(site_id=site.id, name=payload.name, severity=payload.severity))
        if payload.severity == "high":
            site.status = models.SiteStatus.under_attack
            db.add(site)
    else:
        raise HTTPException(status_code=400, detail="event_type doit etre 'vulnerability' ou 'attack'")
    db.commit()
    site = crud.recompute_risk(db, site)
    await manager.broadcast({"type": "new_attack" if payload.event_type == "attack" else "site_update",
                             "site_id": site.id, "site_name": site.name, "attack": payload.name,
                             "severity": payload.severity, "risk_score": site.risk_score})
    return {"status": "ok", "site_id": site.id, "risk_score": site.risk_score}


@router.patch("/risk-log/{log_id}/label")
def label_risk_log(log_id: str, label: float, db: Session = Depends(get_db),
                   _user=Depends(auth.require_role("admin", "operator"))):
    """Un analyste confirme le vrai score de risque (0-100) d'un incident passe."""
    if not 0 <= label <= 100:
        raise HTTPException(status_code=400, detail="label doit etre entre 0 et 100")
    row = db.query(models.RiskFeatureLog).filter(models.RiskFeatureLog.id == log_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Entree introuvable")
    row.analyst_label = label
    db.add(row)
    db.commit()
    return {"status": "ok", "log_id": log_id, "analyst_label": label}


@router.get("/risk-log/unlabeled-count")
def unlabeled_count(db: Session = Depends(get_db), _user=Depends(auth.require_role("admin", "operator"))):
    total = db.query(models.RiskFeatureLog).count()
    labeled = db.query(models.RiskFeatureLog).filter(models.RiskFeatureLog.analyst_label.isnot(None)).count()
    return {"total": total, "labeled": labeled, "unlabeled": total - labeled}
