from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app import ai_risk, models


def recompute_risk(db: Session, site: models.Site) -> models.Site:
    """Recalcule le score de risque d'un site via le modele IA et journalise
    le point dans l'historique (utilise pour la courbe de tendance)."""
    since = datetime.now(timezone.utc) - timedelta(hours=24)

    def count(sev: models.Severity, model_cls, extra_filter=None):
        q = db.query(func.count(model_cls.id)).filter(
            model_cls.site_id == site.id, model_cls.severity == sev
        )
        if extra_filter is not None:
            q = q.filter(extra_filter)
        return q.scalar() or 0

    vuln_high = count(models.Severity.high, models.Vulnerability, models.Vulnerability.resolved == False)  # noqa: E712
    vuln_medium = count(models.Severity.medium, models.Vulnerability, models.Vulnerability.resolved == False)  # noqa: E712
    vuln_low = count(models.Severity.low, models.Vulnerability, models.Vulnerability.resolved == False)  # noqa: E712

    attacks_high = count(models.Severity.high, models.AttackEvent, models.AttackEvent.occurred_at >= since)
    attacks_medium = count(models.Severity.medium, models.AttackEvent, models.AttackEvent.occurred_at >= since)
    attacks_low = count(models.Severity.low, models.AttackEvent, models.AttackEvent.occurred_at >= since)

    risk_input = ai_risk.RiskInput(
        vuln_high=vuln_high,
        vuln_medium=vuln_medium,
        vuln_low=vuln_low,
        attacks_24h_high=attacks_high,
        attacks_24h_medium=attacks_medium,
        attacks_24h_low=attacks_low,
        latency_ms=site.latency_ms,
        uptime_pct=site.uptime_pct,
    )
    score, confidence, explanation = ai_risk.predict_risk(risk_input)

    site.risk_score = score
    site.risk_confidence = confidence
    site.ai_prediction = explanation

    db.add(models.RiskHistory(site_id=site.id, score=score))
    db.add(models.RiskFeatureLog(
        site_id=site.id,
        vuln_high=vuln_high, vuln_medium=vuln_medium, vuln_low=vuln_low,
        attacks_24h_high=attacks_high, attacks_24h_medium=attacks_medium, attacks_24h_low=attacks_low,
        latency_ms=site.latency_ms, uptime_pct=site.uptime_pct,
        predicted_score=score,
    ))
    db.add(site)
    db.commit()
    db.refresh(site)
    return site


def fleet_stats(db: Session) -> dict:
    sites = db.query(models.Site).all()
    total = len(sites)
    counts = {s.value: 0 for s in models.SiteStatus}
    for s in sites:
        counts[s.status.value] += 1
    total_users = sum(s.users_connected for s in sites)
    avg_risk = round(sum(s.risk_score for s in sites) / total, 1) if total else 0.0
    return {
        "total": total,
        "secure": counts[models.SiteStatus.secure.value],
        "suspicious": counts[models.SiteStatus.suspicious.value],
        "under_attack": counts[models.SiteStatus.under_attack.value],
        "offline": counts[models.SiteStatus.offline.value],
        "total_users": total_users,
        "avg_risk": avg_risk,
    }
