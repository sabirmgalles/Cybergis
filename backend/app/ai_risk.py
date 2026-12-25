"""Moteur de scoring de risque base sur l'IA.

Le modele est un RandomForestRegressor entraine au demarrage sur un jeu de
donnees synthetique qui encode des relations realistes entre l'etat d'un
site (vulnerabilites, attaques recentes, latence, disponibilite) et un
score de risque 0-100. C'est volontairement un modele leger et rapide a
entrainer, pense pour etre remplace plus tard par un modele entraine sur
de vraies donnees historiques (SIEM, sondes reseau, etc.) sans changer le
reste de l'API: il suffit de remplacer `_train_model` par un chargement
`joblib.load(...)` d'un modele deja entraine.
"""

from __future__ import annotations

import os
import random
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestRegressor

MODEL_PATH = Path(os.getenv("RISK_MODEL_PATH", str(Path(__file__).parent / "risk_model.joblib")))

FEATURE_NAMES = [
    "vuln_high",
    "vuln_medium",
    "vuln_low",
    "attacks_24h_high",
    "attacks_24h_medium",
    "attacks_24h_low",
    "latency_ms",
    "uptime_pct",
]


@dataclass
class RiskInput:
    vuln_high: int
    vuln_medium: int
    vuln_low: int
    attacks_24h_high: int
    attacks_24h_medium: int
    attacks_24h_low: int
    latency_ms: float
    uptime_pct: float

    def as_vector(self) -> list[float]:
        return [
            self.vuln_high,
            self.vuln_medium,
            self.vuln_low,
            self.attacks_24h_high,
            self.attacks_24h_medium,
            self.attacks_24h_low,
            self.latency_ms,
            self.uptime_pct,
        ]


def synthetic_dataset(n: int = 4000, seed: int = 42):
    rng = random.Random(seed)
    X, y = [], []
    for _ in range(n):
        vh = rng.choices([0, 1, 2, 3], weights=[55, 25, 12, 8])[0]
        vm = rng.choices([0, 1, 2, 3, 4], weights=[35, 30, 20, 10, 5])[0]
        vl = rng.choices([0, 1, 2, 3], weights=[30, 35, 25, 10])[0]
        ah = rng.choices([0, 1, 2, 3], weights=[70, 15, 10, 5])[0]
        am = rng.choices([0, 1, 2, 3, 4], weights=[50, 25, 15, 7, 3])[0]
        al = rng.choices([0, 1, 2, 3, 4, 5], weights=[30, 25, 20, 12, 8, 5])[0]
        latency = max(2.0, rng.gauss(18, 15))
        uptime = min(100.0, max(60.0, rng.gauss(98.5, 4)))

        score = (
            vh * 16
            + vm * 6
            + vl * 1.5
            + ah * 20
            + am * 8
            + al * 2
            + max(0, latency - 20) * 0.5
            + max(0, 99.0 - uptime) * 2.2
        )
        score += rng.gauss(0, 4)
        score = max(1.0, min(99.0, score))

        X.append([vh, vm, vl, ah, am, al, latency, uptime])
        y.append(score)
    return np.array(X), np.array(y)


def train_and_save(X, y, path: Path = MODEL_PATH) -> RandomForestRegressor:
    model = RandomForestRegressor(n_estimators=120, max_depth=8, random_state=7, n_jobs=-1)
    model.fit(X, y)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)
    return model


_MODEL: RandomForestRegressor | None = None


def get_model() -> RandomForestRegressor:
    """Charge le modele persiste (entraine sur de vraies donnees via
    train_model.py) s'il existe, sinon amorce un modele sur le jeu de
    donnees synthetique et le sauvegarde."""
    global _MODEL
    if _MODEL is not None:
        return _MODEL
    if MODEL_PATH.exists():
        _MODEL = joblib.load(MODEL_PATH)
    else:
        X, y = synthetic_dataset()
        _MODEL = train_and_save(X, y)
    return _MODEL


def reload_model() -> None:
    """Recharge le modele depuis le disque apres un reentrainement."""
    global _MODEL
    _MODEL = None
    get_model()


def _confidence_from_trees(model: RandomForestRegressor, x: np.ndarray) -> float:
    """Confiance = inverse de la dispersion des predictions des arbres."""
    tree_preds = np.array([tree.predict(x)[0] for tree in model.estimators_])
    spread = tree_preds.std()
    confidence = max(55.0, min(97.0, 97.0 - spread * 1.8))
    return round(confidence, 1)


def _explain(inp: RiskInput, score: float) -> str:
    reasons = []
    if inp.attacks_24h_high > 0:
        reasons.append(
            f"{inp.attacks_24h_high} incident(s) critique(s) sur les dernieres 24h"
        )
    if inp.vuln_high > 0:
        reasons.append(f"{inp.vuln_high} vulnerabilite(s) de severite elevee ouverte(s)")
    if inp.attacks_24h_medium > 0 and not reasons:
        reasons.append(f"{inp.attacks_24h_medium} tentative(s) suspecte(s) recente(s)")
    if inp.latency_ms > 40:
        reasons.append(f"latence degradee ({inp.latency_ms:.0f} ms)")
    if inp.uptime_pct < 95:
        reasons.append(f"disponibilite en baisse ({inp.uptime_pct:.1f}%)")

    if score >= 70:
        lead = "Risque eleve."
        action = "Isolement ou investigation immediate recommandee."
    elif score >= 40:
        lead = "Risque modere, tendance a surveiller."
        action = "Renforcer la surveillance et planifier une remediation."
    else:
        lead = "Risque faible, comportement globalement conforme."
        action = "Aucune action urgente requise."

    if reasons:
        cause = "Facteurs principaux: " + ", ".join(reasons) + "."
    else:
        cause = "Aucun facteur aggravant significatif detecte."

    return f"{lead} {cause} {action}"


def predict_risk(inp: RiskInput) -> tuple[float, float, str]:
    model = get_model()
    x = np.array([inp.as_vector()])
    score = float(model.predict(x)[0])
    score = round(max(1.0, min(99.0, score)), 1)
    confidence = _confidence_from_trees(model, x)
    explanation = _explain(inp, score)
    return score, confidence, explanation
