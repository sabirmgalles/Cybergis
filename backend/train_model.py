"""Reentraine le modele de risque sur de VRAIES donnees.

Sources (par ordre de preference):
  --from-csv chemin.csv   CSV d'incidents reels etiquetes par des analystes
                          colonnes: vuln_high,vuln_medium,vuln_low,
                          attacks_24h_high,attacks_24h_medium,attacks_24h_low,
                          latency_ms,uptime_pct,label
                          (exemple: data/sample_historical_incidents.csv)
  --from-log              table risk_feature_log, lignes ou un analyste a
                          renseigne analyst_label (PATCH /api/risk-log/{id}/label)

Sans assez d'exemples reels (--min-samples), retombe sur le jeu synthetique
pour ne jamais laisser l'API sans modele.

    python train_model.py --from-csv data/sample_historical_incidents.csv --min-samples 10
    python train_model.py --from-log
"""
import argparse
import csv
import sys

import numpy as np

from app import ai_risk, models
from app.database import SessionLocal

FEATURE_COLS = ["vuln_high", "vuln_medium", "vuln_low", "attacks_24h_high",
                "attacks_24h_medium", "attacks_24h_low", "latency_ms", "uptime_pct"]


def load_from_csv(path):
    X, y = [], []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            X.append([float(row[c]) for c in FEATURE_COLS])
            y.append(float(row["label"]))
    return np.array(X), np.array(y)


def load_from_log():
    db = SessionLocal()
    try:
        rows = db.query(models.RiskFeatureLog).filter(models.RiskFeatureLog.analyst_label.isnot(None)).all()
        if not rows:
            return None, None
        X = np.array([[getattr(r, c) for c in FEATURE_COLS] for r in rows])
        y = np.array([r.analyst_label for r in rows])
        return X, y
    finally:
        db.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from-csv", metavar="PATH")
    ap.add_argument("--from-log", action="store_true")
    ap.add_argument("--min-samples", type=int, default=30)
    args = ap.parse_args()

    if args.from_csv:
        X, y = load_from_csv(args.from_csv)
        source = f"CSV reel ({args.from_csv})"
    else:
        X, y = load_from_log()
        source = "journal risk_feature_log etiquete"
        if args.from_log and X is None:
            print("Aucune ligne etiquetee dans risk_feature_log.", file=sys.stderr)
            sys.exit(1)

    if X is not None and len(X) >= args.min_samples:
        print(f"Entrainement sur {len(X)} exemples reels - source: {source}")
        ai_risk.train_and_save(X, y)
    else:
        got = 0 if X is None else len(X)
        print(f"Seulement {got} exemple(s) reel(s) (minimum {args.min_samples}): "
              "bootstrap sur donnees synthetiques.", file=sys.stderr)
        Xs, ys = ai_risk.synthetic_dataset()
        ai_risk.train_and_save(Xs, ys)
    print(f"Modele sauvegarde: {ai_risk.MODEL_PATH}")


if __name__ == "__main__":
    main()
