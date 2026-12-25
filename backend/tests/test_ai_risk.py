import csv
import subprocess
import sys
from pathlib import Path

from app import ai_risk
from app.ai_risk import RiskInput


def _inp(**kw):
    base = dict(vuln_high=0, vuln_medium=0, vuln_low=0, attacks_24h_high=0,
                attacks_24h_medium=0, attacks_24h_low=0, latency_ms=10, uptime_pct=99.9)
    base.update(kw)
    return RiskInput(**base)


def test_score_in_range():
    score, conf, text = ai_risk.predict_risk(_inp())
    assert 1 <= score <= 99 and 50 <= conf <= 100 and text


def test_more_threats_means_higher_risk():
    calm, _, _ = ai_risk.predict_risk(_inp())
    hot, _, _ = ai_risk.predict_risk(_inp(vuln_high=2, attacks_24h_high=2, latency_ms=120, uptime_pct=88))
    assert hot > calm + 30


def test_explanation_mentions_critical_incidents():
    _, _, text = ai_risk.predict_risk(_inp(attacks_24h_high=2, vuln_high=1))
    assert "critique" in text.lower()


def test_synthetic_dataset_shape():
    X, y = ai_risk.synthetic_dataset(n=100)
    assert X.shape == (100, 8) and len(y) == 100


def test_train_and_save_roundtrip(tmp_path):
    X, y = ai_risk.synthetic_dataset(n=200)
    path = tmp_path / "m.joblib"
    ai_risk.train_and_save(X, y, path)
    assert path.exists()


def test_train_model_cli_from_real_csv(tmp_path):
    backend = Path(__file__).resolve().parent.parent
    out = tmp_path / "real.joblib"
    env = {"RISK_MODEL_PATH": str(out), "DATABASE_URL": "sqlite:///" + str(tmp_path / "x.db"),
           "PATH": "/usr/bin:/usr/local/bin"}
    r = subprocess.run([sys.executable, "train_model.py", "--from-csv",
                        "data/sample_historical_incidents.csv", "--min-samples", "10"],
                       cwd=backend, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "exemples reels" in r.stdout and out.exists()
