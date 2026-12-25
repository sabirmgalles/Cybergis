from datetime import datetime, timedelta, timezone

from app import auth, crud, models
from app.database import Base, DATABASE_URL, SessionLocal, engine, get_settings

SITES = [
    dict(code="TN-TUN-01", name="Tunis Centrale - Core Site", region="Tunis",
         lat=36.8065, lng=10.1815, status="secure",
         uptime_pct=99.98, latency_ms=8, throughput_gbps=42.1,
         traffic_in_gbps=12.4, traffic_out_gbps=9.8, users_connected=18420,
         vulns=[("TLS config obsolete sur passerelle de bordure", "low")],
         attacks=[("Tentative de brute force SSH", "low", 6 * 24)]),

    dict(code="TN-ARI-02", name="Ariana Nord - POP Fibre", region="Ariana",
         lat=36.8625, lng=10.1956, status="suspicious",
         uptime_pct=99.61, latency_ms=19, throughput_gbps=11.3,
         traffic_in_gbps=3.1, traffic_out_gbps=2.4, users_connected=6210,
         vulns=[("Firmware routeur non a jour (CVE en attente)", "medium"),
                ("Port de gestion expose sur le WAN", "medium")],
         attacks=[("Scan de ports repete", "medium", 2), ("Requetes DNS anormales", "low", 5)]),

    dict(code="TN-SFX-03", name="Sfax Sud - Noeud Regional", region="Sfax",
         lat=34.7398, lng=10.7600, status="under_attack",
         uptime_pct=87.20, latency_ms=142, throughput_gbps=2.9,
         traffic_in_gbps=0.6, traffic_out_gbps=4.2, users_connected=3980,
         vulns=[("RAT actif detecte (cheval de Troie d'acces distant)", "high"),
                ("Elevation de privileges - compte admin compromis probable", "high")],
         attacks=[("Exfiltration de donnees en cours", "high", 0.07),
                  ("Connexion C2 sortante", "high", 0.37),
                  ("Desactivation de logs", "medium", 1)]),

    dict(code="TN-SOU-04", name="Sousse Medina - Acces 5G", region="Sousse",
         lat=35.8256, lng=10.6412, status="secure",
         uptime_pct=99.90, latency_ms=11, throughput_gbps=21.7,
         traffic_in_gbps=5.2, traffic_out_gbps=4.7, users_connected=9840,
         vulns=[("Certificat expirant sous 14 jours", "low")],
         attacks=[]),

    dict(code="TN-NAB-05", name="Nabeul - Relais Cotier", region="Nabeul",
         lat=36.4561, lng=10.7376, status="offline",
         uptime_pct=0.0, latency_ms=999, throughput_gbps=0.0,
         traffic_in_gbps=0.0, traffic_out_gbps=0.0, users_connected=0,
         vulns=[("Onduleur en defaut - batterie de secours a sec", "medium")],
         attacks=[("Perte de liaison fibre", "medium", 3)]),

    dict(code="TN-BIZ-06", name="Bizerte Port - Passerelle", region="Bizerte",
         lat=37.2744, lng=9.8739, status="secure",
         uptime_pct=99.95, latency_ms=9, throughput_gbps=15.4,
         traffic_in_gbps=2.8, traffic_out_gbps=2.1, users_connected=5120,
         vulns=[], attacks=[]),

    dict(code="TN-GAB-07", name="Gabes - Noeud Industriel", region="Gabes",
         lat=33.8815, lng=10.0982, status="suspicious",
         uptime_pct=98.70, latency_ms=26, throughput_gbps=7.8,
         traffic_in_gbps=1.9, traffic_out_gbps=1.6, users_connected=2740,
         vulns=[("Segmentation OT/IT insuffisante", "high")],
         attacks=[("Connexion Modbus non autorisee", "medium", 0.67)]),

    dict(code="TN-KAI-08", name="Kairouan - Site Relais", region="Kairouan",
         lat=35.6781, lng=10.0963, status="offline",
         uptime_pct=0.0, latency_ms=999, throughput_gbps=0.0,
         traffic_in_gbps=0.0, traffic_out_gbps=0.0, users_connected=0,
         vulns=[], attacks=[("Timeout de supervision", "low", 0.83)]),
]


def run():
    if DATABASE_URL.startswith("sqlite"):
        Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    settings = get_settings()
    try:
        if not db.query(models.User).filter(
            models.User.username == settings["seed_admin_username"]
        ).first():
            admin = models.User(
                username=settings["seed_admin_username"],
                hashed_password=auth.hash_password(settings["seed_admin_password"]),
                role=models.Role.admin,
            )
            db.add(admin)
            db.commit()
            print(f"Utilisateur admin cree: {settings['seed_admin_username']}")

        for username, password, role in [
            ("operator", "operator123", models.Role.operator),
            ("viewer", "viewer123", models.Role.viewer),
        ]:
            if not db.query(models.User).filter(models.User.username == username).first():
                db.add(models.User(username=username, hashed_password=auth.hash_password(password), role=role))
                db.commit()
                print(f"Utilisateur de demo cree: {username} ({role.value})")

        if db.query(models.ApiKey).count() == 0:
            db.add(models.ApiKey(key="demo-connector-key-change-me", label="Connecteur de demo"))
            db.commit()
            print("Cle d'API de demo creee")

        if db.query(models.Site).count() > 0:
            print("Des sites existent deja, seed des sites ignore.")
            return

        now = datetime.now(timezone.utc)
        for original in SITES:
            data = dict(original)
            vulns = data.pop("vulns")
            attacks = data.pop("attacks")
            site = models.Site(**data)
            db.add(site)
            db.commit()
            db.refresh(site)

            for name, sev in vulns:
                db.add(
                    models.Vulnerability(
                        site_id=site.id, name=name, severity=sev, detail=""
                    )
                )
            for name, sev, hours_ago in attacks:
                db.add(
                    models.AttackEvent(
                        site_id=site.id,
                        name=name,
                        severity=sev,
                        occurred_at=now - timedelta(hours=hours_ago),
                    )
                )
            db.commit()
            crud.recompute_risk(db, site)
            print(f"Site cree: {site.code} - {site.name}")

        print("Seed termine.")
    finally:
        db.close()


if __name__ == "__main__":
    run()
