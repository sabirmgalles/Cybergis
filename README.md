# CyberGIS Telecom

Plateforme de supervision qui fusionne **GIS + Télécom + Cybersécurité + IA** :
une carte des sites réseau (sécurisé / suspect / sous attaque / hors ligne),
et pour chaque site — KPI, trafic, utilisateurs, vulnérabilités, historique
d'attaques, prédiction IA et score de risque, mis à jour en temps réel.

Ce n'est plus une démo statique : c'est une vraie application deux-tiers avec
une **API FastAPI + PostgreSQL**, une **authentification JWT**, un **modèle
de machine learning** qui calcule le score de risque, un **flux WebSocket**
temps réel, et un frontend qui consomme tout ça.

## Architecture

```
cybergis-telecom/
├── backend/
│   ├── app/
│   │   ├── main.py          FastAPI app, CORS, taches de fond (flux simule)
│   │   ├── database.py      Connexion SQLAlchemy / PostgreSQL
│   │   ├── models.py        Site, Vulnerability, AttackEvent, RiskHistory, User
│   │   ├── schemas.py       Schemas Pydantic (validation API)
│   │   ├── auth.py          Hash de mot de passe + JWT
│   │   ├── ai_risk.py       Modele scikit-learn (RandomForest) -> score de risque
│   │   ├── crud.py          Recalcul du risque, statistiques de flotte
│   │   ├── ws_manager.py    Gestionnaire de connexions WebSocket
│   │   ├── seed.py          Peuple la base avec 8 sites tunisiens realistes
│   │   └── routers/
│   │       ├── auth.py      POST /api/auth/login
│   │       ├── sites.py     CRUD sites, vulnerabilites, attaques, stats
│   │       └── ws.py        GET /ws/live (flux temps reel)
│   ├── alembic/             Migrations de schema versionnees
│   ├── tests/               Suite pytest (auth, sites, RBAC, ingestion, IA)
│   ├── launcher.py          Lanceur de l'application .exe (double-clic)
│   ├── CyberGIS-Telecom.spec / build_exe.bat   Construction de l'exe (PyInstaller)
│   ├── train_model.py       Reentrainement du modele IA sur donnees reelles
│   ├── data/                Exemple de CSV d'incidents reels etiquetes
│   ├── requirements.txt / requirements-dev.txt
│   ├── Dockerfile
│   ├── docker-compose.yml   Postgres + API + Nginx (HTTPS) + Adminer
│   └── .env.example
├── .github/workflows/ci.yml CI: pytest + construction/test du .exe Windows
├── nginx/                   Reverse proxy, TLS, rate limiting, WebSocket
├── connectors/              Connecteurs: sonde reseau (SNMP) et webhook SIEM
├── frontend/
│   └── index.html           Dashboard (carte Leaflet, panneau site, WebSocket)
└── README.md
```

## Ce que fait le modèle IA (`ai_risk.py`)

Un `RandomForestRegressor` est entraîné au démarrage sur un jeu de données
synthétique qui encode une relation réaliste entre : nombre de
vulnérabilités par sévérité, nombre d'attaques sur les dernières 24h,
latence et disponibilité → score de risque 0-100. Le modèle renvoie :

- un **score de risque** (0-100)
- une **confiance** dérivée de la dispersion des prédictions des arbres
- une **explication en langage naturel** listant les facteurs qui pèsent le
  plus dans le score

C'est un point de départ volontairement simple et rapide à entraîner. Pour
brancher un vrai modèle entraîné sur de l'historique réel, il suffit de
remplacer `_train_model()` par un `joblib.load("mon_modele.pkl")` — le
reste de l'API (routes, recalcul, historique) ne change pas.

## Démarrage rapide (Docker — recommandé)

```bash
cd backend
cp .env.example .env      # ajuste SECRET_KEY etc.
docker compose up --build
```

Cela lance :
- **PostgreSQL** sur `localhost:5432`
- **API FastAPI** sur `http://localhost:8000` (peuplée automatiquement au
  premier démarrage avec un compte admin et 8 sites tunisiens)
- **Adminer** (interface DB) sur `http://localhost:8080`

Documentation interactive de l'API (Swagger) : `http://localhost:8000/docs`

## Démarrage sans Docker (dev rapide, SQLite)

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

export DATABASE_URL="sqlite:///./cybergis.db"
export SECRET_KEY="change-me"

python -m app.seed
uvicorn app.main:app --reload
```

## Frontend

Ouvre simplement `frontend/index.html` dans un navigateur (ou sers-le avec
`python -m http.server` depuis le dossier `frontend/`). Au premier
chargement, une fenêtre de connexion demande :

- l'URL du serveur API (par défaut `http://localhost:8000`)
- identifiants: **admin / admin123** (créés par `seed.py` — à changer via
  `SEED_ADMIN_PASSWORD` avant le premier démarrage)

Une fois connecté, le frontend :
- affiche tous les sites sur la carte, colorés par statut
- ouvre un panneau détaillé au clic (KPI, trafic, vulnérabilités, historique
  d'attaques, prédiction IA, score de risque)
- se connecte au flux `/ws/live` et affiche une alerte (toast) dès qu'un
  nouvel incident est détecté sur n'importe quel site
- propose un bouton **Ma position** qui active la géolocalisation du
  navigateur et centre la carte dessus

## Endpoints principaux de l'API

| Méthode | Route | Description |
|---|---|---|
| POST | `/api/auth/login` | Connexion, retourne un JWT |
| GET | `/api/sites` | Liste des sites (filtrable par `status`, `q`) |
| GET | `/api/sites/{id}` | Détail complet d'un site |
| POST | `/api/sites` | Créer un site |
| POST | `/api/sites/{id}/vulnerabilities` | Ajouter une vulnérabilité (recalcule le risque) |
| POST | `/api/sites/{id}/attacks` | Enregistrer un événement d'attaque (recalcule le risque, diffuse une alerte) |
| GET | `/api/stats` | Statistiques globales de la flotte |
| WS | `/ws/live?token=...` | Flux temps réel (score de risque, nouvelles alertes) |

Toutes les routes `/api/*` (sauf `/login`) exigent l'en-tête
`Authorization: Bearer <token>`.

## Application Windows (.exe, double-clic, sans terminal)

Pour l'utilisateur final : **un seul fichier `CyberGIS-Telecom.exe`**, rien à installer (ni Python, ni Docker, ni PostgreSQL).

- Double-clic → le tableau de bord s'ouvre dans le navigateur (`http://127.0.0.1:8765`), connexion `admin / admin123`.
- Aucune fenêtre de terminal. Une icône dans la barre système permet de **rouvrir** le tableau de bord ou de **quitter**.
- Un second double-clic alors que l'application tourne rouvre simplement le navigateur.
- Données (base SQLite, clé secrète, modèle IA, journal `cybergis.log`) dans `%APPDATA%\CyberGIS-Telecom\`.
- En cas d'erreur au démarrage, une boîte de dialogue Windows l'indique (pas de console à lire).

**Obtenir l'exe**
1. *Sans rien installer* : pousse le projet sur GitHub. L'onglet **Actions** construit et teste `CyberGIS-Telecom.exe` (artefact téléchargeable). Un tag `v1.0.0` publie en plus une **Release** avec l'exe.
2. *Sur un PC Windows avec Python 3.12* : double-clic sur `backend\build_exe.bat` → `backend\dist\CyberGIS-Telecom.exe`.

Notes :
- Le premier lancement est plus lent (décompression + création de la base, 10 à 30 s) ; les suivants sont plus rapides.
- L'exe n'est **pas signé** : Windows SmartScreen peut afficher « Windows a protégé votre PC » (clic sur *Informations complémentaires* → *Exécuter quand même*), et certains antivirus signalent à tort les exécutables PyInstaller. Une signature de code (certificat payant) supprime ce message.
- La carte utilise des tuiles et Leaflet depuis Internet : sans connexion, la carte de fond ne s'affiche pas (les données, si).
- Mode exe = SQLite mono-poste. Pour un déploiement multi-utilisateurs, utilise la version Docker (PostgreSQL + Nginx HTTPS).
- Rapport PDF : bouton « Télécharger le rapport PDF » dans le panneau d'un site (`GET /api/sites/{id}/report.pdf`).

## Qualité, sécurité et production

### Tests automatisés (pytest)
```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest -q          # 43 tests: auth, sites, RBAC, ingestion, IA, rate limiting
```

### Migrations (Alembic)
En PostgreSQL le schéma est géré par Alembic (`create_all` n'est utilisé qu'en SQLite dev) :
```bash
alembic upgrade head                              # appliquer
alembic revision --autogenerate -m "ma modif"     # nouvelle migration après changement de models.py
alembic downgrade -1                              # annuler la dernière
```
Le `docker compose up` exécute `alembic upgrade head` automatiquement avant de démarrer l'API.

### Rôles et permissions (RBAC)
| Rôle | Lecture | Ajouter site / vulnérabilité / attaque, étiqueter le journal IA | Gérer utilisateurs et clés API |
|---|---|---|---|
| `viewer` | oui | non (403) | non |
| `operator` | oui | oui | non |
| `admin` | oui | oui | oui |

Comptes de démo créés par le seed : `admin/admin123`, `operator/operator123`, `viewer/viewer123`
(**à changer avant toute mise en production**). Un admin crée d'autres comptes via `POST /api/auth/users`.

### HTTPS, reverse proxy et rate limiting
- **Nginx** (`nginx/nginx.conf`) : redirection HTTP→HTTPS, TLS 1.2/1.3, en-têtes de sécurité, proxy de l'API et du WebSocket, sert le frontend.
- **Rate limiting à deux niveaux** : Nginx (login 5/min, API 20 req/s) + FastAPI/slowapi (login 10/min, 100 req/min par IP).
- Certificat auto-signé de dev inclus (`nginx/generate-dev-cert.sh`). En production, remplace `nginx/certs/*.pem` par de vrais certificats (Let's Encrypt, etc.).
- Accès : `https://localhost` (accepter l'avertissement du certificat de dev).

## Modèle IA sur données réelles

Le modèle démarre sur un jeu synthétique **uniquement pour amorcer le système**. Le chemin vers de vraies données est en place :

1. Chaque calcul de risque est journalisé dans `risk_feature_log` (vecteur de features complet).
2. Un analyste confirme le vrai niveau de risque d'un incident : `PATCH /api/risk-log/{id}/label?label=NN` (rôle operator/admin). `GET /api/risk-log/unlabeled-count` donne l'avancement.
3. Réentraînement : `python train_model.py --from-log` (ou `--from-csv ton_export.csv`, format dans `data/sample_historical_incidents.csv`). Le modèle est sauvegardé (`RISK_MODEL_PATH`) et rechargé au démarrage ; en dessous de `--min-samples` exemples réels (30 par défaut) le script retombe sur le synthétique.

> Important : tant que le modèle n'a pas été réentraîné sur de vrais incidents étiquetés, son score reflète une règle experte synthétique, pas une capacité prédictive prouvée.

## Brancher de vraies sources de données

Deux endpoints d'ingestion, authentifiés par **clé d'API** (`X-API-Key`, créée par un admin via `POST /api/auth/api-keys` ; une clé de démo `demo-connector-key-change-me` est créée par le seed — à révoquer en prod) :

| Endpoint | Usage |
|---|---|
| `POST /api/ingest/telemetry` | Sonde réseau / SNMP / NetFlow : latence, disponibilité, débit, trafic, utilisateurs |
| `POST /api/ingest/siem-event` | Webhook SIEM : `event_type` = `attack` ou `vulnerability`, `severity` = low/medium/high |

Connecteurs d'exemple (testés contre l'API réelle) dans `connectors/` :
- `snmp_poller_example.py` : boucle de polling → télémétrie (remplace `poll_real_metrics()` par ton vrai SNMP/NetFlow)
- `qradar_webhook_example.py` : serveur webhook Flask qui convertit un événement SIEM (QRadar, NetGuard…) au format de l'API (adapte `parse_siem_payload()` au payload réel de ton SIEM)

Une fois un vrai connecteur branché, mets `SIMULATE_LIVE_FEED=false` pour désactiver le simulateur interne.

## Limites connues
- Les connecteurs fournis sont des **exemples fonctionnels** : le format exact des payloads de ton SIEM/équipement et la collecte SNMP réelle restent à adapter à ton infrastructure.
- Le .exe a été validé en construisant et lançant **la version Linux** du même paquet (dashboard, API, PDF, instance unique). Les parties propres à Windows (icône de barre système, boîte d'erreur) sont vérifiées par la CI Windows (démarrage + dashboard) mais n'ont pas été essayées sur un vrai poste.
- La config Nginx / Docker Compose n'a pas été exécutée dans l'environnement de développement (pas de Docker disponible) : le backend, les migrations, les tests et les connecteurs, eux, ont été exécutés.
- Pistes suivantes : 2FA pour les admins, export CSV, signature de code de l'exe, rotation/révocation des clés API via l'API, 
