"""Lanceur CyberGIS Telecom (mode application .exe, double-clic).

- Aucune installation: base SQLite locale, API + dashboard dans UN seul processus
- Aucune console: les logs vont dans %APPDATA%\\CyberGIS-Telecom\\cybergis.log
- Ouvre le navigateur sur le dashboard, icone dans la barre systeme (Ouvrir / Quitter)
- Re-double-clic alors que l'app tourne deja: ouvre simplement le navigateur

Variables optionnelles: CYBERGIS_PORT (8765), CYBERGIS_NO_BROWSER=1, CYBERGIS_NO_TRAY=1
"""
import logging
import os
import secrets
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

APP_NAME = "CyberGIS Telecom"
PORT = int(os.getenv("CYBERGIS_PORT", "8765"))
URL = f"http://127.0.0.1:{PORT}"


def data_dir() -> Path:
    base = os.getenv("APPDATA") or os.path.join(os.path.expanduser("~"), ".local", "share")
    d = Path(base) / "CyberGIS-Telecom"
    d.mkdir(parents=True, exist_ok=True)
    return d


def error_box(message: str) -> None:
    """Pas de terminal: on previent l'utilisateur par une vraie fenetre."""
    logging.error(message)
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, message, APP_NAME, 0x10)
    except Exception:
        pass


def port_in_use() -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", PORT)) == 0


def setup_environment(d: Path) -> None:
    """A faire AVANT tout import de `app.*` (la config est lue a l'import)."""
    key_file = d / "secret.key"
    if not key_file.exists():
        key_file.write_text(secrets.token_urlsafe(48))
    os.environ.setdefault("DATABASE_URL", f"sqlite:///{(d / 'cybergis.db').as_posix()}")
    os.environ.setdefault("SECRET_KEY", key_file.read_text().strip())
    os.environ.setdefault("RISK_MODEL_PATH", str(d / "risk_model.joblib"))
    os.environ.setdefault("CORS_ORIGINS", URL)
    os.environ.setdefault("SIMULATE_LIVE_FEED", "true")


def wait_until_up(timeout: float = 90.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if port_in_use():
            return True
        time.sleep(0.3)
    return False


def make_icon_image():
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse([4, 4, 60, 60], fill=(51, 217, 208, 255))
    d.ellipse([20, 20, 44, 44], outline=(7, 11, 18, 255), width=5)
    return img


def main() -> None:
    d = data_dir()
    logging.basicConfig(filename=str(d / "cybergis.log"), level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    # Mode fenetre (--noconsole): stdout/stderr valent None -> uvicorn planterait
    if sys.stdout is None or sys.stderr is None:
        sys.stdout = sys.stderr = open(d / "cybergis.log", "a", encoding="utf-8", buffering=1)

    if port_in_use():
        logging.info("Application deja lancee, ouverture du navigateur")
        if not os.getenv("CYBERGIS_NO_BROWSER"):
            webbrowser.open(URL)
        return

    setup_environment(d)

    try:
        import uvicorn
        from app import seed
        from app.main import app
        seed.run()  # tables + comptes + sites de demo au premier lancement (idempotent)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                               log_config=None, log_level="info"))
    except Exception as exc:  # noqa: BLE001
        logging.exception("Echec de l'initialisation")
        error_box(f"Impossible de demarrer {APP_NAME}.\n\n{exc}\n\nDetails: {d / 'cybergis.log'}")
        return

    thread = threading.Thread(target=server.run, daemon=True, name="uvicorn")
    thread.start()

    if not wait_until_up():
        error_box(f"{APP_NAME} ne repond pas (port {PORT} deja utilise ?).\nDetails: {d / 'cybergis.log'}")
        server.should_exit = True
        return

    logging.info("Serveur pret sur %s", URL)
    if not os.getenv("CYBERGIS_NO_BROWSER"):
        webbrowser.open(URL)

    def quit_app(icon=None, item=None):
        server.should_exit = True
        if icon is not None:
            icon.stop()

    if not os.getenv("CYBERGIS_NO_TRAY"):
        try:
            import pystray
            menu = pystray.Menu(
                pystray.MenuItem("Ouvrir le tableau de bord", lambda i, it: webbrowser.open(URL), default=True),
                pystray.MenuItem("Quitter", quit_app),
            )
            pystray.Icon(APP_NAME, make_icon_image(), APP_NAME, menu).run()  # bloque jusqu'a "Quitter"
            thread.join(timeout=10)
            return
        except Exception:  # noqa: BLE001
            logging.exception("Icone de barre systeme indisponible, poursuite sans")

    thread.join()  # sans icone: tourne jusqu'a fermeture du processus


if __name__ == "__main__":
    main()
