# PyInstaller: pyinstaller CyberGIS-Telecom.spec  ->  dist/CyberGIS-Telecom.exe
import os
import sys

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

here = os.path.abspath(SPECPATH)
frontend = os.path.join(here, "..", "frontend")
icon = os.path.join(here, "assets", "icon.ico")

hidden = (
    collect_submodules("uvicorn")
    + collect_submodules("app")
    + collect_submodules("sklearn.ensemble")
    + collect_submodules("sklearn.tree")
    + [
        "passlib.handlers.bcrypt", "bcrypt", "jose", "multipart",
        "slowapi", "limits", "sqlalchemy.dialects.sqlite", "websockets",
        "pystray", "PIL", "joblib", "reportlab",
    ]
    + (["pystray._win32"] if sys.platform == "win32" else [])
)
datas = [(frontend, "frontend")] + collect_data_files("reportlab") + collect_data_files("limits")

a = Analysis(
    ["launcher.py"], pathex=[here], datas=datas, hiddenimports=hidden,
    excludes=["tkinter", "matplotlib", "psycopg2", "alembic", "pytest", "IPython"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="CyberGIS-Telecom",
    console=False,                      # aucune fenetre de terminal
    icon=icon if sys.platform == "win32" and os.path.exists(icon) else None,
    upx=False,
)
