@echo off
REM Construit dist\CyberGIS-Telecom.exe (necessite Python 3.12 sur CE poste de build uniquement).
REM L'utilisateur final, lui, n'a besoin de RIEN: il double-clique sur l'exe.
cd /d "%~dp0"
python -m venv .venv-exe || goto :err
call .venv-exe\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements-exe.txt || goto :err
pyinstaller --noconfirm --clean CyberGIS-Telecom.spec || goto :err
echo.
echo OK: dist\CyberGIS-Telecom.exe
pause
exit /b 0
:err
echo ECHEC de la construction.
pause
exit /b 1
