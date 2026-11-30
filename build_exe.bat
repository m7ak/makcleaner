@echo off
REM Construieste dist\MakCleaner.exe local (acelasi lucru il face GitHub Actions automat).
cd /d "%~dp0"
python -m pip install --upgrade pyinstaller --no-warn-script-location || goto :err
python -m PyInstaller --noconfirm --onefile --windowed --name MakCleaner --icon makcleaner\data\icon.ico --add-data "makcleaner\data;makcleaner\data" run_makcleaner.py || goto :err
echo.
echo Gata: dist\MakCleaner.exe
pause
exit /b 0
:err
echo Build esuat.
pause
exit /b 1
