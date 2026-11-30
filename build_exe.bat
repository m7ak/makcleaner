@echo off
REM Builds dist\MakCleaner.exe locally (GitHub Actions does the same thing automatically).
cd /d "%~dp0"
python -m pip install --upgrade pyinstaller --no-warn-script-location || goto :err
python -m PyInstaller --noconfirm --onefile --windowed --name MakCleaner --icon makcleaner\data\icon.ico --add-data "makcleaner\data;makcleaner\data" run_makcleaner.py || goto :err
echo.
echo Done: dist\MakCleaner.exe
pause
exit /b 0
:err
echo Build failed.
pause
exit /b 1
