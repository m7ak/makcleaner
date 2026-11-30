@echo off
REM Pornește MakCleaner din cod sursă (necesită Python 3.10+ de pe python.org).
cd /d "%~dp0"
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw -m makcleaner
) else (
    echo Python nu este instalat. Descarca-l de pe https://www.python.org/downloads/
    echo sau foloseste MakCleaner.exe din pagina Releases de pe GitHub.
    pause
)
