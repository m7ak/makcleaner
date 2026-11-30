@echo off
REM Runs MakCleaner from source (needs Python 3.10+ from python.org).
REM Most people should just download MakCleaner.exe from the GitHub Releases page instead.
cd /d "%~dp0"
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw -m makcleaner
) else (
    echo Python is not installed. Get it from https://www.python.org/downloads/
    echo or download MakCleaner.exe from the Releases page on GitHub.
    pause
)
