@echo off
setlocal
set "PYTHONUTF8=1"
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
python -m hb_agent.main %*
exit /b %ERRORLEVEL%
