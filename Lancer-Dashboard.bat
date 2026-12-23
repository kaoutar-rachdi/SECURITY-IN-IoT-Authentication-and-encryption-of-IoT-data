@echo off
chcp 65001 >nul
title IoT ESP32 - Dashboard Streamlit
cd /d "%~dp0"
echo Dashboard de presentation (Streamlit)...
echo Le panneau (Lancer-IoT.bat) doit tourner en parallele pour recevoir les mesures.
python -m streamlit run dashboard.py
pause
