@echo off
chcp 65001 >nul
title IoT ESP32 - Panneau de demonstration
cd /d "%~dp0"

echo ============================================
echo   Projet IoT ESP32 - panneau clair / TLS
echo ============================================
echo.
echo [1/2] Demarrage du backend...
start "Backend IoT" python "%~dp0backend\backend.py"
timeout /t 3 >nul

echo [2/2] Ouverture du panneau...
start "" http://localhost:8001

echo.
echo Panneau : http://localhost:8001
echo Les services Mosquitto clair/TLS se pilotent depuis le panneau.
echo Pour arreter : bouton "Tout arreter" du panneau, ou Ctrl+C ici.
pause
