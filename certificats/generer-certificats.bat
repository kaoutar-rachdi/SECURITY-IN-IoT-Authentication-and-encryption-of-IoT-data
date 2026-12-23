@echo off
chcp 65001 >nul
setlocal
title Generation des certificats TLS (CA + serveur) pour Mosquitto
cd /d "%~dp0"

rem ======================================================================
rem  Genere : ca.crt / ca.key  (autorite de certification de demo)
rem           server.crt / server.key (certificat de Mosquitto)
rem  Le certificat serveur est valable pour l'IP du laptop (SAN IP + DNS),
rem  pour 127.0.0.1 et pour "localhost".
rem
rem  Usage :  generer-certificats.bat [IP] [DOSSIER_SORTIE]
rem  Sans argument : lit broker_ip et cert_dir dans ..\config.json
rem
rem  AUCUNE cle n'est ecrite dans le zip : tout va dans DOSSIER_SORTIE
rem  (ton dossier mosquitto-data). Les anciens fichiers sont gardes en .old
rem ======================================================================

set "IP=%~1"
set "OUT=%~2"
if not defined IP for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-Content '%~dp0..\config.json' -Raw | ConvertFrom-Json).broker_ip"`) do set "IP=%%i"
if not defined OUT for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-Content '%~dp0..\config.json' -Raw | ConvertFrom-Json).cert_dir"`) do set "OUT=%%i"
if not defined IP goto noconfig
if not defined OUT goto noconfig
set "OUT=%OUT:/=\%"

rem --- OpenSSL : PATH, sinon Git for Windows, sinon OpenSSL-Win64 ---
set "OSSL="
where openssl >nul 2>nul && set "OSSL=openssl"
if not defined OSSL if exist "C:\Program Files\Git\usr\bin\openssl.exe" set "OSSL=C:\Program Files\Git\usr\bin\openssl.exe"
if not defined OSSL if exist "C:\Program Files\OpenSSL-Win64\bin\openssl.exe" set "OSSL=C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
if not defined OSSL goto noopenssl

echo IP du laptop        : %IP%
echo Dossier de sortie   : %OUT%
echo OpenSSL             : %OSSL%
echo.
echo ATTENTION : l'IP doit etre celle de ton laptop sur le WiFi (ipconfig).
echo Les fichiers existants (ca.crt, ca.key, server.crt, server.key) seront renommes en .old
echo.
choice /m "Continuer"
if errorlevel 2 exit /b 0

if not exist "%OUT%" mkdir "%OUT%"
for %%f in (ca.crt ca.key ca.srl server.crt server.key server.csr) do if exist "%OUT%\%%f" move /Y "%OUT%\%%f" "%OUT%\%%f.old" >nul

rem --- fichiers de configuration OpenSSL temporaires (evite openssl.cnf absent sous Windows) ---
set "CNF_CA=%TEMP%\iot-ca.cnf"
set "CNF_SRV=%TEMP%\iot-server.cnf"
(
echo [req]
echo distinguished_name=dn
echo prompt=no
echo x509_extensions=v3_ca
echo [dn]
echo CN=IoT-Demo-CA
echo [v3_ca]
echo basicConstraints=critical,CA:TRUE
echo keyUsage=critical,keyCertSign,cRLSign
echo subjectKeyIdentifier=hash
) > "%CNF_CA%"
(
echo [req]
echo distinguished_name=dn
echo prompt=no
echo [dn]
echo CN=%IP%
echo [v3_server]
echo basicConstraints=CA:FALSE
echo keyUsage=critical,digitalSignature,keyEncipherment
echo extendedKeyUsage=serverAuth
echo subjectKeyIdentifier=hash
echo authorityKeyIdentifier=keyid
echo subjectAltName=@alt
echo [alt]
echo IP.1=%IP%
echo IP.2=127.0.0.1
echo DNS.1=%IP%
echo DNS.2=localhost
) > "%CNF_SRV%"

echo.
echo [1/5] Cle de la CA...
"%OSSL%" genrsa -out "%OUT%\ca.key" 2048
if errorlevel 1 goto fail
echo [2/5] Certificat de la CA (10 ans)...
"%OSSL%" req -x509 -new -key "%OUT%\ca.key" -sha256 -days 3650 -config "%CNF_CA%" -out "%OUT%\ca.crt"
if errorlevel 1 goto fail
echo [3/5] Cle du serveur...
"%OSSL%" genrsa -out "%OUT%\server.key" 2048
if errorlevel 1 goto fail
echo [4/5] Demande de certificat serveur...
"%OSSL%" req -new -key "%OUT%\server.key" -config "%CNF_SRV%" -out "%OUT%\server.csr"
if errorlevel 1 goto fail
echo [5/5] Signature par la CA (825 jours)...
"%OSSL%" x509 -req -in "%OUT%\server.csr" -CA "%OUT%\ca.crt" -CAkey "%OUT%\ca.key" -CAcreateserial -out "%OUT%\server.crt" -days 825 -sha256 -extfile "%CNF_SRV%" -extensions v3_server
if errorlevel 1 goto fail

del "%OUT%\server.csr" >nul 2>nul
del "%CNF_CA%" "%CNF_SRV%" >nul 2>nul

echo.
echo --- Verification ---
"%OSSL%" verify -CAfile "%OUT%\ca.crt" "%OUT%\server.crt"
"%OSSL%" x509 -in "%OUT%\server.crt" -noout -subject -dates -ext subjectAltName
echo.
echo ======================================================================
echo  TERMINE. Fichiers crees dans :
echo    %OUT%
echo      ca.crt      PUBLIC  -^> a coller dans le sketch ESP32 (CA_CERT)
echo      ca.key      PRIVE   -^> ne le partage jamais
echo      server.crt  certificat de Mosquitto
echo      server.key  PRIVE   -^> ne le partage jamais
echo.
echo  Suite : 1) redemarre Mosquitto TLS dans le panneau (Arreter puis Demarrer)
echo          2) colle ca.crt dans le sketch (bouton "Copier ca.crt" du panneau)
echo          3) re-uploade le sketch sur l'ESP32
echo ======================================================================
pause
exit /b 0

:noconfig
echo [ERREUR] IP ou dossier introuvable. Donne-les en arguments :
echo   generer-certificats.bat 192.168.1.20 "C:\chemin\mosquitto-data"
pause
exit /b 1

:noopenssl
echo [ERREUR] openssl introuvable. Installe Git for Windows (il contient openssl)
echo ou OpenSSL, ou ajoute openssl au PATH.
pause
exit /b 1

:fail
echo.
echo [ERREUR] Une commande OpenSSL a echoue (voir le message au-dessus).
pause
exit /b 1
