@echo off
echo ========================================
echo MIRAS - Yonetici Yetkisi ile Baslatici
echo ========================================
echo.
echo Bu dosyayi SAG TIKLA ve "Yonetici olarak calistir" secin
echo.
pause

cd /d "%~dp0"
echo Dizin: %CD%
echo.
echo Python sanal ortami etkinlestiriliyor...
call venv\Scripts\activate.bat

echo.
echo MIRAS baslatiliyor...
python main.py

pause
