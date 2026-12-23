@echo off
setlocal
cd /d "%~dp0"
if "%JOBS%"=="" set JOBS=6
python -c "import elftools" >nul 2>nul || python -m pip install --quiet pyelftools vmlinux-to-elf
where vmlinux-to-elf >nul 2>nul || python -m pip install --quiet vmlinux-to-elf
python gen_quest3_uar_configs.py --roms roms.tsv --out-dir configs --work-dir "%TEMP%\quest3_uar_cache" --jobs %JOBS% %*
if errorlevel 1 exit /b %errorlevel%
