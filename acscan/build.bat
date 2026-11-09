@echo off
rem Compila acscan.exe (x64, runtime statico: nessuna DLL da distribuire)
setlocal
cd /d "%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (echo Visual Studio non trovato & exit /b 1)
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cl /nologo /std:c++17 /O2 /MT /EHsc /utf-8 /W3 /DUNICODE /D_UNICODE acscan.cpp /Fe:acscan.exe /link /SUBSYSTEM:CONSOLE
if errorlevel 1 exit /b 1
if exist selftest.cpp cl /nologo /O2 /MT /EHsc /utf-8 selftest.cpp /Fe:selftest.exe >nul
if exist selftest_dll.cpp cl /nologo /O2 /MT /LD /utf-8 selftest_dll.cpp /Fe:acs_test_loader.dll >nul
del acscan.obj selftest.obj selftest_dll.obj acs_test_loader.lib acs_test_loader.exp 2>nul
echo OK: %~dp0acscan.exe
