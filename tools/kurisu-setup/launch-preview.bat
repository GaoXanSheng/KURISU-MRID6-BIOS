@echo off
setlocal
cd /d "%~dp0..\.."
set "EXE=tools\kurisu-setup\target\x86_64-pc-windows-msvc\release\examples\live_ui.exe"
if not exist "%EXE%" (
    echo [KURISU] Preview binary not found, building release live_ui...
    cargo build --manifest-path tools\kurisu-setup\Cargo.toml --target x86_64-pc-windows-msvc --example live_ui --release
    if errorlevel 1 (
        pause
        exit /b 1
    )
)
start "" "%EXE%"
