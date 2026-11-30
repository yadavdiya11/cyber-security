@echo off
title VPN Tunnel Simulator
where python >nul 2>nul
if %errorlevel%==0 (
    python vpn_simulator.py
) else (
    where py >nul 2>nul
    if %errorlevel%==0 (
        py vpn_simulator.py
    ) else (
        echo Python is not installed. Download it from https://www.python.org/downloads/
        echo During install, tick "Add Python to PATH".
    )
)
pause
