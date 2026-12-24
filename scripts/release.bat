@echo off
title LucidWall — Release Publisher
powershell -ExecutionPolicy Bypass -File "%~dp0release.ps1"
echo.
pause
