@echo off
rem Kaput - lance une session de navigation isolee (demande les droits administrateur).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-Kaput.ps1" %*
