@echo off
setlocal DisableDelayedExpansion
echo Sillage will download and verify Wireshark 5.0.1 and the 7-Zip extraction tools.
echo This adds local analysis files beside Sillage.exe. No drivers or services are installed.
"%~dp0runtime\python.exe" -X utf8 -IB "%~dp0Packet Lab\wireshark.py" "%~dp0Packet Lab"
if errorlevel 1 (
    echo Packet Lab setup did not complete. See README.md for troubleshooting.
    if not defined CI pause
    exit /b 1
)
echo Quit and reopen Sillage to use Wireshark and Zeek in Packet Lab.
if not defined CI pause
