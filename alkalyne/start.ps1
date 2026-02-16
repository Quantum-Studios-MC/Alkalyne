Set-Location -Path $PSScriptRoot
if (Test-Path .\alkalyne.exe) { Remove-Item .\alkalyne.exe }
go build -o alkalyne.exe .
Start-Process -NoNewWindow -FilePath .\alkalyne.exe