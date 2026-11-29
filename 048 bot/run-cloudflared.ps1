$cfExe = 'C:\discord-bot\cloudflared.exe'
$config = 'C:\ProgramData\cloudflared\config.yml'
$cert   = 'C:\ProgramData\cloudflared\cert.pem'

while ($true) {
    & $cfExe --config $config --origincert $cert tunnel run 048-verify 2>&1
    Write-Host "[$(Get-Date -Format 'u')] cloudflared exited, restarting in 10s..."
    Start-Sleep 10
}
