# Void Presence - shows a "Watching ..." card with a picture, a timer and buttons on YOUR
# Discord profile (Discord Rich Presence). Run it on the PC where the Discord desktop app is
# open; your status shows while this window is open and clears when you close it.
#
# Start it with Start-Presence.bat (double-click). Nothing to install.
# What happened (connected, lost Discord, errors) is also written to presence.log.

# ============================ YOUR SETTINGS ============================

# 1) Application ID. Make an app at https://discord.com/developers/applications
#    -> New Application. The app's NAME is the big bold title on the card, so name it
#    what you want shown (e.g. "Void"). Copy its "Application ID" and paste it here.
$ClientId   = '1573687050786447410'

# 2) The word above the title: 3 = Watching, 0 = Playing, 2 = Listening to, 5 = Competing in
$Type       = 3

# 3) Optional text lines under the title (2-128 characters each, or leave '')
$Details    = ''
$State      = ''

# 4) The big picture: an https:// link to an image, OR the name of an Art Asset you
#    uploaded under your app > Rich Presence > Art Assets. Leave '' for no picture.
#    Links must be short (Discord rejects ~256+ characters). Discord attachment links
#    (cdn.discordapp.com with ?ex=...) also expire after 24 hours, so for a picture that
#    lasts, upload it as an Art Asset and put its name here instead.
$LargeImage = 'https://cdn.discordapp.com/attachments/1573747628380790986/1574067993561006091/Glowing_V_Over_an_Ethereal_Halo.png?ex=6b07984e&is=6b0646ce&hm=7eb651a40bedd7cd220b08307a96014d3578af4af0d7c7038997a55bd46fa1d0'
$LargeText  = 'Void'            # shown when someone hovers the picture

# 5) Up to 2 buttons. Label: 1-32 characters. Link: must start with https://
$Buttons = @(
    @{ label = 'discord'; url = 'https://discord.gg/cCYkBVedM' }
)

# 6) Show a timer counting up from when you start this
$ShowTimer  = $true

# =======================================================================

$ErrorActionPreference = 'Stop'
$LogFile = Join-Path $PSScriptRoot 'presence.log'
$script:lastLogged = ''

function Say([string]$msg, [string]$color = 'Gray') {
    Write-Host $msg -ForegroundColor $color
    if ($msg -ne $script:lastLogged) {          # log changes only, not every retry
        Add-Content -Path $LogFile -Value ('{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $msg)
        $script:lastLogged = $msg
    }
}

function Send-Frame($pipe, [int]$op, $obj) {
    $body = [Text.Encoding]::UTF8.GetBytes(($obj | ConvertTo-Json -Depth 10 -Compress))
    $head = New-Object byte[] 8
    [BitConverter]::GetBytes([int32]$op).CopyTo($head, 0)
    [BitConverter]::GetBytes([int32]$body.Length).CopyTo($head, 4)
    $pipe.Write($head, 0, 8)
    $pipe.Write($body, 0, $body.Length)
    $pipe.Flush()
}

function Read-Exact($pipe, [int]$count) {
    $buf = New-Object byte[] $count
    $got = 0
    while ($got -lt $count) {
        $n = $pipe.Read($buf, $got, $count - $got)
        if ($n -le 0) { throw 'Discord closed the connection' }
        $got += $n
    }
    , $buf
}

function Read-Frame($pipe) {
    $head = Read-Exact $pipe 8
    $op = [BitConverter]::ToInt32($head, 0)
    $len = [BitConverter]::ToInt32($head, 4)
    $data = $null
    if ($len -gt 0) { $data = [Text.Encoding]::UTF8.GetString((Read-Exact $pipe $len)) | ConvertFrom-Json }
    [pscustomobject]@{ op = $op; data = $data }
}

function Connect-Discord {
    for ($i = 0; $i -le 9; $i++) {
        $p = New-Object System.IO.Pipes.NamedPipeClientStream('.', "discord-ipc-$i", [System.IO.Pipes.PipeDirection]::InOut)
        try { $p.Connect(1000); return $p } catch { $p.Dispose() }
    }
    return $null
}

# --- check the settings ---
if ($ClientId -notmatch '^\d{15,22}$') {
    Say 'First open presence.ps1 in Notepad and paste your Application ID into $ClientId.' 'Yellow'
    Say 'Get one at https://discord.com/developers/applications (New Application).'
    exit 1
}
$useButtons = @()
foreach ($b in $Buttons) {
    if ($b.url -match 'YOUR-INVITE') { Say "Skipping button '$($b.label)': put your real invite link in it." 'Yellow'; continue }
    if ($b.url -notmatch '^https://') { Say "Skipping button '$($b.label)': the link must start with https://" 'Yellow'; continue }
    $useButtons += @{ label = [string]$b.label; url = [string]$b.url }
}

if ($LargeImage.Length -gt 256) {
    Say "Picture link is too long ($($LargeImage.Length) characters, Discord allows about 256) - showing no picture. Use a shorter link or an Art Asset name." 'Yellow'
    $LargeImage = ''
}

# --- build the status ---
$activity = @{ type = [int]$Type }
if ($ShowTimer) { $activity.timestamps = @{ start = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() } }
if ($Details) { $activity.details = $Details }
if ($State) { $activity.state = $State }
$assets = @{}
if ($LargeImage) { $assets.large_image = $LargeImage }
if ($LargeImage -and $LargeText) { $assets.large_text = $LargeText }
if ($assets.Count) { $activity.assets = $assets }
if ($useButtons.Count) { $activity.buttons = @($useButtons | Select-Object -First 2) }

Say 'Void Presence is running. Keep this window open (minimise it); close it to clear your status.' 'Cyan'

while ($true) {
    $pipe = Connect-Discord
    if (-not $pipe) {
        Say 'Waiting for the Discord desktop app to be open...'
        Start-Sleep -Seconds 10
        continue
    }
    try {
        Send-Frame $pipe 0 @{ v = 1; client_id = $ClientId }
        $ready = Read-Frame $pipe
        if ($ready.op -eq 2 -or $ready.data.evt -ne 'READY') {
            Say "Discord refused the connection: $($ready.data.message). Check the Application ID." 'Red'
            exit 1
        }
        Send-Frame $pipe 1 @{ cmd = 'SET_ACTIVITY'; args = @{ pid = $PID; activity = $activity }; nonce = [guid]::NewGuid().ToString() }
        $res = Read-Frame $pipe
        if ($res.data.evt -eq 'ERROR') {
            Say "Discord rejected the status: $($res.data.data.message)" 'Red'
            exit 1
        }
        Say "Your status is live on $($ready.data.data.user.username)'s profile." 'Green'
        while ($true) {                       # stay connected; answer Discord's pings
            $f = Read-Frame $pipe
            if ($f.op -eq 3) { Send-Frame $pipe 4 $f.data }
            elseif ($f.op -eq 2) { throw 'Discord closed the connection' }
        }
    } catch {
        Say "Lost the Discord app ($($_.Exception.Message)). Retrying in 10 seconds..."
    } finally {
        $pipe.Dispose()
    }
    Start-Sleep -Seconds 10
}
