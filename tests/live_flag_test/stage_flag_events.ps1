<#
.SYNOPSIS
  PacketTranslator flag test, LAN-targeted. Sends traffic from this Windows
  laptop (on Wi-Fi) to one LAN host (the Fedora PC or the Pi) that should trip
  the flag rules, plus below-threshold controls that should NOT trip, and
  writes a ground-truth CSV to match against the digests.

.DESCRIPTION
  Default cycle (one event per quiet gap; 300 s = one Pi capture file):
    1  port_scan                 25 TCP ports on -Target            -> YES
    2  unexpected_dns_resolver   DNS query sent to -Target          -> YES (NO if -Target is the Pi)
    3  ctrl_port_scan            10 ports on -Target (under 15)     -> NO
    4  plaintext_http            HTTP GET http://Target:HttpPort/   -> YES
    5  ctrl_dns_allowed          DNS query sent to the Pi (allowed) -> NO
    6  plaintext_telnet_attempt  -Target tcp/23 and tcp/21          -> MAYBE
    7  local_sweep               15 neighbouring LAN addresses      -> MAYBE (see note)
    8  ctrl_local_sweep          7 addresses (under 10)             -> NO

  -IncludeInternet adds the two internet-only rules (unusual_port,
  internet_fan_out), a public-resolver DNS test, and a fan-out control.

  For a real HTTP response on step 4, run this on the target first:
      python3 -m http.server 8080
  Without it, step 4 is only refused connection attempts.

  Run as a normal user (no admin) from Windows PowerShell 5.1 or 7.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\stage_flag_events.ps1 -Target 192.168.1.20 -DryRun
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\stage_flag_events.ps1 -Target 192.168.1.20 -Hours 0.1 -GapSeconds 20
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\stage_flag_events.ps1 -Target 192.168.1.20 -Hours 3
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')]
    [string]$Target,                 # Fedora PC (recommended) or the Pi
    [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')]
    [string]$PiIP       = '192.168.1.15',  # on ALLOWED_DNS_RESOLVERS, so used as the DNS control
    [int]   $HttpPort   = 8080,
    [double]$Hours      = 3,
    [int]   $GapSeconds = 300,
    [string]$SweepPrefix = '',       # e.g. "10.0.123." ; default = a /24 next to yours
    [string]$LogPath    = "$env:USERPROFILE\Desktop\staged_events_$(Get-Date -Format yyyyMMdd_HHmm).csv",
    [switch]$IncludeInternet,
    [switch]$SkipControls,
    [switch]$DryRun
)

# ------------------------------------------------------------------
# Settings. Thresholds mirror scripts/config.py in PacketTranslator.
# ------------------------------------------------------------------
$ScanPorts        = 2000..2024   # 25 ports  (port_scan fires at >= 15 in 60 s)
$ScanPortsControl = 3000..3009   # 10 ports
$SweepCount       = 15           # local_sweep fires at >= 10 local hosts in 60 s
$SweepControl     = 7
$DnsName          = 'example.org'
# Only used with -IncludeInternet
$FanOutCount      = 75           # internet_fan_out fires at >= 60 in 60 s
$FanOutControl    = 30
$OddPorts         = 7777, 8765   # portquiz.net answers on every TCP port
$OutsideResolvers = '9.9.9.9', '208.67.222.222'

$FanOutDomains = @(
 'google.com','youtube.com','facebook.com','instagram.com','whatsapp.com','wikipedia.org',
 'amazon.com','reddit.com','github.com','microsoft.com','apple.com','netflix.com',
 'linkedin.com','x.com','twitch.tv','discord.com','spotify.com','zoom.us','dropbox.com',
 'adobe.com','salesforce.com','oracle.com','ibm.com','cisco.com','intel.com','nvidia.com',
 'amd.com','dell.com','hp.com','lenovo.com','samsung.com','sony.com','nintendo.com',
 'steampowered.com','epicgames.com','ea.com','ubisoft.com','bbc.co.uk','cnn.com',
 'nytimes.com','washingtonpost.com','theguardian.com','reuters.com','apnews.com','npr.org',
 'bloomberg.com','wsj.com','forbes.com','espn.com','nfl.com','nba.com','weather.com',
 'accuweather.com','yelp.com','tripadvisor.com','booking.com','expedia.com','airbnb.com',
 'uber.com','lyft.com','doordash.com','ebay.com','etsy.com','walmart.com','target.com',
 'bestbuy.com','costco.com','homedepot.com','lowes.com','ikea.com','nike.com','adidas.com',
 'stackoverflow.com','mozilla.org','python.org','rust-lang.org','kernel.org','debian.org',
 'ubuntu.com','fedoraproject.org','redhat.com','docker.com','gitlab.com','bitbucket.org',
 'atlassian.com','slack.com','notion.so','trello.com','medium.com','wordpress.com',
 'tumblr.com','pinterest.com','quora.com','imdb.com','rottentomatoes.com','archive.org',
 'nasa.gov','noaa.gov','usa.gov','oregon.gov','pdx.edu','oit.edu','stanford.edu','mit.edu',
 'harvard.edu','berkeley.edu','cloudflare.com','akamai.com','fastly.com','digitalocean.com',
 'linode.com','heroku.com','vercel.com','netlify.com','duckduckgo.com','bing.com',
 'yahoo.com','aol.com','proton.me','icloud.com','office.com','outlook.com','live.com'
)

# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------
function Test-PrivateIPv4([string]$ip) {
    $o = $ip.Split('.') | ForEach-Object { [int]$_ }
    return ($o[0] -eq 10) -or
           ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or
           ($o[0] -eq 192 -and $o[1] -eq 168) -or
           ($o[0] -eq 127) -or
           ($o[0] -eq 169 -and $o[1] -eq 254) -or
           ($o[0] -eq 100 -and $o[1] -ge 64 -and $o[1] -le 127)
}

function Get-NetInfo {
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop |
             Sort-Object RouteMetric | Select-Object -First 1
    $addr  = Get-NetIPAddress -InterfaceIndex $route.ifIndex -AddressFamily IPv4 -ErrorAction Stop |
             Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
    $nic   = Get-NetAdapter -InterfaceIndex $route.ifIndex
    [pscustomobject]@{
        IP      = $addr.IPAddress
        Prefix  = [int]$addr.PrefixLength
        Gateway = $route.NextHop
        Adapter = "$($nic.Name) ($($nic.InterfaceDescription))"
    }
}

# Fire TCP connection attempts at every host/port pair (IPv4), wait for answers,
# then close everything. Returns attempts and how many connected.
function Invoke-TcpBurst {
    param([string[]]$Hosts, [int[]]$Ports, [int]$WaitMs = 3000)
    $clients = New-Object 'System.Collections.Generic.List[System.Net.Sockets.TcpClient]'
    foreach ($h in $Hosts) {
        foreach ($p in $Ports) {
            $c = New-Object System.Net.Sockets.TcpClient -ArgumentList ([System.Net.Sockets.AddressFamily]::InterNetwork)
            try { [void]$c.BeginConnect([System.Net.IPAddress]::Parse($h), $p, $null, $null) } catch { }
            $clients.Add($c)
            Start-Sleep -Milliseconds 40
        }
    }
    Start-Sleep -Milliseconds $WaitMs
    $connected = @($clients | Where-Object { $_.Client -and $_.Connected }).Count
    foreach ($c in $clients) { try { $c.Close() } catch { } }
    [pscustomobject]@{ Attempts = $clients.Count; Connected = $connected }
}

# Send one DNS query to a given server (UDP 53). Returns 1 if answered, else 0.
function Send-DnsQuery([string]$Server) {
    try {
        Resolve-DnsName -Name $DnsName -Type A -Server $Server -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null
        return 1
    } catch { return 0 }
}

function Get-PublicIPv4Pool {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($d in $FanOutDomains) {
        try {
            Resolve-DnsName -Name $d -Type A -DnsOnly -QuickTimeout -ErrorAction Stop |
                Where-Object { $_.Type -eq 'A' } |
                ForEach-Object { if (-not (Test-PrivateIPv4 $_.IPAddress)) { [void]$set.Add($_.IPAddress) } }
        } catch { }
    }
    return @($set)
}

function Pick-Random([string[]]$Items, [int]$Count) {
    if ($Items.Count -eq 0) { return @() }
    return @($Items | Get-Random -Count ([Math]::Min($Count, $Items.Count)))
}

function Wait-Gap([int]$Seconds, [string]$Next) {
    for ($s = $Seconds; $s -gt 0; $s--) {
        $pct = [int]((($Seconds - $s) / [double]$Seconds) * 100)
        Write-Progress -Activity 'Quiet gap (keeps events in separate capture files)' `
                       -Status "Next: $Next in $s s" -PercentComplete $pct
        Start-Sleep -Seconds 1
    }
    Write-Progress -Activity 'Quiet gap (keeps events in separate capture files)' -Completed
}

# ------------------------------------------------------------------
# Pre-flight
# ------------------------------------------------------------------
try { $net = Get-NetInfo } catch {
    Write-Host 'Could not find an IPv4 default route. Is the laptop on the network?' -ForegroundColor Red
    exit 1
}

if (-not $SweepPrefix) {
    $oct = $net.IP.Split('.')
    if ($net.Prefix -ge 24) {
        # Neighbouring /24 in the same private range: off-link, so each SYN is sent
        # to the gateway as a real IP packet instead of stopping at ARP.
        $SweepPrefix = '{0}.{1}.{2}.' -f $oct[0], $oct[1], (([int]$oct[2] + 100) % 256)
    } else {
        $SweepPrefix = '{0}.{1}.{2}.' -f $oct[0], $oct[1], $oct[2]
    }
}
$SweepHosts        = 1..$SweepCount                 | ForEach-Object { "$SweepPrefix$_" }
$SweepHostsControl = 101..(100 + $SweepControl)     | ForEach-Object { "$SweepPrefix$_" }

$targetIsPi = ($Target -eq $PiIP)
$dnsExpect  = 'YES'; if ($targetIsPi) { $dnsExpect = 'NO' }

Write-Host ''
Write-Host '=== PacketTranslator flag test (LAN target) ===' -ForegroundColor Cyan
Write-Host ("Laptop IP     : {0}/{1}" -f $net.IP, $net.Prefix)
Write-Host ("Gateway       : {0}" -f $net.Gateway)
Write-Host ("Adapter       : {0}" -f $net.Adapter)
Write-Host ("Target        : {0}{1}" -f $Target, $(if ($targetIsPi) { '  (the Pi)' } else { '' }))
Write-Host ("Pi (DNS ctrl) : {0}" -f $PiIP)
Write-Host ("Sweep targets : {0}1-{1} (controls {0}101-{2})" -f $SweepPrefix, $SweepCount, (100 + $SweepControl))
Write-Host ("Log file      : {0}" -f $LogPath)

# Can we reach the target at all?
$ping = Test-Connection -ComputerName $Target -Count 2 -Quiet -ErrorAction SilentlyContinue
if ($ping) { Write-Host "Target replies to ping." -ForegroundColor Green }
else       { Write-Host "Target did not reply to ping (a firewall may block ICMP; traffic is still sent)." -ForegroundColor Yellow }

# Is the laptop on the same subnet as the target, or behind a NAT'ing access point?
$sameNet = $false
try {
    $mask = [uint32]([Math]::Pow(2, 32) - [Math]::Pow(2, 32 - $net.Prefix))
    $toInt = { param($a) $b = ([System.Net.IPAddress]::Parse($a)).GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0) }
    $sameNet = ((& $toInt $net.IP) -band $mask) -eq ((& $toInt $Target) -band $mask)
} catch { }
if ($sameNet) {
    Write-Host 'Laptop and target share a subnet: captures should show the laptop IP.' -ForegroundColor Green
} else {
    Write-Host 'Laptop is NOT on the target''s subnet. If the Wi-Fi access point does NAT,' -ForegroundColor Yellow
    Write-Host 'captures will show the access point''s address instead of the laptop''s.' -ForegroundColor Yellow
    Write-Host 'Match events by time in the CSV, or put the access point in AP/bridge mode.' -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# Events
# ------------------------------------------------------------------
$events = @(
    @{ Name='port_scan'; Rule='port_scan'; Expect='YES'; Control=$false; Action={
        $r = Invoke-TcpBurst -Hosts @($Target) -Ports $ScanPorts
        @{ Target="$Target tcp/$($ScanPorts[0])-$($ScanPorts[-1])"; Attempts=$r.Attempts; Answered=$r.Connected; Note='' } } },

    @{ Name='unexpected_dns_resolver'; Rule='unexpected_dns_resolver'; Expect=$dnsExpect; Control=$false; Action={
        $ok = 0; for ($k = 0; $k -lt 3; $k++) { $ok += Send-DnsQuery $Target }
        $n = 'target is not a DNS server; the query itself is what matters'
        if ($targetIsPi) { $n = 'target is the Pi, which is an allowed resolver, so NO is correct' }
        @{ Target="$Target udp/53"; Attempts=3; Answered=$ok; Note=$n } } },

    @{ Name='ctrl_port_scan'; Rule='port_scan'; Expect='NO'; Control=$true; Action={
        $r = Invoke-TcpBurst -Hosts @($Target) -Ports $ScanPortsControl
        @{ Target="$Target tcp/$($ScanPortsControl[0])-$($ScanPortsControl[-1])"; Attempts=$r.Attempts; Answered=$r.Connected; Note='below 15-port threshold' } } },

    @{ Name='plaintext_http'; Rule='plaintext_protocol'; Expect='YES'; Control=$false; Action={
        $ProgressPreference = 'SilentlyContinue'
        $ok = 0
        for ($k = 0; $k -lt 3; $k++) {
            try { Invoke-WebRequest -Uri "http://${Target}:$HttpPort/" -UseBasicParsing -TimeoutSec 5 | Out-Null; $ok++ } catch { }
        }
        $n = 'real HTTP exchange'
        if ($ok -eq 0) { $n = "no listener on $HttpPort; only refused attempts were sent (run python3 -m http.server $HttpPort on target)" }
        @{ Target="http://${Target}:$HttpPort/"; Attempts=3; Answered=$ok; Note=$n } } },

    @{ Name='ctrl_dns_allowed'; Rule='unexpected_dns_resolver'; Expect='NO'; Control=$true; Action={
        $ok = 0; for ($k = 0; $k -lt 3; $k++) { $ok += Send-DnsQuery $PiIP }
        @{ Target="$PiIP udp/53"; Attempts=3; Answered=$ok; Note='Pi is in ALLOWED_DNS_RESOLVERS' } } },

    @{ Name='plaintext_telnet_attempt'; Rule='plaintext_protocol'; Expect='MAYBE'; Control=$false; Action={
        $r = Invoke-TcpBurst -Hosts @($Target) -Ports 23, 21 -WaitMs 2000
        @{ Target="$Target tcp/23,21"; Attempts=$r.Attempts; Answered=$r.Connected;
           Note='tests whether the rule flags attempts that got no reply' } } },

    @{ Name='local_sweep'; Rule='local_sweep'; Expect='MAYBE'; Control=$false; Action={
        $r = Invoke-TcpBurst -Hosts $SweepHosts -Ports 443
        @{ Target="$($SweepHosts[0])..$($SweepHosts[-1]) tcp/443"; Attempts=$r.Attempts; Answered=$r.Connected;
           Note='needs 10+ hosts, so it cannot use -Target; only seen if these SYNs reach the gateway through a mirrored port' } } },

    @{ Name='ctrl_local_sweep'; Rule='local_sweep'; Expect='NO'; Control=$true; Action={
        $r = Invoke-TcpBurst -Hosts $SweepHostsControl -Ports 443
        @{ Target="$($SweepHostsControl[0])..$($SweepHostsControl[-1]) tcp/443"; Attempts=$r.Attempts; Answered=$r.Connected; Note='below 10-host threshold' } } }
)

if ($IncludeInternet) {
    $events += @(
        @{ Name='unexpected_dns_public'; Rule='unexpected_dns_resolver'; Expect='YES'; Control=$false; Action={
            $ok = 0; foreach ($s in $OutsideResolvers) { $ok += Send-DnsQuery $s }
            @{ Target=($OutsideResolvers -join ' ') + ' udp/53'; Attempts=$OutsideResolvers.Count; Answered=$ok; Note='' } } },

        @{ Name='unusual_port'; Rule='unusual_port'; Expect='YES'; Control=$false; Action={
            $ip = @(Resolve-DnsName -Name 'portquiz.net' -Type A -DnsOnly -ErrorAction SilentlyContinue |
                    Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress -First 1)
            if ($ip.Count -eq 0) { return @{ Target='portquiz.net'; Attempts=0; Answered=0; Note='DNS failed, nothing sent' } }
            $r = Invoke-TcpBurst -Hosts $ip -Ports $OddPorts
            @{ Target="portquiz.net $($ip[0]) tcp/$($OddPorts -join ',')"; Attempts=$r.Attempts; Answered=$r.Connected; Note='' } } },

        @{ Name='internet_fan_out'; Rule='internet_fan_out'; Expect='YES'; Control=$false; Action={
            $t = Pick-Random $script:Pool $FanOutCount
            $r = Invoke-TcpBurst -Hosts $t -Ports 443
            $n = ''; if ($t.Count -lt 60) { $n = "only $($t.Count) IPs in pool, below threshold" }
            @{ Target="$($t.Count) internet IPs tcp/443"; Attempts=$r.Attempts; Answered=$r.Connected; Note=$n } } },

        @{ Name='ctrl_fan_out'; Rule='internet_fan_out'; Expect='NO'; Control=$true; Action={
            $t = Pick-Random $script:Pool $FanOutControl
            $r = Invoke-TcpBurst -Hosts $t -Ports 443
            @{ Target="$($t.Count) internet IPs tcp/443"; Attempts=$r.Attempts; Answered=$r.Connected; Note='below 60-host threshold' } } }
    )
}

if ($SkipControls) { $events = @($events | Where-Object { -not $_.Control }) }

Write-Host ("Run length    : {0} h, {1} events per cycle, about {2} events total" -f `
            $Hours, $events.Count, [int][Math]::Floor(($Hours * 3600) / ($GapSeconds + 6)))

if ($DryRun) {
    Write-Host ''
    Write-Host 'Dry run: one cycle would be:' -ForegroundColor Cyan
    $i = 0
    foreach ($ev in $events) { $i++; Write-Host ("  {0,2}. {1,-26} rule={2,-24} expect={3}" -f $i, $ev.Name, $ev.Rule, $ev.Expect) }
    Write-Host 'Nothing was sent.'
    exit 0
}

# Keep the laptop awake while this runs (closing the lid can still sleep it).
try {
    Add-Type -Namespace PT -Name Power -ErrorAction Stop -MemberDefinition `
        '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
} catch { }
try { [void][PT.Power]::SetThreadExecutionState([uint32]2147483649) } catch { }  # CONTINUOUS | SYSTEM_REQUIRED

Write-Host ''
Write-Host 'Starting in 30 s. Ctrl+C to stop at any time; the log keeps what already ran.' -ForegroundColor Cyan
Start-Sleep -Seconds 30

$endAt    = (Get-Date).AddHours($Hours)
$cycle    = 0
$finished = $false
try {
    while (-not $finished -and (Get-Date) -lt $endAt) {
        $cycle++
        Write-Host ''
        Write-Host "--- Cycle $cycle ---" -ForegroundColor Cyan
        if ($IncludeInternet) {
            $script:Pool = Get-PublicIPv4Pool
            Write-Host "Internet IP pool: $($script:Pool.Count) distinct public IPs"
            Wait-Gap 60 $events[0].Name   # keep the pool's DNS lookups out of the first event
        }

        for ($i = 0; $i -lt $events.Count; $i++) {
            if ((Get-Date) -ge $endAt) { $finished = $true; break }
            $ev  = $events[$i]
            $t0  = Get-Date
            $res = & $ev.Action
            $t1  = Get-Date

            [pscustomobject]@{
                cycle       = $cycle
                event       = $ev.Name
                rule_tested = $ev.Rule
                expect_flag = $ev.Expect
                start_local = $t0.ToString('yyyy-MM-dd HH:mm:ss')
                start_utc   = $t0.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
                end_utc     = $t1.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
                laptop_ip   = $net.IP
                target      = $res.Target
                attempts    = $res.Attempts
                answered    = $res.Answered
                note        = $res.Note
            } | Export-Csv -Path $LogPath -Append -NoTypeInformation -Encoding UTF8

            $color = 'Green'
            if ($ev.Expect -eq 'NO') { $color = 'DarkGray' } elseif ($ev.Expect -eq 'MAYBE') { $color = 'Yellow' }
            Write-Host ("[{0}] {1,-26} expect={2,-5} attempts={3,-3} answered={4,-3} {5}" -f `
                $t0.ToString('HH:mm:ss'), $ev.Name, $ev.Expect, $res.Attempts, $res.Answered, $res.Target) -ForegroundColor $color

            $next = $events[($i + 1) % $events.Count].Name
            if ((Get-Date).AddSeconds($GapSeconds) -lt $endAt) { Wait-Gap $GapSeconds $next }
            else { $finished = $true; break }
        }
    }
}
finally {
    try { [void][PT.Power]::SetThreadExecutionState([uint32]2147483648) } catch { }  # back to normal
    Write-Host ''
    Write-Host "Done. Ground truth saved to $LogPath" -ForegroundColor Cyan
}
