<#
.SYNOPSIS
  PacketTranslator flag test, LAN-targeted. Sends traffic from this Windows
  laptop (on Wi-Fi) to one LAN host (the Fedora PC or the Pi) that should trip
  the flag rules, plus below-threshold controls that should NOT trip, and
  writes a ground-truth CSV to match against the digests.

.DESCRIPTION
  Default cycle (one event per quiet gap; 360 s is longer than one Pi capture file):
    1  port_scan                 25 TCP ports on -Target            -> YES
    2  unexpected_dns_resolver   DNS query sent to -Target          -> YES
    3  ctrl_port_scan            10 ports on -Target (under 15)     -> NO
    4  plaintext_http            HTTP GET http://Target:HttpPort/   -> YES
    5  dns_to_pi                 DNS query sent to the Pi           -> YES (the Pi is not an allowed resolver)
    6  plaintext_telnet_ftp      -Target tcp/23 and tcp/21          -> YES, one flag each
    7  unusual_port              one reserved address, odd ports    -> YES
    8  internet_fan_out          75 reserved addresses              -> YES
    9  local_sweep               15 unused private addresses        -> YES
   10  ctrl_fan_out              30 reserved addresses (under 60)   -> NO
   11  ctrl_local_sweep          7 addresses (under 10)             -> NO

  Events 7-11 need two routes through the Pi, or the Pi never sees them. Once, in an
  Administrator PowerShell (they disappear when the laptop restarts):
      route add 10.99.99.0 mask 255.255.255.0 192.168.1.15
      route add 198.51.100.0 mask 255.255.255.0 192.168.1.15
  The Pi does not forward these packets, so nothing reaches anyone else's device.

  -RoutedOnly runs only events 7-11, for use beside a run that covers the rest.

  For a real HTTP response on step 4, run this on the target first:
      python3 -m http.server 8080
  Without it, step 4 is only refused connection attempts.

  Run as a normal user (no admin) from Windows PowerShell 5.1 or 7.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\stage_flag_events_v2.ps1 -Target 192.168.1.20 -DryRun
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\stage_flag_events_v2.ps1 -Target 192.168.1.20 -Hours 0.1 -GapSeconds 20
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\stage_flag_events_v2.ps1 -Target 192.168.1.20 -Hours 3
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')]
    [string]$Target,                 # Fedora PC (recommended) or the Pi
    [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')]
    [string]$PiIP       = '192.168.1.15',  # not an allowed resolver, so DNS sent here is flagged
    [int]   $HttpPort   = 8080,
    [double]$Hours      = 3,
    [int]   $GapSeconds = 360,
    [string]$SweepPrefix = '10.99.99.',       # unused private range, routed via the Pi
    [string]$OutsidePrefix = '198.51.100.',   # reserved for documentation, routed via the Pi
    [string]$LogPath    = "$env:USERPROFILE\Desktop\staged_events_v2_$(Get-Date -Format yyyyMMdd_HHmmss).csv",
    [switch]$RoutedOnly,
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
$FanOutCount      = 75           # internet_fan_out fires at >= 60 in 60 s
$FanOutControl    = 30
$OddPorts         = 7777, 8765   # not in the tool's list of known ports
# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------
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

$SweepHosts        = 1..$SweepCount                 | ForEach-Object { "$SweepPrefix$_" }
$SweepHostsControl = 101..(100 + $SweepControl)     | ForEach-Object { "$SweepPrefix$_" }

$FanOutHosts        = 1..$FanOutCount               | ForEach-Object { "$OutsidePrefix$_" }
$FanOutHostsControl = 101..(100 + $FanOutControl)   | ForEach-Object { "$OutsidePrefix$_" }
$OddPortHost        = "${OutsidePrefix}250"

$targetIsPi = ($Target -eq $PiIP)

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

    @{ Name='unexpected_dns_resolver'; Rule='unexpected_dns_resolver'; Expect='YES'; Control=$false; Action={
        $ok = 0; for ($k = 0; $k -lt 3; $k++) { $ok += Send-DnsQuery $Target }
        $n = 'target is not a DNS server; the query itself is what matters'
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

    @{ Name='dns_to_pi'; Rule='unexpected_dns_resolver'; Expect='YES'; Control=$false; Action={
        $ok = 0; for ($k = 0; $k -lt 3; $k++) { $ok += Send-DnsQuery $PiIP }
        @{ Target="$PiIP udp/53"; Attempts=3; Answered=$ok; Note='the Pi is not in ALLOWED_DNS_RESOLVERS' } } },

    @{ Name='plaintext_telnet_ftp'; Rule='plaintext_protocol'; Expect='YES'; Control=$false; Action={
        $r = Invoke-TcpBurst -Hosts @($Target) -Ports 23, 21 -WaitMs 2000
        @{ Target="$Target tcp/23,21"; Attempts=$r.Attempts; Answered=$r.Connected;
           Note='two flags expected: Telnet and FTP' } } },

    @{ Name='unusual_port'; Rule='unusual_port'; Expect='YES'; Control=$false; Routed=$true; Action={
        $r = Invoke-TcpBurst -Hosts @($OddPortHost) -Ports $OddPorts
        @{ Target="$OddPortHost tcp/$($OddPorts -join ',')"; Attempts=$r.Attempts; Answered=$r.Connected; Note='no reply expected' } } },

    @{ Name='internet_fan_out'; Rule='internet_fan_out'; Expect='YES'; Control=$false; Routed=$true; Action={
        $r = Invoke-TcpBurst -Hosts $FanOutHosts -Ports 443
        @{ Target="$($FanOutHosts[0])..$($FanOutHosts[-1]) tcp/443"; Attempts=$r.Attempts; Answered=$r.Connected; Note='no reply expected' } } },

    @{ Name='local_sweep'; Rule='local_sweep'; Expect='YES'; Control=$false; Routed=$true; Action={
        $r = Invoke-TcpBurst -Hosts $SweepHosts -Ports 443
        @{ Target="$($SweepHosts[0])..$($SweepHosts[-1]) tcp/443"; Attempts=$r.Attempts; Answered=$r.Connected; Note='no reply expected' } } },

    @{ Name='ctrl_fan_out'; Rule='internet_fan_out'; Expect='NO'; Control=$true; Routed=$true; Action={
        $r = Invoke-TcpBurst -Hosts $FanOutHostsControl -Ports 443
        @{ Target="$($FanOutHostsControl[0])..$($FanOutHostsControl[-1]) tcp/443"; Attempts=$r.Attempts; Answered=$r.Connected; Note='below 60-host threshold' } } },

    @{ Name='ctrl_local_sweep'; Rule='local_sweep'; Expect='NO'; Control=$true; Routed=$true; Action={
        $r = Invoke-TcpBurst -Hosts $SweepHostsControl -Ports 443
        @{ Target="$($SweepHostsControl[0])..$($SweepHostsControl[-1]) tcp/443"; Attempts=$r.Attempts; Answered=$r.Connected; Note='below 10-host threshold' } } }
)

if ($RoutedOnly)   { $events = @($events | Where-Object { $_.Routed }) }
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

# Without the routes these packets go to the router, where the Pi cannot see them.
foreach ($p in $SweepPrefix, $OutsidePrefix) {
    $hop = @(Find-NetRoute -RemoteIPAddress "${p}1" -ErrorAction SilentlyContinue |
             Where-Object { $_.NextHop } | Select-Object -ExpandProperty NextHop)
    if ($hop -notcontains $PiIP) {
        Write-Host "Missing route. In an Administrator PowerShell run:" -ForegroundColor Red
        Write-Host "  route add ${p}0 mask 255.255.255.0 $PiIP" -ForegroundColor Red
        exit 1
    }
}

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
