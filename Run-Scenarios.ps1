<#
    Run-Scenarios.ps1  --  One orchestrator for all EAL demo cases.
    ================================================================
    Auto-fills every case's parameters and runs the scenarios. You supply the
    IPs on the command line - NOTHING is hard-coded to a single address, so the
    demo is reusable by anyone, against any lab.

    TWO ROLES (they are different things):
      -TargetServer   the DESTINATION box(es) that host the victim-side services
                      for internet-facing stages (web / FTP / SSH / ICMP / SMB).
      -Attacker       the ATTACKER / C2 box(es) the victim beacons out to
                      (phishing, C2, exfil). If you omit -Attacker it defaults to
                      the -TargetServer value(s).

    BOTH accept a single IP or a COMMA-SEPARATED LIST. When you pass a list the
    orchestrator runs each selected case once per IP, so you get more traffic and
    hit multiple destinations (which is what the "to multiple hosts" detectors,
    e.g. Abnormal RPC / ICMP to multiple hosts, need).

    Internal AD stages (LDAP / RPC / Kerberos - cases 3/4/9/10) are auto-detected
    from this machine's domain membership (override with -DomainController etc.).

    EXAMPLES
      # Safe rehearsal - prints every action, sends NO traffic (no IP needed):
      .\Run-Scenarios.ps1 -DryRun

      # One target, live:
      .\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Live

      # Separate attacker/C2 and target boxes, live:
      .\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Attacker 198.51.100.5 -Live

      # Several IPs -> more traffic + multiple destinations, live:
      .\Run-Scenarios.ps1 -TargetServer 203.0.113.10,203.0.113.11,203.0.113.12 -Live

      # Provision the Linux target(s), then run everything for real:
      .\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -SetupServer -Live

    Safe by default: you MUST pass -Live to send traffic. A -Live run REFUSES to
    start until you give real IP(s) - it will never fall back to a baked-in host.
#>
[CmdletBinding()]
param(
    # Accept one IP or a comma-separated list for each role. No real default.
    [string[]] $TargetServer  = @(),
    [string[]] $Attacker      = @(),      # defaults to -TargetServer when omitted
    [int[]]    $Cases         = @(1,2,3,4,5),
    [switch]   $Live,                      # actually send traffic (else dry-run)
    [switch]   $DryRun,                    # explicit dry-run (default when -Live absent)
    [switch]   $PauseBetween,
    # ---- Linux target provisioning (optional) ----
    [switch]   $SetupServer,               # scp+ssh the setup script and start services
    [string]   $SshUser       = "root",
    # ---- AD overrides (else auto-detected; cases 3/4/9/10 only) ----
    [string]   $Domain,
    [string]   $DomainController,
    [string]   $LateralTarget,
    [string]   $SweepHosts
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$isDry = -not $Live -or $DryRun
$PLACEHOLDER = 'CHANGE-ME'
function Say($m,$c='Cyan'){ Write-Host $m -ForegroundColor $c }

# -- normalize a role's input: split any comma lists, trim, drop blanks --------
function Expand-IpList([string[]]$in){
    @($in | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
# -- a value is "real" only if it's non-empty and not the placeholder ----------
function Test-RealIp([string]$v){ $v -and ($v -notmatch [regex]::Escape($PLACEHOLDER)) }

# @(...) is required: a function returning a single-element list is unwrapped to a
# scalar by PowerShell, and indexing a scalar string returns a character, not the IP.
$targets   = @(Expand-IpList $TargetServer)
$attackers = @(Expand-IpList $Attacker)
if ($attackers.Count -eq 0) { $attackers = @($targets) }   # attacker defaults to target

# ---------------------------------------------------------------- live guard
# A live run must have real IPs. Dry-run may proceed with a placeholder so you
# can rehearse without any lab.
if (-not $isDry) {
    $bad = @()
    if ($targets.Count   -eq 0) { $bad += "-TargetServer is required for a live run" }
    if ($attackers.Count -eq 0) { $bad += "-Attacker (or -TargetServer) is required for a live run" }
    $bad += ($targets   | Where-Object { -not (Test-RealIp $_) } | ForEach-Object { "target '$_' is not a real IP" })
    $bad += ($attackers | Where-Object { -not (Test-RealIp $_) } | ForEach-Object { "attacker '$_' is not a real IP" })
    if ($bad.Count) {
        Say "`n[X] Refusing to run LIVE - set real IP(s) first:" Red
        $bad | ForEach-Object { Say "    - $_" Red }
        Say "`n    Example:  .\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Live`n" Yellow
        exit 1
    }
}
# For a dry-run with nothing supplied, show the placeholder so the output is clear.
if ($targets.Count   -eq 0) { $targets   = @($PLACEHOLDER) }
if ($attackers.Count -eq 0) { $attackers = @($PLACEHOLDER) }

Say "`n==================================================================" Magenta
Say "  PANW EAL Demo - scenario orchestrator" Magenta
Say "  Target server(s): $($targets   -join ', ')" Magenta
Say "  Attacker / C2   : $($attackers -join ', ')" Magenta
Say "  Cases: $($Cases -join ',')   Mode: $(if($isDry){'DRY-RUN (no traffic)'}else{'LIVE'})" Magenta
Say "==================================================================`n" Magenta

# ---------------------------------------------------------------- provision
if ($SetupServer) {
    $sh = Join-Path $root 'target-server\setup-target-server.sh'
    foreach ($t in ($targets | Where-Object { Test-RealIp $_ } | Select-Object -Unique)) {
        Say "[*] Deploying target services to $SshUser@$t ..." Yellow
        if ($isDry) { Say "  DRY: scp setup-target-server.sh -> $t ; ssh 'sudo bash ...'"; continue }
        try {
            & scp $sh "${SshUser}@${t}:/tmp/setup-target-server.sh"
            & ssh "${SshUser}@${t}" "sudo bash /tmp/setup-target-server.sh"
            Say "[+] Target services provisioned on $t." Green
        } catch {
            Say "[!] Provisioning $t failed ($($_.Exception.Message)). Run the script manually." Red
        }
    }
}

# ---------------------------------------------------------------- AD detect
if (($Cases | Where-Object { $_ -in 3,4,9,10 })) {
    if (-not $Domain) { $Domain = $env:USERDNSDOMAIN }
    if (-not $Domain) { try { $Domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name } catch {} }
    if (-not $DomainController -and $Domain) {
        try { $DomainController = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().FindDomainController().Name } catch {}
        if (-not $DomainController) { $ls = ($env:LOGONSERVER -replace '^\\\\',''); if ($ls -and $Domain) { $DomainController = "$ls.$Domain" } }
    }
    if ($Domain) { Say "[*] AD auto-detect: Domain=$Domain  DC=$DomainController" }
    else { Say "[!] Not domain-joined - cases 3/4/9/10 AD stages will use placeholders; set -DomainController to fix." Yellow }
    if (-not $LateralTarget -and $DomainController) { $LateralTarget = $DomainController }
    if (-not $SweepHosts -and $DomainController) { $SweepHosts = $DomainController }
}

# ---------------------------------------------------- per-case param builder
# Internet-facing stages use $t (target server); C2/exfil uses $a (attacker);
# AD stages use the detected/overridden values.
function Build-Overrides([string]$t,[string]$a) {
    $web = "http://$t"
    $o = @{
        1  = @{ TargetWebServer=$web; AttackerC2=$a }
        2  = @{ TargetWebServer=$web; ExternalServer=$web; AttackerC2=$a }
        3  = @{ TargetWebServer=$web; AttackerC2=$a }
        4  = @{ FtpServer=$t; AttackerC2=$a }
        5  = @{ FtpServer=$t; AttackerC2=$a
                SshServers="${t}:2201,${t}:2202,${t}:2203"
                IcmpTarget=$t; SmbShare="\\$t\share" }
        6  = @{ AttackerC2=$a }
        7  = @{ AttackerC2=$a }
        8  = @{ AttackerC2=$a }
        9  = @{ AttackerC2=$a }
        10 = @{ AttackerC2=$a }
    }
    if ($Domain)           { foreach($c in 3,4,9){ $o[$c].Domain=$Domain } }
    if ($DomainController) { foreach($c in 3,4,9){ $o[$c].DomainController=$DomainController } }
    if ($LateralTarget)    { $o[3].LateralTarget=$LateralTarget; $o[10].LateralTarget=$LateralTarget }
    if ($SweepHosts)       { $o[3].SweepHosts=$SweepHosts }
    return $o
}

function Write-CaseLocal([int]$c,[hashtable]$ov,[string]$t,[string]$a) {
    $path = Join-Path $root "case-$c\config\lab-config.local.ps1"
    $lines = @("# Auto-generated by Run-Scenarios.ps1 - target=$t attacker=$a")
    foreach ($k in $ov.Keys) { $esc = ("" + $ov[$k]) -replace "'", "''"; $lines += "`$Global:EalDemo.$k = '$esc'" }
    Set-Content -Path $path -Value $lines -Encoding UTF8
}

# ------------------------------------------------------------------- run
# Fan out: run each selected case once per IP. When one list is longer, the
# shorter one is cycled, so target/attacker stay paired.
$runs = [Math]::Max($targets.Count, $attackers.Count)
for ($i = 0; $i -lt $runs; $i++) {
    $t = $targets[$i % $targets.Count]
    $a = $attackers[$i % $attackers.Count]
    if ($runs -gt 1) {
        Say "`n##################################################################" Yellow
        Say "  RUN $($i+1)/$runs   target=$t   attacker/C2=$a" Yellow
        Say "##################################################################" Yellow
    }
    $overrides = Build-Overrides $t $a
    foreach ($c in $Cases) {
        if (-not (Test-Path (Join-Path $root "case-$c"))) { Say "[!] case-$c not found - skipping" Yellow; continue }
        $ov = $overrides[$c]
        Write-CaseLocal $c $ov $t $a
        Say "`n------------------------------------------------------------------" White
        Say "  CASE $c   params: $(( $ov.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '  ')" White
        Say "------------------------------------------------------------------" White
        $runAll = Join-Path $root "case-$c\scripts\Run-All.ps1"
        $runArgs = @{}
        if ($isDry)        { $runArgs.DryRun = $true }
        if ($PauseBetween) { $runArgs.PauseBetween = $true }
        try { & $runAll @runArgs } catch { Say "  case-$c error: $($_.Exception.Message)" Red }
    }
}

Say "`n==================================================================" Magenta
Say "  Done ($(if($isDry){'dry-run - no traffic sent'}else{'live'})). " Green
Say "  Remember: the attacker host's egress to the target/attacker IP(s) must" Green
Say "  traverse your Palo Alto NGFW (EAL + log forwarding) or no alert fires." Green
Say "  Re-run with -Live to send real traffic." Green
Say "==================================================================`n" Magenta
