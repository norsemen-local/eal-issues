<#
    Invoke-AttackLifecycle.ps1  --  Global attack-lifecycle orchestrator.
    =====================================================================
    Topology:  Kali = ATTACKER / C2   (you supply the IP - nothing hard-coded)
               THIS Windows host = VICTIM (runs the victim-side scripts)
               DC / member servers = internal targets (cases 3/4/9/10, auto-detected)

    It gets the parameters, provisions the attacker box, writes each case's
    config, and runs every case's REAL lifecycle - one at a time, unattended.

    -Attacker accepts a single IP or a COMMA-SEPARATED LIST. With a list the whole
    lifecycle is run once per attacker IP, giving more traffic and several
    distinct destinations (useful for "to multiple hosts" detectors).

      Case 1  Phishing -> commodity malware C2 -> DNS/exfil        (victim-driven)
      Case 2  External exploitation of a web app                  (ATTACKER-driven, Kali->victim)
      Case 3  Phishing -> hands-on-keyboard lateral movement      (victim-driven)
      Case 4  Phishing -> identity compromise & AD domination     (victim-driven)
      Case 5  Phishing -> data theft over covert channels         (victim-driven)
      Cases 6-10 ... additional victim-driven lifecycles

    EXAMPLES
      .\Invoke-AttackLifecycle.ps1 -DryRun                            # rehearse all, no traffic
      .\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10 -Provision -Live
      .\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10,203.0.113.11 -Live   # more traffic
      .\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10 -Cases 1,4 -Live

    Safe by default: pass -Live to actually send traffic (else dry-run). A -Live
    run REFUSES to start until you give a real -Attacker IP.
    Run from an ELEVATED PowerShell (case 2's victim web listener + case 3/4 RPC).
#>
[CmdletBinding()]
param(
    [string[]] $Attacker        = @(),                # Kali attacker / C2 (one IP or comma list)
    [string]   $SshUser         = "root",
    [string]   $VictimIP,                             # auto-detected if omitted
    [int[]]    $Cases           = @(1,2,3,4,5,6,7,8,9,10),
    [switch]   $Live,
    [switch]   $DryRun,
    [switch]   $Provision,                            # scp+run attacker-setup on Kali
    [int]      $WebPort         = 8000,               # victim web listener port (case 2)
    [string]   $Domain,
    [string]   $DomainController,
    [string]   $LateralTarget,
    [string]   $SweepHosts
)
$ErrorActionPreference = 'Stop'
$root  = $PSScriptRoot
$isDry = -not $Live -or $DryRun
$PLACEHOLDER = 'CHANGE-ME'
function Say($m,$c='Cyan'){ Write-Host $m -ForegroundColor $c }
function Phase($n,$t){ Write-Host "`n  >> PHASE ${n}: $t" -ForegroundColor White }

function Expand-IpList([string[]]$in){
    @($in | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
function Test-RealIp([string]$v){ $v -and ($v -notmatch [regex]::Escape($PLACEHOLDER)) }

# @(...) is required: a function returning a single-element list is unwrapped to a
# scalar by PowerShell, and indexing a scalar string returns a character, not the IP.
$attackers = @(Expand-IpList $Attacker)

# ---------------------------------------------------------------- live guard
if (-not $isDry) {
    $bad = @()
    if ($attackers.Count -eq 0) { $bad += "-Attacker is required for a live run" }
    $bad += ($attackers | Where-Object { -not (Test-RealIp $_) } | ForEach-Object { "attacker '$_' is not a real IP" })
    if ($bad.Count) {
        Say "`n[X] Refusing to run LIVE - set a real -Attacker IP first:" Red
        $bad | ForEach-Object { Say "    - $_" Red }
        Say "`n    Example:  .\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10 -Live`n" Yellow
        exit 1
    }
}
if ($attackers.Count -eq 0) { $attackers = @($PLACEHOLDER) }

Say "`n==================================================================" Magenta
Say "  EAL Attack-Lifecycle Orchestrator" Magenta
Say "  Attacker(Kali): $($attackers -join ', ')" Magenta
Say "  Cases=$($Cases -join ',')   Mode=$(if($isDry){'DRY-RUN (no traffic)'}else{'LIVE'})" Magenta
Say "==================================================================" Magenta

# ---- discover the victim's source IP (toward the first attacker) -----------
if (-not $VictimIP) {
    $probe = $attackers | Where-Object { Test-RealIp $_ } | Select-Object -First 1
    if ($probe) { try { $VictimIP = (Find-NetRoute -RemoteIPAddress $probe -ErrorAction Stop | Select-Object -First 1 -Expand IPAddress) } catch {} }
    if (-not $VictimIP) { try { $VictimIP = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -First 1 -Expand IPAddress) } catch {} }
}
Say "  Victim IP (as the attacker sees it): $VictimIP"

# ---- AD auto-detect (cases 3/4/9/10) --------------------------------------
if (($Cases | Where-Object { $_ -in 3,4,9,10 })) {
    if (-not $Domain) { $Domain = $env:USERDNSDOMAIN }
    if (-not $Domain) { try { $Domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name } catch {} }
    if (-not $DomainController -and $Domain) {
        try { $DomainController = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().FindDomainController().Name } catch {}
        if (-not $DomainController) { $ls=($env:LOGONSERVER -replace '^\\\\',''); if($ls -and $Domain){ $DomainController="$ls.$Domain" } }
    }
    if (-not $LateralTarget -and $DomainController) { $LateralTarget = $DomainController }
    if (-not $SweepHosts   -and $DomainController) { $SweepHosts   = $DomainController }
    if ($Domain) { Say "  AD: Domain=$Domain  DC=$DomainController" } else { Say "  [!] No AD detected - cases 3/4/9/10 use placeholders; pass -DomainController." Yellow }
}

# ---- per-case config overrides (victim-side), for one attacker IP ----------
function Build-Overrides([string]$a) {
    $o = @{
        1 = @{ AttackerC2=$a }
        2 = @{}   # attacker-driven; handled below
        3 = @{ AttackerC2=$a }
        4 = @{ AttackerC2=$a }
        5 = @{ AttackerC2=$a; FtpServer=$a; IcmpTarget=$a
               SshServers="${a}:2201,${a}:2202,${a}:2203"; SmbShare="\\$a\share" }
        6 = @{ AttackerC2=$a }
        7 = @{ AttackerC2=$a }
        8 = @{ AttackerC2=$a }
        9 = @{ AttackerC2=$a }
        10 = @{ AttackerC2=$a }
    }
    if ($Domain)           { foreach($c in 3,4,9){ $o[$c].Domain=$Domain } }
    if ($DomainController) { foreach($c in 3,4,9){ $o[$c].DomainController=$DomainController } }
    if ($LateralTarget)    { $o[3].LateralTarget=$LateralTarget; $o[10].LateralTarget=$LateralTarget }
    if ($SweepHosts)       { $o[3].SweepHosts=$SweepHosts }
    return $o
}

function Write-Local([int]$c,[hashtable]$h,[string]$a){
    if ($h.Count -eq 0) { return }
    $p = Join-Path $root "case-$c\config\lab-config.local.ps1"
    $lines = @("# Auto-generated by Invoke-AttackLifecycle.ps1 - attacker=$a")
    foreach($k in $h.Keys){ $e=("" + $h[$k]) -replace "'","''"; $lines += "`$Global:EalDemo.$k = '$e'" }
    Set-Content $p $lines -Encoding UTF8
}

function Run-VictimCase([int]$c){
    $ra = Join-Path $root "case-$c\scripts\Run-All.ps1"
    $a = @{}; if ($isDry){$a.DryRun=$true}
    & $ra @a
}

# ---- case 2: attacker-driven web breach (Kali -> victim) ------------------
function Run-WebBreach([string]$attk) {
    Phase 1 "Initial Access - attacker exploits the victim's public web app (Kali $attk -> victim:$WebPort)"
    $target = "${VictimIP}:$WebPort"
    if ($isDry) {
        Say "  DRY: start victim web listener on :$WebPort"
        Say "  DRY: ssh $attk 'bash /tmp/attack-web.sh http://$target'  (Spring4Shell / traversal / params)"
        return
    }
    $job = Start-Job -ScriptBlock {
        param($port)
        try {
            $l = [System.Net.HttpListener]::new(); $l.Prefixes.Add("http://+:$port/"); $l.Start()
            while ($l.IsListening) { try { $ctx=$l.GetContext(); $ctx.Response.StatusCode=404; $ctx.Response.Close() } catch { break } }
        } catch {}
    } -ArgumentList $WebPort
    try { & netsh advfirewall firewall add rule name="EAL-web-$WebPort" dir=in action=allow protocol=TCP localport=$WebPort 2>$null | Out-Null } catch {}
    Start-Sleep -Seconds 1
    try {
        & ssh "${SshUser}@${attk}" "bash /tmp/attack-web.sh http://$target"
        Say "  [+] Attacker web exploitation sent to $target" Green
    } catch { Say "  [!] Kali attack failed ($($_.Exception.Message)). Is attacker provisioned + reachable to $target?" Red }
    Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue
    try { & netsh advfirewall firewall delete rule name="EAL-web-$WebPort" 2>$null | Out-Null } catch {}
}

# ------------------------------------------------------------------- run
# Fan out the whole lifecycle once per attacker IP.
$idx = 0
foreach ($attk in $attackers) {
    $idx++
    if ($attackers.Count -gt 1) {
        Say "`n##################################################################" Yellow
        Say "  LIFECYCLE $idx/$($attackers.Count)   attacker/C2=$attk" Yellow
        Say "##################################################################" Yellow
    }

    # provision this attacker box
    if ($Provision) {
        Say "`n[*] Provisioning attacker infra on $SshUser@$attk ..." Yellow
        if ($isDry) { Say "  DRY: scp attacker/*.sh -> $attk ; ssh 'bash attacker-setup.sh'" }
        elseif (Test-RealIp $attk) {
            try {
                & scp "$root\attacker\attacker-setup.sh" "$root\attacker\attack-web.sh" "${SshUser}@${attk}:/tmp/"
                & ssh "${SshUser}@${attk}" "sed -i 's/\r$//' /tmp/attacker-setup.sh /tmp/attack-web.sh; chmod +x /tmp/attack-web.sh; bash /tmp/attacker-setup.sh"
                Say "  [+] Attacker infra up on $attk." Green
            } catch { Say "  [!] Provisioning failed: $($_.Exception.Message). Run attacker-setup.sh on Kali manually." Red }
        }
    }

    $ov = Build-Overrides $attk
    foreach ($c in $Cases) {
        if (-not (Test-Path (Join-Path $root "case-$c"))) { Say "[!] case-$c missing - skip" Yellow; continue }
        Write-Local $c $ov[$c] $attk
        Say "`n------------------------------------------------------------------" White
        Say "  CASE $c" White
        Say "------------------------------------------------------------------" White
        try {
            if ($c -eq 2) { Run-WebBreach $attk } else { Run-VictimCase $c }
        } catch { Say "  case-$c error: $($_.Exception.Message)" Red }
    }
}

Say "`n==================================================================" Magenta
Say "  Lifecycle run complete ($(if($isDry){'dry-run'}else{'live'})). " Green
Say "  Victim traffic to the attacker IP(s) (and the DC) must egress via your" Green
Say "  PAN NGFW (EAL + log forwarding) for the alerts to appear in Cortex." Green
Say "==================================================================`n" Magenta
