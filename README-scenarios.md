# Running the scenarios (automatic parameters + Linux target)

Two helpers drive the whole demo without editing any per-case config:

- **`Run-Scenarios.ps1`** (Windows) — auto-fills every case's parameters and runs
  the scenarios. Internet-facing stages (web / FTP / SSH / ICMP / SMB / exfil) are
  pointed at your **target server(s)**; the C2/exfil "attacker" destination is set
  separately with `-Attacker`; internal AD stages (LDAP / RPC / Kerberos) are
  auto-detected from this machine's domain.
- **`target-server/setup-target-server.sh`** (Linux) — stands up benign "victim"
  services on the target so the attacks hit **real listeners** and produce
  complete sessions (much stronger EAL signals than traffic to a dead IP).

> **No IP is hard-coded.** You supply the IP(s) on the command line. A **live** run
> refuses to start until real IP(s) are given; a **dry-run** needs none.

---

## The two roles (important)

| Switch | Role | Used for |
|--------|------|----------|
| `-TargetServer <ip[,ip2,…]>` | **Destination / victim services** | web / FTP / SSH / ICMP / SMB stages |
| `-Attacker <ip[,ip2,…]>` | **Attacker / C2** the victim beacons to | phishing, C2, exfil (`AttackerC2`) |

- **Omit `-Attacker`** and it defaults to the `-TargetServer` value(s) — i.e. one
  box plays both roles (the common single-box demo).
- **Both accept a comma-separated LIST.** When you pass a list, each selected case
  runs **once per IP**, so you get more traffic and hit several destinations
  (which is what the "to multiple hosts" detectors need).

---

## 1. Provision the Linux target (once)

On the server (as root):
```bash
sudo bash setup-target-server.sh          # start HTTP:80, FTP:21(anon), SSH:2201-2203, SMB share
sudo bash setup-target-server.sh stop     # tear everything down
```
It installs `python3`, `pyftpdlib`, `socat` (and `samba` on Debian/Ubuntu) and
starts:

| Service | Port(s) | Used by |
|---------|---------|---------|
| HTTP request logger | 80 | case 1 IA, case 2 (all), case 3 IA (web exploit / exfil / beacon) |
| Anonymous FTP | 21 | case 4 IA, case 5 stages 1–2 |
| SSH (same host key on 3 ports via socat → :22) | 2201–2203 | case 5 stages 3–4 |
| SMB guest share `//<ip>/share` | 445 | case 5 stage 6 |
| ICMP | — | case 5 stage 5 (no service needed) |

> The server's **cloud firewall / security group must allow inbound** 21, 80,
> 445, 2201–2203.

Or let the orchestrator push + run it for you (needs SSH auth to the box):
```powershell
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -SetupServer -Live
```

---

## 2. Run the scenarios (Windows attacker host)

```powershell
cd D:\PANW\eal-demo
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

.\Run-Scenarios.ps1 -DryRun                                   # rehearse everything, send NO traffic (no IP needed)
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Live          # one box = target AND attacker
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Attacker 198.51.100.5 -Live   # separate boxes
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10,203.0.113.11,203.0.113.12 -Live  # MORE traffic, multiple hosts
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -SetupServer -Live   # provision the server then run all
```

Useful switches:

| Switch | Effect |
|--------|--------|
| `-TargetServer <ip[,…]>` | target server(s) for internet-facing stages — **required for live**, accepts a list |
| `-Attacker <ip[,…]>` | attacker / C2 destination(s); defaults to `-TargetServer` if omitted, accepts a list |
| `-Cases 1,2,5` | run a subset (default `1,2,3,4,5`; cases 6–10 also supported) |
| `-Live` | actually send traffic (default is dry-run-safe) |
| `-DryRun` | force dry-run |
| `-PauseBetween` | pause between stages |
| `-SetupServer` | scp + run the Linux setup script first (per target IP) |
| `-DomainController`,`-Domain`,`-LateralTarget`,`-SweepHosts` | override the AD auto-detect (cases 3/4/9/10) |

The orchestrator writes each case's `config/lab-config.local.ps1` automatically,
so you never hand-edit config. Re-running overwrites it. (These `.local.ps1` files
are git-ignored — they hold per-run IPs and are never committed.)

---

## 3. What the server can and cannot do

**It makes these land for real** (complete sessions → strong EAL signals):
- Web exploitation (Spring4Shell / traversal / params) — cases 1,2,3 IA
- Anonymous + brute FTP — cases 4,5
- SSH banner / downgrade / same-host-key (3 ports) — case 5
- HTTP exfil / beacon / rare-UA — cases 1,2
- SMB transfer — case 5

**It cannot stand in for internal AD infrastructure.** These stages still need a
real lab **DC / member servers**:
- Case 3 stages 2–6 (RPC sweep, sensitive RPC, DCOM, WinRM, SVCCTL/SchedTask)
- Case 4 stages 2–6 (LDAP, WPAD, EFSRPC, DCSync, Bronze Bit)

Pass `-DomainController` / `-LateralTarget` / `-SweepHosts` (or let auto-detect
fill them from a domain-joined host).

**"To multiple hosts" detectors** (Abnormal RPC to multiple hosts, Abnormal ICMP
to multiple hosts) need **several distinct destination IPs** — give `-TargetServer`
/ `-Attacker` a comma-separated list.

---

## 4. The one hard requirement

The traffic to the target / attacker IP(s) (and to the DC) **must traverse your
Palo Alto NGFW**, with **EAL enabled** and **log forwarding to Cortex XSIAM/XDR**.
If the Windows host reaches the IP over an egress path that bypasses the firewall,
the firewall never sees it and no EAL alert fires — verify egress routing first.

See **`RUNNING.md`** for a start-to-finish walkthrough and what to expect in Cortex.
