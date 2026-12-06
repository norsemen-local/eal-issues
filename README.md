# PANW EAL Demo — Real Attack Lifecycles for Cortex XSIAM/XDR

**Ten** self-contained demo cases, each a **complete, role-correct attack
lifecycle** with a start → middle → end, that generate **Palo Alto Networks
Firewall EAL-log** analytics and Threat-Prevention alerts in **Cortex XSIAM /
XDR**. A single orchestrator provisions the attacker, discovers all parameters,
and runs every case one at a time — unattended.

Alert reference:
<https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-data-source/palo-alto-networks-firewall-eal-logs>

---

## Topology (roles)

```
   ┌─────────────────────┐         PAN NGFW (EAL + log forwarding)      ┌───────────────────┐
   │  KALI = ATTACKER/C2  │◀───────────────┬────────────────────────────▶│  WINDOWS = VICTIM  │
   │                       │  victim⇄attacker traffic (all cases)         │  (runs the scripts) │
   │  phishing/C2/exfil    │                                              └─────────┬─────────┘
   └─────────────────────┘                                                         │ internal
                                                                          ┌────────▼────────┐
                                                                          │  DC / servers   │  (cases 3–4)
                                                                          └─────────────────┘
```

- **Kali** = the attacker: hosts the phishing page + payload, receives C2 beacons
  and exfil, and (case 2) actively exploits the victim.
- **Windows** = the victim endpoint where the scripts run; its malicious activity
  is outbound to the attacker / internal targets — how a compromised host behaves.
- **DC / member servers** = internal targets for the AD stages (cases 3–4).

---

## The ten lifecycles

| Case | Story — Lifecycle (start → middle → end) | Direction | Doc |
|------|------------------------------------------|-----------|-----|
| **1** | *Drive-by to Data Theft* — phishing → DGA C2 → DNS tunneling → rare-domain exfil | victim → attacker | [case-1](case-1/README.md) |
| **2** | *Web-App Breach* — attacker exploits the victim's web app (traversal → Spring4Shell → web-shell) | attacker → victim | [case-2](case-2/README.md) |
| **3** | *Lateral Movement* — phishing → RPC recon → DCOM / WinRM / SVCCTL / Scheduled-Task | victim → internal | [case-3](case-3/README.md) |
| **4** | *AD Domination* — phishing → LDAP recon → WPAD → EFSRPC → DCSync → Bronze Bit | victim → DC | [case-4](case-4/README.md) |
| **5** | *Covert Exfil* — phishing → FTP → SSH → ICMP → SMB exfil | victim → attacker | [case-5](case-5/README.md) |
| **6** | *Ghost in the DNS* — phishing → subdomain fuzzing → dyn-DNS → rare TLS/UA → recurring rare-domain C2 | victim → attacker | [case-6](case-6/README.md) |
| **7** | *Poisoned Well* — phishing → rogue MS-Update server → update over HTTP → unmanaged device → trojan C2 | victim → attacker | [case-7](case-7/README.md) |
| **8** | *The Departing Employee* — job-hunting/browsing tells → new/rare FTP → massive upload (insider) | insider → drop | [case-8](case-8/README.md) |
| **9** | *Pass-the-Hash Playbook* — phishing → long-user/NTLM → machine NTLM → RC4 Kerberos → ADFS/Golden SAML | victim → DC/ADFS | [case-9](case-9/README.md) |
| **10** | *Tunnels & Shadows* — phishing → uncommon SSH → SSH tunnel → rare ad-domains → remote task persistence | victim → attacker | [case-10](case-10/README.md) |

Every stage maps to an EAL rule (IDs in each case's README §1, printed at runtime).

---

## What fires instantly vs what needs a baseline (read before a demo)

The single most important thing to understand before a live run — not all Cortex
detections behave the same:

| Detection class | Source | Timing | Examples |
|-----------------|--------|--------|----------|
| **URL Filtering** | **PAN NGFW** | **Instant** (pattern) | Phishing site access, malware URL |
| **DNS Security categories** | **PAN NGFW** | **Instant** (category match) | Dns-C2, DGA, DNS-tunnel, dynamic-DNS, fast-flux, ad-tracking, malware, fake-software, dns-infiltration, proxy, subdomain-reputation, strategically-aged, ransomware, NRD |
| **Vulnerability signatures** | **PAN NGFW** | **Instant** (pattern) | Spring4Shell, path traversal, LFI, web-shell params |
| **Behavioural EAL analytics** | FW EAL logs | **Baseline: 30-day train + 14-day activate** — will NOT fire on a first run | Random-Looking Domain Names, DNS Tunneling (analytic), Subdomain Fuzzing, recurring rare-domain, rare TLS+UA, uncommon/unusual SSH, MS-Update trio, rare DCOM/WinRM/RPC, rare LDAP enumeration |
| **Identity analytics (ITDR)** | FW EAL logs | **Baseline + ITDR + AD lab** | Rare NTLM, NTLM machine-account, weak Kerberos TGT, ADFS sync, DCSync, Bronze Bit |
| **Endpoint (agent) BIOCs** | **XDR agent** | Instant, but **shadows** the FW behavioural analytics on an agent host | "LOLBIN connected to rare host", uncommon SSH, remote scheduled task |

**Why every stage has a DNS-Security "anchor":** to make each stage produce a
**reliable, firewall-sourced PAN NGFW** detection on the *first* run, every stage
of cases 6–10 resolves a category-matched Palo Alto DNS-Security **test domain**
(`*.testpanw.com`) — instant, no baseline. The named behavioural/identity EAL
analytics are the **bonus layer** that matures over the training window (and can
be out-raced by the XDR agent on a monitored host), not the demo backbone. Each
case README has a **Detection model** section spelling this out.

> Demonstrating a *specific behavioural rule name* (e.g. "Subdomain Fuzzing") as a
> hard requirement needs its training window to elapse or a pre-seeded baseline —
> no script can force a baseline detector to fire immediately.

Cases 1–5 map to enabled rules; 6–7 & 10 lean on enabled rules + DNS-Security
anchors; 8–9 (insider + identity) add DNS-Security anchors so they still fire even
though their behavioural detectors may need enabling/baselining — noted per case.

---

## What each case does, what it shows in XSIAM, and what's real vs simulated

This is the section to read if you want to know, for any stage, **"will the
firewall / XDR agent actually recognise this, or is it only a simulation?"** Every
stage falls into one of four buckets:

| Class | Meaning | Does it really get recognised? |
|-------|---------|--------------------------------|
| ✅ **REAL · instant (FW)** | Hits a Palo Alto **URL-Filtering / DNS-Security test resource** or a real **Vulnerability/Threat signature** (e.g. `*.testpanw.com`, `urlfiltering.paloaltonetworks.com` test pages, the genuine Spring4Shell payload string). | **Yes — on the first run**, no baseline. The NGFW categorises/signature-matches and usually **blocks/sinkholes**. This is the demo backbone. |
| 🟡 **REAL · baseline (EAL / ITDR)** | Emits **genuine, correctly-shaped traffic** (real DGA-looking DNS, real DNS tunnelling, real FTP/SSH/RPC/DCOM/WinRM/NTLM/Kerberos sessions) that the named behavioural analytic is designed to model. | **Yes, it's real traffic — but not first-run.** The analytic only fires after its **~30-day train + 14-day activate** baseline matures (identity analytics also need **ITDR + a real AD/ADFS lab**). On a fresh tenant these look silent. |
| 🔵 **REAL · endpoint (XDR agent BIOC)** | A **real host action** the XDR agent observes: encoded PowerShell, `certutil`/`bitsadmin` LOLBIN fetch, HKCU Run-key, file-association hijack, rogue root-CA, cert-store access, data-staging zip. All auto-revert. | **Yes — if an XDR agent is installed on the victim**, mostly same-run. On an agent host these also **shadow** the firewall's behavioural analytic (the agent wins attribution). |
| 🟠 **SIMULATED (traffic-only)** | Only **approximates** the footprint — opens the surface or sends look-alike traffic but never performs the defining protocol call/exploit. | **Not by default** — the exact named detector won't fire on look-alike traffic alone. The AD/identity exploit stages (cases 4 & 9) **become REAL** when you run with **`-EnableRealExploits`** *and* drop the matching operator-supplied tool (mimikatz / Rubeus / Impacket / PetitPotam / AADInternals) in `scripts\tools\`. The co-located test-domain anchor always fires ✅. |

**The one rule of thumb:** on a **fresh tenant / first run**, only the ✅ instant
layer (and 🔵 endpoint BIOCs, where an agent is present) actually alert. Everything
🟡 is real traffic that needs its baseline to mature or be seeded. The remaining 🟠
stages are simulated *by default* but can be made genuinely real: the case 4 & 9
credential-access exploits via the **`-EnableRealExploits`** opt-in + an
operator-supplied tool (this repo never bundles or downloads one), and the
target-dependent ones (real ad domains, real SSH handshake, categorised upload
destination) are now wired to real targets. **The scripts themselves still run no
real malware or memory-corruption exploit** — the web-attack *strings* in case 2 are
genuine, and the real AD/identity exploits execute only the audited tool you
explicitly supply and enable.

> **Hard limit — baseline analytics can't be forced instant.** The 🟡 behavioural/
> identity rules send *real* traffic, but no script change makes them fire on the
> first run: Cortex trains them over a **~30-day + 14-day** window. For a fresh-tenant
> demo, lean on the ✅ instant anchors (URL-Filtering + DNS-Security + endpoint
> BIOCs); to see the named behavioural rules, let the baseline mature or pre-seed it
> in the tenant. "Real traffic" ✅ and "fires instantly" are two different things.

### Per-case summary

| Case | What it does (lifecycle) | What you should see in XSIAM | ✅ Instant hits (first run) | 🟠 Simulated by default (→ how it becomes real) |
|------|--------------------------|------------------------------|----------------------------|-------------------------------------------------|
| **1 — Drive-by to Data Theft** | Phished victim beacons out: 45-domain DGA flood, ~15 KB DNS tunnelling, malformed/failed DNS, recurring rare-domain exfil. | URL-Filtering phishing/malware + DNS-Security sinkholes instantly; the DGA / tunnel / rare-domain **EAL analytics** once baselined. | Phishing/malware URL-Filtering; `test-dga`, `test-dnstun`, `test-dns-infiltration`.testpanw.com sinkholes. | None. *(No stage runs the labelled "Spring4Shell" — IA is phishing; see case doc.)* |
| **2 — Web-App Exploitation** | Sends real malicious HTTP at a web app: path traversal, genuine Spring4Shell payload, web-shell/SSTI params, rare UA, covert PUT/PATCH exfil. | Vulnerability-Protection **blocks/resets** on the first request (stages 1-3); the rare-UA and HTTP-anomaly analytics once baselined. | Path traversal `60da6e16`, Spring4Shell `1028c23d`, suspicious params `3508f6b4` — real signatures, first-run. | **None** — every stage sends authentic attack content over the wire. |
| **3 — Lateral Movement** | Real remote-admin from the victim: EPM/135 sweep, WMI+SCM queries, DCOM activation, WinRM, remote service + scheduled task. | Rarity/volume **RPC/DCOM/WinRM/SVCCTL** analytics once baselined; on an agent host these are **attributed to the XDR agent** (shadowing). | Phishing/malware URL-Filtering (stage 1). | **None** — real RPC/DCOM/WinRM/SVCCTL/schtasks calls, not just TCP connects. |
| **4 — AD Domination** | Phish → real LDAP enum + WPAD → then **EFSRPC, DCSync, Bronze Bit** (SMB/RPC/Kerberos surface by default; real exploit on opt-in). | Instant phishing hit; LDAP/WPAD analytics once baselined + ITDR; the three exploit detectors fire once you enable the real tool. | Phishing/malware URL-Filtering (stage 1). | **EFSRPC/PetitPotam, DCSync, Bronze Bit** → **REAL** with `-EnableRealExploits` + PetitPotam / mimikatz / Rubeus / Impacket in `scripts\tools\`. |
| **5 — Covert Exfil** | Phish → FTP anon+brute → uncommon SSH (real handshake) → SSH downgrade banner → oversized ICMP → 20 MB SMB copy. | Instant phishing + FTP anon/brute analytics; SSH host-key/downgrade & rare-SMB once baselined. | Phishing/malware URL-Filtering (stage 1). | **ICMP router-advert / multi-host / smurf** (needs a raw-socket tool + distinct IPs). *(SSH same-host-key is now a real `ssh.exe` handshake — fires if the lab servers share one host key.)* |
| **6 — Ghost in the DNS** | Phish → 60-subdomain fuzzing → dyn-DNS rotation → rare TLS+UA beacon → slow recurring rare-domain C2, plus real endpoint implant actions. | Instant URL-Filtering + 6 DNS-Security categories; endpoint BIOCs (encoded PS, `certutil` LOLBIN, Run-key); the 4 named DNS EAL analytics need baseline. | Phishing + `subdomain-reputation`, `dga`, `ddns`, `fastflux`, `c2`, `strategically-aged`.testpanw.com. | None (the TLS stage uses a default JA3, not a crafted one, but still real traffic). |
| **7 — Poisoned Well** | Phish → rogue MS-Update (WSUS) server → trojanised update over HTTP → "unmanaged device" → trojan C2, plus rogue root-CA / LOLBIN endpoint actions. | Instant URL-Filtering + `fake-software`/`malware`/`c2` DNS-Security; endpoint BIOCs (root-CA, AppData drop, `bitsadmin`); MS-Update EAL analytics need baseline. | Phishing + `test-fake-software`, `test-malware`, `test-c2`.testpanw.com. | **Stage 4 "unique client computer model"** — HTTP headers can't populate the native WSUS inventory field the analytic reads. |
| **8 — Departing Employee** | *No phishing.* Insider browses job-boards/streaming → stages a real zip → new/rare **FTP** exfil → real **45 MB** upload (destination categorises as online-storage). | FTP New-Server/rare-user analytics (enabled) + DNS-Security instant; job-hunting & massive-upload analytics may be **off/baselined**. | `test-dns-infiltration`, `test-proxy`.testpanw.com. FTP rules fire near-real-time (enabled). | None — all traffic real; destination now categorises as online-storage (`mega.nz`). For the exact **volume** detector, point `StorageDomain` at a real storage host you control + set `UploadVolumeToStorage`. |
| **9 — Pass-the-Hash Playbook** | Phish → long-user/rare NTLM → machine-account NTLM → RC4 Kerberos TGT → ADFS sync / Golden SAML (real exploit on opt-in). **Needs a real AD/ADFS lab + ITDR.** | Instant phishing + DNS-Security anchors; identity analytics only with **ITDR + real AD/ADFS + baseline**; one endpoint BIOC (cert-store access). | Phishing + `test-c2`, `test-malware`, `test-dns-infiltration`.testpanw.com. | **RC4 downgrade** and **Golden SAML** → **REAL** with `-EnableRealExploits` + Rubeus / AADInternals or ADFSDump (operator creds + local ADFS access). |
| **10 — Tunnels & Shadows** | Phish → uncommon SSH (raw-socket banner) → ~640 KB "tunnel" volume → real known ad-domains → remote scheduled-task persistence, plus a file-assoc hijack. | Instant URL-Filtering + `dnstun`/`adtracking` DNS-Security; SSH & remote-task EAL analytics need baseline; endpoint BIOC (file-assoc), agent shadows the remote-task on the target. | Phishing + `test-dnstun`, `test-adtracking`.testpanw.com. | None — stage 4 now uses **real known advertising domains** (doubleclick, googlesyndication, …) so the ad category matches for real; only rarity is baseline. |

Each case's own README has the full per-stage breakdown (`## Real vs simulated`),
including which detection is firewall-sourced vs XDR-agent-sourced.

---

## Alert reference — every move → its PANW doc page → should it fire?

Every detector below links to its **official Palo Alto Cortex alert page** (base:
`cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/…`). Each linked
page lists the alert's **activation + training period, required data sources, and
ATT&CK mapping** — the authoritative source for whether/when it fires. All alert
names here were verified to resolve to a real page.

**Timing key:** ✅ instant (pattern/category, first run) · 🟡 baseline (~30-day
train + 14-day activate) · 🟡+ITDR (also needs Identity Analytics + a real AD/ADFS
lab) · 🟠 opt-in (simulated by default; real only with `-EnableRealExploits` + tool)
· 🔵 agent (XDR endpoint BIOC, needs the agent installed).

> **Two caveats before you match these to your tenant.** (1) The **hex rule IDs**
> in the case docs (e.g. `ce6ae037`) are the repo's own identifiers — the public
> alert pages key on the **name**, so the link + name is the canonical reference,
> not the hex ID; confirm the ID in *your* tenant. (2) "smurf" and the ICMP
> "router-advertisement" sub-behaviours have **no dedicated public alert** — they
> roll up under *Suspicious ICMP packet* / *Abnormal ICMP echo to multiple hosts*.

| Case · stage | Detector (→ PANW doc) | Fires | Should it trigger? / issue |
|---|---|---|---|
| 1·1 | Phishing / malware URL — *URL Filtering category* (not an Analytics alert) | ✅ | Yes, first run |
| 1·2 | [Random-Looking Domain Names](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/random-looking-domain-names.md) | 🟡 | Real DGA traffic; needs baseline |
| 1·3 | [DNS Tunneling](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/dns-tunneling.md) | 🟡 | Real tunnel traffic; needs baseline |
| 1·4 | [Suspicious DNS traffic](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/suspicious-dns-traffic.md) · [Failed DNS](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/failed-dns.md) | 🟡 | Real malformed/NXDOMAIN; needs baseline |
| 1·5 | [Abnormal Communication to a Rare Domain](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/abnormal-communication-to-a-rare-domain.md) | 🟡 | Real; needs baseline |
| 2·1 | [Possible path traversal via HTTP request](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/possible-path-traversal-via-http-request.md) | ✅ | Yes, first request (also Vuln-Protection block) |
| 2·2 | [Suspicious failed HTTP request - potential Spring4Shell exploit](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/suspicious-failed-http-request-potential-spring4shell-exploit.md) | ✅ | Yes, first request (genuine payload) |
| 2·3 | [Suspicious HTTP parameters detected](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/suspicious-http-parameters-detected.md) | ✅ | Yes, first request |
| 2·4 | [Abnormal network communication with a rare combination of HTTP User Agent and HTTP Server](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/abnormal-network-communication-with-a-rare-combination-of-http-user-agent-and-http-server.md) | 🟡 | Real; needs baseline |
| 2·5 | [HTTP with suspicious characteristics](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/http-with-suspicious-characteristics.md) | 🟡 | Real; needs baseline |
| 3·2 | [Abnormal RPC traffic to multiple hosts](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/abnormal-rpc-traffic-to-multiple-hosts.md) | 🟡 | Real RPC; baseline + **needs several distinct target IPs**; agent-shadowed |
| 3·3 | [Abnormal sensitive RPC traffic to multiple hosts](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/abnormal-sensitive-rpc-traffic-to-multiple-hosts.md) | 🟡 | Real WMI/SCM RPC; baseline; agent-shadowed |
| 3·4 | [Rare DCOM RPC activity](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-dcom-rpc-activity.md) | 🟡 | Real DCOM; baseline; agent-shadowed |
| 3·5 | [Rare Windows Remote Management (WinRM) HTTP Activity](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-windows-remote-management-winrm-http-activity.md) | 🟡 | Real WinRM; baseline; agent-shadowed |
| 3·6 | [Rare Remote Service (SVCCTL) RPC activity](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-remote-service-svcctl-rpc-activity.md) · [Rare Scheduled Task RPC activity](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-scheduled-task-rpc-activity.md) | 🟡 | Real SVCCTL/schtasks RPC; baseline; agent-shadowed |
| 4·2 | [Rare LDAP enumeration](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-ldap-enumeration.md) | 🟡+ITDR | Real LDAP; baseline + ITDR + AD lab |
| 4·3 | [Uncommon WPAD queries](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/uncommon-wpad-queries.md) | 🟡 | Real WPAD; needs baseline |
| 4·4 | [Suspicious Encrypting File System Remote call (EFSRPC) to domain controller](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/suspicious-encrypting-file-system-remote-call-efsrpc-to-domain-controller.md) | 🟠 | **Not by default** — needs `-EnableRealExploits` + PetitPotam/Coercer |
| 4·5 | [Possible DCSync from a non domain controller](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/possible-dcsync-from-a-non-domain-controller.md) | 🟠 | **Not by default** — needs `-EnableRealExploits` + mimikatz/secretsdump |
| 4·6 | [Bronze-Bit exploit](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/bronze-bit-exploit.md) | 🟠 | **Not by default** — needs `-EnableRealExploits` + Rubeus/getST |
| 5·2 | [FTP Connection Using an Anonymous Login or Default Credentials](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/ftp-connection-using-an-anonymous-login-or-default-credentials.md) · [Multiple Suspicious FTP Login Attempts](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/multiple-suspicious-ftp-login-attempts.md) | 🟡 | Real FTP logins; short (14-day) activation; enabled |
| 5·3 | [Multiple uncommon SSH Servers with the same Server host key](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/multiple-uncommon-ssh-servers-with-the-same-server-host-key.md) · [Uncommon SSH session was established](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/uncommon-ssh-session-was-established.md) | 🟡 | Real handshake now; **needs the lab SSH servers to share one host key** |
| 5·4 | [Suspicious SSH Downgrade](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/suspicious-ssh-downgrade.md) · [Unusual SSH Activity](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/unusual-ssh-activity.md) | 🟡 | Real legacy banner; needs baseline |
| 5·5 | [Suspicious ICMP packet](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/suspicious-icmp-packet.md) · [Abnormal ICMP echo (PING) to multiple hosts](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/abnormal-icmp-echo-ping-to-multiple-hosts.md) | 🟡/🟠 | Oversized ICMP real; **exact router-advert needs a raw-socket tool; multi-host needs distinct IPs**; smurf has no named alert |
| 5·6 | [Rare file transfer over SMB protocol](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-file-transfer-over-smb-protocol.md) | 🟡 | Real 20 MB SMB copy; needs baseline |
| 6·2 | [Subdomain Fuzzing](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/subdomain-fuzzing.md) | 🟡 | Real; needs baseline (+ ✅ DNS-Sec anchor) |
| 6·3 | [Recurring rare domain access to dynamic DNS domain](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/recurring-rare-domain-access-to-dynamic-dns-domain.md) | 🟡 | Real; **multi-day recurring** (+ ✅ anchor) |
| 6·4 | [Abnormal communication with a rare combination of TLS and HTTP User Agent](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/abnormal-communication-with-a-rare-combination-of-tls-and-http-user-agent.md) | 🟡 | Real UA (default JA3); needs baseline (+ ✅ anchor) |
| 6·5 | [Recurring access to rare domain](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/recurring-access-to-rare-domain.md) · [Abnormal Recurring Communications to a Rare Domain](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/abnormal-recurring-communications-to-a-rare-domain.md) | 🟡 | Real; multi-day recurring (+ ✅ anchor); endpoint BIOCs 🔵 same-run |
| 7·2 | [Rare MS-Update Server was detected](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-ms-update-server-was-detected.md) | 🟡 | Real WSUS traffic; needs baseline (+ ✅ anchor) |
| 7·3 | [Rare MS-Update traffic over HTTP](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-ms-update-traffic-over-http.md) | 🟡 | Real WUA over http; needs baseline (+ ✅ anchor); endpoint 🔵 root-CA/AppData |
| 7·4 | [Unique client computer model was detected via MS-Update protocol](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/unique-client-computer-model-was-detected-via-ms-update-protocol.md) | 🟠 | **Unreliable — headers can't populate the WSUS inventory field; no instant anchor** |
| 7·5 | [Abnormal Communication to a Rare Domain](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/abnormal-communication-to-a-rare-domain.md) | 🟡 | Real C2 beacon; baseline (+ ✅ anchor); endpoint 🔵 bitsadmin |
| 8·1 | [Increase in Job-Related Site Visits](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/increase-in-job-related-site-visits.md) · [A user accessed multiple time-consuming websites](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/a-user-accessed-multiple-time-consuming-websites.md) | 🟡 | Real categorised browsing; **may need enabling** (baseline) |
| 8·2 | [New FTP Server](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/new-ftp-server.md) · [A rare FTP user has been detected on an existing FTP server](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/a-rare-ftp-user-has-been-detected-on-an-existing-ftp-server.md) | 🟡 | Real FTP; enabled; 14-day activation; endpoint 🔵 staging zip |
| 8·3 | [Massive upload to a rare storage or mail domain](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/massive-upload-to-a-rare-storage-or-mail-domain.md) | 🟡 | Real 45 MB; **may need enabling**; for the exact rule point volume at a real storage host you control (+ ✅ anchor) |
| 9·2 | [Failed Login For a Long Username With Special Characters](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/failed-login-for-a-long-username-with-special-characters.md) · [Rare NTLM Usage by User](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-ntlm-usage-by-user.md) | 🟡+ITDR | Real NTLM; needs ITDR + real AD + baseline (+ ✅ anchor); endpoint 🔵 cert access |
| 9·3 | [Suspicious NTLM authentication with machine account](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/suspicious-ntlm-authentication-with-machine-account.md) | 🟡+ITDR | Real only **as SYSTEM** (`PsExec -s`); ITDR + AD (+ ✅ anchor) |
| 9·4 | [Weakly-Encrypted Kerberos TGT Response](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/weakly-encrypted-kerberos-tgt-response.md) | 🟠 | **etype not forced by default** — real RC4 needs `-EnableRealExploits` + Rubeus + creds |
| 9·5 | [Unusual ADFS Remote Synchronization network connections from non-ADFS server](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/unusual-adfs-remote-synchronization-network-connections-from-non-adfs-server.md) | 🟡+ITDR / 🟠 | Recon connections real (baseline+ITDR); **Golden SAML forgery only with `-EnableRealExploits` + AADInternals/ADFSDump on the lab ADFS** |
| 10·2 | [Uncommon SSH session was established](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/uncommon-ssh-session-was-established.md) | 🟡 | Raw-socket SSH; App-ID must class it `ssh`; needs baseline |
| 10·3 | [Unusual SSH Activity](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/unusual-ssh-activity.md) | 🟡 | Real byte volume; needs baseline (+ ✅ DNS-Sec anchor); endpoint 🔵 file-assoc |
| 10·4 | [Rare access to known advertising domains](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-access-to-known-advertising-domains.md) | 🟡 | Real ad domains now; **may need enabling**; rarity is baseline (+ ✅ anchor) |
| 10·5 | [Rare Scheduled Task RPC activity from a rarely seen host](https://cortex-docs.paloaltonetworks.com/analytics-alerts/alerts-by-name/rare-scheduled-task-rpc-activity-from-a-rarely-seen-host.md) | 🟡 | Real remote task; **may need enabling**; agent-shadowed on the target |

### Issues to know before you demo (summary)

1. **Baseline is the #1 issue.** Every 🟡 row sends *real* traffic but will **not
   fire on a fresh tenant** — it needs the ~30+14-day window (or a seeded baseline).
   On day one, only the ✅ rows (URL-Filtering, web signatures, DNS-Security anchors)
   and 🔵 endpoint BIOCs fire.
2. **🟠 opt-in stages are simulated until you enable them:** case 4 (EFSRPC, DCSync,
   Bronze Bit), case 9 (RC4 TGT, Golden SAML). They need **`-EnableRealExploits` +
   the operator's tool** in `scripts\tools\`; otherwise their exact detectors stay
   silent (the DNS-Security anchor still fires).
3. **Two stages can't be made reliable in-script:** case 7·4 *Unique client computer
   model* (needs the real WSUS inventory field) and case 5·5 *exact ICMP
   router-advertisement / smurf* (needs a raw-socket tool + distinct IPs).
4. **Identity (case 9) and ITDR rows need a real AD/ADFS lab + Identity Analytics on**
   — placeholder targets won't authenticate.
5. **"To multiple hosts" rows (case 3·2/3·3, ICMP multi-host) need several distinct
   target IPs** — `lab-config.local.ps1` collapsing to one host weakens them.
6. **Rule-IDs vs names:** match on the **alert name / doc link**, not the repo's hex
   IDs, when validating in your tenant.

---

## Quick start

> **New here?** Read [RUNNING.md](RUNNING.md) — a plain-English, start-to-finish
> guide (what the IPs mean, how to run, what to expect in Cortex) with a
> copy-paste cheat sheet.

### First — get the latest code
```powershell
git pull                 # if you cloned with git
# or download a fresh ZIP: https://github.com/norsemen-local/eal-issues -> Code -> Download ZIP
```

> **You supply the IPs.** Nothing is hard-coded. A **live** run refuses to start
> until you give a real IP; a **dry-run** needs none. Both `-Attacker` and
> `-TargetServer` accept a comma-separated **list** (each case then runs once per
> IP → more traffic + multiple destinations).

### 0) Passwordless SSH to the attacker — once
So you never retype the Kali password: install an SSH key on the attacker (enter
the password **one** time; nothing is stored in plaintext). Every `ssh`/`scp` and
the orchestrator are passwordless afterwards.
```powershell
.\Setup-AttackerAuth.ps1 -Attacker 203.0.113.10      # root@ by default
```

### 1) Provision the attacker (Kali) — once
```powershell
.\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10 -Provision -DryRun   # show the plan
.\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10 -Provision -Live     # provision + run all
```
Or run it on Kali by hand: `bash attacker/attacker-setup.sh` (see
[README-scenarios.md](README-scenarios.md)).

### 2) Run the lifecycles — from the Windows victim, elevated
```powershell
cd D:\PANW\eal-demo
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\Invoke-AttackLifecycle.ps1 -DryRun                                      # rehearse everything, no traffic (no IP needed)
.\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10 -Live                 # run all, for real
.\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10 -Cases 1,4,5 -Live    # a subset
.\Invoke-AttackLifecycle.ps1 -Attacker 203.0.113.10,203.0.113.11 -Live    # several IPs = more traffic
```
It auto-detects the victim IP and the AD domain/DC, writes each case's config,
and runs the cases sequentially. Pass `-DomainController DC01.corp.local` etc. to
override. **Default is dry-run-safe** — `-Live` actually sends traffic.

> Prefer "point everything at one server"? Use `Run-Scenarios.ps1 -TargetServer
> <ip> -Live` instead (see [README-scenarios.md](README-scenarios.md)).

A single case can also be run on its own: `case-N\Start-Demo.cmd` → menu.

---

## Repository layout

```
eal-demo/
├── README.md                     <- this file
├── RUNNING.md                    <- plain-English how-to-run + what-to-expect guide
├── README-lifecycle.md           <- the lifecycle model + orchestrator (start here)
├── README-scenarios.md           <- simpler "point everything at one server" runner
├── README-cases.md               <- the five cases + full stage→rule matrix
├── Setup-AttackerAuth.ps1        <- one-time: passwordless SSH key to the attacker
├── Invoke-AttackLifecycle.ps1    <- GLOBAL orchestrator (attacker + victim, unattended)
├── Run-Scenarios.ps1             <- simpler all-cases runner (victim-only)
├── attacker/                     <- runs on KALI
│   ├── attacker-setup.sh         <- phishing/C2/exfil + FTP/SSH/SMB + offensive tools
│   └── attack-web.sh             <- inbound web exploitation (case 2)
├── target-server/
│   └── setup-target-server.sh    <- lighter listener-only setup for the target box
├── _shared/                      <- shared launcher / Run-All / IA helpers (source copies)
└── case-1 … case-10/
    ├── README.md                 <- per-case design, flow, step-by-step, expected alerts
    ├── Start-Demo.cmd / .ps1     <- one-click per-case launcher
    ├── config/lab-config.ps1     <- params, DryRun, stage map
    ├── scripts/                  <- 00-preflight + stage scripts + Run-All
    └── docs/verification-checklist.md
```

---

## Prerequisites

| Component | Requirement |
|-----------|-------------|
| **Attacker** | The Kali box (``), provisioned with `attacker/attacker-setup.sh`. Cloud security group must allow inbound 21, 80, 445, 2201–2203. |
| **Victim** | A Windows host, PowerShell 5.1+, **elevated** (case 2 listener + cases 3/4 RPC). This is where the scripts run. |
| **Internal** | For cases 3–4, a real **DC / member servers** the victim can reach. |
| **NGFW** | The victim's egress to the attacker (and the DC) **must traverse a Palo Alto NGFW** with **Enhanced Application Logging (EAL) enabled** and **log forwarding to Cortex XSIAM/XDR**. |
| **Cortex** | XSIAM/XDR ingesting the firewall logs; Analytics (and ITDR for cases 3–4) enabled. |

> **The one hard requirement:** if the victim's traffic bypasses the firewall,
> nothing is logged. Verify egress routing before a live run.

---

## Safety & scope

These are **detection-engineering / SE demos** — benign by design: phishing uses
Palo Alto's own URL-Filtering test pages, payloads are dummy marker files, DNS
lookups and failed logins generate traffic patterns only. No malware, no real
exploitation. A few exact exploits (EFSRPC, DCSync, Bronze Bit) note the helper
tool needed and otherwise just generate the network traffic. Run **only** against
a lab you own or are authorized to test. `-DryRun` sends nothing.
