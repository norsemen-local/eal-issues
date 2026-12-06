# How to run the demo (simple guide)

This guide is in plain English. If you can read a little English, you can follow it.

---

## What this demo does

It sends fake "attack" traffic from a Windows computer.
Your Palo Alto firewall sees that traffic and sends it to Cortex (XSIAM/XDR).
Cortex then shows alerts.

That's the whole point: **make alerts show up in Cortex, safely.**

- It is **safe**. It does not harm anything. The "attacks" are fake.
- It sends **nothing** unless you add `-Live`. Without `-Live`, it only *prints*
  what it would do. This is called a "dry run".

---

## First: get the latest code

Always start with the newest version of the code.

**If you used `git` to get it:** open PowerShell in the project folder and run:

```powershell
git pull
```

**If you downloaded a ZIP from GitHub:** download it again and unzip it fresh:

- Go to: https://github.com/norsemen-local/eal-issues
- Click the green **Code** button, then **Download ZIP**.
- Unzip it, and use that new folder.

(Or get a fresh copy with git:)

```powershell
git clone https://github.com/norsemen-local/eal-issues.git
```

---

## The two IP addresses you need

Think of it like this:

- **Target server** = the computer that *receives* the traffic.
  You set it with `-TargetServer`.
- **Attacker** = the "bad guy" computer the victim talks to.
  You set it with `-Attacker`.

If you only give `-TargetServer`, the same computer is used for both. That is fine.

**Important:** no IP is fixed in the code. You type the IP every time you run it.

You can also type **more than one IP**, separated by commas. Then the demo runs
against each one. This makes **more traffic**.

---

## Do I need to set anything up?

**Just want to try it and see what happens?**
No setup needed. Run this (it sends nothing):

```powershell
.\Run-Scenarios.ps1 -DryRun
```

**Want real alerts in Cortex?**
Then you need:

1. This Windows computer (where you run the commands).
2. A Linux computer (the target / attacker).
3. A Palo Alto firewall **in the middle** of the traffic.
4. A Cortex account to see the alerts.

**The most important rule:** the traffic must go **through the Palo Alto firewall**.
If it does not, the firewall sees nothing and no alert appears.
This is the #1 reason a demo "does not work".

---

## How to run it

**1. Practice first (safe, sends nothing):**
```powershell
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -DryRun
```

**2. Run it for real:**
```powershell
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Live
```

**3. Run it against more IPs (more traffic):**
```powershell
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10,203.0.113.11 -Live
```

**4. Use a different attacker IP (optional):**
```powershell
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Attacker 198.51.100.5 -Live
```

(Replace `203.0.113.10` with your real IP.)

---

## What you will see

- **On the screen:** the demo prints each step and the alert it should create.
- **In the firewall:** block/threat logs appear almost right away.
- **In Cortex:** some alerts appear fast. Others (the "behaviour" ones) can take
  **10 to 60 minutes**. This is normal. Be patient.

---

## If something goes wrong

| Problem | What to do |
|---------|-----------|
| It says "Refusing to run LIVE" | You forgot the IP. Add `-TargetServer <your IP>`. |
| The script runs but **no alerts** in Cortex | The traffic is not going through the Palo Alto firewall. Check that first. |
| You want more traffic | Add more IPs with commas: `-TargetServer ip1,ip2,ip3`. |
| An alert has not shown up | Wait 10–60 minutes. Some alerts are slow. |

---

## Copy-paste cheat sheet

Copy a line, change the IP, and run it. (Replace `203.0.113.10` with your real IP.)

```powershell
# 0) Get the latest code
git pull

# 1) Allow the scripts to run in this window
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

# 2) Practice (sends nothing)
.\Run-Scenarios.ps1 -DryRun

# 3) Run for real
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Live

# 4) More traffic (several IPs)
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10,203.0.113.11,203.0.113.12 -Live

# 5) Separate attacker computer (optional)
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Attacker 198.51.100.5 -Live

# Only some cases (example: 1, 2 and 5)
.\Run-Scenarios.ps1 -TargetServer 203.0.113.10 -Cases 1,2,5 -Live
```

---

That's it. For more detail see [README-scenarios.md](README-scenarios.md).
