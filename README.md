# Active-Directory-Home-Lab
# 🏢 Active Directory Home Lab — kasice.local

> A fully functional small-business Active Directory environment built from scratch on Windows Server 2025, demonstrating real-world sysadmin tasks and cybersecurity best practices.

---

## 🖥️ Lab Environment

| Component | Details |
|---|---|
| **Firewall** | pfSense (LAN: 192.168.100.0/24) |
| **Domain Controller** | Windows Server 2025 — kasice.local |
| **Workstations** | 3 × Windows 11 (PC1, PC2, PC3) — domain joined |
| **Attack Machine** | Ubuntu 22.04 (192.168.100.60) |
| **Domain** | kasice.local |

### Network Diagram
```
[pfSense Firewall]
       |
  LAN 192.168.100.0/24
       |
  _____|______________________________
  |           |          |           |
 [DC]        [PC1]      [PC2]      [PC3]     [Ubuntu]
kasice.local  IT OU    Sales OU  Sales OU   Attack box
```

---

## 📁 Active Directory Structure

```
kasice.local
├── IT
│   ├── John Smith       (jsmith)   → GRP_IT
│   ├── Laura Turner     (lturner)  → GRP_IT  [Helpdesk]
│   └── PC1
├── Sales
│   ├── Mark Wilson      (mwilson)  → GRP_Sales  [Manager]
│   ├── Amy Jones        (ajones)   → GRP_Sales
│   ├── Ben Patel        (bpatel)   → GRP_Sales
│   ├── PC2
│   └── PC3
└── ServiceAccounts
    └── svc_backup  [intentionally vulnerable — used in attack demo]
```

---

## ✅ Phase 1 — Active Directory Administration

### 1. OU, User & Group Creation

**PowerShell verification commands:**
```powershell
# Verify users per OU
Get-ADUser -Filter * -SearchBase "OU=IT,DC=kasice,DC=local" | Select Name, SamAccountName
Get-ADUser -Filter * -SearchBase "OU=Sales,DC=kasice,DC=local" | Select Name, SamAccountName

# Verify group membership
Get-ADGroupMember -Identity GRP_IT | Select Name
Get-ADGroupMember -Identity GRP_Sales | Select Name

# Verify computers in OUs
Get-ADComputer -Filter * -SearchBase "OU=IT,DC=kasice,DC=local" | Select Name
Get-ADComputer -Filter * -SearchBase "OU=Sales,DC=kasice,DC=local" | Select Name
```

📸 *Screenshot: Clean PowerShell output showing all users, groups and computers in correct OUs*

---

### 2. Group Policy Objects (GPOs)

| GPO | Linked To | Settings Applied |
|---|---|---|
| `GPO_Password_Policy` | kasice.local (root) | Min 10 chars, 90 day expiry, lockout after 5 attempts |
| `GPO_IT_Policy` | IT OU | PowerShell unrestricted, custom wallpaper, Store disabled |
| `GPO_Sales_Policy` | Sales OU | Control Panel blocked, CMD blocked, wallpaper enforced, S: drive mapped, AppLocker enabled |

**Test GPO application:**
```powershell
# Run on workstation as domain user
gpupdate /force

# Verify which GPOs are applied
gpresult /r
```

📸 *Screenshot: GPMC showing all three GPOs linked to correct OUs*
📸 *Screenshot: gpresult /r output confirming GPO_Sales_Policy applied to mwilson on PC2*

---

### 3. Drive Mapping via GPO Preferences

Automated network drive mapping for Sales users:

- **Share path:** `\\kasiceGroup.kasice.local\Sales`
- **Drive letter:** S:
- **Label:** Sales Share
- **Scope:** GRP_Sales only, via GPO_Sales_Policy

**Create the share via PowerShell:**
```powershell
New-SmbShare -Name "Sales" -Path "C:\Sales" -FullAccess "kasice\GRP_Sales"
```

📸 *Screenshot: File Explorer on PC2 showing S: Sales Share mapped automatically on mwilson login*

---

### 4. AppLocker — Application Control

Blocks unauthorized executable installs on Sales machines via GPO.

**Rule configured:**
- Deny `GRP_Sales` from running `*.exe` files from `%OSDRIVE%\Users\*\Downloads\`
- Default rules allow standard Windows executables
- Application Identity service set to Automatic via GPO

📸 *Screenshot: AppLocker rule in GPO editor*
📸 *Screenshot: Block message on PC2 when mwilson tries to run an installer*

---

### 5. Delegation of Control — Least Privilege

Helpdesk user `lturner` can reset passwords for Sales OU users **only** — no Domain Admin rights required.

**Verify delegation works:**
```powershell
# As lturner — this should SUCCEED
Set-ADAccountPassword -Identity mwilson -Reset `
  -NewPassword (ConvertTo-SecureString "NewP@ss99!" -AsPlainText -Force)

# As lturner — this should FAIL (Access Denied)
Set-ADAccountPassword -Identity jsmith -Reset `
  -NewPassword (ConvertTo-SecureString "NewP@ss99!" -AsPlainText -Force)
```

📸 *Screenshot: Successful reset on mwilson + Access Denied on jsmith — side by side*

---

### 6. Fine-Grained Password Policy (PSO)

Different password requirements per security group — not possible with the Default Domain Policy alone.

| Policy | Applied To | Min Length | Max Age | Lockout Threshold |
|---|---|---|---|---|
| `PSO_IT` | GRP_IT | 14 characters | 60 days | 3 attempts |
| `PSO_Sales` | GRP_Sales | 10 characters | 90 days | 5 attempts |

**Create PSOs via PowerShell:**
```powershell
# PSO for Sales
New-ADFineGrainedPasswordPolicy `
  -Name "PSO_Sales" -Precedence 20 `
  -MinPasswordLength 10 -PasswordHistoryCount 12 `
  -ComplexityEnabled $true -MaxPasswordAge "90.00:00:00" `
  -MinPasswordAge "1.00:00:00" -LockoutThreshold 5 `
  -LockoutDuration "00:15:00" -LockoutObservationWindow "00:15:00"

# PSO for IT
New-ADFineGrainedPasswordPolicy `
  -Name "PSO_IT" -Precedence 10 `
  -MinPasswordLength 14 -PasswordHistoryCount 24 `
  -ComplexityEnabled $true -MaxPasswordAge "60.00:00:00" `
  -MinPasswordAge "1.00:00:00" -LockoutThreshold 3 `
  -LockoutDuration "00:30:00" -LockoutObservationWindow "00:30:00"

# Link PSOs to groups
Add-ADFineGrainedPasswordPolicySubject -Identity "PSO_Sales" -Subjects "GRP_Sales"
Add-ADFineGrainedPasswordPolicySubject -Identity "PSO_IT" -Subjects "GRP_IT"

# Verify
Get-ADUserResultantPasswordPolicy -Identity mwilson
Get-ADUserResultantPasswordPolicy -Identity jsmith
```

📸 *Screenshot: Get-ADUserResultantPasswordPolicy output showing different policies for mwilson vs jsmith*

---

## ⚔️ Phase 2 — Attack & Defense

### Attack 1 — SMB Brute Force with Hydra (Ubuntu)

**Objective:** Demonstrate credential-based attack against AD and detect it via Windows Event Logs.

**Setup on Ubuntu:**
```bash
# Create password wordlist
cat > /tmp/passlist.txt << EOF
Password123
Welcome1
P@ssw0rd
Summer2024!
Lab!Runner99
P@ssw0rd123!
Winter2024!
Company123!
Hello1234!
NewP@ss99!
Cameroun237@
EOF

# Brute force single user over SMB
hydra -l mwilson -P /tmp/passlist.txt 192.168.100.X smb -t 1 -W 3 -v
```

**Password spray (harder to detect):**
```bash
# Create users list
cat > /tmp/users.txt << EOF
mwilson
ajones
bpatel
jsmith
lturner
EOF

# Spray one password across all accounts
hydra -L /tmp/users.txt -p "P@ssw0rd123!" 192.168.100.X smb -t 1 -W 3 -v
```

📸 *Screenshot: Hydra verbose output on Ubuntu showing each attempt*

---

### Detection — Windows Event Logs (DC)

**Real-time lockout monitoring:**
```powershell
while ($true) {
    $locked = Search-ADAccount -LockedOut
    if ($locked) {
        Write-Host "LOCKED ACCOUNT DETECTED:" -ForegroundColor Red
        $locked | Select Name, SamAccountName, LockedOut
    }
    Start-Sleep -Seconds 5
}
```

**Extract attacker IP from failed logon events:**
```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4625
    StartTime = (Get-Date).AddMinutes(-30)
} | ForEach-Object {
    $xml = [xml]$_.ToXml()
    [PSCustomObject]@{
        Time       = $_.TimeCreated
        TargetUser = $xml.Event.EventData.Data | Where-Object Name -eq 'TargetUserName' | Select-Object -ExpandProperty '#text'
        SourceIP   = $xml.Event.EventData.Data | Where-Object Name -eq 'IpAddress'      | Select-Object -ExpandProperty '#text'
        LogonType  = $xml.Event.EventData.Data | Where-Object Name -eq 'LogonType'      | Select-Object -ExpandProperty '#text'
    }
} | Format-Table -AutoSize
```

**Find lockout events:**
```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4740
    StartTime = (Get-Date).AddMinutes(-30)
} | ForEach-Object {
    $xml = [xml]$_.ToXml()
    [PSCustomObject]@{
        Time          = $_.TimeCreated
        LockedAccount = $xml.Event.EventData.Data | Where-Object Name -eq 'TargetUserName'  | Select-Object -ExpandProperty '#text'
        CallerMachine = $xml.Event.EventData.Data | Where-Object Name -eq 'SubjectUserName' | Select-Object -ExpandProperty '#text'
    }
} | Format-Table -AutoSize
```

**Remediate:**
```powershell
Unlock-ADAccount -Identity mwilson
Get-ADUser -Identity mwilson -Properties LockedOut | Select Name, LockedOut
```

📸 *Screenshot: PowerShell table showing attacker IP (Ubuntu 192.168.100.60) from event 4625*
📸 *Screenshot: Search-ADAccount -LockedOut showing mwilson locked*
📸 *Screenshot: Unlock-ADAccount confirming remediation*

---

## 📋 Key Event IDs Reference

| Event ID | Meaning | Relevance |
|---|---|---|
| `4625` | Failed logon attempt | Brute force / spray detection |
| `4740` | Account locked out | Lockout threshold triggered |
| `4767` | Account unlocked | Admin remediation |
| `4648` | Logon with explicit credentials | Lateral movement indicator |
| `4771` | Kerberos pre-auth failed | Kerberoasting / AS-REP indicator |
| `4728` | Member added to security group | Privilege escalation indicator |
| `4732` | Member added to local group | Local privilege escalation |

---

## 🛠️ Tools Used

| Tool | Platform | Purpose |
|---|---|---|
| Active Directory Users & Computers | Windows Server 2025 | AD object management |
| Group Policy Management Console | Windows Server 2025 | GPO creation and linking |
| PowerShell + AD Module | Windows Server 2025 | Automation and verification |
| Event Viewer | Windows Server 2025 | Log analysis and threat detection |
| Hydra | Ubuntu 22.04 | Brute force / spray simulation |
| nmap | Ubuntu 22.04 | Network reconnaissance |
| smbclient | Ubuntu 22.04 | SMB connectivity testing |

---

## 🔜 Coming Next — Phase 2 Full Security Hardening

- [ ] BloodHound AD attack path enumeration
- [ ] Kerberoasting attack on svc_backup
- [ ] LAPS deployment — randomise local admin passwords
- [ ] Group Managed Service Account (gMSA) to replace svc_backup
- [ ] Admin tiering model (Tier 0 / Tier 1 / Tier 2)
- [ ] pfSense firewall rules — isolate Ubuntu attack machine
- [ ] AppLocker → Windows Defender Application Control (WDAC) upgrade

---

## 📸 Screenshots

> Add your screenshots in a `/screenshots` folder in this repo and reference them here.

| # | Description | File |
|---|---|---|
| 1 | AD structure — OUs and users in ADUC | `screenshots/01-aduc-structure.png` |
| 2 | PowerShell — users and groups verified | `screenshots/02-ps-verification.png` |
| 3 | GPMC — three GPOs linked to correct OUs | `screenshots/03-gpmc-overview.png` |
| 4 | gpresult /r — GPO_Sales_Policy applied to mwilson | `screenshots/04-gpresult.png` |
| 5 | S: drive mapped on PC2 as mwilson | `screenshots/05-drive-map.png` |
| 6 | AppLocker block message on PC2 | `screenshots/06-applocker-block.png` |
| 7 | Delegation — successful reset + Access Denied | `screenshots/07-delegation.png` |
| 8 | PSO — different policies for jsmith vs mwilson | `screenshots/08-pso-comparison.png` |
| 9 | Hydra brute force output on Ubuntu | `screenshots/09-hydra-attack.png` |
| 10 | Event 4625 — attacker IP extracted via PowerShell | `screenshots/10-event-4625.png` |
| 11 | Event 4740 — account lockout detected | `screenshots/11-event-4740.png` |
| 12 | Unlock-ADAccount — remediation confirmed | `screenshots/12-remediation.png` |

---

## 👤 Author

Cedric Kamgang
- GitHub: https://github.com/kasice/

---

> ⚠️ **Disclaimer:** This lab is built in an isolated home lab environment for educational purposes only. All attack techniques are demonstrated against systems I own and control.
