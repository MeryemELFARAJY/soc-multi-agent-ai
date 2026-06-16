"""
Playbook command templates per MITRE technique.
Each template provides exact CLI commands, queries, and scripts
that the LLM fills with real values from the alert context.
"""

PLAYBOOK_TEMPLATES = {

    "T1110": {  # Brute Force
        "name": "Brute Force / Credential Stuffing Response",
        "estimated_time_minutes": 45,
        "phases": [
            {
                "phase": "CONTAIN",
                "steps": [
                    {
                        "id": "T1110-C1",
                        "title": "Block source IP at perimeter firewall",
                        "tool": "Firewall / pfSense / Palo Alto",
                        "command_template": "# pfSense — block {ip_source}\npfctl -t bruteforce -T add {ip_source}\n\n# Palo Alto CLI\nset address block_{ip_source} ip-netmask {ip_source}/32\nset security policy block-{ip_source} source block_{ip_source} action deny",
                        "powershell_template": "# Windows Firewall\nNew-NetFirewallRule -DisplayName 'Block {ip_source}' -Direction Inbound -Action Block -RemoteAddress {ip_source}",
                        "urgency": "IMMEDIATE"
                    },
                    {
                        "id": "T1110-C2",
                        "title": "Disable compromised account",
                        "tool": "Active Directory / PowerShell",
                        "powershell_template": "# Disable user account immediately\nDisable-ADAccount -Identity '{user_id}'\n\n# Force logoff all active sessions\nGet-PSSession | Where-Object {$_.ComputerName -like '*{hostname}*'} | Remove-PSSession\n\n# Revoke all Kerberos tickets\nInvoke-Command -ComputerName {hostname} -ScriptBlock {klist purge}",
                        "urgency": "IMMEDIATE"
                    },
                    {
                        "id": "T1110-C3",
                        "title": "Force MFA re-enrollment",
                        "tool": "Azure AD / Entra ID",
                        "powershell_template": "# Revoke all refresh tokens\nRevoke-MgUserSignInSession -UserId '{user_id}@domain.com'\n\n# Force MFA re-registration\nUpdate-MgUser -UserId '{user_id}@domain.com' -StrongAuthenticationRequirements @({State='Enabled'})",
                        "urgency": "IMMEDIATE"
                    }
                ]
            },
            {
                "phase": "INVESTIGATE",
                "steps": [
                    {
                        "id": "T1110-I1",
                        "title": "Pull all failed logins from affected host",
                        "tool": "Splunk",
                        "query_template": "index=windows EventCode=4625 src_ip={ip_source} | table _time, user, src_ip, dest, failure_reason | sort -_time | head 100",
                        "kql_template": "SecurityEvent\n| where EventID == 4625\n| where IpAddress == '{ip_source}'\n| where TimeGenerated >= ago(24h)\n| project TimeGenerated, Account, IpAddress, WorkstationName, FailureReason\n| order by TimeGenerated desc",
                        "urgency": "SHORT_TERM"
                    },
                    {
                        "id": "T1110-I2",
                        "title": "Check for successful logins after failed attempts",
                        "tool": "Splunk / Sentinel",
                        "query_template": "index=windows EventCode=4624 src_ip={ip_source} OR user={user_id} earliest=-24h | table _time, user, src_ip, logon_type | sort -_time",
                        "kql_template": "SecurityEvent\n| where EventID == 4624\n| where IpAddress == '{ip_source}' or Account contains '{user_id}'\n| where TimeGenerated >= ago(24h)\n| project TimeGenerated, Account, IpAddress, LogonType\n| order by TimeGenerated desc",
                        "urgency": "SHORT_TERM"
                    },
                    {
                        "id": "T1110-I3",
                        "title": "Check lateral movement from compromised host",
                        "tool": "Splunk",
                        "query_template": "index=windows EventCode=4624 LogonType=3 src_host={hostname} earliest=-7d | stats count by dest_host, user | sort -count",
                        "urgency": "INVESTIGATIVE"
                    }
                ]
            },
            {
                "phase": "REMEDIATE",
                "steps": [
                    {
                        "id": "T1110-R1",
                        "title": "Reset password with complexity enforcement",
                        "tool": "Active Directory",
                        "powershell_template": "# Generate secure password\n$SecurePass = ConvertTo-SecureString 'NewP@ss{random}!' -AsPlainText -Force\nSet-ADAccountPassword -Identity '{user_id}' -NewPassword $SecurePass -Reset\nSet-ADUser -Identity '{user_id}' -ChangePasswordAtLogon $true",
                        "urgency": "SHORT_TERM"
                    },
                    {
                        "id": "T1110-R2",
                        "title": "Audit all accounts accessed from attacker IP",
                        "tool": "Active Directory",
                        "powershell_template": "# List all accounts that had failed logins from this IP\nGet-ADUser -Filter * -Properties LastBadPasswordAttempt, BadLogonCount |\nWhere-Object {$_.BadLogonCount -gt 5} |\nSelect-Object Name, SamAccountName, BadLogonCount, LastBadPasswordAttempt",
                        "urgency": "INVESTIGATIVE"
                    }
                ]
            }
        ]
    },

    "T1021.001": {  # RDP Exploitation
        "name": "RDP Exploitation Response",
        "estimated_time_minutes": 60,
        "phases": [
            {
                "phase": "CONTAIN",
                "steps": [
                    {
                        "id": "RDP-C1",
                        "title": "Disable RDP on compromised host",
                        "tool": "PowerShell / Group Policy",
                        "powershell_template": "# Disable RDP immediately\nInvoke-Command -ComputerName {hostname} -ScriptBlock {\n    Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1\n    Disable-NetFirewallRule -DisplayGroup 'Remote Desktop'\n    Stop-Service -Name TermService -Force\n}",
                        "urgency": "IMMEDIATE"
                    },
                    {
                        "id": "RDP-C2",
                        "title": "Block RDP port 3389 at firewall",
                        "tool": "Windows Firewall",
                        "powershell_template": "New-NetFirewallRule -DisplayName 'Block RDP Inbound' -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Block\nNew-NetFirewallRule -DisplayName 'Block RDP Outbound' -Direction Outbound -Protocol TCP -RemotePort 3389 -RemoteAddress {ip_source} -Action Block",
                        "urgency": "IMMEDIATE"
                    }
                ]
            },
            {
                "phase": "INVESTIGATE",
                "steps": [
                    {
                        "id": "RDP-I1",
                        "title": "Extract all RDP session logs",
                        "tool": "PowerShell",
                        "powershell_template": "# Get RDP connection history\nGet-WinEvent -ComputerName {hostname} -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id=1149} |\nSelect-Object TimeCreated, @{N='User';E={$_.Properties[0].Value}}, @{N='IP';E={$_.Properties[2].Value}} |\nExport-Csv 'C:\\forensics\\rdp_sessions_{hostname}.csv' -NoTypeInformation",
                        "urgency": "SHORT_TERM"
                    }
                ]
            }
        ]
    },

    "T1566": {  # Phishing
        "name": "Phishing Attack Response",
        "estimated_time_minutes": 90,
        "phases": [
            {
                "phase": "CONTAIN",
                "steps": [
                    {
                        "id": "PHISH-C1",
                        "title": "Block malicious sender and domain",
                        "tool": "Exchange Online / Microsoft 365",
                        "powershell_template": "# Block sender in Exchange Online\nNew-TenantAllowBlockListItems -ListType Sender -Block -Entries '{ip_source}' -ExpirationDate (Get-Date).AddDays(90)\n\n# Add to connection filter block list\nSet-HostedConnectionFilterPolicy -Identity Default -BlockList @{Add='{ip_source}'}",
                        "urgency": "IMMEDIATE"
                    },
                    {
                        "id": "PHISH-C2",
                        "title": "Quarantine phishing emails already delivered",
                        "tool": "Microsoft 365 Security Center",
                        "powershell_template": "# Search and purge phishing emails\n$Search = New-ComplianceSearch -Name 'PhishingSearch_{timestamp}' -ExchangeLocation All -ContentMatchQuery 'from:{ip_source}'\nStart-ComplianceSearch -Identity $Search.Name\nNew-ComplianceSearchAction -SearchName 'PhishingSearch_{timestamp}' -Purge -PurgeType SoftDelete",
                        "urgency": "IMMEDIATE"
                    }
                ]
            }
        ]
    },

    "T1486": {  # Ransomware / Data Encrypted for Impact
        "name": "Ransomware Response (CRITICAL)",
        "estimated_time_minutes": 120,
        "phases": [
            {
                "phase": "CONTAIN",
                "steps": [
                    {
                        "id": "RANSOM-C1",
                        "title": "IMMEDIATE — Isolate infected host from network",
                        "tool": "Network Switch / CrowdStrike EDR",
                        "powershell_template": "# Network isolation via CrowdStrike\n# In CrowdStrike Falcon console: Hosts > {hostname} > Network Containment > Contain\n\n# PowerShell network isolation fallback\nInvoke-Command -ComputerName {hostname} -ScriptBlock {\n    # Disable all network adapters\n    Get-NetAdapter | Disable-NetAdapter -Confirm:$false\n    # Keep only management VLAN if needed\n}",
                        "urgency": "IMMEDIATE"
                    },
                    {
                        "id": "RANSOM-C2",
                        "title": "Snapshot all affected VMs before remediation",
                        "tool": "VMware / Azure",
                        "powershell_template": "# Azure VM snapshot\nNew-AzSnapshot -ResourceGroupName 'SOC-RG' -SnapshotName '{hostname}-forensic-$(Get-Date -Format yyyyMMdd)' -Snapshot (New-AzSnapshotConfig -SourceResourceId (Get-AzVM -Name '{hostname}').StorageProfile.OsDisk.ManagedDisk.Id -Location 'westeurope' -CreateOption Copy)",
                        "urgency": "IMMEDIATE"
                    }
                ]
            }
        ]
    },

    "T1078": {  # Valid Accounts
        "name": "Valid Accounts Abuse Response",
        "estimated_time_minutes": 50,
        "phases": [
            {
                "phase": "CONTAIN",
                "steps": [
                    {
                        "id": "VACC-C1",
                        "title": "Revoke all active sessions for compromised account",
                        "tool": "Azure AD / Active Directory",
                        "powershell_template": "# Revoke all sessions\nRevoke-MgUserSignInSession -UserId '{user_id}'\n\n# Check last 10 sign-ins\nGet-MgAuditLogSignIn -Filter \"userPrincipalName eq '{user_id}@domain.com'\" -Top 10 |\nSelect-Object CreatedDateTime, IpAddress, Location, Status",
                        "urgency": "IMMEDIATE"
                    }
                ]
            }
        ]
    },

    "DEFAULT": {
        "name": "Generic Security Incident Response",
        "estimated_time_minutes": 60,
        "phases": [
            {
                "phase": "CONTAIN",
                "steps": [
                    {
                        "id": "GEN-C1",
                        "title": "Block source IP at firewall",
                        "tool": "Firewall",
                        "powershell_template": "New-NetFirewallRule -DisplayName 'Block {ip_source}' -Direction Inbound -Action Block -RemoteAddress {ip_source}",
                        "urgency": "IMMEDIATE"
                    }
                ]
            },
            {
                "phase": "INVESTIGATE",
                "steps": [
                    {
                        "id": "GEN-I1",
                        "title": "Review related security events",
                        "tool": "SIEM",
                        "query_template": "index=* src_ip={ip_source} OR user={user_id} earliest=-24h | table _time, event_type, src_ip, user, dest | sort -_time | head 50",
                        "urgency": "SHORT_TERM"
                    }
                ]
            }
        ]
    }
}

# MITRE technique → template key mapping
TECHNIQUE_TEMPLATE_MAP = {
    "T1110":     "T1110",
    "T1110.001": "T1110",
    "T1110.002": "T1110",
    "T1110.003": "T1110",
    "T1021.001": "T1021.001",
    "T1021":     "T1021.001",
    "T1566":     "T1566",
    "T1566.001": "T1566",
    "T1566.002": "T1566",
    "T1486":     "T1486",
    "T1078":     "T1078",
    "T1078.002": "T1078",
}


def get_template(technique_id: str) -> dict:
    """Get the best matching template for a MITRE technique ID."""
    key = TECHNIQUE_TEMPLATE_MAP.get(technique_id)
    if key and key in PLAYBOOK_TEMPLATES:
        return PLAYBOOK_TEMPLATES[key]
    # Try prefix match (T1110.003 → T1110)
    prefix = technique_id.split(".")[0]
    key = TECHNIQUE_TEMPLATE_MAP.get(prefix)
    if key and key in PLAYBOOK_TEMPLATES:
        return PLAYBOOK_TEMPLATES[key]
    return PLAYBOOK_TEMPLATES["DEFAULT"]
