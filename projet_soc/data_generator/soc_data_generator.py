"""
SOC Multi-Source Log Generator
===============================
Génère des logs SOC réalistes et diversifiés pour combler les lacunes
du dataset CICIDS2017 (un seul fichier, une seule heure, IPs internes uniquement).

Lacunes comblées :
  - Heures variées (business, nuit, week-end)
  - IPs externes légitimes + attaquantes
  - 5 sources SIEM différentes
  - Tactiques MITRE taguées
  - 7 scénarios d'attaque coordonnés
  - Trafic normal diversifié (web, DNS, email, DB, VPN...)

Output : data_generator/output/soc_enriched_logs.parquet
Usage  : python soc_data_generator.py [--rows 500000] [--seed 42]
"""

import argparse
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

# ─────────────────────────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output")

# 7-day window starting from a Monday (realistic week)
START_DATE = datetime(2026, 5, 4, 0, 0, 0, tzinfo=timezone.utc)   # Monday

# ── Internal network ranges
INTERNAL_SUBNETS = [
    ("192.168.1.", 254),   # Users LAN
    ("192.168.10.", 30),   # Servers
    ("192.168.20.", 20),   # IT/Admin
    ("10.0.0.", 50),       # DMZ
    ("172.16.0.", 20),     # Management
]

# ── External IPs : légitimes (CDN, DNS, update servers...)
EXTERNAL_LEGIT_IPS = [
    "8.8.8.8", "8.8.4.4",           # Google DNS
    "1.1.1.1", "1.0.0.1",           # Cloudflare DNS
    "151.101.1.69", "151.101.65.69", # Fastly CDN
    "13.107.42.12", "40.112.72.205", # Microsoft
    "17.253.144.10", "17.248.185.8", # Apple
    "104.16.85.20", "104.16.86.20",  # Cloudflare
    "34.117.65.55", "35.186.224.47", # Google Cloud
    "52.94.236.248", "54.239.28.85", # Amazon AWS
    "185.199.108.153", "185.199.109.153",  # GitHub Pages
    "192.0.73.2", "198.41.216.199",  # WordPress / ICANN
]

# ── Attacker IPs (simulés comme malveillants)
ATTACKER_IPS = [
    "45.33.32.156",   "89.248.167.131",  "185.220.101.5",
    "198.199.70.50",  "103.76.228.71",   "91.92.109.174",
    "194.165.16.20",  "45.142.212.100",  "5.188.206.80",
    "179.60.150.33",  "62.102.148.68",   "193.32.162.157",
    "185.81.157.100", "45.83.64.150",    "194.61.24.102",
]

# ── Ports et services
SENSITIVE_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 636: "ldaps", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}

NORMAL_PORTS = [80, 443, 53, 8080, 8443, 123, 67, 68, 137, 138]
HIGH_PORTS = list(range(49152, 65535))

# ── SIEM sources
SIEM_SOURCES = {
    "edr_ids": {
        "format": "csv",
        "categories": ["intrusion_detection", "network"],
        "actions": ["edr_ids_event", "alert", "block", "allow"],
        "protocols": ["TCP", "UDP", "ICMP"],
        "weight": 0.25,
    },
    "siem": {
        "format": "windows_evtx",
        "categories": ["authentication", "process", "file", "registry"],
        "actions": ["logon", "logoff", "process_create", "file_write", "reg_write", "logon_failure"],
        "protocols": ["TCP", None],
        "weight": 0.25,
    },
    "firewall": {
        "format": "syslog",
        "categories": ["network", "security"],
        "actions": ["allow", "deny", "drop", "reset"],
        "protocols": ["TCP", "UDP", "ICMP", "GRE"],
        "weight": 0.20,
    },
    "waf": {
        "format": "json",
        "categories": ["web", "threat"],
        "actions": ["allow", "block", "challenge", "log"],
        "protocols": ["TCP"],
        "weight": 0.15,
    },
    "cti": {
        "format": "stix",
        "categories": ["threat"],
        "actions": ["indicator_match", "ip_reputation", "domain_reputation"],
        "protocols": [None],
        "weight": 0.15,
    },
}

# ── MITRE ATT&CK
MITRE_TACTICS = {
    "Reconnaissance":        ("TA0043", ["T1595", "T1592", "T1589", "T1598"], 1),
    "Initial Access":        ("TA0001", ["T1190", "T1133", "T1078", "T1566"], 3),
    "Execution":             ("TA0002", ["T1059", "T1204", "T1053"], 3),
    "Persistence":           ("TA0003", ["T1547", "T1078", "T1053"], 3),
    "Privilege Escalation":  ("TA0004", ["T1078", "T1068", "T1548"], 4),
    "Defense Evasion":       ("TA0005", ["T1036", "T1055", "T1070"], 3),
    "Credential Access":     ("TA0006", ["T1110", "T1003", "T1555"], 4),
    "Discovery":             ("TA0007", ["T1046", "T1082", "T1016"], 2),
    "Lateral Movement":      ("TA0008", ["T1021", "T1021.002", "T1563"], 4),
    "Collection":            ("TA0009", ["T1114", "T1005", "T1039"], 3),
    "Command and Control":   ("TA0011", ["T1071", "T1095", "T1572"], 4),
    "Exfiltration":          ("TA0010", ["T1041", "T1048", "T1567"], 5),
    "Impact":                ("TA0040", ["T1486", "T1491", "T1498"], 5),
}

# ── Attack scenarios
ATTACK_SCENARIOS = [
    # name, mitre_tactic, dst_ports, hour_range, src_type, bytes_range, severity_range, pct
    ("port_scan",         "Discovery",       list(SENSITIVE_PORTS.keys()), (0, 23),  "attacker",  (40, 200),     (60, 80),  0.10),
    ("brute_force_ssh",   "Credential Access", [22],                       (1, 6),   "attacker",  (200, 800),    (70, 90),  0.10),
    ("rdp_lateral",       "Lateral Movement",  [3389],                     (0, 6),   "internal",  (5000, 80000), (65, 85),  0.10),
    ("exfiltration",      "Exfiltration",      [443, 80, 8443],            (2, 5),   "internal",  (100000, 5000000), (75, 95), 0.10),
    ("c2_beacon",         "Command and Control",[80, 443, 8080],           (0, 23),  "internal",  (200, 2000),   (60, 80),  0.12),
    ("web_exploit",       "Initial Access",    [80, 443, 8080, 8443],      (8, 20),  "attacker",  (1000, 20000), (70, 90),  0.12),
    ("priv_escalation",   "Privilege Escalation",[22, 135, 445],           (1, 5),   "internal",  (1000, 10000), (75, 95),  0.08),
    ("recon_scan",        "Reconnaissance",    [80, 443, 22, 21, 3389],    (0, 8),   "attacker",  (100, 500),    (50, 70),  0.08),
    ("data_collection",   "Collection",        [445, 139, 21, 22],         (1, 5),   "internal",  (50000, 500000),(70, 90), 0.10),
    ("persistence",       "Persistence",       [445, 135, 139],            (0, 6),   "internal",  (500, 5000),   (65, 85),  0.10),
]

# ── Normal traffic profiles
NORMAL_PROFILES = [
    # name, dst_ports, hour_weight_fn, bytes_range, protocols, pct
    ("web_browsing",  [80, 443],            "business", (1000, 200000), ["TCP"],        0.22),
    ("dns_query",     [53],                 "always",   (60, 500),      ["UDP"],        0.15),
    ("email",         [25, 587, 993, 465],  "business", (500, 50000),   ["TCP"],        0.08),
    ("smb_file",      [445, 139],           "business", (10000, 2000000),["TCP"],       0.08),
    ("rdp_admin",     [3389],               "business", (5000, 100000), ["TCP"],        0.05),
    ("ssh_admin",     [22],                 "business", (1000, 20000),  ["TCP"],        0.05),
    ("database",      [1433, 5432, 3306],   "business", (500, 50000),   ["TCP"],        0.06),
    ("windows_auth",  [88, 389, 636],       "business", (200, 2000),    ["TCP","UDP"],  0.07),
    ("windows_update",[443, 80],            "night",    (1000000, 50000000),["TCP"],    0.04),
    ("vpn",           [1194, 1723, 500],    "always",   (10000, 500000),["UDP","TCP"],  0.05),
    ("monitoring",    [161, 162, 514],      "always",   (100, 1000),    ["UDP"],        0.05),
    ("video_conf",    [443, 8801, 3478],    "business", (50000, 5000000),["TCP","UDP"], 0.04),
    ("backup",        [445, 22, 873],       "night",    (100000, 10000000),["TCP"],     0.06),
]

# ── Usernames réalistes
USERNAMES = [
    "jdupont", "mmartin", "pbernard", "lrobert", "apetrova",
    "admin", "svc_backup", "svc_monitoring", "svc_sql", "svc_domain",
    "it_admin", "helpdesk1", "helpdesk2", "sec_analyst", "netadmin",
    "jsmith", "mbrown", "twilliams", "rdavis", None, None, None,
]

HOSTNAMES = [
    "WS-001", "WS-002", "WS-003", "WS-010", "WS-025",
    "SRV-DC01", "SRV-DC02", "SRV-FILE01", "SRV-SQL01", "SRV-WEB01",
    "SRV-MAIL01", "SRV-VPN01", "SRV-BACKUP01", "FW-01", "WAF-01",
    "LAPTOP-ADMIN", "LAPTOP-SEC01", None, None, None,
]

OS_NAMES = [
    "Windows 10", "Windows 11", "Windows Server 2019",
    "Windows Server 2022", "Ubuntu 22.04", "RHEL 8", "Debian 11",
    None, None,
]

PROCESS_NAMES = [
    "svchost.exe", "lsass.exe", "cmd.exe", "powershell.exe",
    "python.exe", "bash", "ssh", "nc", "nmap", "mimikatz.exe",
    "mshta.exe", "wscript.exe", "certutil.exe", None, None, None,
]


# ─────────────────────────────────────────────────────────────────────────────
# HELPER FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────

def _rng(seed: int) -> np.random.Generator:
    return np.random.default_rng(seed)


def _gen_internal_ips(n: int, rng: np.random.Generator) -> List[str]:
    """Generate random internal IPs from the defined subnets."""
    ips = []
    for _ in range(n):
        subnet_base, host_count = INTERNAL_SUBNETS[rng.integers(0, len(INTERNAL_SUBNETS))]
        host = rng.integers(1, host_count + 1)
        ips.append(f"{subnet_base}{host}")
    return ips


def _gen_external_ips(n: int, rng: np.random.Generator, attacker_ratio: float = 0.0) -> List[str]:
    """Generate external IPs (legit or attacker)."""
    ips = []
    for _ in range(n):
        if rng.random() < attacker_ratio:
            ips.append(ATTACKER_IPS[rng.integers(0, len(ATTACKER_IPS))])
        else:
            ips.append(EXTERNAL_LEGIT_IPS[rng.integers(0, len(EXTERNAL_LEGIT_IPS))])
    return ips


def _business_hour_weights() -> np.ndarray:
    """Probabilité relative par heure (0-23) pour trafic business."""
    weights = np.ones(24) * 0.3      # base (off-hours)
    weights[8:18] = 1.0              # business hours peak
    weights[7] = 0.6                 # ramp up
    weights[18] = 0.5                # wind down
    weights[0:5] = 0.1               # very quiet at night
    return weights / weights.sum()


def _gen_timestamps(n: int, rng: np.random.Generator, profile: str = "mixed") -> pd.Series:
    """
    Generate realistic timestamps over 7 days.
    profile: 'business' | 'night' | 'always' | 'mixed' | 'attack'
    """
    # Random day (0-6 = Mon-Sun)
    days = rng.integers(0, 7, size=n)

    if profile == "business":
        hours = rng.choice(np.arange(24), size=n, p=_business_hour_weights())
        # Reduce weekend traffic by 80%
        is_weekend = (days >= 5)
        hours[is_weekend] = rng.choice([0, 1, 2, 3, 4, 8, 9, 10], size=is_weekend.sum())
    elif profile == "night":
        # Peaks at 1-4 AM
        night_h = np.array([0, 1, 2, 3, 4, 22, 23])
        night_w = np.array([0.1, 0.2, 0.25, 0.2, 0.15, 0.05, 0.05])
        night_w /= night_w.sum()
        hours = rng.choice(night_h, size=n, p=night_w)
    elif profile == "attack":
        # Attacks concentrated at night + early morning
        atk_h = np.array([0, 1, 2, 3, 4, 5, 22, 23])
        atk_w = np.array([0.12, 0.18, 0.22, 0.18, 0.12, 0.08, 0.05, 0.05])
        atk_w /= atk_w.sum()
        hours = rng.choice(atk_h, size=n, p=atk_w)
    else:  # always / mixed
        hours = rng.integers(0, 24, size=n)

    minutes = rng.integers(0, 60, size=n)
    seconds = rng.integers(0, 60, size=n)
    millis  = rng.integers(0, 1000, size=n)

    ts = []
    for i in range(n):
        dt = START_DATE + timedelta(
            days=int(days[i]),
            hours=int(hours[i]),
            minutes=int(minutes[i]),
            seconds=int(seconds[i]),
            milliseconds=int(millis[i]),
        )
        ts.append(dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis[i]:03d}Z")
    return pd.Series(ts)


def _gen_log_id(n: int) -> List[str]:
    return [uuid.uuid4().hex for _ in range(n)]


def _choose(arr, n: int, rng: np.random.Generator, weights=None):
    """Choose n items from arr with optional weights."""
    arr = list(arr)
    if weights is not None:
        weights = np.array(weights, dtype=float)
        weights /= weights.sum()
        return [arr[i] for i in rng.choice(len(arr), size=n, p=weights)]
    return [arr[i] for i in rng.integers(0, len(arr), size=n)]


# ─────────────────────────────────────────────────────────────────────────────
# CORE GENERATORS
# ─────────────────────────────────────────────────────────────────────────────

def _gen_normal_traffic(n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Generate realistic normal (non-attack) SOC traffic."""
    profiles = NORMAL_PROFILES
    weights  = [p[-1] for p in profiles]
    profile_indices = rng.choice(len(profiles), size=n,
                                  p=np.array(weights) / sum(weights))

    rows = []
    for idx in profile_indices:
        name, dst_ports, hour_profile, bytes_range, protocols, _ = profiles[idx]

        # Source / destination
        src_type = rng.choice(["internal_to_external", "internal_to_internal",
                                "external_to_internal"],
                               p=[0.45, 0.40, 0.15])

        if src_type == "internal_to_external":
            src_ip = _gen_internal_ips(1, rng)[0]
            dst_ip = _gen_external_ips(1, rng)[0]
            is_int_src, is_int_dst = 1, 0
            is_ext_src, is_ext_dst = 0, 1
        elif src_type == "internal_to_internal":
            src_ip = _gen_internal_ips(1, rng)[0]
            dst_ip = _gen_internal_ips(1, rng)[0]
            is_int_src, is_int_dst = 1, 1
            is_ext_src, is_ext_dst = 0, 0
        else:
            src_ip = _gen_external_ips(1, rng)[0]
            dst_ip = _gen_internal_ips(1, rng)[0]
            is_int_src, is_int_dst = 0, 1
            is_ext_src, is_ext_dst = 1, 0

        dst_port  = int(dst_ports[rng.integers(0, len(dst_ports))])
        src_port  = int(rng.integers(1024, 65535))
        protocol  = protocols[rng.integers(0, len(protocols))]
        byt       = int(rng.integers(bytes_range[0], bytes_range[1]))
        pkts      = max(1, int(byt / rng.integers(64, 1500)))
        severity  = int(rng.integers(10, 45))      # normal = low severity

        tool_name = _choose(list(SIEM_SOURCES.keys()), 1, rng,
                            [v["weight"] for v in SIEM_SOURCES.values()])[0]
        tool_cfg  = SIEM_SOURCES[tool_name]
        category  = _choose(tool_cfg["categories"], 1, rng)[0]
        action    = _choose(tool_cfg["actions"], 1, rng)[0]

        # LQS : normal traffic → high quality
        lqs = float(np.clip(rng.normal(0.78, 0.08), 0.4, 1.0))

        rows.append({
            "traffic_type": "normal",
            "hour_profile": hour_profile,
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": src_port, "dst_port": dst_port,
            "protocol": protocol,
            "bytes": byt, "packets": pkts,
            "severity": severity,
            "tool": tool_name, "category": category, "action": action,
            "format": tool_cfg["format"],
            "is_int_src": is_int_src, "is_int_dst": is_int_dst,
            "is_ext_src": is_ext_src, "is_ext_dst": is_ext_dst,
            "lqs": lqs,
            "mitre_tactic": "[]", "mitre_technique": "[]", "mitre_tech_id": "[]",
            "mitre_severity": 0, "risk_score": float(rng.integers(0, 15)),
            "if_anomaly": 0,
            "ae_score": float(np.clip(rng.exponential(0.1), 0, 2)),
        })

    return pd.DataFrame(rows)


def _gen_attack_traffic(n: int, rng: np.random.Generator) -> pd.DataFrame:
    """Generate realistic attack scenarios with MITRE tagging."""
    scenarios = ATTACK_SCENARIOS
    weights   = [s[-1] for s in scenarios]
    scen_indices = rng.choice(len(scenarios), size=n,
                               p=np.array(weights) / sum(weights))
    rows = []
    for idx in scen_indices:
        name, tactic, dst_ports, hour_range, src_type, bytes_range, sev_range, _ = scenarios[idx]

        tactic_info = MITRE_TACTICS.get(tactic, ("TA0000", ["T0000"], 3))
        ta_id, techniques, mitre_sev = tactic_info
        technique = techniques[rng.integers(0, len(techniques))]

        # Source/destination based on attack type
        if src_type == "attacker":
            src_ip = ATTACKER_IPS[rng.integers(0, len(ATTACKER_IPS))]
            dst_ip = _gen_internal_ips(1, rng)[0]
            is_int_src, is_int_dst = 0, 1
            is_ext_src, is_ext_dst = 1, 0
        elif src_type == "internal":
            src_ip = _gen_internal_ips(1, rng)[0]
            dst_ip_type = rng.choice(["internal", "external"])
            if dst_ip_type == "internal":
                dst_ip = _gen_internal_ips(1, rng)[0]
                is_int_src, is_int_dst = 1, 1
                is_ext_src, is_ext_dst = 0, 0
            else:
                dst_ip = _gen_external_ips(1, rng, attacker_ratio=0.3)[0]
                is_int_src, is_int_dst = 1, 0
                is_ext_src, is_ext_dst = 0, 1
        else:
            src_ip = _gen_external_ips(1, rng, attacker_ratio=0.8)[0]
            dst_ip = _gen_internal_ips(1, rng)[0]
            is_int_src, is_int_dst = 0, 1
            is_ext_src, is_ext_dst = 1, 0

        dst_port  = int(dst_ports[rng.integers(0, len(dst_ports))])
        src_port  = int(rng.integers(1024, 65535))
        byt       = int(rng.integers(bytes_range[0], bytes_range[1]))
        pkts      = max(1, int(byt / rng.integers(64, 1500)))
        severity  = int(rng.integers(sev_range[0], sev_range[1]))

        # Attacks mostly via edr_ids or firewall or siem
        tool_name = rng.choice(["edr_ids", "firewall", "siem", "cti"],
                                p=[0.35, 0.30, 0.25, 0.10])
        tool_cfg  = SIEM_SOURCES[tool_name]
        category  = "threat" if rng.random() > 0.3 else _choose(tool_cfg["categories"], 1, rng)[0]
        action    = _choose(["block", "alert", "deny", "drop"], 1, rng)[0]

        # LQS : attack traffic → often lower quality (evasion)
        lqs = float(np.clip(rng.normal(0.58, 0.12), 0.1, 0.9))

        # Risk score for attack events
        risk = float(np.clip(rng.normal(severity * 0.8, 5), 40, 100))

        rows.append({
            "traffic_type": "attack",
            "hour_profile": "attack",
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": src_port, "dst_port": dst_port,
            "protocol": "TCP",
            "bytes": byt, "packets": pkts,
            "severity": severity,
            "tool": tool_name, "category": category, "action": action,
            "format": tool_cfg["format"],
            "is_int_src": is_int_src, "is_int_dst": is_int_dst,
            "is_ext_src": is_ext_src, "is_ext_dst": is_ext_dst,
            "lqs": lqs,
            "mitre_tactic": json.dumps([tactic]),
            "mitre_technique": json.dumps([technique]),
            "mitre_tech_id": json.dumps([ta_id]),
            "mitre_severity": mitre_sev,
            "risk_score": risk,
            "if_anomaly": int(rng.random() < 0.85),   # 85% correctly flagged
            "ae_score": float(np.clip(rng.exponential(8.0), 0.5, 50)),
        })

    return pd.DataFrame(rows)


# ─────────────────────────────────────────────────────────────────────────────
# FINAL ASSEMBLY
# ─────────────────────────────────────────────────────────────────────────────

def _assemble_schema(df_normal: pd.DataFrame,
                     df_attack: pd.DataFrame,
                     rng: np.random.Generator) -> pd.DataFrame:
    """Merge, add Agent-1-compatible columns, shuffle."""
    df = pd.concat([df_normal, df_attack], ignore_index=True)
    n  = len(df)

    # ── Timestamps
    hour_profiles = df["hour_profile"].tolist()
    ts_list = []
    for hp in hour_profiles:
        ts_list.append(_gen_timestamps(1, rng, hp).iloc[0])
    df["@timestamp"] = ts_list

    # ── Log IDs
    df["log_id"] = _gen_log_id(n)
    df["ingestion_timestamp"] = df["@timestamp"]

    # ── User / Host / Process (sparsely populated — realistic)
    # Only SIEM and EDR events have user context
    has_user = df["tool"].isin(["siem", "edr_ids"])
    usernames_arr = [None] * n
    hostnames_arr = [None] * n
    os_arr        = [None] * n
    process_arr   = [None] * n
    pid_arr       = [0.0] * n
    cmdline_arr   = [None] * n

    for i in df.index[has_user]:
        if rng.random() < 0.7:
            usernames_arr[i] = USERNAMES[rng.integers(0, len(USERNAMES))]
        if rng.random() < 0.8:
            hostnames_arr[i] = HOSTNAMES[rng.integers(0, len(HOSTNAMES))]
            os_arr[i]        = OS_NAMES[rng.integers(0, len(OS_NAMES))]
        if rng.random() < 0.4:
            process_arr[i] = PROCESS_NAMES[rng.integers(0, len(PROCESS_NAMES))]
            pid_arr[i]     = float(rng.integers(100, 65535))

    # Attackers sometimes use known malicious processes
    attack_mask = df["traffic_type"] == "attack"
    for i in df.index[attack_mask]:
        if rng.random() < 0.3:
            process_arr[i] = rng.choice(
                ["mimikatz.exe", "nc", "nmap", "psexec.exe",
                 "mshta.exe", "certutil.exe", "powershell.exe"]
            )
            pid_arr[i] = float(rng.integers(100, 65535))

    # ── Build output DataFrame matching Agent 1 schema
    out = pd.DataFrame({
        "log_id":                  df["log_id"],
        "@timestamp":              df["@timestamp"],
        "source.ip":               df["src_ip"],
        "source.port":             df["src_port"].astype(float),
        "source.domain":           None,
        "destination.ip":          df["dst_ip"],
        "destination.port":        df["dst_port"].astype(float),
        "destination.domain":      None,
        "network.protocol":        df["protocol"],
        "network.bytes":           df["bytes"].astype(float),
        "network.packets":         df["packets"].astype(float),
        "network.direction":       np.where(df["is_ext_src"] == 1, "inbound", "outbound"),
        "event.category":          df["category"],
        "event.action":            df["action"],
        "event.outcome":           np.where(df["action"].isin(["allow","log"]), "success", "failure"),
        "event.severity":          df["severity"].astype("int32"),
        "event.risk_score":        df["risk_score"].astype("float32"),
        "user.name":               usernames_arr,
        "user.domain":             None,
        "user.id":                 None,
        "host.name":               hostnames_arr,
        "host.ip":                 df["dst_ip"],
        "host.os.name":            os_arr,
        "file.name":               None,
        "file.hash.md5":           None,
        "file.hash.sha256":        None,
        "file.size":               0.0,
        "process.name":            process_arr,
        "process.pid":             pid_arr,
        "process.command_line":    cmdline_arr,
        "threat.mitre.tactic":     df["mitre_tactic"],
        "threat.mitre.technique":  df["mitre_technique"],
        "threat.mitre.technique_id": df["mitre_tech_id"],
        "threat.indicator.type":   np.where(attack_mask, "ip", "unknown"),
        "threat.indicator.value":  np.where(attack_mask, df["src_ip"], float("nan")),
        "threat.confidence":       np.where(attack_mask,
                                            rng.integers(60, 95, size=n).astype("float32"),
                                            rng.integers(40, 70, size=n).astype("float32")),
        "source_original.tool":    df["tool"],
        "source_original.format":  df["format"],
        "source_original.filename": df["tool"] + "_synthetic_" + df["@timestamp"].str[:10],
        "source_original.raw_log": "{}",
        "ingestion_timestamp":     df["ingestion_timestamp"],
        "validation_passed":       True,
        "validation_errors":       None,
        "lqs_score":               df["lqs"].astype(float),
        "if_anomaly":              df["if_anomaly"].astype("int32"),
        "ae_anomaly_score":        df["ae_score"].astype("float32"),
        "lqs_below_threshold":     (df["lqs"] < 0.6),
        # Pre-computed convenience flags
        "is_internal_src":         df["is_int_src"].astype("int8"),
        "is_internal_dst":         df["is_int_dst"].astype("int8"),
        "is_external_src":         df["is_ext_src"].astype("int8"),
        "is_external_dst":         df["is_ext_dst"].astype("int8"),
        "is_sensitive_port":       df["dst_port"].isin(SENSITIVE_PORTS).astype("int8"),
        "mitre_severity_score":    df["mitre_severity"].astype("int8"),
        "mitre_is_critical":       (df["mitre_severity"] >= 4).astype("int8"),
    })

    # Shuffle
    out = out.sample(frac=1, random_state=42).reset_index(drop=True)
    return out


def generate(n_rows: int = 500_000, seed: int = 42) -> pd.DataFrame:
    """
    Main generation function.
    85% normal traffic, 15% attack traffic.
    """
    rng = _rng(seed)

    n_normal = int(n_rows * 0.85)
    n_attack = n_rows - n_normal

    print(f"[GEN] Generating {n_normal:,} normal events + {n_attack:,} attack events ...")
    t0 = time.time()

    df_normal = _gen_normal_traffic(n_normal, rng)
    df_attack = _gen_attack_traffic(n_attack, rng)

    print(f"[GEN] Assembling schema ...")
    df = _assemble_schema(df_normal, df_attack, rng)

    elapsed = time.time() - t0
    print(f"[GEN] Done: {len(df):,} rows in {elapsed:.1f}s")
    return df


def describe(df: pd.DataFrame) -> None:
    """Print diversity stats of generated data."""
    print("\n" + "="*60)
    print("DIVERSITY REPORT")
    print("="*60)

    ts = pd.to_datetime(df["@timestamp"], utc=True, errors="coerce")
    hours = ts.dt.hour.value_counts().sort_index()
    days  = ts.dt.dayofweek.value_counts().sort_index()

    print(f"\nHeure distribution:")
    for h, cnt in hours.items():
        bar = "#" * (cnt // max(1, len(df) // 240))
        print(f"  {h:02d}h : {bar} {cnt:,}")

    print(f"\nJour semaine: {days.to_dict()}")
    print(f"\nSources SIEM:  {df['source_original.tool'].value_counts().to_dict()}")
    print(f"Catégories:    {df['event.category'].value_counts().to_dict()}")
    print(f"IPs uniques src: {df['source.ip'].nunique()}")
    print(f"IPs uniques dst: {df['destination.ip'].nunique()}")
    print(f"IPs externes src: {(df['is_external_src']==1).sum():,} ({100*(df['is_external_src']==1).mean():.1f}%)")
    print(f"if_anomaly=1:  {(df['if_anomaly']==1).sum():,} ({100*(df['if_anomaly']==1).mean():.1f}%)")

    mitre_present = df["threat.mitre.tactic"] != "[]"
    print(f"MITRE tagués:  {mitre_present.sum():,} ({100*mitre_present.mean():.1f}%)")

    print(f"\nSeverity: mean={df['event.severity'].mean():.1f}  max={df['event.severity'].max()}")
    print(f"LQS:      mean={df['lqs_score'].mean():.3f}  min={df['lqs_score'].min():.3f}")
    print("="*60 + "\n")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SOC Multi-Source Log Generator")
    parser.add_argument("--rows",   type=int, default=500_000,
                        help="Number of rows to generate (default: 500000)")
    parser.add_argument("--seed",   type=int, default=42,
                        help="Random seed for reproducibility")
    parser.add_argument("--output", type=str,
                        default=os.path.join(OUTPUT_DIR, "soc_enriched_logs.parquet"),
                        help="Output parquet path")
    parser.add_argument("--describe", action="store_true",
                        help="Print diversity stats after generation")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.output), exist_ok=True)

    df = generate(n_rows=args.rows, seed=args.seed)

    if args.describe:
        describe(df)

    print(f"[GEN] Writing parquet to {args.output} ...")
    table = pa.Table.from_pandas(df)
    pq.write_table(
        table, args.output,
        compression="snappy",
        row_group_size=100_000,
    )
    size_mb = os.path.getsize(args.output) / 1e6
    print(f"[GEN] Saved: {size_mb:.1f} MB  ({len(df):,} rows)")


if __name__ == "__main__":
    main()
