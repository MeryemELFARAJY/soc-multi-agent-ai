from typing import Dict, List, Optional
from dataclasses import dataclass
import logging

logger = logging.getLogger(__name__)

@dataclass
class MITREMapping:
    tactic: Optional[str]
    technique: Optional[str]
    technique_id: Optional[str]
    confidence: float
    def to_dict(self): return {"tactic": self.tactic, "technique": self.technique, "technique_id": self.technique_id, "confidence": self.confidence}

MITRE_TECHNIQUES = {
    "T1078": {"name": "Valid Accounts", "tactic": "Initial Access", "keywords": ["login", "authentication", "brute force"]},
    "T1190": {"name": "Exploit Public-Facing App", "tactic": "Initial Access", "keywords": ["exploit", "vulnerability", "rce", "injection"]},
    "T1566": {"name": "Phishing", "tactic": "Initial Access", "keywords": ["phishing", "email", "credential harvest"]},
    "T1059": {"name": "Command Interpreter", "tactic": "Execution", "keywords": ["powershell", "cmd", "bash", "script"]},
    "T1055": {"name": "Process Injection", "tactic": "Execution", "keywords": ["inject", "dll", "shellcode", "hollow"]},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access", "keywords": ["brute", "password", "guess", "spray"]},
    "T1003": {"name": "Credential Dumping", "tactic": "Credential Access", "keywords": ["mimikatz", "lsass", "sam", "dump"]},
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery", "keywords": ["scan", "nmap", "port", "discovery"]},
    "T1021": {"name": "Remote Services", "tactic":"Lateral Movement", "keywords": ["rdp", "ssh", "smb", "psexec", "remote"]},
    "T1071": {"name": "App Layer Protocol", "tactic": "Command and Control", "keywords": ["http", "dns", "c2", "callback", "beacon"]},
    "T1486": {"name": "Data Encrypted Impact", "tactic": "Impact", "keywords": ["ransomware", "encrypt", "ransom"]},
}

class MITREMapper:
    def __init__(self):
        self._idx = {}
        for tid, tinfo in MITRE_TECHNIQUES.items():
            for kw in tinfo["keywords"]:
                self._idx.setdefault(kw.lower(), []).append({"id": tid, "name": tinfo["name"], "tactic": tinfo["tactic"]})
    def map_from_log(self, record: Dict, text_fields: List[str] = None) -> List[MITREMapping]:
        if not text_fields: text_fields = ["event.action", "event.category", "_raw", "process.command_line"]
        text = " ".join(str(record.get(f, "")) for f in text_fields if record.get(f)).lower()
        mappings, found = [], set()
        for kw, techs in self._idx.items():
            if kw in text:
                for t in techs:
                    if t["id"] not in found:
                        found.add(t["id"])
                        mappings.append(MITREMapping(tactic=t["tactic"], technique=t["name"], technique_id=t["id"], confidence=50.0))
        return sorted(mappings, key=lambda x: x.confidence, reverse=True)[:5]

mitre_mapper = MITREMapper()
