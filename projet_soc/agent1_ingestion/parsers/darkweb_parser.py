"""
Dark Web Parser
Parse les donnees de Dark Web (DarkOwl, Webz, etc.)
"""

from typing import Dict, Optional, List
import re
import logging
import sys
import os

# Ajouter le chemin racine pour trouver les autres modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from parsers.base_parser import BaseParser

logger = logging.getLogger(__name__)


class DarkWebParser(BaseParser):
    """
    Parser pour les sources Dark Web
    Formats attendus: JSON, CSV, Texte libre
    """
    
    TIMESTAMP_FIELDS = ["date", "created", "published", "timestamp", "date_added"]
    
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs_record = {
            "source": {}, "destination": {}, "network": {},
            "event": {}, "threat": {}, "user": {}, "host": {}, "file": {}
        }
        
        timestamp, _ = self._normalize_timestamp(raw_record)
        ecs_record["@timestamp"] = timestamp
        
        indicator = self._extract_indicator(raw_record)
        if indicator:
            ecs_record["threat"]["indicator"] = {"type": indicator["type"], "value": indicator["value"]}
            if indicator["type"] == "ip":
                ecs_record["source"]["ip"] = indicator["value"]
            elif indicator["type"] == "domain":
                ecs_record["destination"]["domain"] = indicator["value"]
            elif indicator["type"] == "hash":
                ecs_record["file"]["hash"] = {"md5": indicator["value"]}
            elif indicator["type"] == "email":
                ecs_record["user"]["name"] = indicator["value"]
                
        ecs_record["event"]["category"] = "threat"
        ecs_record["event"]["action"] = self._map_field(raw_record, "action") or "detected"
        
        confidence = self._map_field(raw_record, "confidence")
        if confidence:
            try: ecs_record["threat"]["confidence"] = float(confidence)
            except: ecs_record["threat"]["confidence"] = 30.0
        else:
            ecs_record["threat"]["confidence"] = 30.0
            
        ecs_record["event"]["severity"] = int(ecs_record["threat"]["confidence"] * 0.7)
        
        mitre_tactic = self._map_field(raw_record, "mitre_tactic")
        if mitre_tactic:
            if isinstance(mitre_tactic, str): ecs_record["threat"]["mitre"] = {"tactic": [mitre_tactic]}
            elif isinstance(mitre_tactic, list): ecs_record["threat"]["mitre"] = {"tactic": mitre_tactic}
            
        return ecs_record
        
    def _extract_indicator(self, record: Dict) -> Optional[Dict]:
        indicator_value = self._map_field(record, "indicator") or self._map_field(record, "ioc") or self._map_field(record, "value")
        indicator_type = self._map_field(record, "type") or self._map_field(record, "indicator_type")
        
        if indicator_value and indicator_type:
            return {"type": str(indicator_type).lower(), "value": str(indicator_value)}
            
        if indicator_value:
            detected_type = self._auto_detect_type(str(indicator_value))
            if detected_type != "unknown":
                return {"type": detected_type, "value": str(indicator_value)}
                
        for field in ["ip", "domain", "url", "hash", "email", "credential"]:
            value = self._map_field(record, field)
            if value:
                return {"type": field if field != "credential" else "email", "value": str(value)}
                
        raw = record.get("_raw", "")
        if raw: return self._extract_ioc_from_text(raw)
        return None
        
    def _auto_detect_type(self, value: str) -> str:
        value = value.strip()
        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', value): return "ip"
        if re.match(r'^[a-fA-F0-9]{32}$', value): return "hash"
        if re.match(r'^[a-fA-F0-9]{64}$', value): return "hash"
        if re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value): return "email"
        if value.startswith(("http://", "https://")): return "url"
        return "unknown"
        
    def _extract_ioc_from_text(self, text: str) -> Optional[Dict]:
        ip_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', text)
        if ip_match: return {"type": "ip", "value": ip_match.group(1)}
        hash_match = re.search(r'\b([a-fA-F0-9]{32,64})\b', text)
        if hash_match: return {"type": "hash", "value": hash_match.group(1)}
        return None
