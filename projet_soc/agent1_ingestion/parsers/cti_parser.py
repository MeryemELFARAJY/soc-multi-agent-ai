from typing import Dict, Optional; import re, sys, os, logging
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parsers.base_parser import BaseParser
logger = logging.getLogger(__name__)
class CTIParser(BaseParser):
    TIMESTAMP_FIELDS = ["created", "modified", "date", "timestamp"]
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {"source": {}, "destination": {}, "network": {}, "event": {}, "threat": {}, "user": {}, "host": {}, "file": {}}
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)
        indicator = self._map_field(raw_record, "indicator") or self._map_field(raw_record, "ioc")
        itype = self._map_field(raw_record, "type") or "unknown"
        if indicator:
            ecs["threat"]["indicator"] = {"type": str(itype).lower(), "value": str(indicator)}
            if itype == "ip": ecs["source"]["ip"] = str(indicator)
            elif itype == "domain": ecs["destination"]["domain"] = str(indicator)
            elif itype == "hash": ecs["file"]["hash"] = {"md5": str(indicator)[:32]}
        conf = self._map_field(raw_record, "confidence_score") or self._map_field(raw_record, "confidence")
        ecs["threat"]["confidence"] = float(conf) if conf else 50.0
        ecs["event"]["category"] = "threat"
        ecs["event"]["action"] = "cti_indicator"
        ecs["event"]["severity"] = int(ecs["threat"]["confidence"] * 0.8)
        return ecs
