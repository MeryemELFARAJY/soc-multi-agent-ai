from typing import Dict, Optional; import re, sys, os, logging
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parsers.base_parser import BaseParser
logger = logging.getLogger(__name__)
class BreachParser(BaseParser):
    TIMESTAMP_FIELDS = ["breach_date", "date", "added_date", "discovered"]
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {"source": {}, "destination": {}, "network": {}, "event": {}, "threat": {}, "user": {}, "host": {}, "file": {}}
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)
        email = self._map_field(raw_record, "email")
        if email:
            ecs["user"]["name"] = str(email)
            m = re.search(r'@(.+)$', str(email))
            if m: ecs["destination"]["domain"] = m.group(1)
        phash = self._map_field(raw_record, "password_hash")
        if phash:
            h = str(phash).strip()
            if len(h) == 32: ecs["file"]["hash"] = {"md5": h}
            elif len(h) == 40: ecs["file"]["hash"] = {"sha1": h}
            elif len(h) == 64: ecs["file"]["hash"] = {"sha256": h}
        ecs["event"]["category"] = "threat"
        ecs["event"]["action"] = "breach:unknown"
        ecs["event"]["outcome"] = "failure"
        ecs["threat"]["confidence"] = 60.0
        ecs["event"]["severity"] = 80
        indicator_value = ecs["user"].get("name")
        ecs["threat"]["indicator"] = {
            "type": "email" if indicator_value else "unknown",
            "value": indicator_value,
        }
        return ecs
