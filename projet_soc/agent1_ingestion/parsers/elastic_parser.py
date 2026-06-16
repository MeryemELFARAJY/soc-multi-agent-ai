from typing import Dict, Optional, Any; import sys, os, logging
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parsers.base_parser import BaseParser
logger = logging.getLogger(__name__)
class ElasticParser(BaseParser):
    TIMESTAMP_FIELDS = ["@timestamp", "timestamp", "time"]
    def _get_nested(self, data, path):
        curr = data
        for k in path.split('.'):
            if isinstance(curr, dict) and k in curr: curr = curr[k]
            else: return None
        return curr
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {"source": {}, "destination": {}, "network": {}, "event": {}, "threat": {}, "user": {}, "host": {}, "file": {}, "process": {}}
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)
        if self._get_nested(raw_record, "source.ip"): ecs["source"]["ip"] = str(self._get_nested(raw_record, "source.ip"))
        elif self._map_field(raw_record, "source_ip"): ecs["source"]["ip"] = str(self._map_field(raw_record, "source_ip"))
        if self._get_nested(raw_record, "destination.ip"): ecs["destination"]["ip"] = str(self._get_nested(raw_record, "destination.ip"))
        elif self._map_field(raw_record, "dest_ip"): ecs["destination"]["ip"] = str(self._map_field(raw_record, "dest_ip"))
        if self._get_nested(raw_record, "source.port"): ecs["source"]["port"] = self._get_nested(raw_record, "source.port")
        if self._get_nested(raw_record, "destination.port"): ecs["destination"]["port"] = self._get_nested(raw_record, "destination.port")
        if self._get_nested(raw_record, "network.protocol"): ecs["network"]["protocol"] = str(self._get_nested(raw_record, "network.protocol"))
        ecs["event"]["category"] = str(self._get_nested(raw_record, "event.category") or "network")
        ecs["event"]["action"] = str(self._get_nested(raw_record, "event.action") or "elastic_event")
        ecs["event"]["severity"] = 50
        return ecs
