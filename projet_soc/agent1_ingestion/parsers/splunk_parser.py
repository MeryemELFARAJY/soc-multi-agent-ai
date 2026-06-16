from typing import Dict, Optional; import sys, os, logging
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parsers.base_parser import BaseParser
logger = logging.getLogger(__name__)
class SplunkParser(BaseParser):
    TIMESTAMP_FIELDS = ["_time", "time", "timestamp", "date"]
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {"source": {}, "destination": {}, "network": {}, "event": {}, "threat": {}, "user": {}, "host": {}, "file": {}, "process": {}}
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)
        if self._map_field(raw_record, "src"): ecs["source"]["ip"] = str(self._map_field(raw_record, "src"))
        if self._map_field(raw_record, "dest"): ecs["destination"]["ip"] = str(self._map_field(raw_record, "dest"))
        if self._map_field(raw_record, "src_port"): ecs["source"]["port"] = self._map_field(raw_record, "src_port")
        if self._map_field(raw_record, "dest_port"): ecs["destination"]["port"] = self._map_field(raw_record, "dest_port")
        if self._map_field(raw_record, "protocol"): ecs["network"]["protocol"] = str(self._map_field(raw_record, "protocol"))
        if self._map_field(raw_record, "user"): ecs["user"]["name"] = str(self._map_field(raw_record, "user"))
        if self._map_field(raw_record, "host"): ecs["host"]["name"] = str(self._map_field(raw_record, "host"))
        ecs["event"]["category"] = "network"
        ecs["event"]["action"] = str(self._map_field(raw_record, "action") or "splunk_event")
        ecs["event"]["severity"] = 50
        return ecs
