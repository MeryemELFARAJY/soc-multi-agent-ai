from typing import Dict, Optional; import sys, os, logging
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parsers.base_parser import BaseParser
logger = logging.getLogger(__name__)
class EDRIDSParser(BaseParser):
    TIMESTAMP_FIELDS = ["timestamp", "time", "event_timestamp"]
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {"source": {}, "destination": {}, "network": {}, "event": {}, "threat": {}, "user": {}, "host": {}, "file": {}, "process": {}}
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)
        if self._map_field(raw_record, "src_ip"): ecs["source"]["ip"] = str(self._map_field(raw_record, "src_ip"))
        if self._map_field(raw_record, "dst_ip"): ecs["destination"]["ip"] = str(self._map_field(raw_record, "dst_ip"))
        if self._map_field(raw_record, "src_port"): ecs["source"]["port"] = self._map_field(raw_record, "src_port")
        if self._map_field(raw_record, "dst_port"): ecs["destination"]["port"] = self._map_field(raw_record, "dst_port")
        if self._map_field(raw_record, "protocol"): ecs["network"]["protocol"] = str(self._map_field(raw_record, "protocol"))
        ecs["event"]["category"] = "intrusion_detection"
        ecs["event"]["action"] = "edr_ids_event"
        ecs["event"]["severity"] = 75
        ecs["threat"]["confidence"] = 70.0
        return ecs
class LogRhythmParser(BaseParser):
    TIMESTAMP_FIELDS = ["dtg", "date", "time"]
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {"source": {}, "destination": {}, "network": {}, "event": {}, "threat": {}, "user": {}, "host": {}, "file": {}, "process": {}}
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)
        if self._map_field(raw_record, "SrcIP"): ecs["source"]["ip"] = str(self._map_field(raw_record, "SrcIP"))
        if self._map_field(raw_record, "DstIP"): ecs["destination"]["ip"] = str(self._map_field(raw_record, "DstIP"))
        if self._map_field(raw_record, "SrcPort"): ecs["source"]["port"] = self._map_field(raw_record, "SrcPort")
        if self._map_field(raw_record, "DstPort"): ecs["destination"]["port"] = self._map_field(raw_record, "DstPort")
        if self._map_field(raw_record, "Proto"): ecs["network"]["protocol"] = str(self._map_field(raw_record, "Proto"))
        ecs["event"]["category"] = "network"
        ecs["event"]["action"] = "logrhythm_event"
        ecs["event"]["severity"] = 50
        return ecs
