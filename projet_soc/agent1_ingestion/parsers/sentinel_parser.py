from typing import Dict, Optional
import sys
import os
import logging

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from parsers.base_parser import BaseParser

logger = logging.getLogger(__name__)

class SentinelParser(BaseParser):
    TIMESTAMP_FIELDS = ["TimeGenerated", "time", "timestamp", "datetime", "_time"]
    
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {
            "source": {}, "destination": {}, "network": {},
            "event": {}, "threat": {}, "user": {}, "host": {},
            "file": {}, "process": {}
        }
        
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)
        
        src_ip = self._map_field(raw_record, "SrcIp") or self._map_field(raw_record, "src_ip")
        if src_ip:
            ecs["source"]["ip"] = str(src_ip)
            
        dst_ip = self._map_field(raw_record, "DstIp") or self._map_field(raw_record, "dst_ip")
        if dst_ip:
            ecs["destination"]["ip"] = str(dst_ip)
        
        src_port = self._map_field(raw_record, "SrcPort") or self._map_field(raw_record, "src_port")
        if src_port:
            ecs["source"]["port"] = src_port
            
        dst_port = self._map_field(raw_record, "DstPort") or self._map_field(raw_record, "dst_port")
        if dst_port:
            ecs["destination"]["port"] = dst_port
        
        protocol = self._map_field(raw_record, "Protocol")
        if protocol:
            ecs["network"]["protocol"] = str(protocol)
        
        user = self._map_field(raw_record, "SubjectUserName") or self._map_field(raw_record, "user")
        if user:
            ecs["user"]["name"] = str(user)
        
        host = self._map_field(raw_record, "Computer") or self._map_field(raw_record, "host")
        if host:
            ecs["lost"]["name"] = str(host)
        
        action = self._map_field(raw_record, "Activity") or self._map_field(raw_record, "action")
        ecs["event"]["action"] = str(action) if action else "sentinel_event"
        
        ecs["event"]["category"] = "network"
        ecs["event"]["severity"] = 50
        
        return ecs
