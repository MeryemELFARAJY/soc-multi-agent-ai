from typing import Dict, Optional
import sys
import os
import logging

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from parsers.base_parser import BaseParser

logger = logging.getLogger(__name__)

class QRadarParser(BaseParser):
    TIMESTAMP_FIELDS = ["devicetime", "date", "time", "timestamp", "createtime"]
    
    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {
            "source": {}, "destination": {}, "network": {},
            "event": {}, "threat": {}, "user": {}, "host": {},
            "file": {}, "process": {}
        }
        
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)
        
        src_ip = self._map_field(raw_record, "sourceip") or self._map_field(raw_record, "source_ip")
        if src_ip:
            ecs["source"]["ip"] = str(src_ip)
            
        dst_ip = self._map_field(raw_record, "destinationip") or self._map_field(raw_record, "destination_ip")
        if dst_ip:
            ecs["destination"]["ip"] = str(dst_ip)
        
        src_port = self._map_field(raw_record, "sourceport") or self._map_field(raw_record, "source_port")
        if src_port:
            ecs["source"]["port"] = src_port
            
        dst_port = self._map_field(raw_record, "destinationport") or self._map_field(raw_record, "destination_port")
        if dst_port:
            ecs["destination"]["port"] = dst_port
            
        protocol = self._map_field(raw_record, "protocol")
        if protocol:
            ecs["network"]["protocol"] = str(protocol)
        
        username = self._map_field(raw_record, "username") or self._map_field(raw_record, "user")
        if username:
            ecs["user"]["name"] = str(username)
            
        hostname = self._map_field(raw_record, "hostname") or self._map_field(raw_record, "host")
        if hostname:
            ecs["host"]["name"] = str(hostname)
            
        ecs["event"]["category"] = "network"
        
        action = self._map_field(raw_record, "cre_eventlist") or self._map_field(raw_record, "eventtype")
        if action:
            ecs["event"]["action"] = str(action)
        else:
            ecs["event"]["action"] = "qradar_event"
        
        severity = self._map_field(raw_record, "severity")
        if severity:
            try:
                ecs["event"]["severity"] = int(float(severity) * 10)
            except (ValueError, TypeError):
                ecs["event"]["severity"] = 50
        else:
            ecs["event"]["severity"] = 50
        
        return ecs
