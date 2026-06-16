from typing import Dict, Optional; import sys, os, logging
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parsers.base_parser import BaseParser
logger = logging.getLogger(__name__)
class EDRIDSParser(BaseParser):
    TIMESTAMP_FIELDS = ["timestamp", "time", "event_timestamp"]

    # Aliases CIC-IDS2017 → champs ECS (clés normalisées sans espaces/casse)
    _CIC_ALIASES = {
        "sourceip":      ("source",      "ip"),
        "destinationip": ("destination", "ip"),
        "sourceport":    ("source",      "port"),
        "destinationport": ("destination", "port"),
    }

    def _normalize_key(self, key: str) -> str:
        return key.lower().replace(" ", "").replace("_", "").replace(".", "")

    def _map_cic_fields(self, raw_record: Dict, ecs: Dict) -> None:
        """Mappe les colonnes CIC-IDS2017 (avec espaces) vers ECS."""
        for key, value in raw_record.items():
            nk = self._normalize_key(key)
            if nk in self._CIC_ALIASES and value:
                section, field = self._CIC_ALIASES[nk]
                ecs[section][field] = str(value).strip()

    def parse_record(self, raw_record: Dict) -> Optional[Dict]:
        ecs = {"source": {}, "destination": {}, "network": {}, "event": {}, "threat": {}, "user": {}, "host": {}, "file": {}, "process": {}}
        ecs["@timestamp"], _ = self._normalize_timestamp(raw_record)

        # Mapping générique (src_ip, dst_ip, etc.)
        if self._map_field(raw_record, "src_ip"): ecs["source"]["ip"] = str(self._map_field(raw_record, "src_ip"))
        if self._map_field(raw_record, "dst_ip"): ecs["destination"]["ip"] = str(self._map_field(raw_record, "dst_ip"))
        if self._map_field(raw_record, "src_port"): ecs["source"]["port"] = self._map_field(raw_record, "src_port")
        if self._map_field(raw_record, "dst_port"): ecs["destination"]["port"] = self._map_field(raw_record, "dst_port")
        if self._map_field(raw_record, "protocol"): ecs["network"]["protocol"] = str(self._map_field(raw_record, "protocol"))

        # Mapping spécifique CIC-IDS2017 (colonnes avec espaces : "Source IP", etc.)
        self._map_cic_fields(raw_record, ecs)

        # network.bytes et network.packets depuis CIC-IDS2017
        fwd_bytes = raw_record.get("Total Length of Fwd Packets") or raw_record.get("TotalLengthofFwdPackets")
        bwd_bytes = raw_record.get("Total Length of Bwd Packets") or raw_record.get("TotalLengthofBwdPackets")
        fwd_pkts  = raw_record.get("Total Fwd Packets") or raw_record.get("TotalFwdPackets")
        bwd_pkts  = raw_record.get("Total Backward Packets") or raw_record.get("TotalBackwardPackets")
        try:
            if fwd_bytes or bwd_bytes:
                ecs["network"]["bytes"] = float(fwd_bytes or 0) + float(bwd_bytes or 0)
            if fwd_pkts or bwd_pkts:
                ecs["network"]["packets"] = float(fwd_pkts or 0) + float(bwd_pkts or 0)
        except (ValueError, TypeError):
            pass

        ecs["event"]["category"] = "intrusion_detection"
        ecs["event"]["action"] = "edr_ids_event"
        ecs["event"]["severity"] = 75
        ecs["threat"]["confidence"] = 70.0
        ecs["_raw"] = raw_record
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
