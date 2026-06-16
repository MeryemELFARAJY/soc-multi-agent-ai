from typing import Dict, Any, Optional; import re, logging
from enrichers.mitre_mapper import mitre_mapper
logger = logging.getLogger(__name__)

class ThreatEnricher:
    def enrich(self, record: Dict) -> Dict:
        itype = self._detect_indicator_type(record)
        ivalue = self._extract_indicator_value(record, itype)
        mitre_mappings = mitre_mapper.map_from_log(record)
        tactics = list(set(m.tactic for m in mitre_mappings if m.tactic))
        techniques = list(set(m.technique for m in mitre_mappings if m.technique))
        tech_ids = list(set(m.technique_id for m in mitre_mappings if m.technique_id))
        confidence = self._calculate_confidence(record, mitre_mappings)
        if "threat" not in record: record["threat"] = {}
        if not record["threat"].get("indicator"): record["threat"]["indicator"] = {"type": itype, "value": ivalue}
        if not record["threat"].get("mitre"): record["threat"]["mitre"] = {"tactic": tactics, "technique": techniques, "technique_id": tech_ids}
        if not record["threat"].get("confidence"): record["threat"]["confidence"] = confidence
        return record

    def _detect_indicator_type(self, record: Dict) -> str:
        val = self._get_val(record, "threat.indicator.value")
        if not val: val = self._get_val(record, "source.ip") or self._get_val(record, "destination.ip")
        if not val: return "unknown"
        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', str(val)): return "ip"
        if re.match(r'^[a-fA-F0-9]{32,64}$', str(val)): return "hash"
        if "@" in str(val): return "email"
        return "unknown"

    def _extract_indicator_value(self, record: Dict, itype: str) -> Optional[str]:
        if itype == "ip": return self._get_val(record, "source.ip") or self._get_val(record, "destination.ip")
        if itype == "email": return self._get_val(record, "user.name")
        return self._get_val(record, "threat.indicator.value")

    def _calculate_confidence(self, record: Dict, mappings) -> float:
        conf = 0.0
        sev = self._get_val(record, "event.severity")
        if sev:
            try: conf += min(int(sev) / 100 * 30, 30)
            except: pass
        if mappings: conf += max(m.confidence for m in mappings) * 0.4
        return min(conf + 20, 100.0)

    def _get_val(self, data: Dict, path: str) -> Optional[Any]:
        curr = data
        for k in path.split('.'):
            if isinstance(curr, dict) and k in curr: curr = curr[k]
            else: return None
        return curr

threat_enricher = ThreatEnricher()
