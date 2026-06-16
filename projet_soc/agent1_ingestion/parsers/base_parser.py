import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.file_discovery import DiscoveredFile, FileReader
from utils.deduplication import LogDeduplicator
from enrichers.threat_enricher import threat_enricher
from validators.ip_validator import ip_validator
from validators.port_validator import port_validator
from validators.protocol_validator import protocol_validator
from validators.timestamp_normalizer import timestamp_normalizer
from abc import ABC, abstractmethod
from typing import Dict, Optional, Any, Generator
from datetime import datetime
import logging
logger = logging.getLogger(__name__)

class BaseParser(ABC):
    TIMESTAMP_FIELDS = ["@timestamp", "timestamp", "time", "date", "datetime"]
    def __init__(self, source_name: str, deduplicator: LogDeduplicator, strict_mode: bool = False):
        self.source_name = source_name
        self.deduplicator = deduplicator
        self.strict_mode = strict_mode
        self.file_reader = FileReader()
        self._stats = {"total_parsed": 0, "valid": 0, "invalid": 0, "duplicates": 0, "errors": []}

    @abstractmethod
    def parse_record(self, raw_record: Dict) -> Dict: pass

    def parse_file(self, file_info: DiscoveredFile) -> Generator[Dict, None, None]:
        for raw_record in self.file_reader.read_file(file_info):
            try:
                parsed = self.parse_record(raw_record)
                if parsed:
                    parsed = self._add_source_metadata(parsed, file_info)
                    parsed, is_valid = self._validate_fields(parsed)
                    parsed = threat_enricher.enrich(parsed)
                    is_dup, log_id = self.deduplicator.is_duplicate(parsed)
                    parsed["log_id"] = log_id
                    if is_dup:
                        self._stats["duplicates"] += 1
                        continue
                    parsed["ingestion_timestamp"] = datetime.utcnow().isoformat() + "Z"
                    parsed["validation_passed"] = is_valid
                    self._stats["valid"] += 1
                    self._stats["total_parsed"] += 1
                    yield parsed
                else:
                    self._stats["invalid"] += 1
            except Exception as e:
                self._stats["invalid"] += 1

    def _map_field(self, record: Dict, source_field: str) -> Optional[Any]:
        if source_field in record: return record[source_field]
        return self._find_field_by_alias(record, source_field)

    def _find_field_by_alias(self, record: Dict, target_field: str, depth: int = 0) -> Optional[Any]:
        if depth > 3 or not isinstance(record, dict): return None
        for key, value in record.items():
            if key.lower().replace('_','').replace('.','') == target_field.lower().replace('_','').replace('.',''): return value
            if isinstance(value, dict):
                res = self._find_field_by_alias(value, target_field, depth + 1)
                if res is not None: return res
        return None

    def _normalize_timestamp(self, record: Dict) -> tuple:
        for field in self.TIMESTAMP_FIELDS:
            value = self._map_field(record, field)
            if value:
                normalized, error = timestamp_normalizer.normalize(value)
                if normalized: return normalized, field
        return datetime.utcnow().isoformat() + "Z", None

    def _validate_fields(self, record: Dict) -> tuple:
        is_valid = True
        errors = []
        for path in ["source.ip", "destination.ip"]:
            parts = path.split('.')
            if len(parts) == 2 and parts[0] in record and parts[1] in record[parts[0]]:
                res = ip_validator.validate(record[parts[0]][parts[1]])
                if res.is_valid: record[parts[0]][parts[1]] = res.normalized_value
                elif self.strict_mode: record[parts[0]][parts[1]] = None; is_valid = False
        for path in ["source.port", "destination.port"]:
            parts = path.split('.')
            if len(parts) == 2 and parts[0] in record and parts[1] in record[parts[0]]:
                res = port_validator.validate(record[parts[0]][parts[1]])
                if res.is_valid: record[parts[0]][parts[1]] = res.normalized_value
        if "network" in record and "protocol" in record["network"]:
            res = protocol_validator.validate(record["network"]["protocol"])
            record["network"]["protocol"] = res.normalized_value if res.is_valid else "unknown"
        record["validation_errors"] = "; ".join(errors) if errors else None
        return record, is_valid

    def _add_source_metadata(self, record: Dict, file_info: DiscoveredFile) -> Dict:
        if "source_original" not in record: record["source_original"] = {}
        record["source_original"]["tool"] = self.source_name
        record["source_original"]["format"] = file_info.extension.replace('.', '')
        record["source_original"]["filename"] = file_info.path.name
        raw = record.pop("_raw", None)
        if raw: record["source_original"]["raw_log"] = str(raw)[:10000]
        return record

    def get_statistics(self) -> Dict:
        return {"source": self.source_name, **self._stats}
