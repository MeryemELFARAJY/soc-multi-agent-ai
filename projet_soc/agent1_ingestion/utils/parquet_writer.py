"""
Parquet Writer Utility
Sauvegarde des logs normalisés en format Parquet avec compression Snappy
"""

import pyarrow as pa
import pyarrow.parquet as pq
from pathlib import Path
from typing import Dict, List, Any, Optional
from datetime import datetime
import logging

logger = logging.getLogger(__name__)

# Schéma PyArrow pour les logs ECS
ECS_SCHEMA = pa.schema([
    pa.field('log_id', pa.string(), nullable=False),
    pa.field('@timestamp', pa.string(), nullable=False),
    pa.field('source.ip', pa.string(), nullable=True),
    pa.field('source.port', pa.int32(), nullable=True),
    pa.field('source.domain', pa.string(), nullable=True),
    pa.field('destination.ip', pa.string(), nullable=True),
    pa.field('destination.port', pa.int32(), nullable=True),
    pa.field('destination.domain', pa.string(), nullable=True),
    pa.field('network.protocol', pa.string(), nullable=True),
    pa.field('network.bytes', pa.int64(), nullable=True),
    pa.field('network.packets', pa.int32(), nullable=True),
    pa.field('network.direction', pa.string(), nullable=True),
    pa.field('event.category', pa.string(), nullable=True),
    pa.field('event.action', pa.string(), nullable=True),
    pa.field('event.outcome', pa.string(), nullable=True),
    pa.field('event.severity', pa.int32(), nullable=True),
    pa.field('event.risk_score', pa.float32(), nullable=True),
    pa.field('user.name', pa.string(), nullable=True),
    pa.field('user.domain', pa.string(), nullable=True),
    pa.field('user.id', pa.string(), nullable=True),
    pa.field('host.name', pa.string(), nullable=True),
    pa.field('host.ip', pa.string(), nullable=True),
    pa.field('host.os.name', pa.string(), nullable=True),
    pa.field('file.name', pa.string(), nullable=True),
    pa.field('file.hash.md5', pa.string(), nullable=True),
    pa.field('file.hash.sha256', pa.string(), nullable=True),
    pa.field('file.size', pa.int64(), nullable=True),
    pa.field('process.name', pa.string(), nullable=True),
    pa.field('process.pid', pa.int32(), nullable=True),
    pa.field('process.command_line', pa.string(), nullable=True),
    pa.field('threat.mitre.tactic', pa.string(), nullable=True),
    pa.field('threat.mitre.technique', pa.string(), nullable=True),
    pa.field('threat.mitre.technique_id', pa.string(), nullable=True),
    pa.field('threat.indicator.type', pa.string(), nullable=True),
    pa.field('threat.indicator.value', pa.string(), nullable=True),
    pa.field('threat.confidence', pa.float32(), nullable=True),
    pa.field('source_original.tool', pa.string(), nullable=False),
    pa.field('source_original.format', pa.string(), nullable=True),
    pa.field('source_original.filename', pa.string(), nullable=True),
    pa.field('source_original.raw_log', pa.string(), nullable=True),
    pa.field('ingestion_timestamp', pa.string(), nullable=False),
    pa.field('validation_passed', pa.bool_(), nullable=False),
    pa.field('validation_errors', pa.string(), nullable=True),
])


class ParquetWriter:
    def __init__(self, output_path: str = "./output/agent1_parsed", compression: str = "snappy", row_group_size: int = 100000):
        self.output_path = Path(output_path)
        self.compression = compression
        self.row_group_size = row_group_size
        self._buffer = []
        self._file_counter = 0
        self._total_records = 0
        self.output_path.mkdir(parents=True, exist_ok=True)

    def add_record(self, record: Dict[str, Any]) -> None:
        self._buffer.append(self._flatten_record(record))
        if len(self._buffer) >= self.row_group_size:
            self.flush()

    def flush(self, partition_by: Optional[List[str]] = None) -> Optional[str]:
        if not self._buffer:
            return None
        self._file_counter += 1
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"logs_{timestamp}_{self._file_counter}.parquet"
        filepath = self.output_path / filename
        self._write_parquet_file(self._buffer, filepath)
        self._total_records += len(self._buffer)
        logger.info(f"Flushed {len(self._buffer)} records to Parquet")
        self._buffer = []
        return str(filepath)

    def _write_parquet_file(self, records: List[Dict], filepath: Path) -> None:
        table_data = {field.name: [] for field in ECS_SCHEMA}
        for record in records:
            for field in ECS_SCHEMA:
                value = record.get(field.name)
                if value is None:
                    table_data[field.name].append(None)
                elif field.type == pa.int32() or field.type == pa.int64():
                    try: table_data[field.name].append(int(value))
                    except: table_data[field.name].append(None)
                elif field.type == pa.float32():
                    try: table_data[field.name].append(float(value))
                    except: table_data[field.name].append(None)
                elif field.type == pa.bool_():
                    table_data[field.name].append(bool(value))
                else:
                    table_data[field.name].append(str(value) if value is not None else None)
                    
        arrays = []
        for field in ECS_SCHEMA:
            try:
                arrays.append(pa.array(table_data[field.name], type=field.type))
            except:
                arrays.append(pa.nulls(len(table_data[field.name]), type=field.type))
                
        table = pa.Table.from_arrays(arrays, schema=ECS_SCHEMA)
        pq.write_table(table, filepath, compression=self.compression)

    def _flatten_record(self, record: Dict) -> Dict:
        flat = {}
        for key, value in record.items():
            if isinstance(value, dict):
                for subkey, subvalue in value.items():
                    flat[f"{key}.{subkey}"] = subvalue
                    if isinstance(subvalue, dict):
                        for subsubkey, subsubvalue in subvalue.items():
                            flat[f"{key}.{subkey}.{subsubkey}"] = subsubvalue
            elif isinstance(value, list):
                flat[key] = str(value)
            else:
                flat[key] = value
        return flat

    def get_statistics(self) -> Dict:
        return {
            "total_records_written": self._total_records,
            "files_created": self._file_counter,
            "output_path": str(self.output_path),
            "compression": self.compression
        }

    def close(self):
        if self._buffer:
            self.flush()
