import os
import sys
import yaml
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from utils.file_discovery import FileDiscovery
from utils.deduplication import LogDeduplicator
from utils.parquet_writer import ParquetWriter
from parsers.darkweb_parser import DarkWebParser
from parsers.breach_parser import BreachParser
from parsers.cti_parser import CTIParser
from parsers.splunk_parser import SplunkParser
from parsers.qradar_parser import QRadarParser
from parsers.sentinel_parser import SentinelParser
from parsers.elastic_parser import ElasticParser
from parsers.logrhythm_parser import LogRhythmParser
from parsers.edr_ids_parser import EDRIDSParser

log_dir = os.path.join(BASE_DIR, "logs")
output_dir = os.path.join(BASE_DIR, "output", "agent1_parsed")

os.makedirs(log_dir, exist_ok=True)
os.makedirs(output_dir, exist_ok=True)

log_path = os.path.join(log_dir, "agent1_ingestion.log")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(log_path, mode="a")
    ]
)

logger = logging.getLogger(__name__)

class Agent1Ingestion:

    PARSER_MAP = {
        "dark_web": DarkWebParser,
        "breach_db": BreachParser,
        "cti": CTIParser,
        "siem": ElasticParser,
        "edr_ids": EDRIDSParser,
        "logrhythm": LogRhythmParser,
    }

    def __init__(self, config_path: str):
        with open(config_path, "r", encoding="utf-8") as f:
            self.config = yaml.safe_load(f)

        self.deduplicator = LogDeduplicator(seen_cache_size=500000)

        self.parquet_writer = ParquetWriter(
            output_path=output_dir,
            compression=self.config["output"]["compression"],
            row_group_size=self.config["output"]["row_group_size"]
        )

        self._stats = {
            "valid": 0,
            "invalid": 0,
            "duplicates": 0
        }

    def run(self) -> Dict:
        logger.info("=" * 60)
        logger.info("AGENT 1 - DATA INGESTION")
        logger.info("=" * 60)

        data_base = os.path.join(BASE_DIR, "datas")
        discovery = FileDiscovery(base_path=data_base)
        all_files = discovery.discover_all()

        logger.info(f"Sources trouvées: {len(all_files)}")

        for source_name, source_config in self.config["sources"].items():
            self._process_source(source_name, source_config, all_files)

        self.parquet_writer.flush()

        logger.info(f"FIN - Valides: {self._stats['valid']} | Dupliqués: {self._stats['duplicates']}")
        return self._stats

    def _process_source(self, source_name, source_config, all_files):
        dir_name = Path(source_config["directory"]).name.lower()
        parser_class = self.PARSER_MAP.get(self._map_source_name(dir_name))

        if not parser_class:
            return

        files = []
        for disc_name, disc_files in all_files.items():
            if disc_name.lower() == dir_name:
                files = disc_files
                break

        if not files:
            return

        logger.info(f"Traitement {source_name} ({len(files)} fichiers)")

        parser = parser_class(
            source_name=source_name,
            deduplicator=self.deduplicator,
            strict_mode=False
        )

        for file_info in files:
            try:
                for record in parser.parse_file(file_info):
                    self.parquet_writer.add_record(record)

                stats = parser.get_statistics()

                self._stats["valid"] += stats["valid"]
                self._stats["invalid"] += stats["invalid"]
                self._stats["duplicates"] += stats["duplicates"]

                logger.info(f"OK {file_info.path.name}")

            except Exception as e:
                logger.error(f"ERREUR {file_info.path.name}: {e}")

    def _map_source_name(self, dir_name):
        mapping = {
            "dark_web": "dark_web",
            "breach_db": "breach_db",
            "cti": "cti",
            "siem": "siem",
            "edr - ids": "edr_ids",
            "logrhythm": "logrhythm"
        }
        return mapping.get(dir_name.lower(), dir_name.lower())

def main():
    config_path = os.path.join(BASE_DIR, "config", "sources_config.yaml")
    agent = Agent1Ingestion(config_path=config_path)
    agent.run()

if __name__ == "__main__":
    main()
