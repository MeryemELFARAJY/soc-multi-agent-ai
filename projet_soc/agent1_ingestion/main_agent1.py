import os
import sys
import subprocess
import urllib.request
import urllib.error
import json
import yaml
import logging
from datetime import date, datetime
from pathlib import Path
from typing import Dict, Optional

# Générer le chemin absolu du dossier du script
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

# Chemins absolus pour les logs et output
log_path = os.path.join(BASE_DIR, "logs", "agent1_ingestion.log")
os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, "output", "agent1_parsed"), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(log_path, mode='a')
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
        with open(config_path, 'r', encoding='utf-8') as f:
            self.config = yaml.safe_load(f)
        self.deduplicator = LogDeduplicator(seen_cache_size=500000)
        self.parquet_writer = ParquetWriter(
            output_path=os.path.join(BASE_DIR, "output", "agent1_parsed"),
            compression=self.config["output"]["compression"],
            row_group_size=self.config["output"]["row_group_size"]
        )
        self._stats = {"valid": 0, "invalid": 0, "duplicates": 0, "by_source": {}}

    def run(self) -> Dict:
        logger.info("============================================================")
        logger.info("AGENT 1 - DATA INGESTION ET PARSING ECS")
        logger.info("============================================================")

        data_base = os.path.join(BASE_DIR, "datas")
        discovery = FileDiscovery(base_path=data_base)
        all_files = discovery.discover_all()
        logger.info(f"Discovery: {len(all_files)} sources trouvees")

        for source_name, source_config in self.config["sources"].items():
            self._process_source(source_name, source_config, all_files)

        self.parquet_writer.flush()
        logger.info(f"FIN - Valides: {self._stats['valid']}, Dupliques: {self._stats['duplicates']}")

        # ── Compaction + notification automatique de l'Agent 2 ──
        consolidated = self._compact_output()
        if consolidated:
            self._stats['consolidated_path'] = consolidated
            # Auto-trigger disabled: pipeline.py handles Agent 2 launch on merged data
            # self._notify_agent2(consolidated)

        return self._stats

    # ── Compaction des micro-parquets ─────────────────────────
    def _compact_output(self) -> Optional[str]:
        """
        Consolide output/agent1_parsed → output/agent1_consolidated/logs_YYYYMMDD.parquet
        via compact_parquet.py.  Retourne le chemin du fichier consolidé, ou None si échec.
        """
        source_dir = os.path.join(BASE_DIR, "output", "agent1_parsed")
        dest_dir   = os.path.join(BASE_DIR, "output", "agent1_consolidated")
        compact_script = os.path.join(BASE_DIR, "compact_parquet.py")

        if not os.path.exists(compact_script):
            logger.warning("compact_parquet.py introuvable — compaction ignorée.")
            return None

        logger.info("=" * 60)
        logger.info("AGENT 1 — Compaction des micro-parquets")
        logger.info(f"  Source : {source_dir}")
        logger.info(f"  Dest   : {dest_dir}")
        logger.info("=" * 60)

        result = subprocess.run(
            [sys.executable, compact_script,
             "--source", source_dir,
             "--dest",   dest_dir,
             "--force"],           # --force pour inclure la date du jour
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        if result.stdout:
            for line in result.stdout.strip().splitlines():
                logger.info("[compact] %s", line)
        if result.stderr:
            for line in result.stderr.strip().splitlines():
                logger.warning("[compact] %s", line)

        if result.returncode != 0:
            logger.error("Compaction échouée (code=%d).", result.returncode)
            return None

        today = date.today().strftime("%Y%m%d")
        consolidated = os.path.join(dest_dir, f"logs_{today}.parquet")
        if not os.path.exists(consolidated):
            logger.error("Fichier consolidé introuvable après compaction : %s", consolidated)
            return None

        logger.info("Compaction OK → %s", consolidated)
        return consolidated

    # ── Notification Agent 2 ──────────────────────────────────
    def _notify_agent2(self, parquet_path: str) -> None:
        """
        Notifie Agent 2 que le fichier Parquet est prêt.

        Mode Docker  : POST HTTP vers AGENT2_URL/api/v1/trigger (env AGENT2_URL défini)
        Mode local   : subprocess.Popen (Agent 2 tourne en arrière-plan)
        Fallback     : si le POST échoue, bascule automatiquement en subprocess.
        """
        agent2_url = os.getenv("AGENT2_URL", "").strip()

        if agent2_url:
            logger.info("Notification Agent 2 via HTTP (%s)...", agent2_url)
            if self._post_to_agent2(agent2_url, parquet_path):
                return
            logger.warning("POST échoué — bascule en mode subprocess.")

        self._launch_agent2_subprocess(parquet_path)

    def _post_to_agent2(self, agent2_url: str, parquet_path: str) -> bool:
        """POST /api/v1/trigger sur l'API Agent 2 (Docker). Retourne True si succès."""
        url     = agent2_url.rstrip("/") + "/api/v1/trigger"
        # ⚠ Le champ s'appelle "input_file" dans TriggerRequest (api_server.py)
        payload = json.dumps({"input_file": parquet_path, "max_rows": 0}).encode("utf-8")
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                logger.info("Agent 2 notifié (HTTP %d).", resp.status)
                return True
        except urllib.error.URLError as exc:
            logger.warning("POST Agent 2 échoué : %s", exc)
            return False

    def _launch_agent2_subprocess(self, parquet_path: str) -> None:
        """Lance preprocessing_pipeline.py en arrière-plan (mode local)."""
        agent2_script = os.path.normpath(
            os.path.join(BASE_DIR, "..", "agent2_cleaning", "preprocessing_pipeline.py")
        )
        if not os.path.exists(agent2_script):
            logger.error("Script Agent 2 introuvable : %s", agent2_script)
            return

        cmd = [sys.executable, agent2_script,
               "--input",    parquet_path,
               "--max-rows", "0"]
        logger.info("=" * 60)
        logger.info("AGENT 1 → AGENT 2 : démarrage automatique")
        logger.info("  Commande : %s", " ".join(cmd))
        logger.info("=" * 60)

        kwargs = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

        proc = subprocess.Popen(cmd, **kwargs)
        logger.info("Agent 2 démarré en arrière-plan (PID=%d).", proc.pid)

    def _process_source(self, source_name, source_config, all_files):
        dir_name = Path(source_config["directory"]).name.lower()
        parser_class = self.PARSER_MAP.get(self._map_source_name(dir_name))
        if not parser_class: return
        
        files = []
        for disc_name, disc_files in all_files.items():
            if disc_name.lower() == dir_name:
                files = disc_files
                break
        if not files: return
        
        logger.info(f"-- Traitement {source_name} ({len(files)} fichiers) --")
        parser = parser_class(source_name=source_name, deduplicator=self.deduplicator, strict_mode=False)
        
        for file_info in files:
            try:
                for record in parser.parse_file(file_info):
                    self.parquet_writer.add_record(record)
                p = parser.get_statistics()
                self._stats["valid"] += p["valid"]
                self._stats["invalid"] += p["invalid"]
                self._stats["duplicates"] += p["duplicates"]
                logger.info(f"   OK {file_info.path.name}")
            except Exception as e:
                logger.error(f"   ERREUR {file_info.path.name}: {e}")

    def _map_source_name(self, dir_name):
        mapping = {"dark_web": "dark_web", "breach_db": "breach_db", "cti": "cti", "siem": "siem", "edr - ids": "edr_ids", "logrhythm": "logrhythm"}
        return mapping.get(dir_name.lower(), dir_name.lower())

def main():
    config_path = os.path.join(BASE_DIR, "config", "sources_config.yaml")
    agent = Agent1Ingestion(config_path=config_path)
    agent.run()

if __name__ == "__main__":
    main()
