"""
Deduplication Utility
Génération d'ID unique via hash MD5 pour déduplication
"""

import hashlib
import json
from typing import Dict, Any, Optional
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class LogDeduplicator:
    """
    Générateur d'ID unique pour les logs basé sur MD5
    Utilise les champs clés pour créer un hash stable
    """
    
    PRIMARY_HASH_FIELDS = [
        "@timestamp", "source.ip", "destination.ip",
        "source.port", "destination.port", "network.protocol",
        "event.action", "user.name"
    ]
    
    SECONDARY_HASH_FIELDS = [
        "host.name", "event.category", "process.name", "file.name"
    ]
    
    def __init__(self, seen_cache_size: int = 100000):
        self._seen_hashes = set()
        self._cache_size = seen_cache_size
        self._duplicate_count = 0
        self._total_count = 0
        
    def generate_log_id(self, record: Dict[str, Any]) -> str:
        """Génère un ID unique pour le log via MD5"""
        hash_values = []
        
        for field in self.PRIMARY_HASH_FIELDS:
            value = self._get_nested_value(record, field)
            if value is not None:
                hash_values.append(f"{field}={value}")
                
        for field in self.SECONDARY_HASH_FIELDS:
            value = self._get_nested_value(record, field)
            if value is not None:
                hash_values.append(f"{field}={value}")
                
        if not hash_values:
            hash_string = json.dumps(record, sort_keys=True, default=str)
        else:
            hash_string = "|".join(sorted(hash_values))
            
        log_id = hashlib.md5(hash_string.encode('utf-8')).hexdigest()
        return log_id
        
    def is_duplicate(self, record: Dict[str, Any]) -> tuple:
        """Vérifie si le log est un duplicata"""
        self._total_count += 1
        log_id = self.generate_log_id(record)
        
        if log_id in self._seen_hashes:
            self._duplicate_count += 1
            return True, log_id
            
        if len(self._seen_hashes) >= self._cache_size:
            to_remove = list(self._seen_hashes)[:self._cache_size // 10]
            for item in to_remove:
                self._seen_hashes.discard(item)
                
        self._seen_hashes.add(log_id)
        return False, log_id
        
    def _get_nested_value(self, data: Dict, path: str) -> Optional[Any]:
        """Récupère une valeur nested (ex: 'source.ip')"""
        keys = path.split('.')
        current = data
        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return None
        return current
        
    def get_statistics(self) -> Dict:
        """Retourne les statistiques de déduplication"""
        return {
            "total_processed": self._total_count,
            "duplicates_found": self._duplicate_count,
            "unique_records": self._total_count - self._duplicate_count,
            "duplicate_rate": (
                self._duplicate_count / self._total_count * 100 
                if self._total_count > 0 else 0
            ),
            "cache_size": len(self._seen_hashes)
        }
        
    def reset(self):
        """Réinitialise le déduplicateur"""
        self._seen_hashes.clear()
        self._duplicate_count = 0
        self._total_count = 0


def generate_content_hash(raw_content: str, timestamp: str = None) -> str:
    """Génère un hash basé sur le contenu brut"""
    if timestamp:
        content = f"{timestamp}|{raw_content}"
    else:
        content = raw_content
    return hashlib.md5(content.encode('utf-8')).hexdigest()
