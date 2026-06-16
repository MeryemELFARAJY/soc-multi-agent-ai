"""
File Discovery Utility
Découverte automatique des fichiers sans connaissance préalable des noms
"""

import os
import fnmatch
from pathlib import Path
from typing import List, Dict, Optional, Generator
from dataclasses import dataclass, field
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


@dataclass
class DiscoveredFile:
    """Représente un fichier découvert"""
    path: Path
    extension: str
    size_bytes: int
    modified_time: datetime
    source_type: str
    encoding: Optional[str] = None
    
    @property
    def size_mb(self) -> float:
        return self.size_bytes / (1024 * 1024)


class FileDiscovery:
    """
    Découverte automatique des fichiers de logs par type d'extension
    Supporte: .json, .csv, .txt, .log, .xml, .cef
    """
    
    SUPPORTED_EXTENSIONS = {
        '.json': 'json',
        '.csv': 'csv', 
        '.txt': 'text',
        '.log': 'log',
        '.xml': 'xml',
        '.cef': 'cef',
        '.syslog': 'syslog'
    }
    
    def __init__(self, base_path: str = "./data"):
        self.base_path = Path(base_path)
        self._discovered_files: Dict[str, List[DiscoveredFile]] = {}
        
    def discover_all(self, patterns: List[str] = None) -> Dict[str, List[DiscoveredFile]]:
        if patterns is None:
            patterns = ["*.json", "*.csv", "*.txt", "*.log", "*.xml", "*.cef"]
            
        if not self.base_path.exists():
            logger.warning(f"Base path does not exist: {self.base_path}")
            return self._discovered_files
            
        for source_dir in self.base_path.iterdir():
            if source_dir.is_dir():
                source_name = source_dir.name.lower()
                self._discovered_files[source_name] = []
                
                for pattern in patterns:
                    for file_path in source_dir.glob(pattern):
                        if file_path.is_file():
                            discovered = self._create_discovered_file(file_path, source_name)
                            if discovered:
                                self._discovered_files[source_name].append(discovered)
                                
                self._discovered_files[source_name].sort(key=lambda x: x.modified_time, reverse=True)
                logger.info(f"Discovered {len(self._discovered_files[source_name])} files for source: {source_name}")
                
        return self._discovered_files
    
    def _create_discovered_file(self, file_path: Path, source_type: str) -> Optional[DiscoveredFile]:
        try:
            stat = file_path.stat()
            extension = file_path.suffix.lower()
            if extension not in self.SUPPORTED_EXTENSIONS:
                return None
            return DiscoveredFile(
                path=file_path,
                extension=extension,
                size_bytes=stat.st_size,
                modified_time=datetime.fromtimestamp(stat.st_mtime),
                source_type=source_type
            )
        except Exception as e:
            logger.error(f"Error discovering file {file_path}: {e}")
            return None
    
    def get_statistics(self) -> Dict:
        stats = {"total_sources": len(self._discovered_files), "total_files": 0, "total_size_mb": 0.0, "by_source": {}}
        for source, files in self._discovered_files.items():
            stats["total_files"] += len(files)
            stats["by_source"][source] = {"count": len(files), "size_mb": sum(f.size_mb for f in files)}
            for f in files:
                stats["total_size_mb"] += f.size_mb
        return stats


class FileReader:
    """Lecteur universel pour différents formats de fichiers"""
    
    def __init__(self, encoding: str = 'utf-8', fallback_encodings: List[str] = None):
        self.encoding = encoding
        self.fallback_encodings = fallback_encodings or ['latin-1', 'cp1252', 'iso-8859-1', 'ascii']
        
    def detect_encoding(self, file_path: Path) -> str:
        try:
            import chardet
            with open(file_path, 'rb') as f:
                raw_data = f.read(10000)
                result = chardet.detect(raw_data)
                if result['confidence'] > 0.7:
                    return result['encoding']
        except Exception:
            pass
        return self.encoding
        
    def read_file(self, file_info: DiscoveredFile) -> Generator[Dict, None, None]:
        encoding = file_info.encoding or self.detect_encoding(file_info.path)
        try:
            if file_info.extension == '.json':
                yield from self._read_json(file_info.path, encoding)
            elif file_info.extension == '.csv':
                yield from self._read_csv(file_info.path, encoding)
            else:
                yield from self._read_text(file_info.path, encoding)
        except UnicodeDecodeError:
            for fallback in self.fallback_encodings:
                try:
                    yield from self._read_text(file_info.path, fallback)
                    break
                except UnicodeDecodeError:
                    continue
                    
    def _read_json(self, file_path: Path, encoding: str) -> Generator[Dict, None, None]:
        import json
        with open(file_path, 'r', encoding=encoding) as f:
            content = f.read().strip()
            if not content:
                return
            try:
                data = json.loads(content)
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict):
                            yield item
                elif isinstance(data, dict):
                    yield data
                return
            except json.JSONDecodeError:
                pass
            for line in content.split('\n'):
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue
                        
    def _read_csv(self, file_path: Path, encoding: str) -> Generator[Dict, None, None]:
        import csv
        with open(file_path, 'r', encoding=encoding, errors='replace') as f:
            sample = f.read(5000)
            f.seek(0)
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=',;\t|')
            except csv.Error:
                dialect = csv.excel
            reader = csv.DictReader(f, dialect=dialect)
            for row in reader:
                yield {k.strip(): v.strip() if v else None for k, v in row.items() if k}
                
    def _read_text(self, file_path: Path, encoding: str) -> Generator[Dict, None, None]:
        with open(file_path, 'r', encoding=encoding, errors='replace') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if line:
                    yield {"_raw": line, "_line_number": line_num, "_source_file": str(file_path.name)}
