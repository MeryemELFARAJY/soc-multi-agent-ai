from datetime import datetime, timezone; from typing import Optional, Tuple; from dateutil import parser as dup; import logging
logger = logging.getLogger(__name__)

class TimestampNormalizer:
    def __init__(self, default_timezone: str = "UTC"): self.default_tz = None
    def normalize(self, value, assume_timezone: str = None) -> Tuple[Optional[str], Optional[str]]:
        if value is None: return None, "None"
        try:
            dt = self._parse(value)
            if dt is None: return None, "Parse failed"
            if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
            else: dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond//1000:03d}Z", None
        except Exception as e: return None, str(e)

    def _parse(self, value):
        if isinstance(value, datetime): return value
        val_str = str(value).strip()
        if not val_str: return None
        try:
            num = float(val_str)
            if num > 1e12: dt = datetime.fromtimestamp(num / 1000, tz=timezone.utc)
            else: dt = datetime.fromtimestamp(num, tz=timezone.utc)
            if 1970 < dt.year < 2100: return dt
        except: pass
        try:
            dt = dup.parse(val_str, fuzzy=True)
            return dt
        except: return None

timestamp_normalizer = TimestampNormalizer()
