import re; from typing import Any, Optional; from dataclasses import dataclass
@dataclass
class ValidationResult:
    is_valid: bool; original_value: str; normalized_value: Optional[str]; ip_version: Optional[int]; error_message: Optional[str]
    @property
    def is_private(self) -> Optional[bool]:
        if not self.is_valid or self.ip_version != 4: return None
        try:
            p = [int(x) for x in self.normalized_value.split('.')]
            if p[0] == 10 or (p[0] == 172 and 16 <= p[1] <= 31) or (p[0] == 192 and p[1] == 168) or p[0] == 127: return True
        except: pass
        return False

class IPValidator:
    IPV4_PATTERN = re.compile(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$')
    def validate(self, value: Any) -> ValidationResult:
        if value is None: return ValidationResult(False, str(value), None, None, "None")
        ip_str = str(value).strip()
        if not ip_str: return ValidationResult(False, ip_str, None, None, "Empty")
        if self.IPV4_PATTERN.match(ip_str):
            return ValidationResult(True, ip_str, ip_str, 4, None)
        return ValidationResult(False, ip_str, None, None, "Invalid IP")
    def normalize(self, value: Any) -> Optional[str]:
        r = self.validate(value); return r.normalized_value if r.is_valid else None

ip_validator = IPValidator()
