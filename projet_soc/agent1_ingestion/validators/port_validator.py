from typing import Any, Optional; from dataclasses import dataclass
@dataclass
class PortValidationResult:
    is_valid: bool; original_value: str; normalized_value: Optional[int]; port_category: Optional[str]; common_service: Optional[str]; error_message: Optional[str]

class PortValidator:
    MIN_PORT, MAX_PORT = 0, 65535
    def validate(self, value: Any) -> PortValidationResult:
        orig = str(value)
        if value is None: return PortValidationResult(False, orig, None, None, None, "None")
        try: p = int(value)
        except: return PortValidationResult(False, orig, None, None, None, "Not int")
        if p < self.MIN_PORT or p > self.MAX_PORT: return PortValidationResult(False, orig, None, None, None, "Out of range")
        cat = "well-known" if p <= 1023 else ("registered" if p <= 49151 else "dynamic")
        return PortValidationResult(True, orig, p, cat, None, None)
    def normalize(self, value: Any) -> Optional[int]:
        r = self.validate(value); return r.normalized_value if r.is_valid else None

port_validator = PortValidator()
