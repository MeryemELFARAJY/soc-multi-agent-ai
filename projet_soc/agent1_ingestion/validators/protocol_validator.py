from typing import Any, Optional; from dataclasses import dataclass
@dataclass
class ProtocolValidationResult:
    is_valid: bool; original_value: str; normalized_value: Optional[str]; protocol_number: Optional[int]; is_connection_oriented: Optional[bool]; error_message: Optional[str]

PROTOCOLS = {"tcp": {"number": 6, "conn": True}, "udp": {"number": 17, "conn": False}, "icmp": {"number": 1, "conn": False}, "http": {"number": None, "conn": True}, "https": {"number": None, "conn": True}, "dns": {"number": None, "conn": False}}
ALIASES = {"TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "HTTP": "http", "HTTPS": "https", "DNS": "dns", "6": "tcp", "17": "udp", "1": "icmp"}

class ProtocolValidator:
    def validate(self, value: Any) -> ProtocolValidationResult:
        if value is None: return ProtocolValidationResult(False, str(value), None, None, None, "None")
        orig = str(value).strip()
        if not orig: return ProtocolValidationResult(False, orig, None, None, None, "Empty")
        norm = ALIASES.get(orig, orig.lower())
        if norm in PROTOCOLS:
            info = PROTOCOLS[norm]
            return ProtocolValidationResult(True, orig, norm, info["number"], info["conn"], None)
        return ProtocolValidationResult(False, orig, "unknown", None, None, "Unknown")
    def normalize(self, value: Any) -> Optional[str]:
        r = self.validate(value); return r.normalized_value

protocol_validator = ProtocolValidator()
