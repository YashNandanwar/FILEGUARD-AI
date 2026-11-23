import os
import glob
import logging
from typing import Optional, Dict, Any, Tuple
import yara
from app.services.scanners.base import BaseScannerResult, ScannerFinding
from app.core.config import settings

logger = logging.getLogger(__name__)

class YaraScanner:
    ENGINE_NAME = "YARA Pattern & Heuristic Engine"
    _compiled_rules = None
    _init_error: Optional[str] = None

    @classmethod
    def get_rules(cls):
        if cls._compiled_rules is not None:
            return cls._compiled_rules

        # Find rules directory
        rules_dir = os.path.abspath(settings.YARA_RULES_DIR)
        if not os.path.exists(rules_dir):
            # Check relative to backend or project root
            alt_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "yara-rules"))
            if os.path.exists(alt_dir):
                rules_dir = alt_dir
            else:
                rules_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "yara-rules"))

        yar_files = glob.glob(os.path.join(rules_dir, "*.yar"))
        if not yar_files:
            cls._init_error = f"No .yar rule files found in {rules_dir}"
            logger.warning(cls._init_error)
            return None

        filepaths = {f"namespace_{idx}": path for idx, path in enumerate(yar_files)}
        try:
            cls._compiled_rules = yara.compile(filepaths=filepaths)
            logger.info(f"Loaded {len(yar_files)} YARA rule namespaces successfully.")
            return cls._compiled_rules
        except Exception as e:
            cls._init_error = f"Failed to compile YARA rules: {str(e)}"
            logger.error(cls._init_error)
            return None

    @classmethod
    def is_operational(cls) -> Tuple[bool, str]:
        rules = cls.get_rules()
        if rules is not None:
            return True, "YARA engine compiled and operational"
        return False, cls._init_error or "YARA rules not compiled"

    @classmethod
    def scan(cls, file_path: str) -> BaseScannerResult:
        result = BaseScannerResult(cls.ENGINE_NAME)
        operational, status_msg = cls.is_operational()
        result.operational = operational

        if not operational:
            result.status = "ENGINE UNAVAILABLE"
            result.error_message = status_msg
            result.details = {"available": False, "reason": status_msg}
            return result

        try:
            rules = cls.get_rules()
            with open(file_path, "rb") as f:
                content = f.read()
            matches = rules.match(data=content, timeout=15)
        except Exception as e:
            result.status = "SCAN ERROR"
            result.error_message = str(e)
            return result

        matched_items = []
        has_critical_malware = False
        has_heuristics = False

        for match in matches:
            meta = match.meta
            rule_name = match.rule
            description = meta.get("description", f"Rule matched: {rule_name}")
            category = meta.get("category", "General")
            threat_level = meta.get("threat_level", "MODERATE")

            # Clearly distinguish Heuristic matches from Confirmed Malware
            is_heuristic = "HEURISTIC" in threat_level.upper() or category in ["Packer", "Persistence", "Evasion"]

            if threat_level.upper() in ["CRITICAL", "HIGH"] and not is_heuristic:
                has_critical_malware = True
                severity = "CRITICAL" if threat_level.upper() == "CRITICAL" else "HIGH"
                finding_type = "MALWARE_PATTERN"
            elif threat_level.upper() == "TEST_SIGNATURE":
                has_critical_malware = True
                severity = "HIGH"
                finding_type = "TEST_VIRUS_SIGNATURE"
            else:
                has_heuristics = True
                severity = "MEDIUM" if "MODERATE" in threat_level.upper() else "LOW"
                finding_type = "HEURISTIC_RULE"

            # Extract sample matched strings
            string_samples = []
            for item in match.strings[:5]:
                try:
                    if hasattr(item, "identifier"):
                        # yara.StringMatch in yara-python 4.5+
                        ident = item.identifier
                        instances = getattr(item, "instances", [])
                        sample_val = instances[0].matched_data if instances else b""
                    elif isinstance(item, tuple) and len(item) >= 3:
                        ident = item[1]
                        sample_val = item[2]
                    else:
                        ident = str(item)
                        sample_val = b""

                    if isinstance(sample_val, bytes):
                        str_repr = sample_val.decode("utf-8", errors="replace")[:60]
                    else:
                        str_repr = str(sample_val)[:60]
                    string_samples.append(f"{ident}: '{str_repr}'")
                except Exception:
                    string_samples.append(f"{getattr(item, 'identifier', 'match')}")

            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type=finding_type,
                    severity=severity,
                    description=f"[{category}] {description} ({rule_name})",
                    technical_details=f"Matched strings: {'; '.join(string_samples)}"
                )
            )

            matched_items.append({
                "rule": rule_name,
                "category": category,
                "threat_level": threat_level,
                "description": description,
                "is_heuristic": is_heuristic,
                "match_count": len(match.strings)
            })

        if has_critical_malware:
            result.status = "MALICIOUS PATTERNS DETECTED"
        elif has_heuristics:
            result.status = "SUSPICIOUS PATTERNS DETECTED"
        else:
            result.status = "NO KNOWN DETECTIONS"

        result.details = {
            "available": True,
            "total_matches": len(matches),
            "matched_rules": matched_items
        }

        return result
