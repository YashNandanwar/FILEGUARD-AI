import os
import math
from typing import Dict, Any, List, Optional
import pefile
from app.services.scanners.base import BaseScannerResult, ScannerFinding

# Categorized suspicious APIs (Focused on true malicious primitives, not standard C/C++ runtime calls)
SUSPICIOUS_API_CATEGORIES = {
    "PROCESS_INJECTION": [
        "virtualallocex", "writeprocessmemory", "createremotethread", "queueuserapc",
        "setthreadcontext", "ntunmapviewofsection"
    ],
    "ANTI_ANALYSIS": [
        "isdebuggerpresent", "checkremotedebuggerpresent", "outputdebugstringa",
        "outputdebugstringw", "ntqueryinformationprocess"
    ],
    "PERSISTENCE": [
        "createservicea", "createservicew", "openscmanagera", "openscmanagerw"
    ],
    "NETWORK_EXFILTRATION": [
        "urldownloadtofilea", "urldownloadtofilew", "internetopena", "internetopenw",
        "internetconnecta", "internetconnectw", "httpsendrequesta", "httpsendrequestw"
    ],
    "KEYLOGGING_HOOKS": [
        "setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate"
    ],
    "EXECUTION_DROPPERS": [
        "winexec"
    ]
}

STANDARD_SECTIONS = {".text", ".data", ".rdata", ".idata", ".edata", ".rsrc", ".reloc", ".pdata", ".bss", ".tls"}

def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0
    total_len = len(data)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1
    for count in byte_counts:
        if count > 0:
            p_x = float(count) / total_len
            entropy -= p_x * math.log(p_x, 2)
    return round(entropy, 3)

class PEAnalyzer:
    ENGINE_NAME = "Windows Executable PE Analyzer"

    @classmethod
    def is_pe_file(cls, file_path: str) -> bool:
        if not os.path.exists(file_path) or os.path.getsize(file_path) < 64:
            return False
        try:
            with open(file_path, "rb") as f:
                header = f.read(2)
                return header == b"MZ"
        except Exception:
            return False

    @classmethod
    def scan(cls, file_path: str, extension: str) -> BaseScannerResult:
        result = BaseScannerResult(cls.ENGINE_NAME)
        clean_ext = extension.lower().strip()

        if clean_ext not in [".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl"] and not cls.is_pe_file(file_path):
            result.status = "NOT_APPLICABLE"
            result.details = {"applicable": False, "reason": "Target file is not a Windows Portable Executable (PE)."}
            return result

        try:
            pe = pefile.PE(file_path, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            ])
        except pefile.PEFormatError as e:
            result.status = "MALFORMED_PE"
            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type="PE_FORMAT_ERROR",
                    severity="MEDIUM",
                    description=f"Malformed Windows PE structure: {str(e)}",
                    technical_details="Could not parse PE headers. File may be corrupted or obfuscated."
                )
            )
            result.details = {"applicable": True, "error": str(e)}
            return result
        except Exception as e:
            result.status = "ANALYSIS_ERROR"
            result.error_message = str(e)
            return result

        # 1. Header Information
        is_64bit = pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]
        machine_name = "x64 (AMD64)" if is_64bit else ("x86 (i386)" if pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_I386"] else hex(pe.FILE_HEADER.Machine))
        subsystem_id = getattr(pe.OPTIONAL_HEADER, "Subsystem", None)
        subsystem_name = "GUI (Windows GUI)" if subsystem_id == 2 else ("Console (Windows CUI)" if subsystem_id == 3 else f"Unknown ({subsystem_id})")
        entry_point = getattr(pe.OPTIONAL_HEADER, "AddressOfEntryPoint", 0)

        # 2. Digital Signature / Authenticode Check
        has_signature = False
        security_dir = None
        if hasattr(pe, "OPTIONAL_HEADER") and hasattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY"):
            if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]:
                security_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
                if security_dir and security_dir.VirtualAddress > 0 and security_dir.Size > 0:
                    has_signature = True

        authenticity_status = "SIGNED_VALID_STRUCTURE" if has_signature else "UNSIGNED"
        if not has_signature:
            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type="UNSIGNED_EXECUTABLE",
                    severity="INFO",
                    description="Executable does not carry an embedded digital signature (unsigned binary).",
                    technical_details="File lacks Authenticode signature table in the security directory."
                )
            )

        # 3. Section Analysis (Entropy, W+X permissions, unusual names)
        sections_info = []
        has_wx_section = False
        high_entropy_sections = []
        unusual_sections = []
        is_entry_point_in_section = False

        for section in pe.sections:
            sec_name = section.Name.decode("latin-1", errors="ignore").strip("\x00")
            raw_size = section.SizeOfRawData
            sec_data = section.get_data()
            entropy = calculate_shannon_entropy(sec_data)

            # Check permissions
            is_readable = bool(section.Characteristics & 0x40000000)
            is_writable = bool(section.Characteristics & 0x80000000)
            is_executable = bool(section.Characteristics & 0x20000000)

            # Check if Entry Point resides in this section
            sec_start = section.VirtualAddress
            sec_end = sec_start + section.Misc_VirtualSize
            if sec_start <= entry_point < sec_end:
                is_entry_point_in_section = True

            # Flag sections with both Write and Execute permissions (W+X)
            if is_writable and is_executable:
                has_wx_section = True
                result.findings.append(
                    ScannerFinding(
                        engine_name=cls.ENGINE_NAME,
                        finding_type="WRITABLE_AND_EXECUTABLE_SECTION",
                        severity="HIGH",
                        description=f"Section '{sec_name}' has both WRITABLE and EXECUTABLE permissions (W+X indicator).",
                        technical_details="W+X memory sections allow dynamic code modification and are commonly utilized by self-modifying code, packers, and shellcode loaders."
                    )
                )

            # Flag high entropy sections (> 7.5 indicates packed/encrypted code, but skip .rsrc which legitimately holds compressed assets)
            clean_sec_name = sec_name.lower().strip()
            if entropy > 7.5 and raw_size > 8192 and not clean_sec_name.startswith((".rsrc", "rsrc")):
                high_entropy_sections.append(sec_name)
                result.findings.append(
                    ScannerFinding(
                        engine_name=cls.ENGINE_NAME,
                        finding_type="HIGH_ENTROPY_SECTION",
                        severity="LOW",
                        description=f"Section '{sec_name}' has unusually high Shannon entropy ({entropy}/8.0).",
                        technical_details="Indicates packed, compressed, or encrypted code outside resource container."
                    )
                )

            # Flag unusual section names
            if clean_sec_name not in STANDARD_SECTIONS and not clean_sec_name.startswith(("/", "upx", ".rsrc")):
                unusual_sections.append(sec_name)

            sections_info.append({
                "name": sec_name,
                "virtual_address": hex(section.VirtualAddress),
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": raw_size,
                "entropy": entropy,
                "permissions": {
                    "read": is_readable,
                    "write": is_writable,
                    "execute": is_executable
                }
            })

        # 4. Imports & Suspicious API Detection
        imported_dlls = []
        categorized_apis: Dict[str, List[str]] = {cat: [] for cat in SUSPICIOUS_API_CATEGORIES}
        total_imported_functions = 0

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore").lower()
                imported_dlls.append(dll_name)
                for imp in entry.imports:
                    total_imported_functions += 1
                    if imp.name:
                        func_name = imp.name.decode("utf-8", errors="ignore").lower()
                        for cat, api_list in SUSPICIOUS_API_CATEGORIES.items():
                            if func_name in api_list:
                                categorized_apis[cat].append(func_name)

        # Flag detected API categories with realistic confidence thresholds
        for cat, apis in categorized_apis.items():
            if apis:
                unique_apis = list(set(apis))
                # Single APIs like a single debugger check or service check are common in legit tools; require cluster for HIGH severity
                is_cluster = len(unique_apis) >= 2
                severity = "HIGH" if (cat == "PROCESS_INJECTION" and is_cluster) else ("MEDIUM" if is_cluster else "LOW")
                
                result.findings.append(
                    ScannerFinding(
                        engine_name=cls.ENGINE_NAME,
                        finding_type=f"SUSPICIOUS_APIS_{cat}",
                        severity=severity,
                        description=f"PE imports {len(unique_apis)} API function(s) associated with {cat.replace('_', ' ').title()}.",
                        technical_details=f"APIs: {', '.join(unique_apis)}"
                    )
                )

        # Packer detection
        is_packed = False
        packer_name = None
        for sec in sections_info:
            if "UPX" in sec["name"].upper():
                is_packed = True
                packer_name = "UPX"
                break
            elif "ASPACK" in sec["name"].upper():
                is_packed = True
                packer_name = "ASPack"
                break

        if is_packed:
            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type="PACKER_DETECTED",
                    severity="LOW",
                    description=f"PE appears packed or compressed with {packer_name}.",
                    technical_details="Packers are used legitimately for compression as well as maliciously to hinder static analysis."
                )
            )

        pe.close()

        result.status = "ANALYSIS_COMPLETE"
        result.details = {
            "applicable": True,
            "machine": machine_name,
            "subsystem": subsystem_name,
            "entry_point": hex(entry_point),
            "entry_point_in_section": is_entry_point_in_section,
            "has_digital_signature": has_signature,
            "authenticity_status": authenticity_status,
            "has_wx_section": has_wx_section,
            "is_packed": is_packed,
            "packer_name": packer_name,
            "sections_count": len(sections_info),
            "sections": sections_info,
            "imported_dlls_count": len(imported_dlls),
            "imported_dlls": imported_dlls[:15],
            "total_imported_functions": total_imported_functions,
            "suspicious_apis_detected": {cat: list(set(apis)) for cat, apis in categorized_apis.items() if apis}
        }

        return result
