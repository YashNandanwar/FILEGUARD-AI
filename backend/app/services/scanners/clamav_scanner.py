import socket
import subprocess
import shutil
import os
import struct
from typing import Optional, Tuple
from app.services.scanners.base import BaseScannerResult, ScannerFinding
from app.core.config import settings

class ClamAVScanner:
    ENGINE_NAME = "ClamAV Antivirus Engine"

    @classmethod
    def is_operational(cls) -> Tuple[bool, str]:
        """
        Tests if ClamAV daemon or clamscan executable is available.
        """
        if not settings.CLAMAV_ENABLED:
            return False, "Disabled in application settings"

        # Check clamscan CLI first
        if shutil.which("clamscan"):
            return True, "ClamAV CLI (clamscan) available"

        # Check Clamd TCP socket
        try:
            with socket.create_connection((settings.CLAMAV_HOST, settings.CLAMAV_PORT), timeout=1.5) as s:
                s.sendall(b"zPING\0")
                response = s.recv(16)
                if b"PONG" in response:
                    return True, f"ClamD Daemon connected ({settings.CLAMAV_HOST}:{settings.CLAMAV_PORT})"
        except Exception:
            pass

        return False, "ClamAV service is not running or unreachable"

    @classmethod
    def _scan_via_daemon(cls, file_path: str) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Streams file to ClamAV daemon via INSTREAM command.
        Returns: (is_infected, threat_name, raw_output)
        """
        try:
            with socket.create_connection((settings.CLAMAV_HOST, settings.CLAMAV_PORT), timeout=15) as s:
                s.sendall(b"zINSTREAM\0")
                with open(file_path, "rb") as f:
                    while chunk := f.read(2048):
                        length = struct.pack("!I", len(chunk))
                        s.sendall(length + chunk)
                # Send 0-length chunk to signal EOF
                s.sendall(struct.pack("!I", 0))

                response = b""
                while True:
                    data = s.recv(1024)
                    if not data:
                        break
                    response += data
                
                resp_text = response.decode("utf-8", errors="ignore").strip()
                if "FOUND" in resp_text:
                    # e.g. stream: Eicar-Signature FOUND
                    threat = resp_text.split(":")[-1].replace("FOUND", "").strip()
                    return True, threat, resp_text
                elif "OK" in resp_text:
                    return False, None, resp_text
        except Exception as e:
            return False, None, f"Clamd stream error: {str(e)}"
        
        return False, None, None

    @classmethod
    def _scan_via_cli(cls, file_path: str) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Scans file using local clamscan process.
        """
        try:
            proc = subprocess.run(
                ["clamscan", "--no-summary", file_path],
                capture_output=True,
                text=True,
                timeout=30
            )
            output = proc.stdout.strip() or proc.stderr.strip()
            if proc.returncode == 1: # Infected
                threat = output.split(":")[-1].replace("FOUND", "").strip()
                return True, threat, output
            elif proc.returncode == 0:
                return False, None, output
        except Exception as e:
            return False, None, f"Clamscan error: {str(e)}"

        return False, None, None

    @classmethod
    def scan(cls, file_path: str) -> BaseScannerResult:
        result = BaseScannerResult(cls.ENGINE_NAME)
        operational, status_reason = cls.is_operational()
        result.operational = operational

        if not operational:
            result.status = "ENGINE UNAVAILABLE"
            result.details = {
                "available": False,
                "reason": status_reason,
                "threat_name": None
            }
            return result

        is_infected = False
        threat_name = None
        raw_output = None

        if shutil.which("clamscan"):
            is_infected, threat_name, raw_output = cls._scan_via_cli(file_path)
        else:
            is_infected, threat_name, raw_output = cls._scan_via_daemon(file_path)

        if is_infected:
            result.status = "MALWARE DETECTED"
            result.findings.append(
                ScannerFinding(
                    engine_name=cls.ENGINE_NAME,
                    finding_type="MALWARE_SIGNATURE",
                    severity="CRITICAL",
                    description=f"Confirmed malware signature match: {threat_name}",
                    technical_details=f"ClamAV Output: {raw_output}"
                )
            )
        else:
            result.status = "NO KNOWN DETECTIONS"

        result.details = {
            "available": True,
            "infected": is_infected,
            "threat_name": threat_name,
            "raw_output": raw_output
        }

        return result
