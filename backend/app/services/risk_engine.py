from typing import List, Dict, Any, Tuple
from app.services.scanners.base import ScannerFinding, BaseScannerResult

class RiskAssessmentEngine:
    """
    Transparent, explainable multi-factor cybersecurity scoring engine.
    Computes a risk score from 0 to 100 based on weighted security evidence.
    Keeps file corruption status independent from malware risk.
    """

    @classmethod
    def evaluate(
        cls,
        integrity_res: BaseScannerResult,
        clamav_res: BaseScannerResult,
        yara_res: BaseScannerResult,
        pe_res: BaseScannerResult,
        reputation_res: BaseScannerResult,
        file_name: str,
        file_extension: str
    ) -> Dict[str, Any]:
        
        score = 0
        score_breakdown: List[Dict[str, Any]] = []
        all_findings: List[ScannerFinding] = []

        all_findings.extend(integrity_res.findings)
        all_findings.extend(clamav_res.findings)
        all_findings.extend(yara_res.findings)
        all_findings.extend(pe_res.findings)
        all_findings.extend(reputation_res.findings)

        # 1. Confirmed Malware Detections (Immediate Critical jump)
        is_malware_confirmed = False
        if clamav_res.operational and clamav_res.details.get("infected"):
            points = 85
            score += points
            is_malware_confirmed = True
            threat = clamav_res.details.get("threat_name", "Malware")
            score_breakdown.append({
                "factor": f"ClamAV confirmed signature ({threat})",
                "impact": f"+{points} pts",
                "severity": "CRITICAL"
            })

        # Critical YARA rule matches (Ransomware, AMSI bypass, destructive commands)
        for f in yara_res.findings:
            if f.severity == "CRITICAL":
                points = 80
                score = max(score, points)
                score_breakdown.append({
                    "factor": f"Critical YARA threat pattern: {f.description}",
                    "impact": f"+{points} pts",
                    "severity": "CRITICAL"
                })
            elif f.severity == "HIGH":
                points = 45
                score += points
                score_breakdown.append({
                    "factor": f"High risk YARA match: {f.description}",
                    "impact": f"+{points} pts",
                    "severity": "HIGH"
                })
            elif f.severity == "MEDIUM":
                points = 15
                score += points
                score_breakdown.append({
                    "factor": f"Suspicious heuristic YARA match: {f.description}",
                    "impact": f"+{points} pts",
                    "severity": "MEDIUM"
                })

        # 2. VirusTotal External Reputation
        vt_stats = reputation_res.details
        if vt_stats.get("available") and vt_stats.get("malicious_count", 0) > 0:
            mal_count = vt_stats.get("malicious_count", 0)
            if mal_count >= 5:
                points = 85
                score = max(score, points)
                score_breakdown.append({
                    "factor": f"VirusTotal high detection ratio ({vt_stats.get('detection_ratio')})",
                    "impact": f"+{points} pts",
                    "severity": "CRITICAL"
                })
            elif mal_count >= 1:
                points = 35 + (mal_count * 5)
                score += min(points, 60)
                score_breakdown.append({
                    "factor": f"VirusTotal detection hits ({vt_stats.get('detection_ratio')})",
                    "impact": f"+{points} pts",
                    "severity": "HIGH"
                })

        # 3. Archive & File Structure Hazards
        for f in integrity_res.findings:
            if f.finding_type == "ZIP_BOMB_DETECTED":
                points = 70
                score += points
                score_breakdown.append({
                    "factor": "Archive Zip-Bomb structure (Resource Exhaustion DOS)",
                    "impact": f"+{points} pts",
                    "severity": "CRITICAL"
                })
            elif f.finding_type == "PATH_TRAVERSAL":
                points = 65
                score += points
                score_breakdown.append({
                    "factor": "Archive Path Traversal attack pattern (arbitrary file overwrite)",
                    "impact": f"+{points} pts",
                    "severity": "CRITICAL"
                })
            elif f.finding_type == "EXTENSION_MISMATCH":
                points = 35
                score += points
                score_breakdown.append({
                    "factor": f"Extension Spoofing: {f.description}",
                    "impact": f"+{points} pts",
                    "severity": "HIGH"
                })
            elif f.finding_type == "EMBEDDED_EXECUTABLES":
                points = 15
                score += points
                score_breakdown.append({
                    "factor": "Archive contains executable/script payloads",
                    "impact": f"+{points} pts",
                    "severity": "MEDIUM"
                })

        # 4. Windows PE Binary Indicators
        if pe_res.details.get("applicable"):
            if pe_res.details.get("has_wx_section"):
                points = 25
                score += points
                score_breakdown.append({
                    "factor": "PE has Writable + Executable (W+X) section (shellcode/packer hallmark)",
                    "impact": f"+{points} pts",
                    "severity": "HIGH"
                })

            apis = pe_res.details.get("suspicious_apis_detected", {})
            if "PROCESS_INJECTION" in apis:
                inj_count = len(apis["PROCESS_INJECTION"])
                if inj_count >= 2:
                    points = 25
                    score += points
                    score_breakdown.append({
                        "factor": f"Process Injection API cluster ({inj_count} APIs co-occurring)",
                        "impact": f"+{points} pts",
                        "severity": "HIGH"
                    })
                else:
                    points = 5
                    score += points
                    score_breakdown.append({
                        "factor": f"Single process manipulation primitive ({apis['PROCESS_INJECTION'][0]})",
                        "impact": f"+{points} pts",
                        "severity": "LOW"
                    })

            if "KEYLOGGING_HOOKS" in apis:
                hook_count = len(apis["KEYLOGGING_HOOKS"])
                if hook_count >= 2:
                    points = 20
                    score += points
                    score_breakdown.append({
                        "factor": f"Keylogging / Hooking API cluster ({hook_count} APIs)",
                        "impact": f"+{points} pts",
                        "severity": "MEDIUM"
                    })
                else:
                    points = 5
                    score += points
                    score_breakdown.append({
                        "factor": f"Single keyboard state check ({apis['KEYLOGGING_HOOKS'][0]})",
                        "impact": f"+{points} pts",
                        "severity": "LOW"
                    })

            if "NETWORK_EXFILTRATION" in apis and "PERSISTENCE" in apis:
                points = 15
                score += points
                score_breakdown.append({
                    "factor": "Persistence + Network exfiltration API combination",
                    "impact": f"+{points} pts",
                    "severity": "MEDIUM"
                })

            # Check Authenticode Digital Signature
            has_sig = pe_res.details.get("has_digital_signature", False)
            if has_sig:
                # Verified Authenticode digital signature drastically increases confidence in software origin
                discount = 15
                score = max(0, score - discount)
                score_breakdown.append({
                    "factor": "Verified embedded Authenticode digital signature",
                    "impact": f"-{discount} pts",
                    "severity": "SAFE"
                })
            else:
                points = 5
                score += points
                score_breakdown.append({
                    "factor": "Executable lacks embedded digital signature",
                    "impact": f"+{points} pts",
                    "severity": "INFO"
                })

            if pe_res.details.get("is_packed"):
                if not has_sig:
                    points = 10
                    score += points
                    score_breakdown.append({
                        "factor": f"Unsigned packed binary structure ({pe_res.details.get('packer_name') or 'Heuristic'})",
                        "impact": f"+{points} pts",
                        "severity": "LOW"
                    })
                else:
                    score_breakdown.append({
                        "factor": f"Installer package compression ({pe_res.details.get('packer_name') or 'Standard installer format'})",
                        "impact": "+0 pts (Standard for signed installers)",
                        "severity": "INFO"
                    })

        # Cap score between 0 and 100
        risk_score = min(100, max(0, score))

        # Overall Status Classification
        if risk_score >= 80:
            overall_status = "CRITICAL RISK"
        elif risk_score >= 50:
            overall_status = "HIGH RISK"
        elif risk_score >= 20:
            overall_status = "MODERATE RISK"
        else:
            overall_status = "LOW RISK"

        # Determine sub-statuses
        integrity_status = integrity_res.status  # VALID, CORRUPTED, SUSPICIOUS, UNREADABLE
        malware_status = clamav_res.status       # NO KNOWN DETECTIONS, MALWARE DETECTED, ENGINE UNAVAILABLE
        if not is_malware_confirmed and any(f.severity == "CRITICAL" for f in yara_res.findings):
            malware_status = "SUSPICIOUS PATTERNS DETECTED"

        authenticity_status = pe_res.details.get("authenticity_status", "NOT_APPLICABLE")
        reputation_status = reputation_res.details.get("reputation_status", "NOT_QUERIED")

        # Plain language explanation ("WHAT DOES THIS MEAN?")
        explanation = cls._generate_explanation(
            overall_status=overall_status,
            risk_score=risk_score,
            integrity_status=integrity_status,
            malware_status=malware_status,
            has_mismatch=integrity_res.details.get("is_extension_mismatch", False),
            is_corrupted=(integrity_status == "CORRUPTED")
        )

        # Actionable recommendations
        recommendations = cls._generate_recommendations(
            overall_status=overall_status,
            is_malware_confirmed=is_malware_confirmed,
            has_wx=pe_res.details.get("has_wx_section", False),
            is_corrupted=(integrity_status == "CORRUPTED")
        )

        limitations = [
            "Static analysis cannot detect zero-day exploits or threats that decrypt their payloads dynamically at runtime.",
            "Lack of detections does not constitute a legal or absolute guarantee that the file is benign.",
            "Heuristic rules identify behavioral patterns that can occasionally trigger false positives on specialized software or custom game mods.",
            "Reputation engines rely on previously seen file hashes and may have no data on freshly compiled files."
        ]

        summary = (
            f"FILEGUARD AI evaluated '{file_name}' and calculated an aggregate risk score of {risk_score}/100 ({overall_status}). "
            f"Integrity check returned '{integrity_status}'. Malware detection engine reported '{malware_status}'. "
            f"{len(all_findings)} finding(s) cataloged across local and heuristic analysis engines."
        )

        return {
            "risk_score": risk_score,
            "overall_status": overall_status,
            "integrity_status": integrity_status,
            "malware_status": malware_status,
            "authenticity_status": authenticity_status,
            "reputation_status": reputation_status,
            "score_breakdown": score_breakdown,
            "summary": summary,
            "explanation": explanation,
            "recommendations": recommendations,
            "limitations": limitations,
            "all_findings": all_findings
        }

    @staticmethod
    def _generate_explanation(
        overall_status: str,
        risk_score: int,
        integrity_status: str,
        malware_status: str,
        has_mismatch: bool,
        is_corrupted: bool
    ) -> str:
        if overall_status == "CRITICAL RISK":
            return (
                "CRITICAL WARNING: This file exhibits verified malware signatures, severe exploit characteristics, "
                "or dangerous deception techniques (such as file extension spoofing or zip-bomb traps). Executing or "
                "extracting this file carries an extreme risk of compromising your operating system, personal credentials, "
                "and private files."
            )
        elif overall_status == "HIGH RISK":
            return (
                "HIGH CAUTION: The file contains suspicious heuristics commonly associated with unverified installers, "
                "evasive scripting patterns, or process manipulation APIs. While a standard antivirus engine might not have "
                "a confirmed signature yet, the behavioral markers strongly suggest potential risk."
            )
        elif overall_status == "MODERATE RISK":
            return (
                "MODERATE CAUTION: The file contains features such as packed binary sections, unsigned code, or network-access "
                "calls that are common in both legitimate software and potentially unwanted programs (PUPs). Ensure you obtained "
                "this software from a reputable, authorized publisher before proceeding."
            )
        else: # LOW RISK
            if is_corrupted:
                return (
                    "The file passed security checks without malware signatures, but its internal structure appears corrupted or incomplete. "
                    "It will likely fail to open or execute properly, though no malicious payload was identified."
                )
            return (
                "The file passed all structural and static integrity checks. No known malware signatures, exploit patterns, "
                "or suspicious API combinations were detected by the configured scanning engines. However, please remember that "
                "static analysis cannot provide a 100% guarantee of runtime safety."
            )

    @staticmethod
    def _generate_recommendations(
        overall_status: str,
        is_malware_confirmed: bool,
        has_wx: bool,
        is_corrupted: bool
    ) -> List[str]:
        recs = []
        if is_malware_confirmed or overall_status in ["CRITICAL RISK", "HIGH RISK"]:
            recs.append("DO NOT execute, install, or unpack this file on your computer.")
            recs.append("Immediately permanently delete the file from your download folder and recycle bin.")
            recs.append("If this file was downloaded from an external website or email link, avoid re-visiting the source.")
        else:
            recs.append("Always verify that software is downloaded directly from the vendor's official website.")
            recs.append("Keep Windows Defender Real-Time Protection and SmartScreen enabled at all times.")
            recs.append("Never disable your antivirus protection to run a file or override installation warnings.")
            recs.append("Verify the digital publisher name when the Windows UAC (User Account Control) prompt appears.")

        if is_corrupted:
            recs.append("Re-download the file from the original source as the current download appears truncated.")

        recs.append("For suspicious installers, consider testing inside Windows Sandbox or an isolated virtual machine first.")
        return recs
