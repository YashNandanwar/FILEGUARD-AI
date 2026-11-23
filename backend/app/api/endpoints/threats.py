from fastapi import APIRouter
from typing import List, Dict, Any
from app.schemas.threat import ThreatCategory

router = APIRouter(prefix="/threats", tags=["Threat Intelligence & Education"])

THREAT_TAXONOMY: List[Dict[str, Any]] = [
    {
        "id": "ransomware",
        "name": "Ransomware & Cryptolockers",
        "risk_level": "CRITICAL",
        "severity_color": "#EF4444",
        "description": "Malicious software designed to encrypt user files, databases, or Master Boot Records, subsequently demanding extortion payments (often in cryptocurrency) for decryption keys.",
        "common_vectors": [
            "Deceptive software cracks, game repacks, and torrented keygens",
            "Phishing emails with weaponized ZIP or ISO attachments",
            "Compromised Remote Desktop (RDP) credentials"
        ],
        "typical_payloads": [
            "Wiping Volume Shadow Copies (`vssadmin delete shadows`)",
            "Modifying bootloader settings (`bcdedit /set {default} bootstatuspolicy ignoreallfailures`)",
            "AES-256 or RSA-4096 dynamic file encryption loops"
        ],
        "prevention_tips": [
            "Maintain offline immutable 3-2-1 backup copies of essential data.",
            "Never disable Windows Defender Controlled Folder Access.",
            "Avoid running executable files downloaded from peer-to-peer or untrusted hosting sites."
        ],
        "detection_methods": [
            "YARA heuristic matching for shadow copy deletion and boot tamper strings.",
            "High section entropy detection (indicating packed payload or encryption stub).",
            "Antivirus signature matching for known ransomware family stubs (LockBit, BlackCat, WannaCry)."
        ]
    },
    {
        "id": "trojans",
        "name": "Trojans & Remote Access Trojans (RATs)",
        "risk_level": "CRITICAL",
        "severity_color": "#EF4444",
        "description": "Programs disguised as benign tools, games, or utility updates that secretly establish remote backdoor command-and-control access or execute secondary malicious stages.",
        "common_vectors": [
            "Fake Discord, Steam, or Minecraft mod installers",
            "Double-extension spoofing (e.g., `document.pdf.exe`)",
            "Trojanized open-source utilities distributed on malicious clone websites"
        ],
        "typical_payloads": [
            "In-memory code injection via `VirtualAllocEx` and `CreateRemoteThread`",
            "Auto-start registry key persistence (`HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run`)",
            "Reverse TCP shell connections back to adversary infrastructure"
        ],
        "prevention_tips": [
            "Inspect file properties and digital signatures before running newly downloaded installers.",
            "Enable 'File name extensions' in Windows Explorer to catch double extensions immediately.",
            "Use FILEGUARD AI to inspect imported Windows APIs for stealth injection routines."
        ],
        "detection_methods": [
            "PE Import Table analysis looking for process hollowing and memory manipulation APIs.",
            "Extension-vs-magic byte mismatch validation.",
            "Detection of Writable+Executable (W+X) PE sections."
        ]
    },
    {
        "id": "infostealers",
        "name": "InfoStealers & Spyware",
        "risk_level": "HIGH",
        "severity_color": "#F59E0B",
        "description": "Covert background malware that harvested saved browser credentials, cryptocurrency wallet private keys, Discord tokens, session cookies, and keystrokes.",
        "common_vectors": [
            "Sponsored search ad malvertising for popular tools (OBS Studio, VLC, Blender, WinRAR)",
            "YouTube descriptions linking to fake software tutorials and game cheats",
            "Telegram channels distributing 'free premium software'"
        ],
        "typical_payloads": [
            "Extracting `Login Data` and `Web Data` SQLite databases from Chrome, Edge, and Firefox profiles",
            "Calling Windows Data Protection API (`CryptUnprotectData`) to decrypt browser secrets",
            "Keyboard state polling (`GetAsyncKeyState`, `SetWindowsHookEx`)"
        ],
        "prevention_tips": [
            "Use hardware security keys (FIDO2/WebAuthn) or modern authenticator apps for 2FA.",
            "Store passwords in dedicated password managers rather than native browser auto-fill.",
            "Verify URLs thoroughly before downloading from Google/Bing search results."
        ],
        "detection_methods": [
            "ClamAV signature checks for stealer families (RedLine, Vidar, Lumma, AgentTesla).",
            "YARA rules targeting browser credential extraction strings and known webhook exfiltration endpoints.",
            "Static analysis of API imports related to cryptography and credential vaults."
        ]
    },
    {
        "id": "rootkits",
        "name": "Rootkits & Kernel Bootkits",
        "risk_level": "CRITICAL",
        "severity_color": "#DC2626",
        "description": "Privileged threats that install at the kernel level (Ring 0) or UEFI boot stage to conceal processes, files, network sockets, and other malware from traditional antivirus tools.",
        "common_vectors": [
            "Bring Your Own Vulnerable Driver (BYOVD) attacks using signed but vulnerable third-party drivers",
            "Compromised firmware update utilities",
            "Exploited kernel vulnerabilities"
        ],
        "typical_payloads": [
            "Direct Kernel Object Manipulation (DKOM) to hide malicious processes",
            "Intercepting SSDT (System Service Descriptor Table) functions",
            "Disabling endpoint detection and response (EDR) sensors"
        ],
        "prevention_tips": [
            "Ensure UEFI Secure Boot is enabled in your computer's BIOS/UEFI settings.",
            "Enable Windows Memory Integrity (Core Isolation / HVCI).",
            "Never install unsigned device drivers or disable Driver Signature Enforcement."
        ],
        "detection_methods": [
            "Digital certificate verification and driver signature inspection.",
            "Detection of suspicious PE subsystems and kernel-mode driver characteristics.",
            "Scanning for vulnerable driver hashes known in the LOLDrivers project."
        ]
    },
    {
        "id": "pups",
        "name": "Potentially Unwanted Programs (PUPs / Adware)",
        "risk_level": "MODERATE",
        "severity_color": "#EAB308",
        "description": "Software that bundles intrusive advertisements, injects affiliate shopping bars, hijacks browser search defaults, or collects telemetry without explicit informed user consent.",
        "common_vectors": [
            "Download wrapper sites (Softonic, Download.cnet, free download portals)",
            "Freeware installers with pre-checked 'Express / Recommended' bundle checkboxes",
            "Deceptive pop-ups claiming 'Your PC is slow' or 'Flash Player out of date'"
        ],
        "typical_payloads": [
            "Modifying browser homepage and search engine shortcuts",
            "Injecting background helper services and scheduled tasks",
            "Persistent promotional desktop notifications"
        ],
        "prevention_tips": [
            "Always choose 'Custom Installation' to uncheck bundled third-party offers.",
            "Download open-source and freeware exclusively from GitHub or official publisher sites.",
            "Review installed programs regularly in Windows Settings."
        ],
        "detection_methods": [
            "Static string matching for known adware telemetry domains.",
            "Identification of bundled installer wrapper architectures.",
            "VirusTotal community reputation scoring."
        ]
    },
    {
        "id": "scripts",
        "name": "Malicious Scripts & Download Cradles",
        "risk_level": "HIGH",
        "severity_color": "#F97316",
        "description": "Batch (.bat), PowerShell (.ps1), JavaScript (.js), or VBScript (.vbs) files that leverage native Windows administrative tools ('Living off the Land') to download and execute stealth payloads.",
        "common_vectors": [
            "Phishing emails with HTML or OneNote documents embedding WSF/JS scripts",
            "Shortcuts (.lnk) masquerading as PDF files",
            "Fake update scripts on shady streaming websites"
        ],
        "typical_payloads": [
            "Executing hidden PowerShell commands (`powershell -w hidden -enc ...`)",
            "Invoking `IEX (New-Object Net.WebClient).DownloadString` to fetch in-memory code",
            "Disabling Windows Defender real-time scanning via administrative cmdlets"
        ],
        "prevention_tips": [
            "Set default action for .vbs and .js files to open in Notepad rather than Windows Script Host.",
            "Keep Windows PowerShell Constrained Language Mode enabled in enterprise environments.",
            "Never copy-paste and run PowerShell commands from untrusted forums or guides."
        ],
        "detection_methods": [
            "YARA rules analyzing AMSI bypass strings, base64 payload decoders, and download cradles.",
            "Heuristic script parser identifying Defender disabling commands (`Set-MpPreference`).",
            "File extension matching versus content format."
        ]
    }
]

HOW_IT_PROTECTS = {
    "title": "How FILEGUARD AI Protects Your Computer",
    "subtitle": "Multi-Layered Static Security, Integrity & Behavioral Inspection",
    "principles": [
        {
            "step": "1. Zero-Execution Isolation",
            "description": "FILEGUARD AI never executes uploaded files. All analyses run entirely in read-only static memory and isolated sandboxes, eliminating the risk of active payload triggers."
        },
        {
            "step": "2. File Masquerade & Spoofing Defense",
            "description": "Many malware authors disguise executables as innocent documents (e.g. `resume.pdf.exe`). FILEGUARD analyzes raw magic bytes to immediately unmask extension spoofing."
        },
        {
            "step": "3. Safe Archive Inspection",
            "description": "Inspects ZIP, RAR, and TAR archives without disk extraction, identifying nested malicious scripts, relative path traversal vulnerabilities, and dangerous decompression bombs."
        },
        {
            "step": "4. PE Binary Deep Dive",
            "description": "Parses Windows PE headers, detects dual Write+Execute memory sections, catalogs dangerous API combinations (e.g. process injection), and flags packed structures."
        },
        {
            "step": "5. Multi-Engine Signature & Pattern Matching",
            "description": "Combines ClamAV signature detection with curated YARA rules to detect ransomware indicators, webshells, and evasion behaviors with clear severity distinction."
        },
        {
            "step": "6. Transparent Risk Assessment",
            "description": "Rather than binary pass/fail claims, FILEGUARD generates an evidence-based 0-100 risk score with complete factor breakdowns, limitations, and plain-English safety recommendations."
        }
    ]
}

@router.get("/intel")
def get_threat_intel():
    return {
        "categories": THREAT_TAXONOMY,
        "protection_guide": HOW_IT_PROTECTS
    }
