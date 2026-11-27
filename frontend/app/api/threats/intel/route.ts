import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json({
    categories: [
      {
        id: "ransomware",
        name: "Ransomware & Cryptolockers",
        risk_level: "CRITICAL",
        severity_color: "#EF4444",
        description: "Malicious software designed to encrypt user files, databases, or Master Boot Records, demanding extortion payments.",
        common_vectors: [
          "Deceptive software cracks, game repacks, and torrented keygens",
          "Phishing emails with weaponized ZIP or ISO attachments",
          "Compromised Remote Desktop (RDP) credentials",
        ],
        typical_payloads: [
          "Wiping Volume Shadow Copies (`vssadmin delete shadows`)",
          "Modifying bootloader settings (`bcdedit /set {default} bootstatuspolicy ignoreallfailures`)",
          "AES-256 or RSA-4096 dynamic file encryption loops",
        ],
        prevention_tips: [
          "Maintain offline immutable 3-2-1 backup copies of essential data.",
          "Never disable Windows Defender Controlled Folder Access.",
          "Avoid running executable files downloaded from peer-to-peer or untrusted hosting sites.",
        ],
        detection_methods: [
          "YARA heuristic matching for shadow copy deletion and boot tamper strings.",
          "High section entropy detection (indicating packed payload or encryption stub).",
          "Antivirus signature matching for known ransomware family stubs.",
        ],
      },
      {
        id: "trojans",
        name: "Trojans & Remote Access Trojans (RATs)",
        risk_level: "CRITICAL",
        severity_color: "#EF4444",
        description: "Programs disguised as benign tools or updates that establish stealth backdoor access.",
        common_vectors: [
          "Fake Discord, Steam, or game mod installers",
          "Double-extension spoofing (e.g., `document.pdf.exe`)",
          "Trojanized open-source utilities distributed on clone websites",
        ],
        typical_payloads: [
          "In-memory code injection via `VirtualAllocEx` and `CreateRemoteThread`",
          "Auto-start registry key persistence (`HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run`)",
          "Reverse TCP shell connections back to adversary infrastructure",
        ],
        prevention_tips: [
          "Inspect file properties and digital signatures before running newly downloaded installers.",
          "Enable 'File name extensions' in Windows Explorer to catch double extensions immediately.",
          "Use FILEGUARD AI to inspect imported Windows APIs for stealth injection routines.",
        ],
        detection_methods: [
          "PE Import Table analysis looking for process hollowing and memory manipulation APIs.",
          "Extension-vs-magic byte mismatch validation.",
          "Detection of Writable+Executable (W+X) PE sections.",
        ],
      },
      {
        id: "infostealers",
        name: "Information Stealers & Credential Harvesters",
        risk_level: "HIGH",
        severity_color: "#F97316",
        description: "Lightweight malware targeting browser passwords, cryptocurrency wallets, cookies, and tokens.",
        common_vectors: [
          "YouTube tutorials with links to mediafire or mega file hosting",
          "Cracked software and activator tools",
          "Discord direct messages offering beta tester opportunities",
        ],
        typical_payloads: [
          "Dumping Chromium `Login Data` and SQLite cookie databases",
          "Harvesting Discord `%APPDATA%\\discord\\Local Storage\\leveldb` tokens",
          "Extracting Telegram and crypto wallet session keys",
        ],
        prevention_tips: [
          "Use password managers with hardware security keys (FIDO2/WebAuthn).",
          "Never store master passwords or crypto seed phrases in unencrypted local files.",
          "Scan all downloaded utilities through FILEGUARD AI before execution.",
        ],
        detection_methods: [
          "Static string analysis searching for regex matches of browser database paths.",
          "PE section inspection for packed/obfuscated extraction payloads.",
          "Detection of unauthorized outbound HTTP/Telegram Bot API endpoints.",
        ],
      },
      {
        id: "packers",
        name: "Obfuscators, Crypters & Packed Binaries",
        risk_level: "MEDIUM",
        severity_color: "#EAB308",
        description: "Tools that compress or encrypt a binary to conceal internal structure and evade signature-based detection.",
        common_vectors: [
          "Common in both commercial software protectors and malware crypters",
          "Multi-stage droppers deploying in-memory payloads",
        ],
        typical_payloads: [
          "High Shannon entropy sections (> 7.2) containing encrypted bytecode",
          "Writable and Executable (W+X) section permissions for runtime decompression",
          "Self-modifying PE sections that resolve API imports dynamically via `GetProcAddress`",
        ],
        prevention_tips: [
          "Verify the digital signature of packed binaries. Legitimate packed apps are signed by verified publishers.",
          "Exercise caution if an unsigned small binary exhibits extreme entropy across all sections.",
        ],
        detection_methods: [
          "Shannon Entropy calculation per PE section.",
          "Checking for section permission anomalies (W+X flags).",
          "YARA rules matching known packer stubs (UPX, Themida, VMProtect).",
        ],
      },
    ],
    protection_guide: {
      title: "Five Golden Rules of Safe File Execution on Windows",
      rules: [
        "Always verify digital signatures: Legitimate installers are signed with valid Authenticode certificates.",
        "Check file extensions: Ensure the file extension matches the true format (avoid double extensions like `.pdf.exe`).",
        "Inspect section entropy: Unusually high entropy (> 7.2) in executable sections indicates packed or encrypted code.",
        "Scan before launching: Run static inspections using FILEGUARD AI prior to double-clicking downloaded files.",
        "Keep protections active: Never disable Windows Defender or SmartScreen to run unverified downloads.",
      ],
    },
  });
}
