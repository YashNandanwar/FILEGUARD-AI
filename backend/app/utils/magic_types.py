import os
from typing import Tuple, Optional

# Signature database: magic bytes -> (Category, MIME, Canonical Extension)
SIGNATURES = [
    (b"MZ", "Windows Executable/DLL", "application/x-dosexec", ".exe"),
    (b"\x7fELF", "Linux ELF Binary", "application/x-executable", ".elf"),
    (b"\xca\xfe\xba\xbe", "Mach-O / Java Class", "application/x-mach-binary", ".bin"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit", "application/x-mach-binary", ".bin"),
    (b"PK\x03\x04", "ZIP Archive / Office Document", "application/zip", ".zip"),
    (b"PK\x05\x06", "Empty ZIP Archive", "application/zip", ".zip"),
    (b"PK\x07\x08", "Spanned ZIP Archive", "application/zip", ".zip"),
    (b"Rar!\x1a\x07\x00", "RAR v4 Archive", "application/x-rar", ".rar"),
    (b"Rar!\x1a\x07\x01\x00", "RAR v5 Archive", "application/x-rar", ".rar"),
    (b"7z\xbc\xaf'\x1c", "7-Zip Archive", "application/x-7z-compressed", ".7z"),
    (b"%PDF", "PDF Document", "application/pdf", ".pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "MS Compound Storage (MSI/DOC)", "application/x-ole-storage", ".msi"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", "image/png", ".png"),
    (b"\xff\xd8\xff", "JPEG Image", "image/jpeg", ".jpg"),
    (b"GIF87a", "GIF Image", "image/gif", ".gif"),
    (b"GIF89a", "GIF Image", "image/gif", ".gif"),
    (b"BM", "BMP Image", "image/bmp", ".bmp"),
    (b"RIFF", "RIFF Container (WAV/AVI/WEBP)", "application/octet-stream", ".riff"),
]

def detect_file_type(file_path: str, claimed_extension: str) -> Tuple[str, str, bool, Optional[str]]:
    """
    Analyzes magic bytes of a file and determines if it matches the claimed extension.
    Returns: (detected_type_name, mime_type, is_mismatch, mismatch_warning)
    """
    if not os.path.exists(file_path) or os.path.getsize(file_path) == 0:
        return "Empty or Missing File", "inode/x-empty", False, None

    header = b""
    try:
        with open(file_path, "rb") as f:
            header = f.read(512)
    except Exception as e:
        return f"Unreadable ({str(e)})", "application/octet-stream", False, None

    clean_ext = claimed_extension.lower().strip()
    if not clean_ext.startswith(".") and clean_ext:
        clean_ext = "." + clean_ext

    # Check magic bytes against signature table
    detected_desc = None
    detected_mime = "application/octet-stream"
    canonical_ext = None

    for sig, desc, mime, ext in SIGNATURES:
        if header.startswith(sig):
            detected_desc = desc
            detected_mime = mime
            canonical_ext = ext
            break

    # If it's a zip container, check if it's a modern DOCX / XLSX / PPTX / JAR / APK
    if canonical_ext == ".zip" and len(header) >= 30:
        try:
            with open(file_path, "rb") as f:
                content_sample = f.read(4096)
                if b"[Content_Types].xml" in content_sample or b"word/" in content_sample:
                    detected_desc = "Microsoft Word Document (DOCX)"
                    detected_mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                    canonical_ext = ".docx"
                elif b"xl/" in content_sample:
                    detected_desc = "Microsoft Excel Document (XLSX)"
                    detected_mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    canonical_ext = ".xlsx"
                elif b"ppt/" in content_sample:
                    detected_desc = "Microsoft PowerPoint Document (PPTX)"
                    detected_mime = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                    canonical_ext = ".pptx"
                elif b"META-INF/MANIFEST.MF" in content_sample:
                    detected_desc = "Java Archive (JAR)"
                    detected_mime = "application/java-archive"
                    canonical_ext = ".jar"
        except Exception:
            pass

    # Script heuristics if text-based
    if not detected_desc:
        try:
            text_sample = header[:256].decode("utf-8", errors="ignore").strip()
            if text_sample.startswith("#!"):
                if "python" in text_sample:
                    detected_desc = "Python Script"
                    detected_mime = "text/x-python"
                    canonical_ext = ".py"
                elif "bash" in text_sample or "sh" in text_sample:
                    detected_desc = "Shell Script"
                    detected_mime = "application/x-sh"
                    canonical_ext = ".sh"
            elif any(kw in text_sample.lower() for kw in ["@echo off", "echo ", "goto ", "setlocal"]):
                detected_desc = "Windows Batch Script"
                detected_mime = "text/x-bat"
                canonical_ext = ".bat"
            elif any(kw in text_sample.lower() for kw in ["function ", "var ", "const ", "let ", "console.log"]):
                detected_desc = "JavaScript File"
                detected_mime = "application/javascript"
                canonical_ext = ".js"
            elif any(kw in text_sample.lower() for kw in ["param(", "powershell", "write-host", "get-childitem", "$env:"]):
                detected_desc = "PowerShell Script"
                detected_mime = "text/x-powershell"
                canonical_ext = ".ps1"
            elif all(32 <= b <= 126 or b in (9, 10, 13) for b in header[:128]):
                detected_desc = "Plain Text Document"
                detected_mime = "text/plain"
                canonical_ext = ".txt"
        except Exception:
            pass

    if not detected_desc:
        detected_desc = f"Unknown Binary ({clean_ext.upper() if clean_ext else 'RAW'})"
        detected_mime = "application/octet-stream"

    # Extension spoofing / mismatch detection
    is_mismatch = False
    mismatch_warning = None

    if canonical_ext:
        # Check dangerous mismatch: e.g. .exe claiming to be .pdf or .jpg
        if canonical_ext in [".exe", ".msi", ".dll", ".elf"] and clean_ext not in [".exe", ".msi", ".dll", ".sys", ".scr", ".cpl", ".elf"]:
            is_mismatch = True
            mismatch_warning = f"HIGH RISK SPOOFING: File contains executable binary signatures ({detected_desc}), but uses non-executable extension '{clean_ext}'!"
        elif canonical_ext == ".zip" and clean_ext not in [".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".msix"]:
            is_mismatch = True
            mismatch_warning = f"File is structured as a ZIP container, but extension is '{clean_ext}'."
        elif clean_ext == ".exe" and canonical_ext != ".exe":
            is_mismatch = True
            mismatch_warning = f"File is named with .exe extension but does not contain a standard PE executable header."

    # Double extension check (e.g. invoice.pdf.exe)
    base_name = os.path.basename(file_path).lower()
    common_decoys = [".pdf.exe", ".docx.exe", ".xlsx.exe", ".jpg.exe", ".png.exe", ".txt.exe", ".zip.exe", ".mp4.exe"]
    for decoy in common_decoys:
        if base_name.endswith(decoy):
            is_mismatch = True
            mismatch_warning = f"CRITICAL: Double extension detected ({decoy}). Attackers commonly disguise malware as documents or images."

    return detected_desc, detected_mime, is_mismatch, mismatch_warning
