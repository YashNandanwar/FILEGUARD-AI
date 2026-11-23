import zipfile
import tarfile
import os
from typing import Dict, Any, List

MAX_UNCOMPRESSED_ARCHIVE_SIZE = 500 * 1024 * 1024  # 500 MB limit
MAX_COMPRESSION_RATIO = 100.0                       # 100:1 ratio limit for zip bomb detection
MAX_FILE_COUNT = 10000

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", 
    ".wsf", ".wsh", ".ps1", ".ps1xml", ".ps2", ".msc", ".jar", ".hta"
}

def inspect_archive_safety(file_path: str, extension: str) -> Dict[str, Any]:
    """
    Safely inspects archives without extracting files to disk.
    Detects path traversal, zip bombs, corruption, and suspicious executable contents.
    """
    result = {
        "is_archive": False,
        "is_corrupted": False,
        "is_zip_bomb": False,
        "has_path_traversal": False,
        "error_message": None,
        "total_files": 0,
        "uncompressed_size": 0,
        "compressed_size": 0,
        "compression_ratio": 1.0,
        "suspicious_members": [],
        "sample_entries": []
    }

    clean_ext = extension.lower().strip()
    if clean_ext not in [".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".tar", ".gz", ".tgz"]:
        return result

    result["is_archive"] = True

    # 1. ZIP Inspection
    if clean_ext in [".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"]:
        try:
            if not zipfile.is_zipfile(file_path):
                result["is_corrupted"] = True
                result["error_message"] = "File is not a valid or complete ZIP archive."
                return result

            with zipfile.ZipFile(file_path, "r") as z:
                # Test CRC integrity of entries
                bad_file = z.testzip()
                if bad_file:
                    result["is_corrupted"] = True
                    result["error_message"] = f"Corrupted or truncated archive entry detected: {bad_file}"

                infolist = z.infolist()
                result["total_files"] = len(infolist)

                if len(infolist) > MAX_FILE_COUNT:
                    result["is_zip_bomb"] = True
                    result["error_message"] = f"Archive contains excessive files ({len(infolist)} > {MAX_FILE_COUNT}), possible resource exhaustion attack."

                total_uncompressed = 0
                total_compressed = 0

                for info in infolist:
                    filename = info.filename
                    total_uncompressed += info.file_size
                    total_compressed += info.compress_size

                    # Check for Path Traversal in member names
                    if ".." in filename or filename.startswith("/") or filename.startswith("\\") or (len(filename) > 1 and filename[1] == ":"):
                        result["has_path_traversal"] = True
                        result["suspicious_members"].append({
                            "name": filename,
                            "reason": "Path traversal pattern detected (attempts to write outside target directory)"
                        })

                    # Check for executable payloads in generic archives
                    _, member_ext = os.path.splitext(filename.lower())
                    if member_ext in DANGEROUS_EXTENSIONS:
                        result["suspicious_members"].append({
                            "name": filename,
                            "reason": f"Contains potentially dangerous executable/script payload ({member_ext})"
                        })

                    if len(result["sample_entries"]) < 10:
                        result["sample_entries"].append({
                            "name": filename,
                            "size": info.file_size,
                            "compressed": info.compress_size
                        })

                result["uncompressed_size"] = total_uncompressed
                result["compressed_size"] = total_compressed

                if total_compressed > 0:
                    ratio = total_uncompressed / total_compressed
                    result["compression_ratio"] = round(ratio, 2)
                    if ratio > MAX_COMPRESSION_RATIO and total_uncompressed > 50 * 1024 * 1024:
                        result["is_zip_bomb"] = True
                        result["error_message"] = f"Extreme compression ratio ({ratio:.1f}:1), potential zip-bomb / denial of service vector."

                if total_uncompressed > MAX_UNCOMPRESSED_ARCHIVE_SIZE:
                    result["is_zip_bomb"] = True
                    result["error_message"] = f"Uncompressed size ({total_uncompressed / (1024*1024):.1f} MB) exceeds safety threshold."

        except zipfile.BadZipFile as e:
            result["is_corrupted"] = True
            result["error_message"] = f"Malformed ZIP structure: {str(e)}"
        except Exception as e:
            result["is_corrupted"] = True
            result["error_message"] = f"Archive inspection error: {str(e)}"

    # 2. TAR Inspection
    elif clean_ext in [".tar", ".gz", ".tgz"]:
        try:
            with tarfile.open(file_path, "r:*") as t:
                members = t.getmembers()
                result["total_files"] = len(members)
                total_uncompressed = sum(m.size for m in members)
                result["uncompressed_size"] = total_uncompressed

                for m in members:
                    if ".." in m.name or m.name.startswith("/") or m.name.startswith("\\"):
                        result["has_path_traversal"] = True
                        result["suspicious_members"].append({
                            "name": m.name,
                            "reason": "Path traversal pattern in tar member name"
                        })
        except Exception as e:
            result["is_corrupted"] = True
            result["error_message"] = f"Malformed TAR archive: {str(e)}"

    return result
