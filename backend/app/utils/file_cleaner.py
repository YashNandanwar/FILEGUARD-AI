import os
import time
import logging
from app.core.config import settings

logger = logging.getLogger(__name__)

def ensure_upload_dir() -> str:
    upload_path = os.path.abspath(settings.UPLOAD_DIR)
    os.makedirs(upload_path, exist_ok=True)
    return upload_path

def cleanup_old_uploads() -> int:
    """
    Deletes temporary scan files older than FILE_RETENTION_MINUTES.
    Returns count of cleaned files.
    """
    upload_path = ensure_upload_dir()
    now = time.time()
    cutoff = now - (settings.FILE_RETENTION_MINUTES * 60)
    cleaned_count = 0

    try:
        for entry in os.scandir(upload_path):
            if entry.is_file():
                try:
                    file_stat = entry.stat()
                    if file_stat.st_mtime < cutoff:
                        os.remove(entry.path)
                        cleaned_count += 1
                except Exception as e:
                    logger.warning(f"Failed to delete stale upload {entry.path}: {e}")
    except Exception as e:
        logger.error(f"Error scanning upload directory for cleanup: {e}")

    return cleaned_count

def secure_delete_file(file_path: str) -> bool:
    """
    Safely removes an analyzed temporary file from disk.
    """
    try:
        if file_path and os.path.exists(file_path):
            os.remove(file_path)
            return True
    except Exception as e:
        logger.error(f"Failed to remove file {file_path}: {e}")
    return False
