"""Secure evidence file validation, SHA-256 hashing, UUID storage, and Pillow metadata extraction."""

from dataclasses import dataclass
import hashlib
from io import BytesIO
from pathlib import Path
from typing import Any
import uuid

from fastapi import HTTPException, UploadFile, status
from PIL import ExifTags, Image, UnidentifiedImageError

from app.config import Settings, get_settings

ALLOWED_SPECS: dict[str, dict[str, Any]] = {
    ".jpg": {"file_type": "Image", "mimes": {"image/jpeg", "image/pjpeg"}},
    ".jpeg": {"file_type": "Image", "mimes": {"image/jpeg", "image/pjpeg"}},
    ".png": {"file_type": "Image", "mimes": {"image/png"}},
    ".gif": {"file_type": "Image", "mimes": {"image/gif"}},
    ".webp": {"file_type": "Image", "mimes": {"image/webp"}},
    ".pdf": {"file_type": "Document", "mimes": {"application/pdf"}},
    ".txt": {"file_type": "Document", "mimes": {"text/plain"}},
    ".csv": {
        "file_type": "Document",
        "mimes": {"text/csv", "text/plain", "application/csv", "application/vnd.ms-excel"},
    },
    ".mp3": {"file_type": "Audio", "mimes": {"audio/mpeg", "audio/mp3"}},
    ".wav": {"file_type": "Audio", "mimes": {"audio/wav", "audio/x-wav", "audio/wave"}},
    ".ogg": {"file_type": "Audio", "mimes": {"audio/ogg"}},
    ".mp4": {"file_type": "Video", "mimes": {"video/mp4"}},
}


@dataclass(frozen=True)
class InspectedUpload:
    """Validated evidence upload details and server-extracted metadata."""

    original_filename: str
    stored_filename: str
    extension: str
    mime_type: str
    file_type: str
    size_bytes: int
    sha256_hash: str
    forensic_metadata: dict[str, Any]
    check_note: str


def _matches_magic_signature(ext: str, data: bytes) -> bool:
    """Verify binary magic-byte header or safe UTF-8 text matches the file extension."""
    if ext in (".jpg", ".jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    if ext == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext == ".gif":
        return data.startswith(b"GIF87a") or data.startswith(b"GIF89a")
    if ext == ".webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if ext == ".pdf":
        return data.startswith(b"%PDF-")
    if ext == ".wav":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE"
    if ext == ".ogg":
        return data.startswith(b"OggS")
    if ext == ".mp3":
        return data.startswith(b"ID3") or (
            len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0
        )
    if ext == ".mp4":
        return len(data) >= 12 and data[4:8] == b"ftyp"
    if ext in (".txt", ".csv"):
        if b"\x00" in data:
            return False
        try:
            data.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    return False


def compute_sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(path: Path) -> str:
    """Stream a stored file and compute its SHA-256 hex digest."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def extract_forensic_metadata(
    ext: str, file_type: str, data: bytes, upload_ts_ms: int
) -> dict[str, Any]:
    """Extract real image metadata via Pillow without fabricating missing timestamps or fields."""
    base: dict[str, Any] = {
        "file_type": file_type,
        "original_creation_time": "Not established",
        "access_open_time": "Not established",
        "morph_edit_time": "Not established",
        "save_export_time": "Not established",
        "transmission_upload_ts": upload_ts_ms,
        "transmission_note": (
            "Verified as server receipt time only; upload time is not proof of prior editing or creation."
        ),
        "camera_make": "Not established",
        "camera_model": "Not established",
        "software": "Not established",
        "exif_datetime_original": "Not established",
        "gps_present": False,
        "dimensions": None,
        "image_format": None,
        "color_mode": None,
    }

    if file_type != "Image":
        return base

    try:
        with Image.open(BytesIO(data)) as verify_img:
            verify_img.verify()
        with Image.open(BytesIO(data)) as img:
            base["dimensions"] = {"width": img.width, "height": img.height}
            base["image_format"] = img.format or ext.lstrip(".").upper()
            base["color_mode"] = img.mode

            raw_exif = img.getexif()
            if raw_exif:
                tag_map = {
                    ExifTags.TAGS.get(tag_id, str(tag_id)): val
                    for tag_id, val in raw_exif.items()
                }
                if tag_map.get("Make"):
                    base["camera_make"] = str(tag_map["Make"]).strip() or "Not established"
                if tag_map.get("Model"):
                    base["camera_model"] = str(tag_map["Model"]).strip() or "Not established"
                if tag_map.get("Software"):
                    base["software"] = str(tag_map["Software"]).strip() or "Not established"
                dt_orig = tag_map.get("DateTimeOriginal") or tag_map.get("DateTime")
                if dt_orig:
                    base["exif_datetime_original"] = str(dt_orig).strip() or "Not established"
                if "GPSInfo" in tag_map and tag_map["GPSInfo"]:
                    base["gps_present"] = True
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded image could not be decoded as a valid image.",
        ) from exc

    return base


async def read_validated_upload(
    upload: UploadFile,
    upload_ts_ms: int,
    settings: Settings | None = None,
) -> tuple[InspectedUpload, bytes]:
    """Validate extension, MIME, size limit, magic signature, and extract metadata."""
    cfg = settings or get_settings()
    raw_name = (upload.filename or "").strip()
    safe_original = Path(raw_name).name
    if not safe_original:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Evidence filename is required.",
        )

    ext = Path(safe_original).suffix.lower()
    spec = ALLOWED_SPECS.get(ext)
    if spec is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext or '(none)'}'.",
        )

    claimed_mime = (upload.content_type or "").split(";")[0].strip().lower()
    if claimed_mime and claimed_mime not in spec["mimes"] and claimed_mime != "application/octet-stream":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"MIME type '{claimed_mime}' is not allowed for '{ext}' files.",
        )

    max_bytes = cfg.max_upload_mb * 1024 * 1024
    chunks: list[bytes] = []
    total = 0
    while chunk := await upload.read(65536):
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {cfg.max_upload_mb} MB.",
            )
        chunks.append(chunk)

    if total == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    data = b"".join(chunks)
    if not _matches_magic_signature(ext, data):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File signature does not match extension '{ext}'.",
        )

    file_type = spec["file_type"]
    forensic_metadata = extract_forensic_metadata(ext, file_type, data, upload_ts_ms)
    sha256_hash = compute_sha256_bytes(data)
    stored_filename = f"{uuid.uuid4().hex}{ext}"
    resolved_mime = claimed_mime if claimed_mime in spec["mimes"] else sorted(spec["mimes"])[0]
    check_note = (
        f"File type validated as {file_type} ({ext}); SHA-256 recorded. "
        "Server validation confirms signature and integrity hash only, not forensic authenticity."
    )

    return (
        InspectedUpload(
            original_filename=safe_original,
            stored_filename=stored_filename,
            extension=ext,
            mime_type=resolved_mime,
            file_type=file_type,
            size_bytes=total,
            sha256_hash=sha256_hash,
            forensic_metadata=forensic_metadata,
            check_note=check_note,
        ),
        data,
    )


def save_upload_bytes(
    stored_filename: str, data: bytes, settings: Settings | None = None
) -> Path:
    """Persist validated evidence bytes under upload_dir using a safe UUID filename."""
    cfg = settings or get_settings()
    upload_dir = cfg.resolved_upload_dir()
    upload_dir.mkdir(parents=True, exist_ok=True)
    target = (upload_dir / Path(stored_filename).name).resolve()
    if target.parent != upload_dir.resolve():
        raise ValueError("Resolved upload path escapes upload directory.")
    target.write_bytes(data)
    return target
