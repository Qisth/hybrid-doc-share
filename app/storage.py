import json
import re
import uuid
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
KEYS_DIR = BASE_DIR / "data" / "keys"
FILES_DIR = BASE_DIR / "data" / "files"

KEYS_DIR.mkdir(parents=True, exist_ok=True)
FILES_DIR.mkdir(parents=True, exist_ok=True)


def _sanitize_id(raw_id: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "", raw_id.strip())
    if not cleaned:
        raise ValueError("ID tidak valid.")
    return cleaned


def save_keypair(recipient_id: str, keypair: dict) -> str:
    rid = _sanitize_id(recipient_id)
    pub_path = KEYS_DIR / f"{rid}.pub.json"
    priv_path = KEYS_DIR / f"{rid}.priv.json"

    pub_path.write_text(json.dumps(keypair["public"], indent=2), encoding="utf-8")
    priv_path.write_text(json.dumps(keypair["private"], indent=2), encoding="utf-8")
    return rid


def load_public_key(recipient_id: str) -> dict:
    rid = _sanitize_id(recipient_id)
    pub_path = KEYS_DIR / f"{rid}.pub.json"
    if not pub_path.exists():
        raise FileNotFoundError(f"Kunci publik untuk '{rid}' tidak ditemukan.")
    return json.loads(pub_path.read_text(encoding="utf-8"))


def load_private_key(recipient_id: str) -> dict:
    rid = _sanitize_id(recipient_id)
    priv_path = KEYS_DIR / f"{rid}.priv.json"
    if not priv_path.exists():
        raise FileNotFoundError(f"Kunci privat untuk '{rid}' tidak ditemukan.")
    return json.loads(priv_path.read_text(encoding="utf-8"))


def list_recipients() -> list[str]:
    return sorted(
        p.name.replace(".pub.json", "") for p in KEYS_DIR.glob("*.pub.json")
    )


def save_encrypted_file(
    package: bytes,
    original_filename: str,
    recipient_id: str,
    mode: str,
) -> dict:
    rid = _sanitize_id(recipient_id)
    doc_id = uuid.uuid4().hex[:12]
    safe_name = Path(original_filename).name or "document.bin"

    pkg_path = FILES_DIR / f"{doc_id}.hpkg"
    meta_path = FILES_DIR / f"{doc_id}.meta.json"

    pkg_path.write_bytes(package)
    meta = {
        "doc_id": doc_id,
        "recipient_id": rid,
        "original_filename": safe_name,
        "mode": mode,
        "package_size_bytes": len(package),
        "storage_path": str(pkg_path.relative_to(BASE_DIR)),
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def list_encrypted_files() -> list[dict]:
    items = []
    for meta_path in sorted(FILES_DIR.glob("*.meta.json"), reverse=True):
        items.append(json.loads(meta_path.read_text(encoding="utf-8")))
    return items


def load_encrypted_file(doc_id: str) -> tuple[bytes, dict]:
    clean_id = _sanitize_id(doc_id)
    pkg_path = FILES_DIR / f"{clean_id}.hpkg"
    meta_path = FILES_DIR / f"{clean_id}.meta.json"
    if not pkg_path.exists() or not meta_path.exists():
        raise FileNotFoundError(f"Dokumen '{clean_id}' tidak ditemukan.")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    return pkg_path.read_bytes(), meta