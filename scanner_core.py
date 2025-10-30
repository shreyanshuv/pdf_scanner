# scanner_core.py
from pathlib import Path
import hashlib
import mimetypes
import json
import os
import yara
import time
import math
from collections import Counter

# Optional imports
try:
    import pikepdf
except Exception:
    pikepdf = None

try:
    from pdfminer.high_level import extract_text
except Exception:
    extract_text = None

# Config
YARA_RULES_PATH = Path("yara_rules/pdf_rules.yar")
SIGNATURE_DB = Path("signatures/bad_hashes.txt")
REPORTS_DIR = Path("reports")
ALLOWED_EXTENSIONS = {"pdf"}
VT_API_KEY = "71df021bad2fd3475a2bcdd80494256ff832cbcde599c4cbec33c8410fa0311e"  # optional
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

ENTROPY_THRESHOLD = 7.5
ENTROPY_MIN_BYTES = 200

# Utility functions
def sha256_of_file(path: Path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def check_local_signature(hash_val: str):
    if not SIGNATURE_DB.exists():
        return False
    with open(SIGNATURE_DB, "r", encoding="utf-8") as fh:
        lines = [l.strip().lower() for l in fh if l.strip() and not l.startswith("#")]
    return hash_val.lower() in lines

def yara_scan_file(path: Path):
    if not YARA_RULES_PATH.exists():
        return []
    try:
        rules = yara.compile(filepath=str(YARA_RULES_PATH))
        matches = rules.match(str(path))
        return [m.rule for m in matches]
    except Exception:
        return []

def file_mime_ok(path: Path):
    mt, _ = mimetypes.guess_type(str(path))
    if mt is None:
        return True
    return mt == "application/pdf"

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    ent = -sum((count/length) * math.log2(count/length) for count in counts.values())
    return ent

def find_streams(raw: bytes):
    import re
    streams = []
    for m in re.finditer(br'stream[\r\n]+(.*?)[\r\n]+endstream', raw, re.S):
        streams.append(m.group(1))
    return streams

def extract_metadata_and_text(path: Path):
    md = {}
    try:
        if pikepdf:
            with pikepdf.open(path) as pdf:
                md["pages"] = len(pdf.pages)
                md["encrypted"] = pdf.is_encrypted
                try:
                    md["docinfo"] = {k: str(v) for k, v in pdf.docinfo.items()}
                except Exception:
                    md["docinfo"] = {}
        else:
            md["pikepdf"] = "not installed"
    except Exception as e:
        md["pikepdf_error"] = str(e)

    if extract_text:
        try:
            txt = extract_text(str(path), maxpages=2)
            md["text_sample"] = txt[:500]
        except Exception as e:
            md["text_error"] = str(e)
    else:
        md["pdfminer"] = "not installed"
    return md

# VirusTotal lookup with optional upload
def virustotal_lookup(file_path: Path, hash_val: str):
    if not VT_API_KEY:
        return None
    import requests

    headers = {"x-apikey": VT_API_KEY}
    vt_result = {}

    # Lookup by hash
    url_lookup = f"https://www.virustotal.com/api/v3/files/{hash_val}"
    try:
        r = requests.get(url_lookup, headers=headers, timeout=15)
        if r.status_code == 200:
            data = r.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            vt_result["status"] = "found"
            vt_result["stats"] = stats
            return vt_result
        elif r.status_code == 404:
            # Upload file if unknown
            vt_result["status"] = "not_found_uploading"
            upload_url = "https://www.virustotal.com/api/v3/files"
            with open(file_path, "rb") as f:
                files = {"file": (file_path.name, f)}
                r2 = requests.post(upload_url, headers=headers, files=files, timeout=30)
            if r2.status_code in (200, 201):
                vt_result["status"] = "uploaded"
                vt_result["response"] = r2.json()
            else:
                vt_result["status"] = "upload_failed"
                vt_result["error"] = f"vt_upload_response_{r2.status_code}"
            return vt_result
        else:
            return {"status": "error", "error": f"vt_lookup_response_{r.status_code}"}
    except Exception as e:
        return {"status": "error", "error": str(e)}

# Main scan function
def scan_pdf_file(path_like):
    path = Path(path_like)
    result = {
        "file": str(path),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "hash": None,
        "verdict": None,
        "reasons": [],
        "reason_details": [],
        "yara_matches": [],
        "local_signature": False,
        "metadata": {},
        "vt": None,
    }

    if not path.exists():
        result["verdict"] = "error"
        result["reason_details"].append("File not found")
        return result

    # basic MIME check
    if not file_mime_ok(path):
        result["reason_details"].append("File type may not be a standard PDF")

    # calculate hash
    h = sha256_of_file(path)
    result["hash"] = h

    # local signature
    if check_local_signature(h):
        result["local_signature"] = True
        result["reasons"].append("local_signature")
        result["reason_details"].append("The file matches a known malicious PDF in our local database.")

    # yara
    yara_matches = yara_scan_file(path)
    if yara_matches:
        result["yara_matches"] = yara_matches
        result["reasons"].append("yara_matches")
        result["reason_details"].append(f"The PDF contains suspicious patterns detected by rules: {', '.join(yara_matches)}")

    # streams entropy & embedded files
    try:
        raw = path.read_bytes()
        streams = find_streams(raw)
        high_entropy_detected = False
        for s in streams:
            ent = shannon_entropy(s)
            if ent > ENTROPY_THRESHOLD and len(s) > ENTROPY_MIN_BYTES:
                high_entropy_detected = True
        if high_entropy_detected:
            result["reasons"].append("high_entropy")
            result["reason_details"].append("Some content is highly compressed or encrypted, which is unusual in standard PDFs.")
        if any(k in raw for k in (b"/EmbeddedFile", b"/Filespec", b"/EmbeddedFiles")):
            result["reasons"].append("embedded_files")
            result["reason_details"].append("The PDF contains embedded files like images or attachments.")
    except Exception as e:
        result["metadata"]["stream_error"] = str(e)

    # metadata + text
    result["metadata"].update(extract_metadata_and_text(path))

    # Determine local verdict
    if result["local_signature"]:
        result["verdict"] = "MALICIOUS"
    elif any(flag in result["reasons"] for flag in ("yara_matches", "high_entropy", "embedded_files")):
        result["verdict"] = "SUSPICIOUS"
    else:
        result["verdict"] = "LIKELY CLEAN"
        if not result["reason_details"]:
            result["reason_details"].append("No suspicious content detected.")

    # Only check VirusTotal if suspicious or malicious locally
    if result["verdict"] in ("SUSPICIOUS", "MALICIOUS") and VT_API_KEY:
        vt = virustotal_lookup(path, h)
        result["vt"] = vt
        if vt:
            if vt.get("status") == "found":
                stats = vt.get("stats", {})
                mal_count = stats.get("malicious", 0)
                if mal_count > 0:
                    result["reason_details"].append(f"VirusTotal detected this file as malicious by {mal_count} engines.")
                else:
                    result["reason_details"].append("VirusTotal reports no malicious activity for this file.")
            elif vt.get("status") == "not_found_uploading":
                result["reason_details"].append("File not found in VirusTotal, uploading for scan...")
            elif vt.get("status") == "uploaded":
                result["reason_details"].append("File uploaded to VirusTotal for scanning; results may appear after some time.")
            elif vt.get("status") == "upload_failed":
                result["reason_details"].append(f"VirusTotal upload failed: {vt.get('error')}")
            elif vt.get("status") == "error":
                result["reason_details"].append(f"VirusTotal check error: {vt.get('error')}")

    # Save report JSON
    report_file = REPORTS_DIR / f"{h}.json"
    with open(report_file, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)

    return result
