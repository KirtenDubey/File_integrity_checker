import os
import json
import time
import hashlib
from datetime import datetime
from fnmatch import fnmatch
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)
BASELINE_FILE = "baseline.json"
ALGORITHMS = ["sha256", "sha512", "sha1", "md5"]  # UI options

# ---------- Utility ----------

def normalize(p: str) -> str:
    """Normalize path for consistent matching & JSON keys."""
    return os.path.abspath(p).replace("\\", "/")

def should_exclude(path: str, patterns):
    if not patterns:
        return False
    # compare using forward slashes
    p = path.replace("\\", "/")
    for raw in patterns:
        pat = raw.strip().replace("\\", "/")
        if not pat:
            continue
        if fnmatch(p, pat) or fnmatch(os.path.basename(p), pat):
            return True
    return False

def list_target_files(paths_in, exclude_patterns):
    """Yield absolute files from comma-separated paths (dirs or single files)."""
    files = []
    for raw in paths_in.split(","):
        if not raw.strip():
            continue
        target = raw.strip().strip('"').strip("'")
        target = os.path.expanduser(target)
        target = os.path.expandvars(target)
        if not os.path.exists(target):
            continue
        if os.path.isfile(target):
            ap = normalize(target)
            if not should_exclude(ap, exclude_patterns):
                files.append(ap)
        else:
            for root, _, fnames in os.walk(target):
                for f in fnames:
                    full = normalize(os.path.join(root, f))
                    if not should_exclude(full, exclude_patterns):
                        files.append(full)
    # de-dup while preserving order
    seen = set()
    out = []
    for f in files:
        if f not in seen:
            out.append(f)
            seen.add(f)
    return out

def compute_hash(path, algo="sha256"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def load_baseline():
    if not os.path.exists(BASELINE_FILE):
        return None
    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        # Backward-compat for a plain dict baseline
        if isinstance(data, dict) and "files" not in data:
            return {"meta": {"algorithm": "sha256", "created": None}, "files": data}
        return data
    except Exception:
        return None

def save_baseline(files_map, algo):
    data = {
        "meta": {
            "algorithm": algo,
            "created": datetime.utcnow().isoformat() + "Z",
            "count": len(files_map),
        },
        "files": files_map,
    }
    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

# ---------- Routes ----------

@app.route("/")
def home():
    baseline = load_baseline()
    meta = baseline["meta"] if baseline else None
    return render_template(
        "index.html",
        algorithms=ALGORITHMS,
        baseline_meta=meta
    )

@app.route("/init", methods=["POST"])
def init_baseline():
    data = request.get_json(force=True)
    paths = data.get("paths", "")
    excludes_raw = data.get("excludes", "")
    algo = data.get("algorithm", "sha256").lower()
    if algo not in ALGORITHMS:
        return jsonify({"ok": False, "error": f"Unsupported algorithm: {algo}"}), 400

    exclude_patterns = [p.strip() for p in excludes_raw.split(",")] if excludes_raw else []
    files = list_target_files(paths, exclude_patterns)

    files_map = {}
    skipped = []
    start = time.time()
    for fp in files:
        try:
            files_map[fp] = compute_hash(fp, algo)
        except Exception as e:
            skipped.append({"file": fp, "reason": str(e)})

    save_baseline(files_map, algo)
    elapsed = round(time.time() - start, 3)

    return jsonify({
        "ok": True,
        "message": "Baseline created",
        "algorithm": algo,
        "files_hashed": len(files_map),
        "skipped": skipped,
        "elapsed_sec": elapsed
    })

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(force=True)
    paths = data.get("paths", "")
    excludes_raw = data.get("excludes", "")

    baseline = load_baseline()
    if not baseline:
        return jsonify({"ok": False, "error": "No baseline exists. Create one first."}), 400

    algo = baseline["meta"].get("algorithm", "sha256")
    exclude_patterns = [p.strip() for p in excludes_raw.split(",")] if excludes_raw else []

    # Current snapshot
    current_files = {}
    files = list_target_files(paths, exclude_patterns)
    start = time.time()
    skipped = []
    for fp in files:
        try:
            current_files[fp] = compute_hash(fp, algo)
        except Exception as e:
            skipped.append({"file": fp, "reason": str(e)})

    base_files = baseline["files"]

    deleted = [p for p in base_files.keys() if p not in current_files]
    added   = [p for p in current_files.keys() if p not in base_files]
    modified = [p for p in current_files.keys()
                if p in base_files and current_files[p] != base_files[p]]

    elapsed = round(time.time() - start, 3)
    return jsonify({
        "ok": True,
        "algorithm_used": algo,
        "counts": {
            "added": len(added),
            "deleted": len(deleted),
            "modified": len(modified),
            "scanned": len(current_files)
        },
        "added": added,
        "deleted": deleted,
        "modified": modified,
        "skipped": skipped,
        "elapsed_sec": elapsed
    })

@app.route("/baseline", methods=["GET"])
def view_baseline():
    b = load_baseline()
    if not b:
        return jsonify({"ok": False, "error": "No baseline found."}), 404
    return jsonify({"ok": True, "baseline": b})

if __name__ == "__main__":
    # Run: python app.py  -> open http://127.0.0.1:5000
    app.run(debug=True)
