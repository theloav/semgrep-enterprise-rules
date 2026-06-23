import os
from flask import request
from werkzeug.utils import secure_filename

UPLOAD_DIR = "/var/uploads"
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "pdf"}

# ruleid: unsafe-file-upload-no-extension-check
def upload_no_check():
    f = request.files["upload"]
    f.save(os.path.join(UPLOAD_DIR, f.filename))

# ruleid: unsafe-file-upload-path-traversal
def upload_path_traversal():
    f = request.files["upload"]
    fname = f.filename
    f.save(os.path.join(UPLOAD_DIR, fname))

# ruleid: unsafe-file-upload-path-traversal
def upload_direct_filename():
    file = request.files["doc"]
    file.save(os.path.join("/uploads", file.filename))

# ok: unsafe-file-upload-no-extension-check
def upload_safe():
    f = request.files["upload"]
    ext = f.filename.rsplit(".", 1)[-1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return "Forbidden", 403
    safe_name = secure_filename(f.filename)
    f.save(os.path.join(UPLOAD_DIR, safe_name))

# ok: unsafe-file-upload-path-traversal
def upload_secure_filename():
    f = request.files["file"]
    safe = secure_filename(f.filename)
    f.save(os.path.join(UPLOAD_DIR, safe))
