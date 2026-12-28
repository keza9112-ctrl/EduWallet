"""WSGI entry (used by gunicorn in the Cloudflare container: gunicorn wsgi:app)."""
import os
import sys

# Project directory
project_dir = os.path.dirname(os.path.abspath(__file__))
if project_dir not in sys.path:
    sys.path.insert(0, project_dir)

# Optional: load simple KEY=VALUE file if present (not committed with secrets)
env_file = os.path.join(project_dir, ".env")
if os.path.isfile(env_file):
    with open(env_file, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key, val = key.strip(), val.strip().strip('"').strip("'")
            os.environ.setdefault(key, val)

from app import app as application  # noqa: E402

# PythonAnywhere looks for `application`
app = application
