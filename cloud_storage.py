"""Free-tier Cloudinary image upload. Falls back to local disk if not configured.

Set on Render:
  CLOUDINARY_CLOUD_NAME
  CLOUDINARY_API_KEY
  CLOUDINARY_API_SECRET

Optional:
  CLOUDINARY_FOLDER=eduwallet
"""
import hashlib
import hmac
import os
import time
from urllib import parse, request as urlrequest
from urllib.error import HTTPError, URLError
import json


def cloudinary_configured():
    return bool(
        os.environ.get("CLOUDINARY_CLOUD_NAME")
        and os.environ.get("CLOUDINARY_API_KEY")
        and os.environ.get("CLOUDINARY_API_SECRET")
    )


def upload_image(file_storage, public_id=None):
    """Upload a Werkzeug FileStorage image. Returns (url_or_none, error_or_none)."""
    if not cloudinary_configured():
        return None, "not_configured"
    cloud = os.environ["CLOUDINARY_CLOUD_NAME"].strip()
    api_key = os.environ["CLOUDINARY_API_KEY"].strip()
    api_secret = os.environ["CLOUDINARY_API_SECRET"].strip()
    folder = (os.environ.get("CLOUDINARY_FOLDER") or "eduwallet").strip()
    timestamp = str(int(time.time()))
    params = {
        "timestamp": timestamp,
        "folder": folder,
    }
    if public_id:
        params["public_id"] = public_id
    # Signature: sorted params excluding file, api_key, resource_type, cloud_name
    to_sign = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
    signature = hashlib.sha1((to_sign + api_secret).encode("utf-8")).hexdigest()

    boundary = "----EduWalletBoundary" + timestamp
    filename = file_storage.filename or "photo.jpg"
    file_bytes = file_storage.read()
    file_storage.stream.seek(0)

    def part(name, value, filename=None, content_type=None):
        disp = f'Content-Disposition: form-data; name="{name}"'
        if filename:
            disp += f'; filename="{filename}"'
        chunks = [f"--{boundary}\r\n".encode(), (disp + "\r\n").encode()]
        if content_type:
            chunks.append(f"Content-Type: {content_type}\r\n".encode())
        chunks.append(b"\r\n")
        if isinstance(value, bytes):
            chunks.append(value)
        else:
            chunks.append(str(value).encode("utf-8"))
        chunks.append(b"\r\n")
        return b"".join(chunks)

    body = b"".join([
        part("api_key", api_key),
        part("timestamp", timestamp),
        part("folder", folder),
        part("signature", signature),
        *([part("public_id", public_id)] if public_id else []),
        part("file", file_bytes, filename=filename, content_type=file_storage.mimetype or "image/jpeg"),
        f"--{boundary}--\r\n".encode(),
    ])

    url = f"https://api.cloudinary.com/v1_1/{cloud}/image/upload"
    req = urlrequest.Request(url, data=body, method="POST")
    req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    try:
        with urlrequest.urlopen(req, timeout=45) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data.get("secure_url") or data.get("url"), None
    except HTTPError as e:
        err = e.read().decode("utf-8", errors="replace")[:300]
        return None, err
    except (URLError, Exception) as e:
        return None, str(e)[:300]
