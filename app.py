"""Local web server for the Terms & Conditions and Privacy Policy Reviewer."""

from __future__ import annotations

import base64
import json
import mimetypes
import os
import re
import sys
from email.parser import BytesParser
from email.policy import default as email_default
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from analyzer.engine import analyze_policy
from analyzer.extractors import (
    MAX_UPLOAD_BYTES,
    ExtractionResult,
    extract_from_file,
    extract_from_url,
    normalize_whitespace,
)
from analyzer.samples import SAMPLES
from analyzer.storage import ReviewStorage


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DEFAULT_DB_PATH = BASE_DIR / "data" / "reviews.db"
MAX_REQUEST_BODY = MAX_UPLOAD_BYTES * 2  # allow base64 overhead


def _parse_multipart(content_type: str, body: bytes) -> Tuple[Dict[str, str], Optional[Tuple[str, bytes]]]:
    """Parse multipart/form-data using stdlib email parser (Python 3.14 compatible)."""
    if "\r" in content_type or "\n" in content_type or "boundary=" not in content_type.lower():
        raise ValueError("Invalid multipart Content-Type header.")
    raw_msg = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + body
    msg = BytesParser(policy=email_default).parsebytes(raw_msg)
    fields: Dict[str, str] = {}
    uploaded_file: Optional[Tuple[str, bytes]] = None
    if msg.is_multipart():
        for part in msg.iter_parts():
            name = part.get_param("name", header="Content-Disposition")
            filename = part.get_filename()
            payload = part.get_payload(decode=True) or b""
            if filename:
                safe_name = Path(filename.replace("\\", "/")).name or "uploaded.txt"
                uploaded_file = (safe_name, payload)
            elif name:
                fields[name] = payload.decode("utf-8", errors="replace")
    return fields, uploaded_file


class PolicyReviewHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static assets and JSON review APIs."""

    server_version = "TERMIII/1.0"

    @property
    def storage(self) -> ReviewStorage:
        return self.server.storage  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("QUIET_SERVER") == "1":
            return
        super().log_message(format, *args)

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
        )

    def _send_json(self, status: int, data: Any = None, error: Optional[str] = None) -> None:
        payload = json.dumps({"data": data, "error": error}).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _read_body(self) -> bytes:
        length_str = self.headers.get("Content-Length", "0")
        try:
            length = int(length_str)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc
        if length < 0 or length > MAX_REQUEST_BODY:
            raise ValueError("Request body is too large.")
        return self.rfile.read(length) if length > 0 else b""

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in {"", "/"}:
            rel_path = "index.html"
        static_root = STATIC_DIR.resolve()
        safe_path = (static_root / rel_path.lstrip("/")).resolve()
        if not safe_path.is_relative_to(static_root) or not safe_path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, error="Resource not found.")
            return
        ext_mime_map = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".json": "application/json; charset=utf-8",
        }
        mime_header = ext_mime_map.get(safe_path.suffix.lower())
        if not mime_header:
            guessed, _ = mimetypes.guess_type(str(safe_path))
            mime_header = f"{guessed or 'application/octet-stream'}; charset=utf-8"
        content = safe_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", mime_header)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        if path == "/api/samples":
            self._send_json(HTTPStatus.OK, SAMPLES)
            return

        if path == "/api/reviews":
            items = self.storage.list_recent()
            self._send_json(HTTPStatus.OK, items)
            return

        if path.startswith("/api/reviews/"):
            review_id = path[len("/api/reviews/"):].strip("/")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", review_id):
                self._send_json(HTTPStatus.BAD_REQUEST, error="Invalid review ID.")
                return
            item = self.storage.get(review_id)
            if not item:
                self._send_json(HTTPStatus.NOT_FOUND, error="Review not found.")
                return
            self._send_json(HTTPStatus.OK, item)
            return

        self._serve_static(path)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/reviews/"):
            review_id = path[len("/api/reviews/"):].strip("/")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", review_id):
                self._send_json(HTTPStatus.BAD_REQUEST, error="Invalid review ID.")
                return
            deleted = self.storage.delete(review_id)
            if not deleted:
                self._send_json(HTTPStatus.NOT_FOUND, error="Review not found.")
                return
            self._send_json(HTTPStatus.OK, {"deleted": review_id})
            return
        self._send_json(HTTPStatus.NOT_FOUND, error="Endpoint not found.")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/analyze":
            self._send_json(HTTPStatus.NOT_FOUND, error="Endpoint not found.")
            return

        try:
            body = self._read_body()
            content_type = (self.headers.get("Content-Type") or "").lower()
            extraction: ExtractionResult

            if content_type.startswith("multipart/form-data"):
                fields, uploaded_file = _parse_multipart(self.headers.get("Content-Type", ""), body)
                if uploaded_file:
                    filename, file_bytes = uploaded_file
                    extraction = extract_from_file(filename, file_bytes)
                elif fields.get("url"):
                    extraction = extract_from_url(fields["url"])
                elif fields.get("text"):
                    text = normalize_whitespace(fields["text"])
                    if len(text) < 40:
                        raise ValueError("Please paste at least 40 characters of policy text.")
                    if len(text) > 500_000:
                        raise ValueError("Policy text exceeds the 500,000-character limit.")
                    extraction = ExtractionResult(
                        text=text,
                        title=fields.get("title", "").strip()[:120] or "Pasted Policy Text",
                        source_type="text",
                        source_label="Pasted text",
                    )
                else:
                    raise ValueError("Provide a file, website URL, or policy text to analyze.")
            else:
                try:
                    payload = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValueError("Invalid JSON request body.") from exc
                if not isinstance(payload, dict):
                    raise ValueError("JSON request body must be an object.")

                mode = (payload.get("mode") or "").lower().strip()
                if mode == "url" or (not mode and payload.get("url")):
                    extraction = extract_from_url(
                        str(payload.get("url", "")),
                        auto_discover=bool(payload.get("auto_discover", True)),
                    )
                elif mode == "file" or (not mode and payload.get("content_base64")):
                    raw_filename = str(payload.get("filename") or "uploaded.txt")
                    filename = Path(raw_filename.replace("\\", "/")).name or "uploaded.txt"
                    b64 = str(payload.get("content_base64") or "")
                    if "," in b64 and b64.startswith("data:"):
                        b64 = b64.split(",", 1)[1]
                    try:
                        file_bytes = base64.b64decode(b64, validate=True)
                    except Exception as exc:
                        raise ValueError("Invalid base64 file payload.") from exc
                    extraction = extract_from_file(filename, file_bytes)
                elif mode == "text" or payload.get("text"):
                    raw_text = normalize_whitespace(str(payload.get("text") or ""))
                    if len(raw_text) < 40:
                        raise ValueError("Please enter at least 40 characters of Terms or Privacy Policy text.")
                    if len(raw_text) > 500_000:
                        raise ValueError("Policy text exceeds the 500,000-character limit.")
                    extraction = ExtractionResult(
                        text=raw_text,
                        title=str(payload.get("title") or "").strip()[:120] or "Pasted Policy",
                        source_type="text",
                        source_label="Pasted text",
                    )
                else:
                    raise ValueError("Missing input. Provide a file, website URL, or text.")

            discovered_dicts = [
                {"label": d.label, "url": d.url, "kind": d.kind}
                for d in extraction.discovered_links
            ]
            analysis = analyze_policy(
                text=extraction.text,
                title=extraction.title,
                source_type=extraction.source_type,
                source_label=extraction.source_label,
                warnings=extraction.warnings,
                discovered_links=discovered_dicts,
            )
            saved = self.storage.save(analysis)
            self._send_json(HTTPStatus.OK, saved)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, error=str(exc))
        except Exception:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                error="Analysis failed due to an unexpected internal error.",
            )


class PolicyReviewServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: Tuple[str, int], db_path: Path = DEFAULT_DB_PATH) -> None:
        self.storage = ReviewStorage(db_path)
        super().__init__(server_address, PolicyReviewHandler)

    def server_close(self) -> None:
        try:
            self.storage.close_all()
        finally:
            super().server_close()


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8080"))
    server = PolicyReviewServer((host, port), DEFAULT_DB_PATH)
    print(f"TERMIII T&C & Privacy Reviewer running at http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    sys.exit(main())
