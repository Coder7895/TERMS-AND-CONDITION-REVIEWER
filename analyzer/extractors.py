"""Text extraction for uploaded files (.txt, .md, .html, .docx, .rtf, .pdf) and website URLs."""

from __future__ import annotations

import gzip
import html
import io
import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import List, Optional, Tuple


MAX_FETCH_BYTES = 4 * 1024 * 1024  # 4 MB
MAX_DECOMPRESSED_HTTP_BYTES = 8 * 1024 * 1024  # 8 MB cap against gzip/deflate bombs
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_UNCOMPRESSED_XML_BYTES = 12 * 1024 * 1024  # 12 MB cap against DOCX zip bombs
MAX_PDF_STREAM_BYTES = 8 * 1024 * 1024  # 8 MB cap against PDF FlateDecode bombs
ALLOWED_WEB_PORTS = {80, 443, 8080, 8443}
REQUEST_TIMEOUT_SECONDS = 15

BLOCK_TAGS = {
    "p",
    "div",
    "section",
    "article",
    "main",
    "header",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "li",
    "tr",
    "blockquote",
    "pre",
    "br",
    "hr",
}
SKIP_TAGS = {"script", "style", "noscript", "svg", "canvas", "iframe", "template"}
CHROME_TAGS = {"nav", "footer", "aside"}


@dataclass
class DiscoveredLink:
    label: str
    url: str
    kind: str  # "terms" or "privacy" or "legal"


@dataclass
class ExtractionResult:
    text: str
    title: str = ""
    source_type: str = "text"
    source_label: str = ""
    warnings: List[str] = field(default_factory=list)
    discovered_links: List[DiscoveredLink] = field(default_factory=list)


class _StructuredHTMLParser(HTMLParser):
    """Extracts clean readable text, page title, and legal policy links from HTML."""

    def __init__(self, base_url: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._chrome_depth = 0
        self._in_title = False
        self._in_link = False
        self._current_href = ""
        self._current_link_text: List[str] = []
        self.title_parts: List[str] = []
        self.chunks: List[str] = []
        self.links: List[Tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag in SKIP_TAGS:
            self._skip_depth += 1
            return

        if tag == "a" and self._skip_depth == 0:
            self._in_link = True
            self._current_href = attr_map.get("href", "").strip()
            self._current_link_text = []

        if tag in CHROME_TAGS:
            self._chrome_depth += 1

        if tag == "title" and self._skip_depth == 0:
            self._in_title = True

        if self._skip_depth == 0 and self._chrome_depth == 0:
            if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
                self.chunks.append("\n\n")
            elif tag == "li":
                self.chunks.append("\n• ")
            elif tag in BLOCK_TAGS:
                self.chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return

        if tag == "a" and self._in_link:
            text = " ".join("".join(self._current_link_text).split())
            if self._current_href and text:
                resolved = urllib.parse.urljoin(self.base_url, self._current_href)
                self.links.append((text, resolved))
            self._in_link = False
            self._current_href = ""
            self._current_link_text = []

        if tag in CHROME_TAGS and self._chrome_depth > 0:
            self._chrome_depth -= 1

        if tag == "title":
            self._in_title = False

        if self._skip_depth == 0 and self._chrome_depth == 0:
            if tag in {"h1", "h2", "h3", "h4", "h5", "h6", "p", "div", "section", "article", "tr"}:
                self.chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        if self._in_link:
            self._current_link_text.append(data)
        if self._chrome_depth == 0:
            self.chunks.append(data)


def normalize_whitespace(text: str) -> str:
    """Clean up excessive blank lines and spaces while preserving paragraph breaks."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t\f\v]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def html_to_text(raw_html: str, base_url: str = "") -> Tuple[str, str, List[DiscoveredLink]]:
    """Convert raw HTML to clean text, title, and discovered legal links."""
    parser = _StructuredHTMLParser(base_url=base_url)
    parser.feed(raw_html)
    parser.close()

    title = normalize_whitespace("".join(parser.title_parts))
    text = normalize_whitespace("".join(parser.chunks))

    # Fallback if main content was wrapped inside <nav>/<aside>/<footer> or minimal tags
    if len(text) < 200:
        no_scripts = re.sub(
            r"<(script|style|noscript|svg)[^>]*>.*?</\1>",
            " ",
            raw_html,
            flags=re.IGNORECASE | re.DOTALL,
        )
        stripped = re.sub(r"<[^>]+>", "\n", no_scripts)
        fallback_text = normalize_whitespace(html.unescape(stripped))
        if len(fallback_text) > len(text):
            text = fallback_text

    discovered = _classify_legal_links(parser.links)
    return text, title, discovered


def _classify_legal_links(links: List[Tuple[str, str]]) -> List[DiscoveredLink]:
    seen_urls = set()
    results: List[DiscoveredLink] = []
    legal_patterns = [
        ("privacy", re.compile(r"\bprivacy(?:\s+policy|\s+notice)?\b", re.I)),
        ("terms", re.compile(r"\bterms(?:\s+(?:of\s+(?:use|service)|and\s+conditions)|\s*&\s*conditions)?\b|\btos\b|\beula\b", re.I)),
        ("legal", re.compile(r"\blegal\b|\bcookie\s+policy\b|\bdata\s+processing\b", re.I)),
    ]
    for label, url in links:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            continue
        clean_url = urllib.parse.urldefrag(url)[0]
        if clean_url in seen_urls:
            continue
        combined = f"{label} {parsed.path}"
        for kind, pat in legal_patterns:
            if pat.search(combined):
                seen_urls.add(clean_url)
                results.append(DiscoveredLink(label=label[:80], url=clean_url, kind=kind))
                break
    return results[:12]


def _decode_bytes(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def extract_docx_text(data: bytes) -> str:
    """Extract paragraph text from a .docx archive using bounded decompression & safe XML."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            info = zf.getinfo("word/document.xml")
            if info.file_size > MAX_UNCOMPRESSED_XML_BYTES:
                raise ValueError("DOCX document exceeds maximum safe uncompressed size.")
            with zf.open(info) as doc_stream:
                xml_bytes = doc_stream.read(MAX_UNCOMPRESSED_XML_BYTES + 1)
    except (zipfile.BadZipFile, KeyError) as exc:
        raise ValueError("Invalid or corrupted DOCX file.") from exc

    if len(xml_bytes) > MAX_UNCOMPRESSED_XML_BYTES:
        raise ValueError("DOCX document exceeds maximum safe uncompressed size.")
    if b"<!DOCTYPE" in xml_bytes[:4096].upper() or b"<!ENTITY" in xml_bytes[:4096].upper():
        raise ValueError("Rejected DOCX XML containing DTD/ENTITY declarations.")

    root = ET.fromstring(xml_bytes)
    paragraphs: List[str] = []
    for elem in root.iter():
        if elem.tag.endswith("}p"):
            texts = [t.text for t in elem.iter() if t.tag.endswith("}t") and t.text]
            line = "".join(texts).strip()
            if line:
                paragraphs.append(line)
    return normalize_whitespace("\n\n".join(paragraphs))


def extract_rtf_text(raw_rtf: str) -> str:
    """Lightweight pure-Python RTF to plain text converter."""
    pattern = re.compile(
        r"\\([a-z]{1,32})(-?\d+)?[ ]?|\\'([0-9a-fA-F]{2})|\\([^a-z])|([{}])|[\r\n]+"
    )
    skip_destinations = {
        "fonttbl", "colortbl", "stylesheet", "info", "pict", "object",
        "header", "footer", "headerl", "headerr", "headerf", "footerl",
        "footerr", "footerf", "fldinst",
    }
    stack: List[Tuple[int, bool]] = []
    uc_skip = 1
    skip_group = False
    skip_chars = 0
    out: List[str] = []

    pos = 0
    for m in pattern.finditer(raw_rtf):
        if m.start() > pos and not skip_group:
            chunk = raw_rtf[pos:m.start()]
            if skip_chars > 0:
                chunk = chunk[skip_chars:]
                skip_chars = 0
            out.append(chunk)
        pos = m.end()

        word, param, hex_byte, esc_char, brace = m.groups()
        if brace == "{":
            stack.append((uc_skip, skip_group))
        elif brace == "}":
            if stack:
                uc_skip, skip_group = stack.pop()
        elif word:
            if word in skip_destinations:
                skip_group = True
            elif word == "uc" and param is not None:
                uc_skip = int(param)
            elif word == "u" and param is not None and not skip_group:
                codepoint = int(param)
                if codepoint < 0:
                    codepoint += 65536
                out.append(chr(codepoint))
                skip_chars = uc_skip
            elif not skip_group:
                if word in {"par", "line"}:
                    out.append("\n")
                elif word == "tab":
                    out.append("\t")
        elif hex_byte and not skip_group:
            out.append(bytes.fromhex(hex_byte).decode("cp1252", errors="replace"))
        elif esc_char and not skip_group:
            if esc_char in {"\\", "{", "}"}:
                out.append(esc_char)
            elif esc_char == "~":
                out.append(" ")
            elif esc_char == "-":
                out.append("-")

    if pos < len(raw_rtf) and not skip_group:
        out.append(raw_rtf[pos:])
    return normalize_whitespace("".join(out))


def _decode_pdf_literal(raw_bytes: bytes) -> str:
    """Decode a PDF literal string (...) handling escapes and UTF-16BE BOM."""
    unescaped = bytearray()
    i = 0
    n = len(raw_bytes)
    while i < n:
        b = raw_bytes[i]
        if b == 92 and i + 1 < n:  # backslash
            nxt = raw_bytes[i + 1]
            escapes = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
            if nxt in escapes:
                unescaped.append(escapes[nxt])
                i += 2
                continue
            if 48 <= nxt <= 55:  # octal
                oct_digits = raw_bytes[i + 1 : i + 4]
                m = re.match(rb"[0-7]{1,3}", oct_digits)
                if m:
                    unescaped.append(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                    continue
            unescaped.append(nxt)
            i += 2
        else:
            unescaped.append(b)
            i += 1

    raw = bytes(unescaped)
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def extract_pdf_text(data: bytes) -> str:
    """Best-effort pure-Python PDF text extraction (supports FlateDecode streams)."""
    if not data.lstrip().startswith(b"%PDF"):
        raise ValueError("File does not appear to be a valid PDF.")

    chunks: List[str] = []
    # Find all stream ... endstream blocks
    stream_re = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.DOTALL)
    for match in stream_re.finditer(data):
        stream_data = match.group(1)
        header_window = data[max(0, match.start() - 256) : match.start()]
        decoded = stream_data
        if b"/FlateDecode" in header_window or b"/Fl" in header_window:
            decompressed = None
            for candidate in (stream_data, stream_data.strip(b"\r\n")):
                try:
                    decomp = zlib.decompressobj()
                    out = decomp.decompress(candidate, MAX_PDF_STREAM_BYTES)
                    if decomp.unconsumed_tail:
                        raise ValueError("PDF stream exceeds safe uncompressed size limit.")
                    decompressed = out
                    break
                except zlib.error:
                    continue
            if decompressed is None:
                continue
            decoded = decompressed

        # Extract text blocks BT ... ET or Tj/TJ operators
        if b"Tj" not in decoded and b"TJ" not in decoded:
            continue

        # Parse TJ arrays and Tj literals in order
        op_re = re.compile(
            rb"\(((?:\\.|[^\\()])*)\)\s*Tj|\[(.*?)\]\s*TJ",
            re.DOTALL,
        )
        page_parts: List[str] = []
        for op in op_re.finditer(decoded):
            if op.group(1) is not None:
                text_val = _decode_pdf_literal(op.group(1))
                if text_val:
                    page_parts.append(text_val)
            elif op.group(2) is not None:
                arr = op.group(2)
                inner_parts: List[str] = []
                for lit in re.finditer(rb"\(((?:\\.|[^\\()])*)\)", arr):
                    inner_parts.append(_decode_pdf_literal(lit.group(1)))
                joined = "".join(inner_parts)
                if joined:
                    page_parts.append(joined)
        if page_parts:
            chunks.append(" ".join(page_parts))

    result = normalize_whitespace("\n\n".join(chunks))
    if len(result) < 40:
        raise ValueError(
            "Could not extract readable text from this PDF (it may be scanned, encrypted, or use custom font encoding). Try copying and pasting the text directly."
        )
    return result


def extract_from_file(filename: str, data: bytes) -> ExtractionResult:
    """Extract text from an uploaded file based on its extension."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("File exceeds the 10 MB upload limit.")

    filename = Path(filename.replace("\\", "/")).name or "uploaded.txt"

    ext = ""
    if "." in filename:
        ext = filename.rsplit(".", 1)[-1].lower().strip()

    warnings: List[str] = []
    title = filename

    if ext in {"txt", "md", "markdown", "log", "csv"} or ext == "":
        text = normalize_whitespace(_decode_bytes(data))
    elif ext in {"html", "htm", "xhtml"}:
        raw_html = _decode_bytes(data)
        text, html_title, discovered = html_to_text(raw_html)
        if html_title:
            title = html_title
        return ExtractionResult(
            text=text,
            title=title,
            source_type="file",
            source_label=filename,
            warnings=warnings,
            discovered_links=discovered,
        )
    elif ext == "docx":
        text = extract_docx_text(data)
    elif ext == "rtf":
        text = extract_rtf_text(_decode_bytes(data))
    elif ext == "pdf":
        text = extract_pdf_text(data)
        warnings.append("PDF text extracted with built-in parser; verify formatting if layout looks unusual.")
    else:
        raise ValueError(
            f"Unsupported file format '.{ext}'. Supported formats: .txt, .md, .html, .docx, .rtf, .pdf."
        )

    if len(text) < 50:
        raise ValueError("Uploaded file does not contain enough readable text to review.")

    return ExtractionResult(
        text=text,
        title=title,
        source_type="file",
        source_label=filename,
        warnings=warnings,
    )


def _validate_public_url(url: str) -> str:
    """Validate HTTP/HTTPS URL and block loopback/private/link-local addresses (SSRF protection)."""
    url = url.strip()
    if not url:
        raise ValueError("Please enter a website URL.")
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Please provide a valid http:// or https:// URL.")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port not in ALLOWED_WEB_PORTS:
        raise ValueError("Only standard web ports (80, 443, 8080, 8443) are allowed.")

    hostname = parsed.hostname.lower()
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".local"):
        raise ValueError("Localhost and internal network URLs are not allowed.")

    try:
        infos = socket.getaddrinfo(hostname, port)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{hostname}'.") from exc

    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        mapped = getattr(ip_obj, "ipv4_mapped", None)
        if mapped is not None:
            ip_obj = mapped
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError("Access to private or local IP addresses is blocked.")
    return url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every HTTP redirect target against SSRF rules before following."""

    max_redirects = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_public_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _urlopen_safe(req: urllib.request.Request, timeout: int = REQUEST_TIMEOUT_SECONDS):
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    return opener.open(req, timeout=timeout)


def _bounded_zlib_decompress(raw: bytes, wbits: int) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out = decomp.decompress(raw, MAX_DECOMPRESSED_HTTP_BYTES)
    if decomp.unconsumed_tail:
        raise ValueError("Compressed HTTP payload exceeds safe decompression limit.")
    out += decomp.flush(MAX_DECOMPRESSED_HTTP_BYTES - len(out))
    return out


def _decompress_http_body(raw: bytes, content_encoding: str) -> bytes:
    """Decompress gzip or deflate HTTP payloads with strict size bounds against decompression bombs."""
    enc = (content_encoding or "").lower()
    if "gzip" in enc or raw.startswith(b"\x1f\x8b"):
        try:
            return _bounded_zlib_decompress(raw, 16 + zlib.MAX_WBITS)
        except zlib.error:
            pass
    if "deflate" in enc:
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return _bounded_zlib_decompress(raw, wbits)
            except zlib.error:
                continue
    return raw


def _fetch_raw_url(url: str) -> Tuple[str, str, str]:
    """Fetch URL content and return (final_url, content_type, decoded_body)."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,text/plain,application/pdf;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    try:
        with _urlopen_safe(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            final_url = resp.geturl()
            content_type = (resp.headers.get("Content-Type") or "").lower()
            content_encoding = resp.headers.get("Content-Encoding") or ""
            raw = resp.read(MAX_FETCH_BYTES + 1)
            if len(raw) > MAX_FETCH_BYTES:
                raise ValueError("Remote document is too large (> 4 MB).")
            raw = _decompress_http_body(raw, content_encoding)
    except urllib.error.HTTPError as exc:
        raise ValueError(
            f"Website returned HTTP {exc.code}. Some websites block automated readers — try opening the page in your browser and pasting the text or saving it as HTML/TXT."
        ) from exc
    except urllib.error.URLError as exc:
        raise ValueError(f"Could not connect to website: {exc.reason}") from exc

    if "application/pdf" in content_type or final_url.lower().endswith(".pdf"):
        return final_url, "application/pdf", ""  # handled separately if needed

    charset_match = re.search(r"charset=([a-zA-Z0-9_-]+)", content_type)
    if charset_match:
        try:
            body = raw.decode(charset_match.group(1), errors="replace")
            return final_url, content_type, body
        except LookupError:
            pass
    return final_url, content_type, _decode_bytes(raw)


def extract_from_url(url: str, auto_discover: bool = True) -> ExtractionResult:
    """Fetch a Terms/Privacy webpage URL and extract clean text (auto-discovering policy links if needed)."""
    validated_url = _validate_public_url(url)
    warnings: List[str] = []

    req = urllib.request.Request(
        validated_url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,text/plain,application/pdf;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    try:
        with _urlopen_safe(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            final_url = resp.geturl()
            content_type = (resp.headers.get("Content-Type") or "").lower()
            content_encoding = resp.headers.get("Content-Encoding") or ""
            raw = resp.read(MAX_FETCH_BYTES + 1)
            if len(raw) > MAX_FETCH_BYTES:
                raise ValueError("Remote page is larger than 4 MB.")
            raw = _decompress_http_body(raw, content_encoding)
    except urllib.error.HTTPError as exc:
        raise ValueError(
            f"Website returned HTTP {exc.code}. Many apps protect pages against automated fetches; copy & paste the policy text or upload a saved HTML/PDF/TXT file instead."
        ) from exc
    except urllib.error.URLError as exc:
        raise ValueError(f"Could not reach website: {exc.reason}") from exc

    if "application/pdf" in content_type or final_url.lower().endswith(".pdf"):
        text = extract_pdf_text(raw)
        return ExtractionResult(
            text=text,
            title=urllib.parse.urlparse(final_url).netloc,
            source_type="url",
            source_label=final_url,
            warnings=["Fetched remote PDF and extracted text."],
        )

    body = _decode_bytes(raw)
    if "text/plain" in content_type or "text/markdown" in content_type:
        text = normalize_whitespace(body)
        return ExtractionResult(
            text=text,
            title=urllib.parse.urlparse(final_url).netloc,
            source_type="url",
            source_label=final_url,
        )

    text, title, discovered = html_to_text(body, base_url=final_url)

    # Check if user passed a root/homepage URL instead of a direct Terms/Privacy URL
    parsed = urllib.parse.urlparse(final_url)
    looks_like_homepage = parsed.path in {"", "/"} and not re.search(
        r"\b(terms|privacy|legal|conditions|policy)\b", title, re.I
    )

    if auto_discover and looks_like_homepage and discovered:
        # Prefer terms or privacy link if found
        preferred = next((d for d in discovered if d.kind in {"terms", "privacy"}), discovered[0])
        try:
            _validate_public_url(preferred.url)
            _, sub_ct, sub_body = _fetch_raw_url(preferred.url)
            if sub_body:
                sub_text, sub_title, _ = html_to_text(sub_body, base_url=preferred.url)
                if len(sub_text) > 300:
                    warnings.append(
                        f"You entered a homepage URL, so we automatically followed '{preferred.label}' ({preferred.url}). Other discovered policy links are shown below."
                    )
                    return ExtractionResult(
                        text=sub_text,
                        title=sub_title or preferred.label,
                        source_type="url",
                        source_label=preferred.url,
                        warnings=warnings,
                        discovered_links=discovered,
                    )
        except Exception:
            warnings.append(
                "Detected policy links on this website. Click any discovered link below to analyze it directly."
            )

    if len(text) < 120:
        raise ValueError(
            "This webpage returned very little readable text (it may require JavaScript rendering). Please copy & paste the policy text or save the page as HTML/PDF and upload it."
        )

    return ExtractionResult(
        text=text,
        title=title or parsed.netloc,
        source_type="url",
        source_label=final_url,
        warnings=warnings,
        discovered_links=discovered,
    )
