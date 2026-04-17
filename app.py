#!/usr/bin/env python3
import json
import ipaddress
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib import error, request

HOST = "127.0.0.1"
PORT = 8000
ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"

socket.setdefaulttimeout(2.0)

# Conservative confusables for common phishing lookalikes.
HOMOGLYPHS = {
    "a": ["а", "ɑ", "α"],
    "b": ["Ь", "ƅ"],
    "c": ["с", "ϲ"],
    "d": ["ԁ"],
    "e": ["е", "℮"],
    "g": ["ɡ", "ց"],
    "h": ["һ", "հ"],
    "i": ["і", "ı", "ɩ"],
    "j": ["ј"],
    "k": ["κ", "к"],
    "l": ["ӏ", "ⅼ", "1"],
    "m": ["ｍ", "ṃ"],
    "n": ["ո", "п"],
    "o": ["ο", "о", "ɵ", "0"],
    "p": ["р", "ρ"],
    "q": ["զ"],
    "r": ["г", "ᴦ"],
    "s": ["ѕ", "ꜱ", "5"],
    "t": ["τ", "т"],
    "u": ["υ", "ս"],
    "v": ["ѵ", "ν"],
    "w": ["ԝ", "ѡ"],
    "x": ["х", "χ"],
    "y": ["у", "γ"],
    "z": ["ᴢ", "ｚ"],
}

MAIN_TLDS = [
    "com", "net", "org", "io", "co", "ai", "app", "dev", "xyz", "info", "biz", "me",
    "us", "uk", "de", "fr", "es", "it", "nl", "ca", "au", "jp", "in", "ch", "se", "no",
    "fi", "dk", "cz", "at", "pl", "ro", "gr", "pt", "ie", "be", "ru", "tr", "ua", "cn"
]

DEFAULT_TLDS = MAIN_TLDS[:]

_tld_cache = {"items": None, "expires": 0.0}
_rdap_cache: dict[str, tuple[str | None, float]] = {}
_ip_rep_cache: dict[str, tuple[dict, float]] = {}
_cache_lock = threading.Lock()

DNSBL_ZONES = [
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "dnsbl.sorbs.net",
]

WHOIS_DATE_PATTERNS = [
    re.compile(r"^\s*(?:creation date|created on|created|created date)\s*[:=]\s*(.+)$", re.IGNORECASE),
    re.compile(r"^\s*(?:domain registration date|registration date|registration time|registered on|registered)\s*[:=]\s*(.+)$", re.IGNORECASE),
    re.compile(r"^\s*(?:domain create date|domain_created|registered date)\s*[:=]\s*(.+)$", re.IGNORECASE),
]


def now() -> float:
    return time.time()


def normalize_domain(raw: str) -> str:
    value = (raw or "").strip().lower().strip(".")
    if not value:
        raise ValueError("Domain is required.")
    if " " in value:
        raise ValueError("Domain cannot contain spaces.")
    if value.startswith("http://") or value.startswith("https://"):
        raise ValueError("Enter only a domain name without protocol.")
    return value


def to_ascii_idna(domain: str) -> str:
    labels = domain.split(".")
    encoded = []
    for label in labels:
        if not label:
            raise ValueError("Invalid domain label.")
        try:
            encoded.append(label.encode("idna").decode("ascii"))
        except UnicodeError as exc:
            raise ValueError(f"Invalid IDN label '{label}'.") from exc
    ascii_domain = ".".join(encoded)
    if len(ascii_domain) > 253:
        raise ValueError("Domain is too long.")
    return ascii_domain


def is_valid_ascii_domain(domain: str) -> bool:
    pattern = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])$")
    return bool(pattern.match(domain))


def fetch_tlds() -> list[str]:
    with _cache_lock:
        if _tld_cache["items"] and _tld_cache["expires"] > now():
            return _tld_cache["items"]

    url = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
    parsed: list[str] = []
    try:
        with request.urlopen(url, timeout=8) as response:
            body = response.read().decode("utf-8", errors="ignore")
            for line in body.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parsed.append(line.lower())
    except Exception:
        parsed = DEFAULT_TLDS[:]

    if not parsed:
        parsed = DEFAULT_TLDS[:]

    parsed = sorted(set(parsed))
    with _cache_lock:
        _tld_cache["items"] = parsed
        _tld_cache["expires"] = now() + 3600
    return parsed


def split_domain(domain_ascii: str) -> tuple[str, str]:
    parts = domain_ascii.split(".")
    if len(parts) < 2:
        raise ValueError("Domain must include a TLD.")
    return ".".join(parts[:-1]), parts[-1]


def _extract_registration_date(rdap_payload: dict) -> str | None:
    events = rdap_payload.get("events", [])
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).lower()
            if action in ("registration", "registered", "creation", "created"):
                value = event.get("eventDate")
                if isinstance(value, str) and value:
                    return value

    for key in ("registrationDate", "creationDate", "created"):
        value = rdap_payload.get(key)
        if isinstance(value, str) and value:
            return value

    return None


def _extract_whois_registration_date(whois_text: str) -> str | None:
    for raw_line in whois_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        for pattern in WHOIS_DATE_PATTERNS:
            match = pattern.match(line)
            if match:
                value = match.group(1).strip()
                if value:
                    return value
    return None


def _fetch_registration_date_whois(domain_ascii: str) -> str | None:
    if not shutil.which("whois"):
        return None

    try:
        proc = subprocess.run(
            ["whois", domain_ascii],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except Exception:
        return None

    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if not output.strip():
        return None

    return _extract_whois_registration_date(output)


def _is_public_ipv4(ip: str) -> bool:
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return isinstance(parsed, ipaddress.IPv4Address) and parsed.is_global


def check_ip_reputation(ip: str) -> dict:
    with _cache_lock:
        cached = _ip_rep_cache.get(ip)
        if cached and cached[1] > now():
            return cached[0]

    result = {
        "ip": ip,
        "isMalicious": False,
        "listedOn": [],
    }

    if _is_public_ipv4(ip):
        reversed_ip = ".".join(reversed(ip.split(".")))
        listed_on = []
        for zone in DNSBL_ZONES:
            query = f"{reversed_ip}.{zone}"
            try:
                socket.gethostbyname(query)
                listed_on.append(zone)
            except socket.gaierror:
                continue
            except Exception:
                continue

        if listed_on:
            result["isMalicious"] = True
            result["listedOn"] = listed_on

    with _cache_lock:
        _ip_rep_cache[ip] = (result, now() + 3600)
    return result


def fetch_registration_date(domain_ascii: str) -> str | None:
    with _cache_lock:
        cached = _rdap_cache.get(domain_ascii)
        if cached and cached[1] > now():
            return cached[0]

    date_value = None
    headers = {
        "User-Agent": "punycheck/1.0",
        "Accept": "application/rdap+json, application/json",
    }
    req = request.Request(f"https://rdap.org/domain/{domain_ascii}", headers=headers, method="GET")
    try:
        with request.urlopen(req, timeout=5) as response:
            raw = response.read().decode("utf-8", errors="ignore")
            payload = json.loads(raw)
            if isinstance(payload, dict):
                date_value = _extract_registration_date(payload)
    except Exception:
        date_value = None

    if not date_value:
        date_value = _fetch_registration_date_whois(domain_ascii)

    with _cache_lock:
        _rdap_cache[domain_ascii] = (date_value, now() + 21600)
    return date_value


def make_homoglyph_variants(domain_unicode: str, limit: int = 250) -> list[str]:
    labels = domain_unicode.split(".")
    if len(labels) < 2:
        return []

    core = labels[:-1]
    tld = labels[-1]
    variants: set[str] = set()

    for label_index, label in enumerate(core):
        chars = list(label)
        for idx, char in enumerate(chars):
            options = HOMOGLYPHS.get(char.lower(), [])
            for replacement in options:
                candidate_chars = chars[:]
                candidate_chars[idx] = replacement
                candidate_label = "".join(candidate_chars)
                candidate_labels = core[:]
                candidate_labels[label_index] = candidate_label
                candidate = ".".join(candidate_labels + [tld])
                variants.add(candidate)
                if len(variants) >= limit:
                    return sorted(variants)

    return sorted(variants)


def check_domain_status(
    domain_ascii: str,
    check_resolve: bool = True,
    check_ping: bool = True,
    check_http: bool = True,
    check_registered_on: bool = True,
    check_ip_reputation_enabled: bool = False,
) -> dict:
    ping_enabled = check_resolve and check_ping
    http_enabled = check_resolve and check_http
    result = {
        "domain": domain_ascii,
        "registered": False if check_resolve else None,
        "resolveChecked": check_resolve,
        "online": False if ping_enabled else None,
        "onlineChecked": ping_enabled,
        "httpChecked": http_enabled,
        "registrationLookupChecked": check_resolve and check_registered_on,
        "registrationDate": None,
        "ipReputationChecked": check_resolve and check_ip_reputation_enabled,
        "ipReputation": {},
        "maliciousIps": [],
        "resolvedIps": [],
        "httpStatus": None,
        "reachableUrl": None,
        "error": None,
    }

    if not check_resolve:
        return result

    ips = set()
    try:
        infos = socket.getaddrinfo(domain_ascii, 80, proto=socket.IPPROTO_TCP)
        for info in infos:
            ip = info[4][0]
            ips.add(ip)
    except socket.gaierror:
        pass
    except Exception as exc:
        result["error"] = str(exc)

    if ips:
        result["registered"] = True
        result["resolvedIps"] = sorted(ips)
        if check_registered_on:
            result["registrationDate"] = fetch_registration_date(domain_ascii)
        if check_ip_reputation_enabled:
            reputation_map = {}
            malicious_ips = []
            for ip in result["resolvedIps"]:
                rep = check_ip_reputation(ip)
                reputation_map[ip] = rep
                if rep.get("isMalicious"):
                    malicious_ips.append(ip)
            result["ipReputation"] = reputation_map
            result["maliciousIps"] = malicious_ips

    if result["registered"] and ping_enabled:
        for port in (443, 80):
            try:
                with socket.create_connection((domain_ascii, port), timeout=2):
                    result["online"] = True
                    break
            except Exception:
                continue

    if result["registered"] and http_enabled:
        headers = {"User-Agent": "punycheck/1.0"}
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain_ascii}"
            req = request.Request(url, headers=headers, method="GET")
            try:
                if scheme == "https":
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    resp = request.urlopen(req, timeout=4, context=context)
                else:
                    resp = request.urlopen(req, timeout=4)
                result["httpStatus"] = getattr(resp, "status", None)
                result["reachableUrl"] = url
                break
            except error.HTTPError as exc:
                result["httpStatus"] = exc.code
                result["reachableUrl"] = url
                break
            except Exception:
                continue

    return result


def score_risk(entry: dict) -> str:
    if entry.get("registered") and (entry.get("online") is True or entry.get("httpStatus") is not None):
        return "high"
    if entry.get("registered"):
        return "medium"
    return "low"

def decode_domain(ascii_domain: str) -> str:
    """Decode a Punycode domain to Unicode (IDNA reverse)."""
    labels = ascii_domain.split(".")
    decoded = []
    for label in labels:
        try:
            decoded.append(label.encode("ascii").decode("idna"))
        except Exception:
            decoded.append(label)
    return ".".join(decoded)


def analyze_domain(
    input_domain: str,
    scan_tlds: bool = True,
    scan_glyphs: bool = True,
    check_resolve: bool = True,
    check_ping: bool = True,
    check_http: bool = True,
    check_registered_on: bool = True,
    check_ip_reputation_enabled: bool = False,
    include_main_tlds: bool = True,
    include_all_tlds: bool = False,
) -> dict:
    normalized = normalize_domain(input_domain)
    ascii_domain = to_ascii_idna(normalized)
    if not is_valid_ascii_domain(ascii_domain):
        raise ValueError("Domain format is invalid.")

    base, original_tld = split_domain(ascii_domain)
    
    all_tlds = fetch_tlds()
    main_tlds = sorted(set(MAIN_TLDS))

    selected_tlds = []
    if scan_tlds:
        if not include_main_tlds and not include_all_tlds:
            raise ValueError("Select at least one TLD scope: Main TLDs or All TLDs.")

        chosen_tlds = []
        if include_main_tlds:
            chosen_tlds.extend(main_tlds)
        if include_all_tlds:
            chosen_tlds.extend(all_tlds)

        chosen_tlds = list(dict.fromkeys(chosen_tlds))
        selected_tlds = [f"{base}.{tld}" for tld in chosen_tlds]

    homoglyph_ascii_candidates = []
    if scan_glyphs:
        homoglyph_unicode_candidates = make_homoglyph_variants(normalized)
        for item in homoglyph_unicode_candidates:
            try:
                value = to_ascii_idna(item)
                # Some Unicode lookalikes normalize to the original ASCII domain.
                # Keep homoglyph findings strictly to altered domains.
                if value != ascii_domain and is_valid_ascii_domain(value):
                    homoglyph_ascii_candidates.append(value)
            except ValueError:
                continue

    combined = selected_tlds + homoglyph_ascii_candidates
    combined = list(dict.fromkeys(combined))

    statuses = []
    with ThreadPoolExecutor(max_workers=28) as pool:
        futures = {
            pool.submit(
                check_domain_status,
                domain,
                check_resolve,
                check_ping,
                check_http,
                check_registered_on,
                check_ip_reputation_enabled,
            ): domain
            for domain in combined
        }
        for future in as_completed(futures):
            statuses.append(future.result())

    status_map = {item["domain"]: item for item in statuses}

    tld_results = None
    if scan_tlds:
        tld_results = []
        for candidate in selected_tlds:
            state = status_map.get(candidate, {
                "domain": candidate,
                "registered": False,
                "online": False,
                "resolveChecked": True,
                "onlineChecked": check_resolve and check_ping,
                "httpChecked": check_resolve and check_http,
                "registrationLookupChecked": check_resolve and check_registered_on,
                "registrationDate": None,
                "ipReputationChecked": check_resolve and check_ip_reputation_enabled,
                "ipReputation": {},
                "maliciousIps": [],
                "resolvedIps": [],
                "httpStatus": None,
                "reachableUrl": None,
                "error": None,
            })
            tld_results.append({
                "domain": candidate,
                "decoded": decode_domain(candidate),
                "tld": candidate.split(".")[-1],
                "registered": state["registered"],
                "registrationLookupChecked": state.get("registrationLookupChecked"),
                "registrationDate": state.get("registrationDate"),
                "resolveChecked": state["resolveChecked"],
                "ipReputationChecked": state.get("ipReputationChecked"),
                "ipReputation": state.get("ipReputation", {}),
                "maliciousIps": state.get("maliciousIps", []),
                "online": state["online"],
                "onlineChecked": state["onlineChecked"],
                "httpChecked": state["httpChecked"],
                "risk": score_risk(state),
                "resolvedIps": state["resolvedIps"],
                "httpStatus": state["httpStatus"],
            })

    homoglyph_results = None
    if scan_glyphs:
        homoglyph_results = []
        for candidate in homoglyph_ascii_candidates:
            state = status_map.get(candidate, {
                "domain": candidate,
                "registered": False,
                "online": False,
                "resolveChecked": True,
                "onlineChecked": check_resolve and check_ping,
                "httpChecked": check_resolve and check_http,
                "registrationLookupChecked": check_resolve and check_registered_on,
                "registrationDate": None,
                "ipReputationChecked": check_resolve and check_ip_reputation_enabled,
                "ipReputation": {},
                "maliciousIps": [],
                "resolvedIps": [],
                "httpStatus": None,
                "reachableUrl": None,
                "error": None,
            })
            homoglyph_results.append({
                "decoded": decode_domain(candidate),
                "domain": candidate,
                "registered": state["registered"],
                "registrationLookupChecked": state.get("registrationLookupChecked"),
                "registrationDate": state.get("registrationDate"),
                "resolveChecked": state["resolveChecked"],
                "ipReputationChecked": state.get("ipReputationChecked"),
                "ipReputation": state.get("ipReputation", {}),
                "maliciousIps": state.get("maliciousIps", []),
                "online": state["online"],
                "onlineChecked": state["onlineChecked"],
                "httpChecked": state["httpChecked"],
                "risk": score_risk(state),
                "resolvedIps": state["resolvedIps"],
                "httpStatus": state["httpStatus"],
            })

    risky_tlds = [x for x in tld_results if x["risk"] in ("high", "medium")] if tld_results else []
    risky_homoglyphs = [x for x in homoglyph_results if x["risk"] in ("high", "medium")] if homoglyph_results else []

    all_results = (tld_results or []) + (homoglyph_results or [])
    main_tld_universe_count = len(main_tlds)
    all_tld_universe_count = len(all_tlds)

    return {
        "input": normalized,
        "ascii": ascii_domain,
        "originalTld": original_tld,
        "mainTldUniverseCount": main_tld_universe_count,
        "allTldUniverseCount": all_tld_universe_count,
        "checkedTldCount": len(selected_tlds) if scan_tlds else 0,
        "tldScope": {
            "main": include_main_tlds,
            "all": include_all_tlds,
        },
        "checkedHomoglyphCount": len(homoglyph_results) if scan_glyphs else 0,
        "summary": {
            "riskyTlds": len(risky_tlds),
            "riskyHomoglyphs": len(risky_homoglyphs),
            "highRisk": len([x for x in all_results if x["risk"] == "high"]),
            "mediumRisk": len([x for x in all_results if x["risk"] == "medium"]),
        },
        "tldResults": sorted(tld_results, key=lambda x: (x["risk"] != "high", x["risk"] != "medium", x["domain"])) if tld_results else None,
        "homoglyphResults": sorted(homoglyph_results, key=lambda x: (x["risk"] != "high", x["risk"] != "medium", x["domain"])) if homoglyph_results else None,
    }


class AppHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, path: Path, content_type: str) -> None:
        body = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send_file(STATIC_DIR / "index.html", "text/html; charset=utf-8")
            return
        if self.path == "/static/app.js":
            self._send_file(STATIC_DIR / "app.js", "application/javascript; charset=utf-8")
            return
        if self.path == "/static/style.css":
            self._send_file(STATIC_DIR / "style.css", "text/css; charset=utf-8")
            return
        self.send_error(HTTPStatus.NOT_FOUND, "Not found")

    def do_POST(self):
        if self.path != "/api/analyze":
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            payload = json.loads(raw)
            domain = payload.get("domain", "")
            scan_tlds = payload.get("scan_tlds", True)
            scan_glyphs = payload.get("scan_glyphs", True)
            check_resolve = payload.get("check_resolve", True)
            check_ping = payload.get("check_ping", True)
            check_http = payload.get("check_http", True)
            check_registered_on = payload.get("check_registered_on", True)
            check_ip_reputation_enabled = payload.get("check_ip_reputation", False)
            include_main_tlds = payload.get("include_main_tlds", True)
            include_all_tlds = payload.get("include_all_tlds", False)
            result = analyze_domain(
                domain,
                scan_tlds=scan_tlds,
                scan_glyphs=scan_glyphs,
                check_resolve=check_resolve,
                check_ping=check_ping,
                check_http=check_http,
                check_registered_on=check_registered_on,
                check_ip_reputation_enabled=check_ip_reputation_enabled,
                include_main_tlds=include_main_tlds,
                include_all_tlds=include_all_tlds,
            )
            self._send_json(result)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_json({"error": f"Unexpected error: {exc}"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), AppHandler)
    print(f"punycheck running at http://{HOST}:{PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
