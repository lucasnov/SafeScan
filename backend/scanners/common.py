import re
import urllib.parse as urlparse
from typing import Dict, Tuple, List

import requests

DEFAULT_HEADERS = {
    "User-Agent": "SafeScan/0.1 (+https://example.local)"
}

SQL_ERROR_PATTERNS = re.compile(
    r"(SQL syntax|mysql|ORA-\d+|SQLite/JDBCDriver|PG::SyntaxError|Unclosed quotation mark|ODBC|SQLSTATE)",
    re.IGNORECASE,
)


def build_url_with_param(base_url: str, key: str, value: str) -> str:
    parsed = urlparse.urlparse(base_url)
    qs = urlparse.parse_qs(parsed.query, keep_blank_values=True)
    qs[key] = [value]
    new_qs = urlparse.urlencode(qs, doseq=True)
    new_url = urlparse.urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_qs,
            parsed.fragment,
        )
    )
    return new_url


def list_query_params(base_url: str) -> List[str]:
    parsed = urlparse.urlparse(base_url)
    qs = urlparse.parse_qs(parsed.query, keep_blank_values=True)
    return list(qs.keys())


def http_get(url: str, timeout: float = 8.0) -> Tuple[int, str, Dict[str, str]]:
    try:
        r = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout, verify=False)
        return r.status_code, r.text, dict(r.headers)
    except requests.RequestException as e:
        return 0, str(e), {}


def http_post(url: str, data: Dict = None, timeout: float = 8.0) -> Tuple[int, str, Dict[str, str]]:
    try:
        r = requests.post(url, data=data, headers=DEFAULT_HEADERS, timeout=timeout, verify=False)
        return r.status_code, r.text, dict(r.headers)
    except requests.RequestException as e:
        return 0, str(e), {}
