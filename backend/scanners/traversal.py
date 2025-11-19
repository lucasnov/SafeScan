from typing import List, Dict

from .common import build_url_with_param, list_query_params, http_get


LINUX_PROBE = "../../../../etc/passwd"
WIN_PROBE = "..\\..\\..\\Windows\\win.ini"


def scan(url: str, timeout: float = 8.0) -> List[Dict]:
    findings: List[Dict] = []
    params = list_query_params(url) or ["file", "path", "q"]

    for p in params:
        for payload in (LINUX_PROBE, WIN_PROBE):
            test_url = build_url_with_param(url, p, payload)
            status, body, _ = http_get(test_url, timeout=timeout)
            if status == 0:
                continue
            text = body or ""
            if "root:" in text or "[extensions]" in text:
                findings.append(
                    {
                        "type": "path-traversal",
                        "severity": "high",
                        "url": test_url,
                        "parameter": p,
                        "description": "Possível Directory Traversal/File Inclusion.",
                        "evidence": "matched etc/passwd or win.ini patterns",
                    }
                )
                break
    return findings
