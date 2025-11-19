from typing import List, Dict

from .common import build_url_with_param, list_query_params, http_get


PAYLOADS = [
    "<script>alert(1)</script>",
    '\"><svg onload=alert(1)>',
    "<img src=x onerror=alert(1)>",
]


REFLECTION_MARKERS = [
    "<script>alert(1)</script>",
    "onload=alert(1)",
    "onerror=alert(1)",
]


def scan(url: str, timeout: float = 8.0) -> List[Dict]:
    findings: List[Dict] = []
    params = list_query_params(url) or ["q"]

    for p in params:
        for payload in PAYLOADS:
            test_url = build_url_with_param(url, p, payload)
            status, body, _ = http_get(test_url, timeout=timeout)
            if status == 0:
                continue
            if any(marker in (body or "") for marker in REFLECTION_MARKERS):
                findings.append(
                    {
                        "type": "xss",
                        "severity": "medium",
                        "url": test_url,
                        "parameter": p,
                        "description": "Possível XSS refletido detectado (payload refletido sem sanitização).",
                        "evidence": "payload reflected",
                    }
                )
                break
    return findings
