from typing import List, Dict
from bs4 import BeautifulSoup

from .common import http_get

TOKEN_HINTS = {"csrf", "xsrf", "authenticity_token", "_token"}


def scan(url: str, timeout: float = 8.0) -> List[Dict]:
    findings: List[Dict] = []
    status, body, _ = http_get(url, timeout=timeout)
    if status == 0 or not body:
        return findings

    soup = BeautifulSoup(body, "html.parser")
    forms = soup.find_all("form")

    for f in forms:
        method = (f.get("method") or "get").lower()
        if method != "post":
            continue
        inputs = f.find_all("input")
        names = {i.get("name", "").lower() for i in inputs}
        if TOKEN_HINTS.isdisjoint(names):
            findings.append(
                {
                    "type": "csrf",
                    "severity": "medium",
                    "url": url,
                    "description": "Formulário POST sem indícios de token CSRF.",
                    "evidence": f"inputs={sorted(list(names))}",
                }
            )
    return findings
