import os
import sys
import json
from datetime import datetime
from typing import Dict, Any, List

# Adiciona o diretório backend ao sys.path se necessário
if os.path.basename(os.getcwd()) != 'backend':
    sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl

from scanners import sqli, xss, traversal, csrf_check, sensitive_info
from utils.reporting import write_reports


class ScanOptions(BaseModel):
    url: HttpUrl
    check_sqli: bool = True
    check_xss: bool = True
    check_traversal: bool = True
    check_csrf: bool = True
    check_sensitive_info: bool = True
    timeout_seconds: float = 8.0


class ScanResponse(BaseModel):
    target: HttpUrl
    started_at: str
    finished_at: str
    findings: List[Dict[str, Any]]
    tools_used: List[str]
    report_paths: Dict[str, str]


app = FastAPI(title="SafeScan API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}


@app.post("/scan", response_model=ScanResponse)
def run_scan(options: ScanOptions):
    target = str(options.url)
    started = datetime.utcnow().isoformat() + "Z"
    findings: List[Dict[str, Any]] = []
    tools_used: List[str] = []

    reports_dir = os.path.join(os.getcwd(), "reports")
    os.makedirs(reports_dir, exist_ok=True)

    if options.check_sqli:
        tools_used.append("custom-sqli")
        findings += sqli.scan(target, timeout=options.timeout_seconds)

    if options.check_xss:
        tools_used.append("custom-xss")
        findings += xss.scan(target, timeout=options.timeout_seconds)

    if options.check_traversal:
        tools_used.append("custom-traversal")
        findings += traversal.scan(target, timeout=options.timeout_seconds)

    if options.check_csrf:
        tools_used.append("custom-csrf")
        findings += csrf_check.scan(target, timeout=options.timeout_seconds)

    if options.check_sensitive_info:
        tools_used.append("custom-sensitive")
        findings += sensitive_info.scan(target, timeout=options.timeout_seconds)

    finished = datetime.utcnow().isoformat() + "Z"

    result = {
        "target": target,
        "started_at": started,
        "finished_at": finished,
        "findings": findings,
        "tools_used": tools_used,
    }

    report_paths = write_reports(result, reports_dir)

    return ScanResponse(
        target=target,
        started_at=started,
        finished_at=finished,
        findings=findings,
        tools_used=tools_used,
        report_paths=report_paths,
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
