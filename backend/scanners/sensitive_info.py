from typing import List, Dict
from urllib.parse import urljoin

from .common import http_get

ENDPOINTS = [
    # Configurações e segredos comuns
    "/.env",
    "/.env.local",
    "/.env.dev",
    "/.env.production",
    "/.env.backup",
    "/.env.example",
    "/config.yaml",
    "/config.yml",
    "/config.json",
    "/configuration.php",
    "/settings.py",
    "/application.properties",
    "/application.yml",
    "/local.settings.json",
    "/database.yml",
    "/web.config",
    "/app/config/parameters.yml",
    "/config.php",

    # Diretórios ocultos e arquivos de controle de versão
    "/.git/HEAD",
    "/.git/config",
    "/.gitignore",
    "/.gitlab-ci.yml",
    "/.svn/entries",
    "/.hg/hgrc",
    "/.bzr/branch/last-revision",
    "/.DS_Store",

    # Backups e dumps
    "/backup.zip",
    "/backup.tar",
    "/backup.tar.gz",
    "/db_backup.sql",
    "/database.sql",
    "/dump.sql",
    "/site-backup.zip",
    "/www.zip",
    "/backup.old",
    "/old.zip",
    "/bak.zip",
    "/index.php~",
    "/config.bak",

    # Logs e arquivos temporários
    "/debug.log",
    "/error.log",
    "/app.log",
    "/server.log",
    "/nohup.out",
    "/logs/",
    "/log/",
    "/.log",

    # Ferramentas de documentação e debug
    "/swagger",
    "/swagger-ui.html",
    "/swagger.json",
    "/api/docs",
    "/api/documentation",
    "/openapi.json",
    "/openapi.yaml",
    "/redoc",
    "/graphiql",
    "/graphql",
    "/playground",
    "/phpinfo.php",

    # Diversos arquivos públicos
    "/robots.txt",
    "/sitemap.xml",
    "/crossdomain.xml",
    "/client_secret.json",
    "/id_rsa",
    "/id_rsa.pub",
    "/keys.json",
    "/firebase.json",
    "/package.json",
    "/composer.json",
    "/yarn.lock",
    "/package-lock.json",
]



def scan(base_url: str, timeout: float = 8.0) -> List[Dict]:
    findings: List[Dict] = []
    for ep in ENDPOINTS:
        url = urljoin(base_url, ep)
        status, body, headers = http_get(url, timeout=timeout)
        if status in (200, 206):
            evidence = ""
            if ep.endswith(".env") and body:
                for key in ("SECRET", "PASSWORD", "KEY", "TOKEN"):
                    if key in body:
                        evidence = f"contains {key}"
                        break
            findings.append(
                {
                    "type": "sensitive-info",
                    "severity": "medium",
                    "url": url,
                    "description": f"Possível exposição de {ep}",
                    "evidence": evidence or str(status),
                }
            )
    return findings
