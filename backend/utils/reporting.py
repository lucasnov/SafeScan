import os
import json
from typing import Dict, Any

import csv


def write_reports(result: Dict[str, Any], reports_dir: str) -> Dict[str, str]:
    target_safe = result.get("target", "target").replace("://", "_").replace("/", "_")
    base = os.path.join(reports_dir, f"report_{target_safe}")

    json_path = base + ".json"
    md_path = base + ".md"
    csv_path = base + ".csv"

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "type",
                "severity",
                "url",
                "parameter",
                "description",
                "evidence",
            ],
        )
        writer.writeheader()
        for finding in result.get("findings", []):
            row = {
                "type": finding.get("type", ""),
                "severity": finding.get("severity", ""),
                "url": finding.get("url", ""),
                "parameter": finding.get("parameter", ""),
                "description": finding.get("description", ""),
                "evidence": finding.get("evidence", ""),
            }
            writer.writerow(row)

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(f"# SafeScan Report\n\n")
        f.write(f"- Target: `{result.get('target')}`\n")
        f.write(f"- Started: {result.get('started_at')}\n")
        f.write(f"- Finished: {result.get('finished_at')}\n")
        f.write(f"- Tools: {', '.join(result.get('tools_used', []))}\n\n")
        f.write("## Findings\n\n")
        if not result.get("findings"):
            f.write("Nenhuma vulnerabilidade encontrada.\n")
        else:
            for idx, finding in enumerate(result["findings"], 1):
                f.write(f"### {idx}. {finding.get('type','issue')} ({finding.get('severity','info')})\n")
                f.write(f"- URL: `{finding.get('url','')}`\n")
                if finding.get("parameter"):
                    f.write(f"- Parâmetro: `{finding.get('parameter')}`\n")
                f.write(f"- Descrição: {finding.get('description','')}\n")
                if finding.get("evidence"):
                    f.write(f"- Evidência: `{finding.get('evidence')}`\n")
                f.write("\n")

    return {"json": json_path, "markdown": md_path, "csv": csv_path}
