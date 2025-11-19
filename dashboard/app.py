import os
import time
import json
import requests
import streamlit as st

API_URL = os.getenv("API_URL", "http://localhost:8000")

st.set_page_config(page_title="SafeScan", page_icon="🛡️", layout="wide")

st.title("SafeScan — Varredura Web de Segurança")

with st.sidebar:
    st.header("Alvo")
    url = st.text_input("URL da aplicação", placeholder="https://exemplo.com/")

    st.header("Checks")
    check_sqli = st.checkbox("SQL Injection", value=True)
    check_xss = st.checkbox("XSS", value=True)
    check_traversal = st.checkbox("Directory Traversal", value=True)
    check_csrf = st.checkbox("CSRF (heurístico)", value=True)
    check_sensitive = st.checkbox("Exposição de info sensível", value=True)

    timeout = st.slider("Timeout por requisição (s)", 2.0, 20.0, 8.0, 0.5)

    run = st.button("Iniciar Varredura", type="primary")

placeholder = st.empty()

if run:
    if not url:
        st.error("Informe uma URL válida.")
        st.stop()
    payload = {
        "url": url,
        "check_sqli": check_sqli,
        "check_xss": check_xss,
        "check_traversal": check_traversal,
        "check_csrf": check_csrf,
        "check_sensitive_info": check_sensitive,
        "timeout_seconds": timeout,
    }

    with st.spinner("Executando varredura..."):
        try:
            resp = requests.post(f"{API_URL}/scan", json=payload, timeout=120)
            if resp.status_code != 200:
                st.error(f"Falha: {resp.status_code} - {resp.text}")
                st.stop()
            data = resp.json()
        except Exception as e:
            st.error(f"Erro ao contactar API: {e}")
            st.stop()

    st.success("Varredura concluída.")

    cols = st.columns(3)
    cols[0].metric("Findings", str(len(data.get("findings", []))))
    cols[1].metric("Início", data.get("started_at", "-"))
    cols[2].metric("Fim", data.get("finished_at", "-"))

    st.subheader("Resultados")
    if not data.get("findings"):
        st.info("Nenhuma vulnerabilidade encontrada pelas verificações realizadas.")
    else:
        # Render as table
        rows = []
        for f in data["findings"]:
            rows.append({
                "tipo": f.get("type"),
                "severidade": f.get("severity"),
                "url": f.get("url"),
                "param": f.get("parameter", ""),
                "descrição": f.get("description", ""),
                "evidência": f.get("evidence", ""),
            })
        st.dataframe(rows, use_container_width=True)

    st.subheader("Relatórios")
    report_paths = data.get("report_paths", {})
    if report_paths:
        # Load files and provide downloads
        for kind, path in report_paths.items():
            try:
                with open(path, "rb") as f:
                    content = f.read()
                st.download_button(
                    label=f"Baixar relatório {kind.upper()}",
                    data=content,
                    file_name=os.path.basename(path),
                    mime="application/json" if kind == "json" else ("text/markdown" if kind == "markdown" else "text/csv"),
                )
            except Exception:
                st.write(f"Gerado: `{path}`")

    with st.expander("Detalhes da execução"):
        st.code(json.dumps(data, ensure_ascii=False, indent=2), language="json")
