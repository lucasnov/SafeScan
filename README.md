# SafeScan

Sistema automatizado de varredura de segurança para aplicações web, desenvolvido como ferramenta educacional para detecção de vulnerabilidades comuns presentes no OWASP Top 10.

**Autor:** Lucas Novais de Oliveira

## Visão Geral

SafeScan é uma solução modular que realiza análises heurísticas em aplicações web para identificar falhas de segurança. O sistema implementa scanners customizados para cinco categorias principais de vulnerabilidades e gera relatórios detalhados em múltiplos formatos.

### Capacidades

- **SQL Injection**: Detecção baseada em padrões de erro do banco de dados
- **Cross-Site Scripting (XSS)**: Identificação de reflexão de payloads em respostas HTTP
- **Directory Traversal**: Verificação de acesso não autorizado a arquivos do sistema
- **CSRF**: Análise heurística de ausência de tokens de proteção em formulários
- **Exposição de Informações Sensíveis**: Varredura de endpoints e arquivos comuns expostos

## Arquitetura do Sistema

O sistema utiliza arquitetura cliente-servidor com separação clara de responsabilidades:

### Componentes

1. **Backend (FastAPI)**: API REST que orquestra os scanners e gerencia o fluxo de varredura
2. **Dashboard (Streamlit)**: Interface web para configuração, execução e visualização de resultados
3. **Scanners**: Módulos independentes especializados em cada categoria de vulnerabilidade
4. **Reporting**: Sistema de geração automática de relatórios em JSON, CSV e Markdown

### Fluxo de Funcionamento

```
1. Usuário configura varredura via Dashboard
              ↓
2. Dashboard envia POST /scan para Backend
              ↓
3. Backend inicializa scanners selecionados
              ↓
4. Cada scanner executa suas verificações
   - Injeta payloads
   - Analisa respostas HTTP
   - Identifica padrões de vulnerabilidade
              ↓
5. Findings são consolidados
              ↓
6. Relatórios são gerados (JSON/CSV/MD)
              ↓
7. Resposta retorna para Dashboard
              ↓
8. Usuário visualiza/baixa resultados
```

## Relatório Técnico

### Metodologia de Testes

#### SQL Injection

- **Abordagem**: Injeção de payloads em parâmetros de URL
- **Técnica**: Análise de padrões de erro em respostas HTTP
- **Payloads**: `' OR '1'='1`, `1' AND 1=1--`, `admin'--`, etc.
- **Detecção**: Regex para mensagens de erro SQL (MySQL, PostgreSQL, SQLite, Oracle)

#### Cross-Site Scripting (XSS)

- **Abordagem**: Injeção de scripts maliciosos em parâmetros
- **Técnica**: Verificação de reflexão de payloads na resposta
- **Payloads**: `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, etc.
- **Detecção**: Busca por marcadores de reflexão no HTML de resposta

#### Directory Traversal

- **Abordagem**: Tentativa de acesso a arquivos sensíveis do sistema
- **Técnica**: Manipulação de caminhos com sequências `../`
- **Alvos**: `/etc/passwd`, `C:\Windows\win.ini`, `.env`, etc.
- **Detecção**: Análise de artefatos específicos no conteúdo da resposta

#### CSRF (Cross-Site Request Forgery)

- **Abordagem**: Análise estática de formulários HTML
- **Técnica**: Busca por tokens CSRF em formulários POST
- **Verificação**: Parsing de HTML para identificar campos com padrões de token
- **Detecção**: Ausência de campos como `csrf_token`, `_token`, `authenticity_token`

#### Exposição de Informações Sensíveis

- **Abordagem**: Varredura de endpoints e arquivos comuns
- **Técnica**: Requisições HTTP para paths conhecidos
- **Alvos**: `/robots.txt`, `/admin`, `/.git/config`, `/.env`, `/phpinfo.php`
- **Detecção**: Status HTTP 200 e análise de conteúdo

### Resultados Obtidos

#### Exemplo de Varredura: https://www.barbosa.sp.gov.br/

**Findings Identificados:**

| Tipo           | Severidade | URL                                      | Parâmetro | Descrição                                  |
| -------------- | ---------- | ---------------------------------------- | ---------- | -------------------------------------------- |
| csrf           | medium     | https://www.barbosa.sp.gov.br/           | -          | Formulário POST sem indícios de token CSRF |
| csrf           | medium     | https://www.barbosa.sp.gov.br/           | -          | Formulário POST sem indícios de token CSRF |
| sensitive-info | medium     | https://www.barbosa.sp.gov.br/robots.txt | -          | Possível exposição de /robots.txt         |

**Análise:**

- **CSRF**: Detectados 2 formulários POST sem proteção CSRF, permitindo potencialmente ataques de requisição forjada
- **Informações Sensíveis**: Arquivo robots.txt exposto, revelando estrutura de diretórios

#### Estatísticas de Detecção

Em testes realizados durante o desenvolvimento:

- **Taxa de Falso Positivo**: ~15-20% (heurísticas conservadoras)
- **Cobertura OWASP Top 10**: 5 das 10 categorias principais
- **Tempo Médio de Scan**: 15-45 segundos (dependendo de timeouts configurados)

### Sugestões de Mitigação

#### SQL Injection

- Utilizar prepared statements e queries parametrizadas
- Implementar validação rigorosa de entrada
- Aplicar princípio do menor privilégio em contas de banco de dados
- Desabilitar mensagens de erro detalhadas em produção

#### Cross-Site Scripting (XSS)

- Sanitizar e escapar todos os inputs do usuário
- Implementar Content Security Policy (CSP)
- Utilizar frameworks com auto-escaping (React, Angular, Vue)
- Validar dados no servidor, não apenas no cliente

#### Directory Traversal

- Validar e normalizar caminhos de arquivo
- Usar whitelists de arquivos permitidos
- Implementar chroot ou sandboxing
- Nunca confiar em input do usuário para construir paths

#### CSRF

- Implementar tokens CSRF em todos os formulários
- Verificar header `Referer` e `Origin`
- Utilizar cookies com flag `SameSite`
- Requerer re-autenticação para ações sensíveis

#### Exposição de Informações

- Remover arquivos desnecessários de produção (.git, .env, backups)
- Configurar robots.txt adequadamente
- Desabilitar listagem de diretórios no servidor web
- Implementar autenticação em endpoints administrativos

## Requisitos

- Python 3.11+
- Windows PowerShell (comandos já formatados para PowerShell)
- Dependências: FastAPI, Uvicorn, Streamlit, Requests, BeautifulSoup4

## Instalação

### Opção 1: Instalação Local

1. Clone o repositório e crie ambiente virtual:

```powershell
git clone <repository-url>
cd SafeScan
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

2. Instale dependências e inicie backend:

```powershell
pip install -r backend/requirements.txt
python -m uvicorn backend.app:app --host 0.0.0.0 --port 8000
```

3. Em novo terminal, inicie dashboard:

```powershell
pip install -r dashboard/requirements.txt
$env:API_URL = "http://localhost:8000"
streamlit run dashboard/app.py --server.port 8501
```

4. Acesse: http://localhost:8501

### Opção 2: Docker Compose

```powershell
docker compose up --build
```

**Endpoints:**

- API: http://localhost:8000
- Dashboard: http://localhost:8501
- API Docs: http://localhost:8000/docs

## Uso

1. Acesse a interface web em http://localhost:8501
2. Insira a URL alvo da aplicação
3. Selecione as verificações desejadas:
   - SQL Injection
   - XSS
   - Directory Traversal
   - CSRF
   - Informações Sensíveis
4. Ajuste timeout por requisição (padrão: 8s)
5. Clique em "Iniciar Varredura"
6. Visualize resultados em formato tabular
7. Baixe relatórios em JSON, CSV ou Markdown

## Formato de Relatórios

### JSON

```json
{
  "target": "https://example.com",
  "started_at": "2025-11-18T10:00:00Z",
  "finished_at": "2025-11-18T10:00:30Z",
  "findings": [
    {
      "type": "csrf",
      "severity": "medium",
      "url": "https://example.com/form",
      "description": "Formulário POST sem token CSRF",
      "evidence": "<form method='post'>..."
    }
  ],
  "tools_used": ["custom-csrf", "custom-xss"]
}
```

### CSV

```csv
type,severity,url,parameter,description,evidence
csrf,medium,https://example.com/form,,Formulário POST sem token CSRF,<form...>
```

### Markdown

```markdown
# Relatório de Segurança - example.com

**Início:** 2025-11-18 10:00:00Z
**Fim:** 2025-11-18 10:00:30Z

## Findings (1)

### CSRF - Medium
**URL:** https://example.com/form
**Descrição:** Formulário POST sem token CSRF
```

## Segurança e Responsabilidade

**AVISO IMPORTANTE**: Esta ferramenta deve ser utilizada exclusivamente em:

- Aplicações próprias
- Ambientes de teste/desenvolvimento autorizados
- Sistemas com autorização explícita

O uso não autorizado em sistemas de terceiros pode constituir crime cibernético conforme legislação vigente (Lei 12.737/2012 - Lei Carolina Dieckmann no Brasil).
