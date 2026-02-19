# 🔒 PentestTool v1.0 — Web Security Scanner

Ferramenta de pentest profissional em Python para análise de segurança web.
Cobre as principais vulnerabilidades do **OWASP Top 10**.

> ⚠️ **USO AUTORIZADO APENAS.** Testes devem ser realizados somente em sistemas que você possui ou tem permissão explícita. Uso não autorizado é crime (Lei 12.737/2012).

---

## 📋 Módulos de Segurança

| Módulo               | Descrição                                     | Técnicas                               |
| -------------------- | --------------------------------------------- | -------------------------------------- |
| **Reconhecimento**   | DNS, tecnologias, WAF, endpoints              | Passive + Active recon                 |
| **Port Scanner**     | Varredura TCP com banner grabbing             | Threading, fingerprinting              |
| **Headers HTTP**     | Headers de segurança ausentes/malconfigurados | OWASP Secure Headers                   |
| **SQL Injection**    | Injeção SQL em parâmetros GET/POST            | Error-based, Time-based blind          |
| **XSS Scanner**      | Cross-Site Scripting                          | Reflected, DOM-based, Header injection |
| **Directory Fuzzer** | Paths sensíveis, backups, configs             | Wordlist integrada                     |
| **SSL/TLS Checker**  | Certificado, protocolos, ciphers              | TLS 1.0/1.1, weak ciphers              |
| **Reporter**         | Relatórios em Terminal, JSON e HTML           | Score de risco                         |

---

## 🚀 Instalação

```bash
# 1. Entre no diretório
cd pentest_tool

# 2. Crie um ambiente virtual (recomendado)
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# 3. Instale as dependências
pip install -r requirements.txt
```

---

## ▶️ Uso

```bash
# Executa todos os módulos no alvo padrão (https://lab.alphaedtech.org.br/server07/)
python pentest.py

# Alvo personalizado
python pentest.py -u http://192.168.1.1/app

# Apenas headers HTTP
python pentest.py --only-headers

# Apenas reconhecimento
python pentest.py --only-recon

# Apenas directory fuzzer
python pentest.py --only-dirs

# Pular módulos pesados (ports + sqli)
python pentest.py --no-ports --no-sqli

# Salvar relatórios em outro diretório
python pentest.py -o /tmp/reports

# Timeout personalizado (default: 10s)
python pentest.py -t 15
```

---

## 📊 Saída

A ferramenta gera 3 tipos de saída:

1. **Terminal** — Relatório colorido e formatado em tempo real
2. **JSON** — `pentest_report_YYYYMMDD_HHMMSS.json` (estruturado, para integração)
3. **HTML** — `pentest_report_YYYYMMDD_HHMMSS.html` (dashboard profissional)

---

## 📁 Estrutura do Projeto

```
pentest_tool/
├── pentest.py              ← Ponto de entrada principal
├── requirements.txt
├── README.md
└── modules/
    ├── __init__.py
    ├── recon.py            ← Reconhecimento
    ├── port_scanner.py     ← Scanner de portas TCP
    ├── headers_analyzer.py ← Análise de headers HTTP
    ├── sql_injection.py    ← SQL Injection
    ├── xss_scanner.py      ← XSS Scanner
    ├── dir_fuzzer.py       ← Directory Fuzzer
    ├── ssl_checker.py      ← SSL/TLS Checker
    └── reporter.py         ← Geração de relatórios
```

---

## 🔍 Exemplos de Vulnerabilidades Detectadas

- Headers ausentes: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`
- SQL Injection via parâmetro `?id=1'`
- XSS via `<script>alert(1)</script>` refletido
- Arquivos expostos: `/.env`, `/.git/config`, `/phpmyadmin`
- TLS 1.0/1.1 habilitados (vulnerável a BEAST/POODLE)
- Certificado SSL expirado ou self-signed
- MongoDB/Redis expostos publicamente
