"""
Módulo: Análise de Headers HTTP
=================================
Verifica a presença e configuração de headers de segurança HTTP.
Baseado nas recomendações do OWASP Secure Headers Project.

Headers verificados:
- Strict-Transport-Security (HSTS)
- Content-Security-Policy (CSP)
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy
- X-XSS-Protection
- Cache-Control
- Access-Control-Allow-Origin (CORS)
"""

import requests
from rich.console import Console
from rich.table import Table

console = Console()


class HeadersAnalyzer:
    """
    Analisa headers HTTP de resposta em busca de:
    - Headers de segurança ausentes
    - Configurações inseguras
    - Informações vazadas pelo servidor
    """

    # ──────────────────────────────────────────
    # Headers de segurança obrigatórios com descrições
    # ──────────────────────────────────────────
    SECURITY_HEADERS = {
        "Strict-Transport-Security": {
            "description": "Força HTTPS, previne downgrade attacks",
            "severity": "HIGH",
            "recommended": "max-age=31536000; includeSubDomains"
        },
        "Content-Security-Policy": {
            "description": "Previne XSS e injeção de conteúdo",
            "severity": "HIGH",
            "recommended": "default-src 'self'"
        },
        "X-Content-Type-Options": {
            "description": "Previne MIME sniffing",
            "severity": "MEDIUM",
            "recommended": "nosniff"
        },
        "X-Frame-Options": {
            "description": "Previne Clickjacking",
            "severity": "MEDIUM",
            "recommended": "DENY ou SAMEORIGIN"
        },
        "Referrer-Policy": {
            "description": "Controla informações enviadas no header Referer",
            "severity": "LOW",
            "recommended": "strict-origin-when-cross-origin"
        },
        "Permissions-Policy": {
            "description": "Controla APIs do browser (câmera, geolocalização, etc.)",
            "severity": "LOW",
            "recommended": "geolocation=(), microphone=(), camera=()"
        },
        "X-XSS-Protection": {
            "description": "Ativa filtro XSS em browsers legados",
            "severity": "LOW",
            "recommended": "1; mode=block"
        },
        "Cache-Control": {
            "description": "Controla cache de dados sensíveis",
            "severity": "MEDIUM",
            "recommended": "no-store, no-cache para páginas autenticadas"
        },
    }

    # Headers que revelam informações do servidor (deveriam ser removidos)
    INFO_DISCLOSURE_HEADERS = [
        "Server", "X-Powered-By", "X-AspNet-Version",
        "X-AspNetMvc-Version", "X-Generator"
    ]

    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url
        self.timeout = timeout

    def run(self) -> dict:
        """Executa a análise de headers e retorna resultados."""
        console.print("\n[bold cyan]═══ MÓDULO: ANÁLISE DE HEADERS HTTP ═══[/bold cyan]")

        results = {
            "missing_security_headers": [],
            "misconfigured_headers": [],
            "info_disclosure": [],
            "cors_issues": [],
            "all_headers": {}
        }

        try:
            response = requests.get(
                self.target_url,
                timeout=self.timeout,
                allow_redirects=True
            )
            headers = response.headers
            results["all_headers"] = dict(headers)
            results["status_code"] = response.status_code

            # ── 1. Verifica headers de segurança ausentes/mal configurados
            self._check_security_headers(headers, results)

            # ── 2. Verifica information disclosure
            self._check_info_disclosure(headers, results)

            # ── 3. Verifica CORS
            self._check_cors(headers, results)

            # ── 4. Verifica HTTPS redirect
            self._check_https_redirect(results)

            # ── 5. Exibe sumário
            self._display_summary(results)

        except requests.RequestException as e:
            results["error"] = str(e)
            console.print(f"  [red]✘ Erro ao conectar: {e}[/red]")

        return results

    def _check_security_headers(self, headers: dict, results: dict):
        """Verifica presença e configuração de headers de segurança."""
        console.print("\n[yellow]▶ Verificando Headers de Segurança...[/yellow]")

        for header_name, info in self.SECURITY_HEADERS.items():
            if header_name not in headers:
                # Header ausente
                issue = {
                    "header": header_name,
                    "issue": "AUSENTE",
                    "severity": info["severity"],
                    "description": info["description"],
                    "recommended": info["recommended"]
                }
                results["missing_security_headers"].append(issue)

                severity_color = {"HIGH": "red", "MEDIUM": "yellow", "LOW": "dim"}
                color = severity_color.get(info["severity"], "white")
                console.print(
                    f"  [{color}]✘ [{info['severity']}] {header_name} - AUSENTE[/{color}]"
                )
            else:
                # Header presente, verifica configuração
                value = headers[header_name]
                issues = self._validate_header_value(header_name, value)
                if issues:
                    results["misconfigured_headers"].append({
                        "header": header_name,
                        "current_value": value,
                        "issues": issues
                    })
                    console.print(
                        f"  [yellow]⚠ {header_name}: {value} → {'; '.join(issues)}[/yellow]"
                    )
                else:
                    console.print(f"  [green]✔ {header_name}: {value[:60]}[/green]")

    def _validate_header_value(self, header: str, value: str) -> list:
        """Valida o valor de um header de segurança e retorna problemas encontrados."""
        issues = []

        if header == "Strict-Transport-Security":
            if "max-age" not in value.lower():
                issues.append("max-age não definido")
            else:
                # Verifica se max-age é suficiente (mínimo 1 ano)
                try:
                    age = int(value.lower().split("max-age=")[1].split(";")[0].strip())
                    if age < 31536000:
                        issues.append(f"max-age muito curto ({age}s < 31536000s)")
                except (IndexError, ValueError):
                    issues.append("Não foi possível parsear max-age")

            if "includesubdomains" not in value.lower():
                issues.append("includeSubDomains não configurado")

        elif header == "Content-Security-Policy":
            if "unsafe-inline" in value:
                issues.append("'unsafe-inline' permite injeção de script")
            if "unsafe-eval" in value:
                issues.append("'unsafe-eval' permite execução de código dinâmico")
            if "*" in value and "default-src" in value:
                issues.append("wildcard (*) em default-src é muito permissivo")

        elif header == "X-Frame-Options":
            if value.upper() not in ["DENY", "SAMEORIGIN"]:
                issues.append(f"Valor '{value}' pode ser inseguro")

        elif header == "X-Content-Type-Options":
            if value.lower() != "nosniff":
                issues.append(f"Deve ser 'nosniff', encontrado: '{value}'")

        elif header == "X-XSS-Protection":
            if value == "0":
                issues.append("XSS Protection desabilitado")

        return issues

    def _check_info_disclosure(self, headers: dict, results: dict):
        """Identifica headers que revelam informações do servidor."""
        console.print("\n[yellow]▶ Verificando Information Disclosure...[/yellow]")

        for h in self.INFO_DISCLOSURE_HEADERS:
            if h in headers:
                issue = {"header": h, "value": headers[h]}
                results["info_disclosure"].append(issue)
                console.print(
                    f"  [yellow]⚠ Informação exposta via '{h}': [bold]{headers[h]}[/bold][/yellow]"
                )

        if not results["info_disclosure"]:
            console.print("  [green]✔ Nenhum header de informação sensível exposto[/green]")

    def _check_cors(self, headers: dict, results: dict):
        """Verifica configurações de CORS (Cross-Origin Resource Sharing)."""
        console.print("\n[yellow]▶ Verificando CORS...[/yellow]")

        acao = headers.get("Access-Control-Allow-Origin", None)
        if acao:
            if acao == "*":
                results["cors_issues"].append({
                    "header": "Access-Control-Allow-Origin",
                    "value": acao,
                    "severity": "HIGH",
                    "description": "Wildcard CORS permite qualquer origem acessar recursos"
                })
                console.print(
                    "  [red]⚠ CRÍTICO: CORS aberto com wildcard (*) - qualquer origem pode acessar![/red]"
                )
            else:
                console.print(f"  [green]✔ CORS restrito a: {acao}[/green]")
        else:
            console.print("  [dim]Header CORS não encontrado[/dim]")

        # Verifica se credenciais são permitidas com wildcard
        acac = headers.get("Access-Control-Allow-Credentials", "")
        if acac.lower() == "true" and acao == "*":
            results["cors_issues"].append({
                "issue": "CORS credentials + wildcard",
                "severity": "CRITICAL",
                "description": "Permite envio de credenciais para qualquer origem"
            })
            console.print("  [red]⚠ CRÍTICO: Allow-Credentials=true com wildcard origin![/red]")

    def _check_https_redirect(self, results: dict):
        """Verifica se o site redireciona HTTP para HTTPS."""
        console.print("\n[yellow]▶ Verificando Redirect HTTP→HTTPS...[/yellow]")

        # Só testa se a URL inicial for HTTP
        if self.target_url.startswith("http://"):
            try:
                r = requests.get(
                    self.target_url,
                    timeout=self.timeout,
                    allow_redirects=False
                )
                if r.status_code in [301, 302, 307, 308]:
                    location = r.headers.get("Location", "")
                    if location.startswith("https://"):
                        console.print("  [green]✔ Redireciona HTTP → HTTPS corretamente[/green]")
                        results["https_redirect"] = True
                    else:
                        console.print(
                            f"  [yellow]⚠ Redireciona para: {location} (não HTTPS)[/yellow]"
                        )
                        results["https_redirect"] = False
                else:
                    console.print("  [red]✘ Não redireciona HTTP → HTTPS![/red]")
                    results["https_redirect"] = False
            except requests.RequestException as e:
                console.print(f"  [dim]Erro ao verificar redirect: {e}[/dim]")

    def _display_summary(self, results: dict):
        """Exibe tabela de sumário dos headers ausentes."""
        missing = results.get("missing_security_headers", [])
        if missing:
            table = Table(title="Resumo: Headers de Segurança Ausentes")
            table.add_column("Header", style="red")
            table.add_column("Severidade", justify="center")
            table.add_column("Impacto")

            for item in missing:
                sev_color = {"HIGH": "red", "MEDIUM": "yellow", "LOW": "dim"}
                sev = item["severity"]
                table.add_row(
                    item["header"],
                    f"[{sev_color.get(sev, 'white')}]{sev}[/{sev_color.get(sev, 'white')}]",
                    item["description"]
                )
            console.print(table)
