"""
Módulo: Directory & Path Fuzzer
================================
Realiza varredura de diretórios e arquivos sensíveis
usando uma wordlist integrada e técnicas de discovery.

Detecta:
- Painéis de administração expostos
- Arquivos de configuração acessíveis
- Backups e arquivos sensíveis
- APIs não documentadas
- Páginas de diagnóstico/debug
"""

import requests
import concurrent.futures
from urllib.parse import urljoin
from rich.console import Console
from rich.table import Table

console = Console()

# ──────────────────────────────────────────
# Wordlist de caminhos sensíveis
# ──────────────────────────────────────────
SENSITIVE_PATHS = [
    # Admin panels
    "/admin", "/admin/", "/administrator", "/admin/login",
    "/wp-admin", "/wp-login.php", "/cpanel", "/phpmyadmin",
    "/manager", "/management", "/dashboard", "/backend",
    "/control", "/controlpanel", "/admin-panel",

    # APIs comuns
    "/api", "/api/v1", "/api/v2", "/api/v3", "/graphql",
    "/api/users", "/api/admin", "/api/config", "/api/debug",
    "/rest", "/rest/api", "/swagger", "/swagger-ui.html",
    "/swagger.json", "/openapi.json", "/api-docs",

    # Configurações e segredos
    "/.env", "/.env.local", "/.env.backup", "/.env.production",
    "/config.php", "/config.yml", "/config.json", "/settings.py",
    "/app.config", "/web.config", "/appsettings.json",
    "/.git", "/.git/config", "/.git/HEAD",
    "/.svn", "/.svn/entries",
    "/.htaccess", "/.htpasswd",

    # Backups e arquivos temporários
    "/backup", "/backup.sql", "/backup.zip", "/backup.tar.gz",
    "/db.sql", "/database.sql", "/dump.sql",
    "/site.bak", "/index.bak", "/index.php.bak",
    "/old", "/temp", "/tmp", "/test",

    # Logs e debug
    "/logs", "/log", "/error.log", "/access.log",
    "/debug", "/trace", "/info",
    "/phpinfo.php", "/info.php", "/test.php",
    "/server-status", "/server-info",  # Apache
    "/_profiler",  # Symfony
    "/actuator", "/actuator/env", "/actuator/health",  # Spring Boot
    "/metrics", "/health", "/status",

    # Upload e execução
    "/upload", "/uploads", "/files", "/media",
    "/shell.php", "/cmd.php", "/webshell.php",

    # Páginas de login
    "/login", "/signin", "/auth", "/oauth",
    "/forgot-password", "/reset-password",

    # Outros caminhos comuns
    "/robots.txt", "/sitemap.xml",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/.well-known", "/.well-known/security.txt",
]

# Extensões de arquivos sensíveis para descoberta
SENSITIVE_EXTENSIONS = [
    "/.DS_Store",
    "/Thumbs.db",
    "/composer.json",
    "/package.json",
    "/package-lock.json",
    "/yarn.lock",
    "/Dockerfile",
    "/docker-compose.yml",
    "/Makefile",
    "/README.md",
    "/CHANGELOG.md",
]


class DirectoryFuzzer:
    """
    Fuzzer de diretórios que testa uma wordlist de caminhos sensíveis.
    Usa concorrência para velocidade e analisa os resultados.
    """

    def __init__(self, target_url: str, timeout: int = 8, max_workers: int = 20):
        self.target_url = target_url.rstrip("/")
        self.timeout = timeout
        self.max_workers = max_workers
        self.found = []
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)"
        })

    def run(self) -> dict:
        """Executa o fuzzing de diretórios."""
        console.print("\n[bold cyan]═══ MÓDULO: DIRECTORY FUZZER ═══[/bold cyan]")
        all_paths = SENSITIVE_PATHS + SENSITIVE_EXTENSIONS
        console.print(f"\n[yellow]▶ Testando {len(all_paths)} caminhos...[/yellow]")

        results = {"found": [], "critical": []}

        # Varredura paralela
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._check_path, path): path
                for path in all_paths
            }
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    self.found.append(result)

        # Ordena por severidade
        self.found.sort(key=lambda x: x.get("severity_score", 0), reverse=True)
        results["found"] = self.found
        results["critical"] = [f for f in self.found if f.get("severity") == "CRITICAL"]
        results["total_found"] = len(self.found)

        # Exibe resultados
        self._display_results()

        return results

    def _check_path(self, path: str) -> dict | None:
        """Verifica se um caminho existe e está acessível."""
        url = self.target_url + path
        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
                allow_redirects=False  # Não segue redirects para evitar falsos positivos
            )

            # Status codes interessantes
            if response.status_code in [200, 201, 301, 302, 401, 403]:
                severity, severity_score = self._classify_severity(path, response.status_code)

                result = {
                    "url": url,
                    "path": path,
                    "status": response.status_code,
                    "size": len(response.content),
                    "severity": severity,
                    "severity_score": severity_score,
                }

                # Emite alerta imediato para achados críticos
                if severity in ["CRITICAL", "HIGH"]:
                    color = "red" if severity == "CRITICAL" else "yellow"
                    console.print(
                        f"  [{color}]⚠ [{severity}] HTTP {response.status_code} → {url}[/{color}]"
                    )

                return result

        except (requests.exceptions.ConnectionError,
                requests.exceptions.Timeout,
                requests.exceptions.RequestException):
            return None

        return None

    def _classify_severity(self, path: str, status_code: int) -> tuple[str, int]:
        """
        Classifica a severidade de um caminho encontrado.
        Combina o tipo do caminho com o status code.
        """
        # Caminhos de máxima criticidade
        critical_paths = [
            "/.env", "/.git", "/.htpasswd", "/wp-login.php",
            "/phpmyadmin", "/config.php", "/backup.sql",
            "/database.sql", "/dump.sql", "/shell.php",
            "/cmd.php", "/webshell.php", "/phpinfo.php"
        ]

        high_paths = [
            "/admin", "/administrator", "/wp-admin",
            "/cpanel", "/manager", "/dashboard",
            "/api", "/graphql", "/actuator", "/actuator/env",
            "/.git/config", "/.htaccess"
        ]

        medium_paths = [
            "/backup", "/logs", "/debug", "/test",
            "/swagger", "/server-status", "/health",
        ]

        # 401/403 ainda é interessante (recurso existe mas está protegido)
        accessibility_modifier = 0 if status_code in [401, 403] else 2

        for cp in critical_paths:
            if cp in path:
                return "CRITICAL", 10 + accessibility_modifier

        for hp in high_paths:
            if hp in path:
                return "HIGH", 7 + accessibility_modifier

        for mp in medium_paths:
            if mp in path:
                return "MEDIUM", 4 + accessibility_modifier

        return "LOW", 1 + accessibility_modifier

    def _display_results(self):
        """Exibe tabela com os caminhos encontrados."""
        if not self.found:
            console.print("  [dim]Nenhum caminho interessante encontrado[/dim]")
            return

        table = Table(title=f"Caminhos Encontrados ({len(self.found)} total)")
        table.add_column("Status", justify="center", style="bold")
        table.add_column("Severidade", justify="center")
        table.add_column("Caminho", style="cyan")
        table.add_column("Tamanho", justify="right", style="dim")

        for item in self.found[:30]:  # Exibe os 30 mais críticos
            sev = item["severity"]
            sev_colors = {
                "CRITICAL": "red",
                "HIGH": "orange3",
                "MEDIUM": "yellow",
                "LOW": "dim"
            }
            status_colors = {200: "green", 301: "cyan", 302: "cyan",
                             401: "yellow", 403: "yellow"}
            sc = item["status"]
            status_style = status_colors.get(sc, "white")

            table.add_row(
                f"[{status_style}]{sc}[/{status_style}]",
                f"[{sev_colors.get(sev, 'white')}]{sev}[/{sev_colors.get(sev, 'white')}]",
                item["path"],
                f"{item['size']} bytes"
            )

        console.print(table)
