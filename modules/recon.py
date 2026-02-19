"""
Módulo de Reconhecimento (Recon)
================================
Realiza reconhecimento passivo e ativo do alvo:
- Resolução DNS
- WHOIS lookup
- Detecção de tecnologias (Server, X-Powered-By, etc.)
- Coleta de links e endpoints
- Detecção de WAF (Web Application Firewall)
"""

import socket
import requests
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
from rich.console import Console
from rich.table import Table

console = Console()


class Recon:
    """
    Classe responsável por reconhecimento do alvo.
    Coleta informações passivas e ativas sobre o host/aplicação.
    """

    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url
        self.timeout = timeout
        self.parsed = urlparse(target_url)
        self.host = self.parsed.hostname
        self.findings = []

    def run(self) -> dict:
        """
        Executa todas as rotinas de reconhecimento e retorna os resultados.
        """
        console.print("\n[bold cyan]═══ MÓDULO: RECONHECIMENTO ═══[/bold cyan]")
        results = {}

        results["dns"] = self._dns_recon()
        results["technologies"] = self._detect_technologies()
        results["endpoints"] = self._collect_endpoints()
        results["waf"] = self._detect_waf()
        results["robots_sitemap"] = self._check_robots_sitemap()

        return results

    # ──────────────────────────────────────────
    # DNS Recon
    # ──────────────────────────────────────────
    def _dns_recon(self) -> dict:
        """Resolve DNS e coleta informações básicas do host."""
        console.print("\n[yellow]▶ DNS Recon...[/yellow]")
        dns_info = {}

        try:
            # IP principal
            ip = socket.gethostbyname(self.host)
            dns_info["ip"] = ip
            console.print(f"  [green]✔[/green] IP resolvido: [bold]{ip}[/bold]")

            # Todos os registros A
            all_ips = socket.getaddrinfo(self.host, None)
            unique_ips = list(set(info[4][0] for info in all_ips))
            dns_info["all_ips"] = unique_ips

            # Reverse lookup
            try:
                reverse = socket.gethostbyaddr(ip)
                dns_info["reverse_dns"] = reverse[0]
                console.print(f"  [green]✔[/green] Reverse DNS: [bold]{reverse[0]}[/bold]")
            except socket.herror:
                dns_info["reverse_dns"] = "N/A"
                console.print("  [dim]Reverse DNS não disponível[/dim]")

        except socket.gaierror as e:
            dns_info["error"] = str(e)
            console.print(f"  [red]✘ Erro DNS: {e}[/red]")

        return dns_info

    # ──────────────────────────────────────────
    # Detecção de Tecnologias
    # ──────────────────────────────────────────
    def _detect_technologies(self) -> dict:
        """Detecta tecnologias usadas pelo servidor via headers e conteúdo."""
        console.print("\n[yellow]▶ Detecção de Tecnologias...[/yellow]")
        tech = {}

        try:
            response = requests.get(
                self.target_url,
                timeout=self.timeout,
                allow_redirects=True
            )
            headers = response.headers

            # Campos de interesse nos headers
            interesting_headers = [
                "Server", "X-Powered-By", "X-AspNet-Version",
                "X-Generator", "X-Drupal-Cache", "X-Wordpress-Theme",
                "Via", "X-Varnish", "CF-RAY", "X-Served-By"
            ]

            tech["headers"] = {}
            for h in interesting_headers:
                if h in headers:
                    tech["headers"][h] = headers[h]
                    console.print(f"  [green]✔[/green] {h}: [bold]{headers[h]}[/bold]")

            # Cookies e flags de segurança
            tech["cookies"] = []
            for cookie in response.cookies:
                cookie_info = {
                    "name": cookie.name,
                    "secure": cookie.secure,
                    "httponly": cookie.has_nonstandard_attr("HttpOnly"),
                    "samesite": cookie.has_nonstandard_attr("SameSite"),
                }
                tech["cookies"].append(cookie_info)

            # Análise do HTML para frameworks
            soup = BeautifulSoup(response.text, "html.parser")

            # Detecta WordPress, jQuery, Bootstrap, etc.
            scripts = [s.get("src", "") for s in soup.find_all("script") if s.get("src")]
            links = [l.get("href", "") for l in soup.find_all("link") if l.get("href")]
            all_assets = scripts + links

            frameworks_detected = []
            fingerprints = {
                "jQuery": "jquery",
                "Bootstrap": "bootstrap",
                "WordPress": "wp-content",
                "Laravel": "laravel",
                "Django": "django",
                "React": "react",
                "Vue.js": "vue",
                "Angular": "angular",
            }
            for name, keyword in fingerprints.items():
                if any(keyword.lower() in asset.lower() for asset in all_assets):
                    frameworks_detected.append(name)
                    console.print(f"  [green]✔[/green] Framework detectado: [bold]{name}[/bold]")

            # Verificar meta generator
            generator = soup.find("meta", attrs={"name": "generator"})
            if generator:
                gen_content = generator.get("content", "")
                frameworks_detected.append(f"Generator: {gen_content}")
                console.print(f"  [green]✔[/green] Meta Generator: [bold]{gen_content}[/bold]")

            tech["frameworks"] = frameworks_detected
            tech["status_code"] = response.status_code

        except requests.RequestException as e:
            tech["error"] = str(e)
            console.print(f"  [red]✘ Erro: {e}[/red]")

        return tech

    # ──────────────────────────────────────────
    # Coleta de Endpoints/Links
    # ──────────────────────────────────────────
    def _collect_endpoints(self) -> list:
        """Coleta todos os links e endpoints da página alvo."""
        console.print("\n[yellow]▶ Coleta de Endpoints/Links...[/yellow]")
        endpoints = set()

        try:
            response = requests.get(self.target_url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, "html.parser")

            # Links (<a>)
            for tag in soup.find_all("a", href=True):
                href = tag["href"]
                full_url = urljoin(self.target_url, href)
                if self.host in full_url:  # Apenas links internos
                    endpoints.add(full_url)

            # Formulários
            for form in soup.find_all("form"):
                action = form.get("action", "")
                if action:
                    endpoints.add(urljoin(self.target_url, action))

            # Scripts
            for script in soup.find_all("script", src=True):
                src = script["src"]
                if self.host in urljoin(self.target_url, src):
                    endpoints.add(urljoin(self.target_url, src))

            endpoints_list = list(endpoints)
            console.print(f"  [green]✔[/green] {len(endpoints_list)} endpoints internos encontrados")
            for ep in endpoints_list[:10]:  # Mostra os 10 primeiros
                console.print(f"    [dim]→ {ep}[/dim]")

        except requests.RequestException as e:
            console.print(f"  [red]✘ Erro: {e}[/red]")
            return []

        return list(endpoints)

    # ──────────────────────────────────────────
    # Detecção de WAF
    # ──────────────────────────────────────────
    def _detect_waf(self) -> dict:
        """
        Tenta detectar a presença de WAF (Web Application Firewall)
        enviando uma payload conhecida e analisando a resposta.
        """
        console.print("\n[yellow]▶ Detecção de WAF...[/yellow]")
        waf_info = {"detected": False, "signatures": []}

        waf_signatures = {
            "Cloudflare": ["CF-RAY", "cloudflare"],
            "ModSecurity": ["mod_security", "NOYB"],
            "Sucuri": ["x-sucuri-id", "Sucuri"],
            "AWS WAF": ["AWS", "x-amzn-requestid"],
            "F5 BIG-IP ASM": ["X-Cnection", "BigIP"],
            "Akamai": ["X-Akamai-Transformed"],
        }

        try:
            # Requisição normal
            r_normal = requests.get(self.target_url, timeout=self.timeout)

            # Requisição com payload de teste (não maliciosa, apenas para fingerprintar)
            test_url = f"{self.target_url}?test=<script>alert(1)</script>"
            r_attack = requests.get(test_url, timeout=self.timeout, allow_redirects=False)

            # Verifica assinaturas de WAF nos headers
            for waf_name, sigs in waf_signatures.items():
                for sig in sigs:
                    if any(sig.lower() in str(v).lower() for v in r_normal.headers.values()):
                        waf_info["detected"] = True
                        waf_info["signatures"].append(waf_name)
                        console.print(f"  [yellow]⚠[/yellow] WAF detectado: [bold]{waf_name}[/bold]")

            # Verifica mudança de status code (WAF bloqueando)
            if r_attack.status_code in [403, 406, 429, 503]:
                waf_info["detected"] = True
                waf_info["block_status"] = r_attack.status_code
                console.print(f"  [yellow]⚠[/yellow] Bloqueio detectado: HTTP {r_attack.status_code} ao enviar payload de teste")

            if not waf_info["detected"]:
                console.print("  [dim]Nenhum WAF detectado (ou WAF não identificado)[/dim]")

        except requests.RequestException as e:
            waf_info["error"] = str(e)

        return waf_info

    # ──────────────────────────────────────────
    # Robots.txt e Sitemap
    # ──────────────────────────────────────────
    def _check_robots_sitemap(self) -> dict:
        """Verifica robots.txt e sitemap.xml para encontrar caminhos sensíveis."""
        console.print("\n[yellow]▶ Verificando robots.txt e sitemap.xml...[/yellow]")
        findings = {}
        base = f"{self.parsed.scheme}://{self.parsed.netloc}"

        for path in ["/robots.txt", "/sitemap.xml"]:
            url = base + path
            try:
                r = requests.get(url, timeout=self.timeout)
                if r.status_code == 200:
                    findings[path] = {
                        "found": True,
                        "content": r.text[:500]  # Primeiros 500 chars
                    }
                    console.print(f"  [green]✔[/green] Encontrado: [bold]{url}[/bold]")
                    # Extrai linhas Disallow do robots.txt
                    if "robots" in path:
                        for line in r.text.splitlines():
                            if "Disallow:" in line or "Allow:" in line:
                                console.print(f"    [dim]{line.strip()}[/dim]")
                else:
                    findings[path] = {"found": False}
            except requests.RequestException:
                findings[path] = {"found": False}

        return findings
