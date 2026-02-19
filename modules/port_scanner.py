"""
Módulo: Scanner de Portas
=========================
Realiza varredura de portas TCP/UDP no host alvo.
Identifica serviços e versões usando técnicas de banner grabbing.
"""

import socket
import concurrent.futures
from rich.console import Console
from rich.table import Table

console = Console()

# Portas comuns para varredura
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 465, 587, 993, 995, 1080, 1433, 1521,
    2082, 2083, 2086, 2087, 3000, 3306, 3389, 4444,
    5432, 5900, 6379, 7001, 8000, 8080, 8081, 8443,
    8888, 9000, 9090, 27017
]

# Mapeamento de portas para serviços comuns
SERVICE_MAP = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS Proxy",
    1433: "MSSQL",
    1521: "Oracle DB",
    3000: "Dev Server",
    3306: "MySQL",
    3389: "RDP",
    4444: "Metasploit",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    7001: "WebLogic",
    8000: "HTTP Alt",
    8080: "HTTP Proxy",
    8081: "HTTP Alt",
    8443: "HTTPS Alt",
    8888: "HTTP Alt",
    9000: "PHP-FPM",
    9090: "HTTP Alt",
    27017: "MongoDB",
}


class PortScanner:
    """
    Scanner de portas TCP com banner grabbing.
    Usa threads para varredura paralela e eficiente.
    """

    def __init__(self, host: str, timeout: int = 2, max_workers: int = 50):
        self.host = host
        self.timeout = timeout
        self.max_workers = max_workers
        self.open_ports = []

    def run(self) -> dict:
        """Executa a varredura de portas e retorna resultados."""
        console.print("\n[bold cyan]═══ MÓDULO: SCANNER DE PORTAS ═══[/bold cyan]")
        console.print(f"\n[yellow]▶ Varrendo {len(COMMON_PORTS)} portas em {self.host}...[/yellow]")

        results = {}

        # Varredura paralela com ThreadPoolExecutor
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._scan_port, port): port
                for port in COMMON_PORTS
            }
            for future in concurrent.futures.as_completed(futures):
                port_result = future.result()
                if port_result:
                    self.open_ports.append(port_result)

        # Organiza resultados
        self.open_ports.sort(key=lambda x: x["port"])
        results["open_ports"] = self.open_ports
        results["total_open"] = len(self.open_ports)

        # Exibe tabela de portas abertas
        self._display_results()

        # Verifica portas críticas/perigosas
        results["critical"] = self._check_critical_ports()

        return results

    def _scan_port(self, port: int) -> dict | None:
        """
        Tenta conectar na porta especificada.
        Retorna informações do serviço se aberta, None se fechada.
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.host, port))

            if result == 0:  # Porta aberta
                banner = self._grab_banner(sock, port)
                sock.close()
                return {
                    "port": port,
                    "service": SERVICE_MAP.get(port, "Unknown"),
                    "banner": banner,
                    "state": "open"
                }
            sock.close()
            return None

        except (socket.error, OSError):
            return None

    def _grab_banner(self, sock: socket.socket, port: int) -> str:
        """
        Tenta capturar o banner do serviço para identificação de versão.
        Técnica de banner grabbing passivo.
        """
        try:
            # Para HTTP, envia uma requisição HEAD
            if port in [80, 8080, 8000, 8081, 8888]:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            # Para SSH/FTP/SMTP, o servidor envia o banner automaticamente
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            return banner[:200] if banner else ""
        except Exception:
            return ""

    def _display_results(self):
        """Exibe tabela formatada com portas abertas."""
        if not self.open_ports:
            console.print("  [dim]Nenhuma porta aberta encontrada nas portas verificadas[/dim]")
            return

        table = Table(title=f"Portas Abertas ({len(self.open_ports)} encontradas)")
        table.add_column("Porta", style="bold yellow", justify="right")
        table.add_column("Serviço", style="cyan")
        table.add_column("Estado", style="green")
        table.add_column("Banner / Info", style="dim")

        for port_info in self.open_ports:
            table.add_row(
                str(port_info["port"]),
                port_info["service"],
                port_info["state"],
                port_info["banner"][:60] if port_info["banner"] else "-"
            )

        console.print(table)

    def _check_critical_ports(self) -> list:
        """Identifica portas abertas consideradas de alto risco."""
        # Portas que NÃO deveriam estar expostas publicamente
        dangerous_ports = {
            23: "Telnet - tráfego não criptografado",
            135: "MSRPC - vetores de exploração Windows",
            139: "NetBIOS - compartilhamento de arquivos exposto",
            445: "SMB - vulnerável a WannaCry/EternalBlue",
            1433: "MSSQL - banco de dados exposto",
            1521: "Oracle DB - banco de dados exposto",
            3306: "MySQL - banco de dados exposto",
            3389: "RDP - alvo frequente de brute force",
            4444: "Metasploit listener - possível backdoor",
            5432: "PostgreSQL - banco de dados exposto",
            5900: "VNC - acesso remoto não criptografado",
            6379: "Redis - frequentemente sem autenticação",
            27017: "MongoDB - frequentemente sem autenticação",
        }

        critical = []
        open_port_nums = [p["port"] for p in self.open_ports]

        for port, reason in dangerous_ports.items():
            if port in open_port_nums:
                critical.append({"port": port, "risk": "HIGH", "reason": reason})
                console.print(f"  [red]⚠ CRÍTICO: Porta {port} aberta - {reason}[/red]")

        return critical
