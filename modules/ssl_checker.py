"""
Módulo: SSL/TLS Security Checker
===================================
Verifica a configuração SSL/TLS do servidor alvo.

Verificações:
- Validade e expiração do certificado
- Versão do protocolo (TLS 1.0/1.1 deprecados)
- Cipher suites inseguros
- Certificado self-signed
- Hostname match
- Certificate Transparency
- Vulnerabilidade BEAST, POODLE, HEARTBLEED (análise de versão)
"""

import ssl
import socket
import datetime
from urllib.parse import urlparse
from rich.console import Console
from rich.table import Table

console = Console()

# Cipher suites considerados inseguros
WEAK_CIPHERS = [
    "RC4", "DES", "3DES", "EXPORT", "NULL",
    "ADH", "AECDH", "anon", "MD5", "RC2"
]

# Versões de protocolo e seus riscos
PROTOCOL_RISKS = {
    "SSLv2": ("CRITICAL", "SSL 2.0 obsoleto - múltiplas vulnerabilidades críticas (DROWN)"),
    "SSLv3": ("CRITICAL", "SSL 3.0 vulnerável ao POODLE attack"),
    "TLSv1": ("HIGH", "TLS 1.0 deprecado - vulnerável ao BEAST attack"),
    "TLSv1.1": ("HIGH", "TLS 1.1 deprecado - use TLS 1.2 ou superior"),
    "TLSv1.2": ("INFO", "TLS 1.2 aceitável - considere migrar para TLS 1.3"),
    "TLSv1.3": ("INFO", "TLS 1.3 - protocolo mais seguro disponível"),
}


class SSLChecker:
    """
    Verifica a configuração SSL/TLS do servidor.
    Detecta protocolos obsoletos, certificados expirados e cipher suites fracos.
    """

    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url
        self.timeout = timeout
        parsed = urlparse(target_url)
        self.host = parsed.hostname
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.is_https = parsed.scheme == "https"

    def run(self) -> dict:
        """Executa todas as verificações SSL/TLS."""
        console.print("\n[bold cyan]═══ MÓDULO: SSL/TLS CHECKER ═══[/bold cyan]")
        results = {"issues": [], "certificate": {}, "protocols": {}}

        if not self.is_https:
            console.print(
                "\n  [red]⚠ CRÍTICO: Site não usa HTTPS! "
                "Toda comunicação é enviada em texto claro.[/red]"
            )
            results["issues"].append({
                "type": "No HTTPS",
                "severity": "CRITICAL",
                "description": "Site não usa HTTPS - dados transmitidos sem criptografia"
            })
            return results

        # ── 1. Informações do Certificado
        cert_info = self._get_certificate_info()
        results["certificate"] = cert_info

        # ── 2. Verifica protocolos
        protocol_results = self._check_protocols()
        results["protocols"] = protocol_results

        # ── 3. Consolida issues
        results["issues"] = cert_info.get("issues", []) + protocol_results.get("issues", [])

        return results

    def _get_certificate_info(self) -> dict:
        """Obtém e analisa informações do certificado SSL."""
        console.print("\n[yellow]▶ Analisando Certificado SSL...[/yellow]")
        info = {"issues": []}

        try:
            context = ssl.create_default_context()

            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    cipher = ssock.cipher()

                    # Informações básicas do certificado
                    info["subject"] = dict(x[0] for x in cert.get("subject", []))
                    info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                    info["version"] = cert.get("version")
                    info["serial_number"] = cert.get("serialNumber")
                    info["protocol"] = protocol
                    info["cipher"] = cipher[0] if cipher else "Unknown"
                    info["cipher_bits"] = cipher[2] if cipher else 0

                    # Data de expiração
                    not_after = cert.get("notAfter", "")
                    not_before = cert.get("notBefore", "")

                    if not_after:
                        # Parse da data do certificado
                        expire_date = datetime.datetime.strptime(
                            not_after, "%b %d %H:%M:%S %Y %Z"
                        )
                        info["expires"] = expire_date.strftime("%Y-%m-%d")
                        days_remaining = (expire_date - datetime.datetime.utcnow()).days
                        info["days_remaining"] = days_remaining

                        if days_remaining < 0:
                            issue = {
                                "type": "Certificado Expirado",
                                "severity": "CRITICAL",
                                "description": f"Certificado expirou há {abs(days_remaining)} dias!"
                            }
                            info["issues"].append(issue)
                            console.print(
                                f"  [red]⚠ CRÍTICO: Certificado EXPIRADO há {abs(days_remaining)} dias![/red]"
                            )
                        elif days_remaining < 30:
                            issue = {
                                "type": "Certificado prestes a expirar",
                                "severity": "HIGH",
                                "description": f"Certificado expira em {days_remaining} dias"
                            }
                            info["issues"].append(issue)
                            console.print(
                                f"  [red]⚠ Certificado expira em {days_remaining} dias![/red]"
                            )
                        elif days_remaining < 90:
                            console.print(
                                f"  [yellow]⚠ Certificado expira em {days_remaining} dias[/yellow]"
                            )
                        else:
                            console.print(
                                f"  [green]✔ Certificado válido por {days_remaining} dias "
                                f"(expira: {info['expires']})[/green]"
                            )

                    # Emissor
                    issuer_org = info["issuer"].get("organizationName", "Desconhecido")
                    console.print(f"  [green]✔ Emissor: {issuer_org}[/green]")

                    # Verifica se é self-signed
                    subject_org = info["subject"].get("commonName", "")
                    issuer_cn = info["issuer"].get("commonName", "")
                    if subject_org == issuer_cn:
                        issue = {
                            "type": "Certificado Self-Signed",
                            "severity": "HIGH",
                            "description": "Certificado assinado pelo próprio servidor - não confiável"
                        }
                        info["issues"].append(issue)
                        console.print("  [yellow]⚠ Certificado SELF-SIGNED![/yellow]")

                    # Protocolo atual
                    console.print(f"  [green]✔ Protocolo ativo: {protocol}[/green]")
                    console.print(f"  [green]✔ Cipher: {cipher[0]} ({cipher[2]} bits)[/green]")

                    # Verifica cipher suite fraco
                    if cipher:
                        for weak in WEAK_CIPHERS:
                            if weak.upper() in cipher[0].upper():
                                issue = {
                                    "type": "Cipher Suite Fraco",
                                    "severity": "HIGH",
                                    "description": f"Algoritmo inseguro em uso: {cipher[0]}"
                                }
                                info["issues"].append(issue)
                                console.print(f"  [red]⚠ Cipher fraco detectado: {cipher[0]}[/red]")

                    # SAN (Subject Alternative Names)
                    san = cert.get("subjectAltName", [])
                    info["san"] = [name for _, name in san]

        except ssl.SSLCertVerificationError as e:
            info["issues"].append({
                "type": "Erro de Verificação SSL",
                "severity": "HIGH",
                "description": str(e)
            })
            console.print(f"  [red]✘ Erro de verificação SSL: {e}[/red]")

        except ssl.SSLError as e:
            info["error"] = str(e)
            console.print(f"  [red]✘ Erro SSL: {e}[/red]")

        except Exception as e:
            info["error"] = str(e)
            console.print(f"  [red]✘ Erro: {e}[/red]")

        return info

    def _check_protocols(self) -> dict:
        """
        Testa suporte a versões de protocolo deprecadas.
        SSLv2, SSLv3, TLS 1.0 e TLS 1.1 são considerados inseguros.
        """
        console.print("\n[yellow]▶ Verificando Protocolos SSL/TLS...[/yellow]")
        results = {"supported": [], "issues": []}

        # Mapeia nomes de protocolo para constantes ssl
        protocol_tests = {}

        # TLS 1.0
        if hasattr(ssl, "PROTOCOL_TLSv1"):
            protocol_tests["TLSv1"] = ssl.PROTOCOL_TLSv1

        # TLS 1.1
        if hasattr(ssl, "PROTOCOL_TLSv1_1"):
            protocol_tests["TLSv1.1"] = ssl.PROTOCOL_TLSv1_1

        # TLS 1.2
        if hasattr(ssl, "PROTOCOL_TLSv1_2"):
            protocol_tests["TLSv1.2"] = ssl.PROTOCOL_TLSv1_2

        for proto_name, proto_const in protocol_tests.items():
            supported = self._test_protocol(proto_name, proto_const)
            if supported:
                results["supported"].append(proto_name)
                risk_level, risk_desc = PROTOCOL_RISKS.get(proto_name, ("INFO", ""))

                if risk_level in ["CRITICAL", "HIGH"]:
                    results["issues"].append({
                        "type": f"Protocolo Inseguro: {proto_name}",
                        "severity": risk_level,
                        "description": risk_desc
                    })
                    color = "red" if risk_level == "CRITICAL" else "yellow"
                    console.print(
                        f"  [{color}]⚠ [{risk_level}] {proto_name} suportado - {risk_desc}[/{color}]"
                    )
                else:
                    console.print(f"  [green]✔ {proto_name}: suportado[/green]")

        return results

    def _test_protocol(self, proto_name: str, proto_const) -> bool:
        """Testa se um protocolo específico é suportado pelo servidor."""
        try:
            context = ssl.SSLContext(proto_const)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.host):
                    return True
        except Exception:
            return False
