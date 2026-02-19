"""
Módulo: Reporter
==================
Consolida todos os resultados do pentest e gera:
- Relatório no terminal (rich)
- Relatório em arquivo JSON estruturado
- Relatório em HTML profissional
"""

import json
import datetime
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

console = Console()

# Mapeamento de severidade para ordenação e estilo
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLORS = {
    "CRITICAL": "#ff0000",
    "HIGH": "#ff6600",
    "MEDIUM": "#ffcc00",
    "LOW": "#00ccff",
    "INFO": "#888888",
}


class Reporter:
    """
    Gera relatórios consolidados do pentest em múltiplos formatos.
    """

    def __init__(self, target_url: str, results: dict):
        self.target_url = target_url
        self.results = results
        self.timestamp = datetime.datetime.now()
        self.all_vulns = self._consolidate_vulnerabilities()

    def run(self, output_dir: str = "."):
        """Gera todos os relatórios."""
        console.print("\n[bold cyan]═══ GERANDO RELATÓRIO FINAL ═══[/bold cyan]")

        output_path = Path(output_dir)

        # Relatório no terminal
        self._print_terminal_report()

        # Relatório JSON
        json_file = output_path / f"pentest_report_{self.timestamp.strftime('%Y%m%d_%H%M%S')}.json"
        self._save_json_report(json_file)

        # Relatório HTML
        html_file = output_path / f"pentest_report_{self.timestamp.strftime('%Y%m%d_%H%M%S')}.html"
        self._save_html_report(html_file)

        console.print(f"\n  [green]✔ Relatório JSON: {json_file}[/green]")
        console.print(f"  [green]✔ Relatório HTML: {html_file}[/green]")

        return {"json": str(json_file), "html": str(html_file)}

    def _consolidate_vulnerabilities(self) -> list:
        """Coleta todas as vulnerabilidades de todos os módulos."""
        all_vulns = []

        # SQL Injection
        sqli = self.results.get("sql_injection", {})
        for vuln in sqli.get("vulnerabilities", []):
            vuln["module"] = "SQL Injection"
            all_vulns.append(vuln)

        # XSS
        xss = self.results.get("xss", {})
        for vuln in xss.get("vulnerabilities", []):
            vuln["module"] = "XSS"
            all_vulns.append(vuln)

        # SSL/TLS
        ssl_data = self.results.get("ssl", {})
        for issue in ssl_data.get("issues", []):
            issue["module"] = "SSL/TLS"
            all_vulns.append(issue)

        # Headers
        headers_data = self.results.get("headers", {})
        for issue in headers_data.get("missing_security_headers", []):
            issue["module"] = "HTTP Headers"
            issue["type"] = f"Header Ausente: {issue['header']}"
            all_vulns.append(issue)

        for issue in headers_data.get("cors_issues", []):
            issue["module"] = "CORS"
            all_vulns.append(issue)

        # Directory Fuzzing
        dir_data = self.results.get("dir_fuzzer", {})
        for item in dir_data.get("critical", []):
            all_vulns.append({
                "module": "Directory Fuzzer",
                "type": f"Caminho Exposto: {item['path']}",
                "severity": item["severity"],
                "url": item["url"],
                "description": f"HTTP {item['status']} - {item['path']} acessível"
            })

        # Port Scanner
        port_data = self.results.get("port_scanner", {})
        for port_issue in port_data.get("critical", []):
            all_vulns.append({
                "module": "Port Scanner",
                "type": f"Porta Crítica Exposta: {port_issue['port']}",
                "severity": port_issue["risk"],
                "description": port_issue["reason"]
            })

        # Ordena por severidade
        all_vulns.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 99))

        return all_vulns

    def _print_terminal_report(self):
        """Imprime relatório consolidado no terminal."""
        console.print("\n")
        console.print(Panel.fit(
            f"[bold white]RELATÓRIO DE PENTEST[/bold white]\n"
            f"Alvo: [cyan]{self.target_url}[/cyan]\n"
            f"Data: [dim]{self.timestamp.strftime('%d/%m/%Y %H:%M:%S')}[/dim]\n"
            f"Total de vulnerabilidades: [red]{len(self.all_vulns)}[/red]",
            title="[bold red]⚠ RELATÓRIO DE SEGURANÇA ⚠[/bold red]",
            border_style="red",
        ))

        # Sumário por severidade
        severity_counts = {}
        for vuln in self.all_vulns:
            sev = vuln.get("severity", "INFO")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # Tabela de sumário
        table = Table(title="Sumário por Severidade", box=box.DOUBLE_EDGE)
        table.add_column("Severidade", justify="center", style="bold")
        table.add_column("Quantidade", justify="center")
        table.add_column("Criticidade")

        severity_descriptions = {
            "CRITICAL": ("Exploração imediata possível - ação urgente necessária", "red"),
            "HIGH": ("Risco elevado - corrija o quanto antes", "orange3"),
            "MEDIUM": ("Risco moderado - planeje correção", "yellow"),
            "LOW": ("Risco baixo - melhoria recomendada", "cyan"),
            "INFO": ("Informativo - sem risco direto", "dim"),
        }

        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = severity_counts.get(sev, 0)
            if count > 0:
                desc, color = severity_descriptions.get(sev, ("", "white"))
                table.add_row(
                    f"[{color}]{sev}[/{color}]",
                    f"[{color}]{count}[/{color}]",
                    desc
                )

        console.print(table)

        # Lista detalhada de vulnerabilidades
        if self.all_vulns:
            vuln_table = Table(title="Vulnerabilidades Encontradas", box=box.ROUNDED, show_lines=True)
            vuln_table.add_column("#", justify="right", style="dim", width=3)
            vuln_table.add_column("Severidade", justify="center", width=10)
            vuln_table.add_column("Módulo", width=15)
            vuln_table.add_column("Tipo / Descrição")

            for i, vuln in enumerate(self.all_vulns, 1):
                sev = vuln.get("severity", "INFO")
                sev_colors = {
                    "CRITICAL": "bold red",
                    "HIGH": "orange3",
                    "MEDIUM": "yellow",
                    "LOW": "cyan",
                    "INFO": "dim"
                }
                color = sev_colors.get(sev, "white")
                vuln_type = vuln.get("type", "N/A")
                vuln_desc = vuln.get("description", "")
                display = f"{vuln_type}" + (f"\n[dim]{vuln_desc[:80]}[/dim]" if vuln_desc else "")

                vuln_table.add_row(
                    str(i),
                    f"[{color}]{sev}[/{color}]",
                    vuln.get("module", "N/A"),
                    display
                )

            console.print(vuln_table)

        # Score de risco geral
        risk_score = self._calculate_risk_score()
        risk_color = "red" if risk_score >= 7 else "yellow" if risk_score >= 4 else "green"
        console.print(f"\n  [bold]Score de Risco: [{risk_color}]{risk_score:.1f}/10[/{risk_color}][/bold]")

    def _calculate_risk_score(self) -> float:
        """Calcula um score de risco de 0 a 10 baseado nas vulnerabilidades encontradas."""
        weights = {"CRITICAL": 4.0, "HIGH": 2.0, "MEDIUM": 1.0, "LOW": 0.3, "INFO": 0}
        score = 0.0
        for vuln in self.all_vulns:
            score += weights.get(vuln.get("severity", "INFO"), 0)
        return min(score, 10.0)

    def _save_json_report(self, filepath: Path):
        """Salva o relatório em formato JSON estruturado."""
        report = {
            "meta": {
                "target": self.target_url,
                "timestamp": self.timestamp.isoformat(),
                "tool": "PentestTool v1.0",
                "risk_score": round(self._calculate_risk_score(), 2),
            },
            "summary": {
                "total_vulnerabilities": len(self.all_vulns),
                "by_severity": {},
            },
            "vulnerabilities": self.all_vulns,
            "raw_results": self.results,
        }

        # Contagem por severidade
        for vuln in self.all_vulns:
            sev = vuln.get("severity", "INFO")
            report["summary"]["by_severity"][sev] = \
                report["summary"]["by_severity"].get(sev, 0) + 1

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)

    def _save_html_report(self, filepath: Path):
        """Gera relatório HTML profissional."""
        risk_score = self._calculate_risk_score()
        risk_class = "critical" if risk_score >= 7 else "high" if risk_score >= 4 else "low"

        # Conta vulnerabilidades por severidade
        sev_counts = {}
        for vuln in self.all_vulns:
            sev = vuln.get("severity", "INFO")
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        # Gera linhas da tabela de vulnerabilidades
        vuln_rows = ""
        for i, vuln in enumerate(self.all_vulns, 1):
            sev = vuln.get("severity", "INFO")
            sev_class = sev.lower()
            vuln_type = vuln.get("type", vuln.get("header", "N/A"))
            description = vuln.get("description", "")
            module = vuln.get("module", "N/A")
            url = vuln.get("url", vuln.get("parameter", ""))

            vuln_rows += f"""
            <tr>
                <td>{i}</td>
                <td><span class="badge badge-{sev_class}">{sev}</span></td>
                <td>{module}</td>
                <td><strong>{vuln_type}</strong><br><small class="text-muted">{description}</small></td>
                <td><code>{url[:80]}</code></td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pentest Report - {self.target_url}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}

        /* Header */
        .header {{ background: linear-gradient(135deg, #161b22, #21262d); border: 1px solid #30363d;
                   border-radius: 12px; padding: 30px; margin-bottom: 24px; }}
        .header h1 {{ color: #f0f6fc; font-size: 28px; margin-bottom: 8px; }}
        .header .target {{ color: #58a6ff; font-size: 18px; font-family: monospace; }}
        .header .meta {{ color: #8b949e; font-size: 14px; margin-top: 8px; }}

        /* Risk Score */
        .risk-score {{ display: inline-block; padding: 8px 20px; border-radius: 30px;
                       font-size: 24px; font-weight: bold; margin-top: 12px; }}
        .risk-score.critical {{ background: rgba(255,0,0,0.2); color: #ff4444; border: 1px solid #ff4444; }}
        .risk-score.high {{ background: rgba(255,102,0,0.2); color: #ff6600; border: 1px solid #ff6600; }}
        .risk-score.low {{ background: rgba(0,255,136,0.2); color: #00ff88; border: 1px solid #00ff88; }}

        /* Stats */
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
                  gap: 16px; margin-bottom: 24px; }}
        .stat-card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px;
                      padding: 20px; text-align: center; }}
        .stat-card .number {{ font-size: 36px; font-weight: bold; }}
        .stat-card .label {{ color: #8b949e; font-size: 13px; margin-top: 4px; }}
        .stat-card.critical .number {{ color: #ff4444; }}
        .stat-card.high .number {{ color: #ff6600; }}
        .stat-card.medium .number {{ color: #f0c419; }}
        .stat-card.low .number {{ color: #58a6ff; }}
        .stat-card.total .number {{ color: #c9d1d9; }}

        /* Table */
        .section {{ background: #161b22; border: 1px solid #30363d; border-radius: 12px;
                    padding: 24px; margin-bottom: 24px; }}
        .section h2 {{ color: #f0f6fc; margin-bottom: 16px; font-size: 18px;
                       border-bottom: 1px solid #30363d; padding-bottom: 12px; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
        th {{ background: #21262d; color: #8b949e; padding: 10px 14px; text-align: left;
              font-weight: 600; border-bottom: 1px solid #30363d; }}
        td {{ padding: 12px 14px; border-bottom: 1px solid #21262d; vertical-align: top; }}
        tr:hover td {{ background: #21262d; }}
        code {{ background: #0d1117; padding: 2px 6px; border-radius: 4px;
                font-family: monospace; font-size: 12px; color: #58a6ff; }}
        .text-muted {{ color: #8b949e; }}

        /* Badges */
        .badge {{ padding: 3px 10px; border-radius: 20px; font-size: 12px; font-weight: bold; }}
        .badge-critical {{ background: rgba(255,68,68,0.2); color: #ff4444; }}
        .badge-high {{ background: rgba(255,102,0,0.2); color: #ff6600; }}
        .badge-medium {{ background: rgba(240,196,25,0.2); color: #f0c419; }}
        .badge-low {{ background: rgba(88,166,255,0.2); color: #58a6ff; }}
        .badge-info {{ background: rgba(100,100,100,0.2); color: #888; }}

        /* Footer */
        .footer {{ text-align: center; color: #8b949e; font-size: 13px; padding: 20px; }}
    </style>
</head>
<body>
<div class="container">

    <!-- Header -->
    <div class="header">
        <h1>🔒 Relatório de Pentest</h1>
        <div class="target">{self.target_url}</div>
        <div class="meta">
            Gerado em: {self.timestamp.strftime('%d/%m/%Y às %H:%M:%S')} |
            Ferramenta: PentestTool v1.0
        </div>
        <div class="risk-score {risk_class}">
            ⚠ Score de Risco: {risk_score:.1f} / 10
        </div>
    </div>

    <!-- Stats -->
    <div class="stats">
        <div class="stat-card total">
            <div class="number">{len(self.all_vulns)}</div>
            <div class="label">Total</div>
        </div>
        <div class="stat-card critical">
            <div class="number">{sev_counts.get('CRITICAL', 0)}</div>
            <div class="label">Crítico</div>
        </div>
        <div class="stat-card high">
            <div class="number">{sev_counts.get('HIGH', 0)}</div>
            <div class="label">Alto</div>
        </div>
        <div class="stat-card medium">
            <div class="number">{sev_counts.get('MEDIUM', 0)}</div>
            <div class="label">Médio</div>
        </div>
        <div class="stat-card low">
            <div class="number">{sev_counts.get('LOW', 0)}</div>
            <div class="label">Baixo</div>
        </div>
    </div>

    <!-- Vulnerabilities Table -->
    <div class="section">
        <h2>📋 Vulnerabilidades Encontradas</h2>
        {'<p style="color:#8b949e">Nenhuma vulnerabilidade encontrada.</p>' if not self.all_vulns else f"""
        <table>
            <thead>
                <tr>
                    <th>#</th>
                    <th>Severidade</th>
                    <th>Módulo</th>
                    <th>Descrição</th>
                    <th>Parâmetro / URL</th>
                </tr>
            </thead>
            <tbody>
                {vuln_rows}
            </tbody>
        </table>"""}
    </div>

    <div class="footer">
        Relatório gerado por PentestTool v1.0 — Uso exclusivo para testes autorizados
    </div>

</div>
</body>
</html>"""

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)
