"""
CLI Code Auditor
Command-line interface for code auditing
"""

import argparse
import sys
import json
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from src import CodeAuditor, load_config

console = Console()


def main():
    parser = argparse.ArgumentParser(
        description='Code Auditing with Explainable AI',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('--file', type=str, help='File to audit')
    parser.add_argument('--dir', type=str, help='Directory to audit')
    parser.add_argument('--code', type=str, help='Code string to audit')
    parser.add_argument('--language', type=str, default='python', help='Programming language')
    parser.add_argument('--threshold', type=float, default=0.7, help='Confidence threshold')
    parser.add_argument('--explain', action='store_true', help='Show explanations')
    parser.add_argument('--output', type=str, help='Output file (JSON)')
    parser.add_argument('--config', type=str, default='config.yaml', help='Config file')
    
    args = parser.parse_args()
    
    # Load config
    config = load_config(args.config)
    
    # Initialize auditor
    console.print("[bold blue]🔍 Code Auditor XAI[/bold blue]")
    console.print("Initializing...", style="dim")
    
    auditor = CodeAuditor(config)
    
    console.print("✅ Ready\n", style="green")
    
    # Determine input
    if args.file:
        console.print(f"📄 Scanning file: {args.file}")
        result = auditor.scan_file(args.file, confidence_threshold=args.threshold)
    
    elif args.dir:
        console.print(f"📁 Scanning directory: {args.dir}")
        results = auditor.scan_directory(args.dir, confidence_threshold=args.threshold)
        result = {'multi_file': True, 'results': results}
    
    elif args.code:
        console.print("📝 Scanning code snippet")
        result = auditor.audit_code(args.code, language=args.language, 
                                    confidence_threshold=args.threshold)
    
    else:
        parser.print_help()
        return
    
    # Display results
    if result.get('multi_file'):
        # Multiple files
        total_vulns = sum(len(r.get('vulnerabilities', [])) for r in result['results'])
        console.print(f"\n[bold]Found {total_vulns} vulnerabilities across {len(result['results'])} files[/bold]\n")
    
    else:
        # Single file
        vulnerabilities = result.get('vulnerabilities', [])
        
        if not vulnerabilities:
            console.print("✅ [green]No vulnerabilities detected![/green]")
            return
        
        console.print(f"\n[bold]Found {len(vulnerabilities)} vulnerabilities[/bold]\n")
        
        # Create table
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Type", style="cyan")
        table.add_column("Line", justify="right")
        table.add_column("Severity")
        table.add_column("Confidence", justify="right")
        
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'MEDIUM')
            severity_color = {
                'CRITICAL': 'red',
                'HIGH': 'orange1',
                'MEDIUM': 'yellow',
                'LOW': 'green'
            }.get(severity, 'white')
            
            table.add_row(
                vuln.get('type', 'Unknown'),
                str(vuln.get('line', '?')),
                f"[{severity_color}]{severity}[/{severity_color}]",
                f"{vuln.get('confidence', 0):.0%}"
            )
        
        console.print(table)
        
        # Show explanations
        if args.explain:
            console.print("\n[bold]Explanations:[/bold]\n")
            
            for idx, vuln in enumerate(vulnerabilities, 1):
                console.print(Panel(
                    f"[bold]{vuln.get('type')}[/bold]\n\n"
                    f"{vuln.get('description', 'No description')}\n\n"
                    f"[dim]{vuln.get('explanation', {}).get('reasoning', '')}[/dim]",
                    title=f"Vulnerability #{idx}",
                    border_style="blue"
                ))
    
    # Save output
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(result, f, indent=2, default=str)
        console.print(f"\n💾 Results saved to: {args.output}", style="green")


if __name__ == '__main__':
    main()
