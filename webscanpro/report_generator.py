import os
from jinja2 import Environment, FileSystemLoader, select_autoescape
from datetime import datetime
import json

# HTML report template
REPORT_TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>WebScanPro Report - {{ target }}</title>
  <style>
    body {
      font-family: Arial, sans-serif;
      margin: 40px;
      line-height: 1.6;
    }
    .header {
      background: #2c3e50;
      color: white;
      padding: 20px;
      border-radius: 5px;
      margin-bottom: 20px;
    }
    .summary {
      background: #ecf0f1;
      padding: 15px;
      border-radius: 5px;
      margin: 20px 0;
    }
    .finding {
      border: 1px solid #bdc3c7;
      margin: 10px 0;
      padding: 15px;
      border-radius: 5px;
    }
    .high {
      border-left: 5px solid #e74c3c;
    }
    .medium {
      border-left: 5px solid #f39c12;
    }
    .low {
      border-left: 5px solid #f1c40f;
    }
    .severity-high {
      color: #e74c3c;
      font-weight: bold;
    }
    .severity-medium {
      color: #f39c12;
      font-weight: bold;
    }
    .severity-low {
      color: #f1c40f;
      font-weight: bold;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin: 20px 0;
    }
    th, td {
      border: 1px solid #ddd;
      padding: 12px;
      text-align: left;
    }
    th {
      background-color: #34495e;
      color: white;
    }
    tr:nth-child(even) {
      background-color: #f2f2f2;
    }
  </style>
</head>
<body>
  <div class="header">
    <h1>WebScanPro Report</h1>
    <p><strong>Target:</strong> {{ target }}</p>
    <p><strong>Date:</strong> {{ date }}</p>
  </div>
  
  <div class="summary">
    <h2>Executive Summary</h2>
    <p><strong>Total Findings:</strong> {{ findings|length }}</p>
    {% set high_count = findings|selectattr('severity', 'equalto', 'High')|list %}
    {% set medium_count = findings|selectattr('severity', 'equalto', 'Medium')|list %}
    {% set low_count = findings|selectattr('severity', 'equalto', 'Low')|list %}
    <p><strong>High Severity:</strong> {{ high_count|length }}</p>
    <p><strong>Medium Severity:</strong> {{ medium_count|length }}</p>
    <p><strong>Low Severity:</strong> {{ low_count|length }}</p>
  </div>
  
  <h2>Detailed Findings</h2>
  <table>
    <thead>
      <tr>
        <th>Type</th>
        <th>Endpoint</th>
        <th>Parameter</th>
        <th>Payload/Value</th>
        <th>Evidence</th>
        <th>Severity</th>
      </tr>
    </thead>
    <tbody>
      {% for f in findings %}
      <tr>
        <td>{{ f.type }}</td>
        <td>{{ f.endpoint }}</td>
        <td>{{ f.param }}</td>
        <td>{{ f.payload or f.tested_value or f.username or "-" }}</td>
        <td>{{ f.evidence }}</td>
        <td class="severity-{{ f.severity.lower() }}">{{ f.severity }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  
  <div class="finding high">
    <h3>Recommendations</h3>
    <ul>
      <li>Implement input validation and sanitization</li>
      <li>Use parameterized queries for database operations</li>
      <li>Implement proper access control checks</li>
      <li>Enable Content Security Policy (CSP) headers</li>
      <li>Regular security testing and code reviews</li>
    </ul>
  </div>
</body>
</html>
"""

def severity_from_type(t):
    """Severity mapping helper"""
    if 'SQLi' in t or 'XSS' in t:
        return 'High'
    if 'IDOR' in t or 'Session' in t or 'credentials' in t.lower():
        return 'Medium'
    return 'Low'

class Reporter:
    def __init__(self, target, findings, out_dir='reports'):
        self.target = target
        self.findings = findings
        self.out_dir = out_dir
        os.makedirs(out_dir, exist_ok=True)

    def normalize_findings(self):
        """ensure all findings have keys used in template"""
        out = []
        for f in self.findings:
            nf = dict(f)  # shallow copy
            nf['type'] = nf.get('type', 'N/A')
            nf['endpoint'] = nf.get('endpoint', '-')
            nf['param'] = nf.get('param', '-')
            nf['payload'] = nf.get('payload') or nf.get('tested_value') or nf.get('username') or '-'
            nf['evidence'] = nf.get('evidence', '-')
            nf['severity'] = severity_from_type(nf['type'])
            out.append(nf)
        return out

    def render_html(self):
        findings = self.normalize_findings()
        
        # Use Jinja2 for proper rendering
        env = Environment(loader=FileSystemLoader('.'), autoescape=select_autoescape(['html','xml']))
        template = env.from_string(REPORT_TEMPLATE)
        content = template.render(
            target=self.target, 
            date=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"), 
            findings=findings
        )
        
        out_path = f"{self.out_dir}/webscan_report_{self.target.replace('://','_').replace('/','_')}.html"
        with open(out_path, 'w', encoding='utf-8') as f:
            f.write(content)
        return out_path


class EnhancedSecurityReporter:
    def __init__(self, target, findings, out_dir='enhanced_reports'):
        self.target = target
        self.findings = findings
        self.out_dir = out_dir
        os.makedirs(out_dir, exist_ok=True)
    
    def generate_enhanced_report(self):
        """Generate a professional security assessment report"""
        
        # Enhanced statistics
        stats = self._generate_comprehensive_stats()
        
        # HTML template with modern design
        html_content = self._create_enhanced_html(stats)
        
        # Save report
        filename = f"enhanced_security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        filepath = os.path.join(self.out_dir, filename)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return filepath
    
    def _generate_comprehensive_stats(self):
        """Generate comprehensive statistics"""
        stats = {
            'total_findings': len(self.findings),
            'by_severity': {},
            'by_type': {},
            'risk_score': 0,
            'recommendations': []
        }
        
        severity_weights = {'Critical': 10, 'High': 7, 'Medium': 4, 'Low': 1}
        
        for finding in self.findings:
            # Count by severity
            severity = finding.get('severity', 'Low')
            stats['by_severity'][severity] = stats['by_severity'].get(severity, 0) + 1
            
            # Count by type
            vuln_type = finding.get('type', 'Unknown')
            stats['by_type'][vuln_type] = stats['by_type'].get(vuln_type, 0) + 1
            
            # Calculate risk score
            stats['risk_score'] += severity_weights.get(severity, 1)
        
        # Generate recommendations
        stats['recommendations'] = self._generate_recommendations(stats)
        
        return stats
    
    def _generate_recommendations(self, stats):
        """Generate targeted recommendations"""
        recommendations = []
        
        if stats['by_type'].get('SQL Injection', 0) > 0:
            recommendations.append({
                'priority': 'High',
                'title': 'SQL Injection Protection',
                'description': 'Implement parameterized queries and input validation',
                'actions': [
                    'Use prepared statements',
                    'Validate all user inputs',
                    'Implement WAF rules'
                ]
            })
        
        if stats['by_type'].get('XSS', 0) > 0:
            recommendations.append({
                'priority': 'High',
                'title': 'XSS Prevention',
                'description': 'Implement output encoding and Content Security Policy',
                'actions': [
                    'Encode all user-controlled output',
                    'Implement CSP headers',
                    'Use HTTPOnly cookies'
                ]
            })
        
        if stats['by_severity'].get('Critical', 0) > 0:
            recommendations.append({
                'priority': 'Critical',
                'title': 'Critical Vulnerabilities',
                'description': 'Address critical issues immediately',
                'actions': [
                    'Patch within 24 hours',
                    'Implement temporary mitigations',
                    'Conduct security review'
                ]
            })
        
        return recommendations
    
    def _create_enhanced_html(self, stats):
        """Create enhanced HTML report"""
        return f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WebScanPro - Enhanced Security Report</title>
    <style>
        :root {{
            --critical: #dc3545;
            --high: #fd7e14;
            --medium: #ffc107;
            --low: #28a745;
            --info: #17a2b8;
            --dark: #343a40;
            --light: #f8f9fa;
        }}
        
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 15px;
            box-shadow: 0 20px 40px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        
        .header {{
            background: linear-gradient(135deg, #2c3e50, #34495e);
            color: white;
            padding: 40px;
            text-align: center;
        }}
        
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
            background: linear-gradient(45deg, #ff6b6b, #feca57);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}
        
        .executive-summary {{
            background: #f8f9fa;
            padding: 30px;
            border-bottom: 3px solid #e9ecef;
        }}
        
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 30px 0;
        }}
        
        .stat-card {{
            background: white;
            padding: 25px;
            border-radius: 10px;
            text-align: center;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
            border-left: 5px solid;
            transition: transform 0.3s ease;
        }}
        
        .stat-card:hover {{
            transform: translateY(-5px);
        }}
        
        .stat-card.critical {{ border-left-color: var(--critical); }}
        .stat-card.high {{ border-left-color: var(--high); }}
        .stat-card.medium {{ border-left-color: var(--medium); }}
        .stat-card.low {{ border-left-color: var(--low); }}
        
        .stat-number {{
            font-size: 2.5em;
            font-weight: bold;
            margin: 10px 0;
        }}
        
        .severity-critical {{ color: var(--critical); }}
        .severity-high {{ color: var(--high); }}
        .severity-medium {{ color: var(--medium); }}
        .severity-low {{ color: var(--low); }}
        
        .findings-section {{
            padding: 30px;
        }}
        
        .findings-table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }}
        
        .findings-table th {{
            background: #2c3e50;
            color: white;
            padding: 15px;
            text-align: left;
            font-weight: 600;
        }}
        
        .findings-table td {{
            padding: 12px 15px;
            border-bottom: 1px solid #e9ecef;
        }}
        
        .findings-table tr:hover {{
            background: #f8f9fa;
        }}
        
        .severity-badge {{
            padding: 5px 12px;
            border-radius: 20px;
            color: white;
            font-weight: bold;
            font-size: 0.8em;
        }}
        
        .badge-critical {{ background: var(--critical); }}
        .badge-high {{ background: var(--high); }}
        .badge-medium {{ background: var(--medium); }}
        .badge-low {{ background: var(--low); }}
        
        .recommendations {{
            background: #e8f4f8;
            padding: 30px;
            margin: 20px 0;
            border-radius: 10px;
        }}
        
        .recommendation-card {{
            background: white;
            padding: 20px;
            margin: 15px 0;
            border-radius: 8px;
            border-left: 4px solid;
            box-shadow: 0 3px 10px rgba(0,0,0,0.1);
        }}
        
        .recommendation-critical {{ border-left-color: var(--critical); }}
        .recommendation-high {{ border-left-color: var(--high); }}
        
        .footer {{
            background: #2c3e50;
            color: white;
            text-align: center;
            padding: 20px;
            margin-top: 40px;
        }}
        
        .risk-meter {{
            background: linear-gradient(90deg, var(--low), var(--medium), var(--high), var(--critical));
            height: 20px;
            border-radius: 10px;
            margin: 20px 0;
            position: relative;
        }}
        
        .risk-indicator {{
            position: absolute;
            top: -5px;
            width: 30px;
            height: 30px;
            background: white;
            border: 3px solid #2c3e50;
            border-radius: 50%;
            transform: translateX(-50%);
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🚀 WebScanPro Security Report</h1>
            <p>Comprehensive Security Assessment</p>
            <p><strong>Target:</strong> {self.target}</p>
            <p><strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        <div class="executive-summary">
            <h2>📊 Executive Summary</h2>
            <div class="stats-grid">
                <div class="stat-card critical">
                    <div class="stat-number severity-critical">{stats['by_severity'].get('Critical', 0)}</div>
                    <div>Critical Findings</div>
                </div>
                <div class="stat-card high">
                    <div class="stat-number severity-high">{stats['by_severity'].get('High', 0)}</div>
                    <div>High Severity</div>
                </div>
                <div class="stat-card medium">
                    <div class="stat-number severity-medium">{stats['by_severity'].get('Medium', 0)}</div>
                    <div>Medium Severity</div>
                </div>
                <div class="stat-card low">
                    <div class="stat-number severity-low">{stats['by_severity'].get('Low', 0)}</div>
                    <div>Low Severity</div>
                </div>
            </div>
            
            <div class="risk-assessment">
                <h3>Overall Risk Score: {stats['risk_score']}/100</h3>
                <div class="risk-meter">
                    <div class="risk-indicator" style="left: {stats['risk_score']}%;"></div>
                </div>
            </div>
        </div>
        
        <div class="findings-section">
            <h2>🔍 Detailed Findings</h2>
            <table class="findings-table">
                <thead>
                    <tr>
                        <th>Severity</th>
                        <th>Vulnerability Type</th>
                        <th>Endpoint</th>
                        <th>Parameter</th>
                        <th>Evidence</th>
                    </tr>
                </thead>
                <tbody>
                    {"".join([f"""
                    <tr>
                        <td><span class="severity-badge badge-{finding.get('severity', 'low').lower()}">{finding.get('severity', 'Low')}</span></td>
                        <td><strong>{finding.get('type', 'Unknown')}</strong></td>
                        <td><code>{finding.get('endpoint', '-')}</code></td>
                        <td><code>{finding.get('parameter', '-')}</code></td>
                        <td>{finding.get('evidence', 'No evidence')}</td>
                    </tr>
                    """ for finding in self.findings])}
                </tbody>
            </table>
        </div>
        
        <div class="recommendations">
            <h2>🛡️ Security Recommendations</h2>
            {"".join([f"""
            <div class="recommendation-card recommendation-{rec['priority'].lower()}">
                <h3>{rec['title']} <span class="severity-badge badge-{rec['priority'].lower()}">{rec['priority']}</span></h3>
                <p>{rec['description']}</p>
                <ul>
                    {"".join([f"<li>{action}</li>" for action in rec['actions']])}
                </ul>
            </div>
            """ for rec in stats['recommendations']])}
        </div>
        
        <div class="footer">
            <p>Generated by WebScanPro Security Testing Tool</p>
            <p>© 2024 WebScanPro - Confidential Security Report</p>
        </div>
    </div>
</body>
</html>
        """