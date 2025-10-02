from report_generator import Reporter, EnhancedSecurityReporter

sample_findings = [
    {
        'type': 'SQL Injection',
        'endpoint': '/vulnerabilities/sqli/',
        'parameter': 'id',
        'payload': "' OR 1=1",
        'evidence': 'Database error: You have an error in your SQL syntax',
        'severity': 'High',
        'confidence': 'High'
    },
    {
        'type': 'SQL Injection - Blind',
        'endpoint': '/products.php',
        'parameter': 'category',
        'payload': '1 AND SLEEP(5)',
        'evidence': 'Time delay of 5 seconds detected',
        'severity': 'High',
        'confidence': 'Medium'
    },
    {
        'type': 'Cross-Site Scripting (XSS)',
        'endpoint': '/search.php',
        'parameter': 'query',
        'payload': '<script>alert(1)</script>',
        'evidence': 'Script tags reflected in response without encoding',
        'severity': 'Medium',
        'confidence': 'High'
    },
    {
        'type': 'Cross-Site Scripting (XSS) - Stored',
        'endpoint': '/comments.php',
        'parameter': 'comment',
        'payload': '<img src=x onerror=alert(1)>',
        'evidence': 'Malicious script stored in database and executed',
        'severity': 'Medium',
        'confidence': 'Medium'
    },
    {
        'type': 'IDOR Vulnerability',
        'endpoint': '/user/profile/123',
        'parameter': 'user_id',
        'tested_value': '456',
        'evidence': 'Able to access other user profile by changing ID',
        'severity': 'Medium',
        'confidence': 'High'
    }
]

print("Testing Basic Reporter:")
print("=" * 50)
reporter = Reporter('http://localhost:8080', sample_findings)
html_report = reporter.render_html()

print('REPORT GENERATION SUCCESSFUL!')
print(f'HTML Report: {html_report}')
print(f'Total vulnerabilities: {len(sample_findings)}')
print('')
print('Vulnerability Breakdown:')
print('- 2 SQL Injection (High severity)')
print('- 2 XSS (Medium severity)')
print('- 1 IDOR (Medium severity)')

print("\n" + "=" * 50)
print("Testing Enhanced Security Reporter:")
print("=" * 50)

enhanced_reporter = EnhancedSecurityReporter('http://localhost:8080', sample_findings)
enhanced_report = enhanced_reporter.generate_enhanced_report()

print(f'Enhanced Report: {enhanced_report}')
print('Enhanced features:')
print('- Modern UI with gradients and animations')
print('- Risk scoring and visual indicators')
print('- Targeted security recommendations')
print('- Executive summary with statistics')