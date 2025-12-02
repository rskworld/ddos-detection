"""
Report Generation Module
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import pandas as pd
import json
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from pathlib import Path
import logging
import csv

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Generate reports in various formats (CSV, JSON, HTML).
    """
    
    def __init__(self):
        """Initialize report generator."""
        self.logger = logging.getLogger(__name__)
    
    def generate_csv_report(self, detections: List[Dict], output_path: str):
        """
        Generate CSV report of detections.
        
        Args:
            detections: List of detection dictionaries
            output_path: Output file path
        """
        if not detections:
            self.logger.warning("No detections to report")
            return
        
        # Flatten detection data
        rows = []
        for det in detections:
            row = {
                'timestamp': det.get('timestamp', '').isoformat() if isinstance(det.get('timestamp'), datetime) else str(det.get('timestamp', '')),
                'attack_type': det.get('attack_type', ''),
                'confidence': det.get('confidence', 0),
                'severity_score': det.get('severity_score', 0),
                'severity_level': det.get('severity_level', ''),
            }
            
            # Add feature data if available
            features = det.get('features', {})
            if features:
                row.update({f'feature_{k}': v for k, v in features.items()})
            
            rows.append(row)
        
        df = pd.DataFrame(rows)
        df.to_csv(output_path, index=False)
        self.logger.info(f"CSV report generated: {output_path}")
    
    def generate_json_report(self, detections: List[Dict], statistics: Dict, output_path: str):
        """
        Generate JSON report.
        
        Args:
            detections: List of detection dictionaries
            statistics: Statistics dictionary
            output_path: Output file path
        """
        report = {
            'generated_at': datetime.now().isoformat(),
            'summary': statistics,
            'detections': []
        }
        
        for det in detections:
            detection_data = {
                'timestamp': det.get('timestamp', '').isoformat() if isinstance(det.get('timestamp'), datetime) else str(det.get('timestamp', '')),
                'attack_type': det.get('attack_type', ''),
                'confidence': det.get('confidence', 0),
                'severity_score': det.get('severity_score', 0),
                'severity_level': det.get('severity_level', ''),
                'features': det.get('features', {})
            }
            report['detections'].append(detection_data)
        
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        
        self.logger.info(f"JSON report generated: {output_path}")
    
    def generate_html_report(self, detections: List[Dict], statistics: Dict, output_path: str):
        """
        Generate HTML report.
        
        Args:
            detections: List of detection dictionaries
            statistics: Statistics dictionary
            output_path: Output file path
        """
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>DDoS Detection Report - RSK World</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background-color: #343a40; color: white; padding: 20px; }}
        .summary {{ margin: 20px 0; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #4CAF50; color: white; }}
        .critical {{ background-color: #f44336; color: white; }}
        .high {{ background-color: #ff9800; }}
        .medium {{ background-color: #ffeb3b; }}
        .low {{ background-color: #4caf50; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>DDoS Detection Report</h1>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>RSK World - https://rskworld.in</p>
    </div>
    
    <div class="summary">
        <h2>Summary Statistics</h2>
        <ul>
            <li>Total Attacks: {statistics.get('total_attacks', 0)}</li>
            <li>Average Severity: {statistics.get('avg_severity', 0):.2f}</li>
            <li>Peak Severity: {statistics.get('peak_severity', 0):.2f}</li>
        </ul>
        
        <h3>Attack Types</h3>
        <ul>
"""
        
        for attack_type, count in statistics.get('attack_types', {}).items():
            html += f"            <li>{attack_type}: {count}</li>\n"
        
        html += """
        </ul>
    </div>
    
    <h2>Attack Detections</h2>
    <table>
        <tr>
            <th>Timestamp</th>
            <th>Attack Type</th>
            <th>Confidence</th>
            <th>Severity Score</th>
            <th>Severity Level</th>
        </tr>
"""
        
        for det in detections[-100:]:  # Last 100 detections
            severity_level = det.get('severity_level', 'LOW').lower()
            timestamp = det.get('timestamp', '')
            if isinstance(timestamp, datetime):
                timestamp = timestamp.strftime('%Y-%m-%d %H:%M:%S')
            
            html += f"""
        <tr class="{severity_level}">
            <td>{timestamp}</td>
            <td>{det.get('attack_type', '')}</td>
            <td>{det.get('confidence', 0):.2%}</td>
            <td>{det.get('severity_score', 0):.2f}</td>
            <td>{det.get('severity_level', '')}</td>
        </tr>
"""
        
        html += """
    </table>
    
    <footer style="margin-top: 40px; padding: 20px; background-color: #f5f5f5;">
        <p><strong>RSK World</strong></p>
        <p>Founder: Molla Samser | Designer & Tester: Rima Khatun</p>
        <p>Email: help@rskworld.in, support@rskworld.in</p>
        <p>Phone: +91 93305 39277</p>
        <p>Website: <a href="https://rskworld.in">https://rskworld.in</a></p>
        <p>&copy; 2025 RSK World. All rights reserved.</p>
    </footer>
</body>
</html>
"""
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        
        self.logger.info(f"HTML report generated: {output_path}")
    
    def generate_summary_report(self, detections: List[Dict], time_period: str = "24h") -> Dict:
        """
        Generate summary report dictionary.
        
        Args:
            detections: List of detection dictionaries
            time_period: Time period string (e.g., "24h", "7d")
            
        Returns:
            Summary dictionary
        """
        if not detections:
            return {
                'period': time_period,
                'total_attacks': 0,
                'attack_types': {},
                'severity_distribution': {},
                'top_source_ips': []
            }
        
        # Calculate time window
        if time_period.endswith('h'):
            hours = int(time_period[:-1])
            cutoff = datetime.now() - timedelta(hours=hours)
        elif time_period.endswith('d'):
            days = int(time_period[:-1])
            cutoff = datetime.now() - timedelta(days=days)
        else:
            cutoff = datetime.now() - timedelta(hours=24)
        
        recent = [d for d in detections if isinstance(d.get('timestamp'), datetime) and d['timestamp'] > cutoff]
        
        attack_types = defaultdict(int)
        severity_levels = defaultdict(int)
        
        for det in recent:
            attack_types[det.get('attack_type', 'unknown')] += 1
            severity_levels[det.get('severity_level', 'LOW')] += 1
        
        return {
            'period': time_period,
            'total_attacks': len(recent),
            'attack_types': dict(attack_types),
            'severity_distribution': dict(severity_levels),
            'avg_confidence': sum(d.get('confidence', 0) for d in recent) / len(recent) if recent else 0,
            'avg_severity': sum(d.get('severity_score', 0) for d in recent) / len(recent) if recent else 0
        }

