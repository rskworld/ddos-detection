"""
Generate Attack Report Script
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import sys
import argparse
import logging
from pathlib import Path
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.report_generator import ReportGenerator
from src.attack_analyzer import AttackAnalyzer
from src.utils import setup_logging

logger = logging.getLogger(__name__)


def main():
    """Main report generation function."""
    parser = argparse.ArgumentParser(description='Generate DDoS attack reports')
    parser.add_argument('--format', type=str, default='html',
                       choices=['csv', 'json', 'html'],
                       help='Report format')
    parser.add_argument('--time-period', type=str, default='24h',
                       help='Time period (e.g., 24h, 7d)')
    parser.add_argument('--output', type=str, default=None,
                       help='Output file path')
    
    args = parser.parse_args()
    
    setup_logging()
    
    logger.info("=" * 60)
    logger.info("DDoS Detection Report Generator")
    logger.info("RSK World - https://rskworld.in")
    logger.info("=" * 60)
    
    # Load detections from file or database
    # For demo, we'll create sample data
    detections = []
    
    # In production, load from actual storage
    # For now, generate sample report structure
    
    report_gen = ReportGenerator()
    analyzer = AttackAnalyzer()
    
    statistics = analyzer.get_attack_statistics()
    summary = report_gen.generate_summary_report(detections, args.time_period)
    
    # Generate output filename if not provided
    if not args.output:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_dir = Path('data/reports')
        output_dir.mkdir(parents=True, exist_ok=True)
        args.output = str(output_dir / f'report_{timestamp}.{args.format}')
    
    # Generate report
    if args.format == 'csv':
        report_gen.generate_csv_report(detections, args.output)
    elif args.format == 'json':
        report_gen.generate_json_report(detections, statistics, args.output)
    elif args.format == 'html':
        report_gen.generate_html_report(detections, statistics, args.output)
    
    logger.info(f"Report generated: {args.output}")
    logger.info("=" * 60)


if __name__ == '__main__':
    main()

