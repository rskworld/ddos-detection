"""
REST API Server for DDoS Detection System
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

from flask import Flask, jsonify, request
from flask_cors import CORS
import logging
from datetime import datetime
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.utils import load_config
from src.monitor import TrafficMonitor
from src.attack_analyzer import AttackAnalyzer
from src.report_generator import ReportGenerator
from src.mitigation_advisor import MitigationAdvisor

app = Flask(__name__)
CORS(app)

# Global instances
monitor = None
analyzer = AttackAnalyzer()
report_gen = ReportGenerator()
mitigation_advisor = MitigationAdvisor()

logger = logging.getLogger(__name__)


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'service': 'DDoS Detection API',
        'version': '1.0.0',
        'timestamp': datetime.now().isoformat()
    })


@app.route('/api/detections', methods=['GET'])
def get_detections():
    """Get recent detections."""
    limit = request.args.get('limit', 50, type=int)
    attack_type = request.args.get('attack_type', None)
    
    if monitor:
        detections = monitor.get_recent_detections(limit)
        
        if attack_type:
            detections = [d for d in detections if d.get('attack_type') == attack_type]
        
        # Convert datetime to string
        for det in detections:
            if isinstance(det.get('timestamp'), datetime):
                det['timestamp'] = det['timestamp'].isoformat()
        
        return jsonify(detections)
    
    return jsonify([])


@app.route('/api/statistics', methods=['GET'])
def get_statistics():
    """Get monitoring statistics."""
    time_window = request.args.get('time_window', 3600, type=int)
    
    stats = {}
    if monitor:
        stats = monitor.get_statistics()
    
    # Add attack analysis
    attack_stats = analyzer.get_attack_statistics(time_window)
    stats.update(attack_stats)
    
    return jsonify(stats)


@app.route('/api/severity/<attack_id>', methods=['GET'])
def get_attack_severity(attack_id):
    """Get severity analysis for a specific attack."""
    # This would typically fetch from database
    # For now, return sample data
    return jsonify({
        'attack_id': attack_id,
        'severity_score': 75.5,
        'severity_level': 'HIGH',
        'recommendations': mitigation_advisor.get_recommendations('syn_flood', 75.5, {})
    })


@app.route('/api/predict', methods=['POST'])
def predict_attack():
    """Predict attack probability from current features."""
    data = request.json
    features = data.get('features', {})
    
    if monitor:
        history = list(monitor.detection_history)
        probability = analyzer.predict_attack_probability(features, history)
        
        return jsonify({
            'attack_probability': probability,
            'risk_level': 'HIGH' if probability > 0.7 else 'MEDIUM' if probability > 0.4 else 'LOW',
            'recommendations': mitigation_advisor.get_recommendations('unknown', probability * 100, features) if probability > 0.5 else []
        })
    
    return jsonify({'error': 'Monitor not running'}), 400


@app.route('/api/report', methods=['POST'])
def generate_report():
    """Generate report in specified format."""
    data = request.json
    report_type = data.get('type', 'csv')  # csv, json, html
    time_period = data.get('time_period', '24h')
    
    if not monitor:
        return jsonify({'error': 'Monitor not running'}), 400
    
    detections = list(monitor.detection_history)
    statistics = analyzer.get_attack_statistics()
    
    output_dir = Path('data/reports')
    output_dir.mkdir(parents=True, exist_ok=True)
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    
    if report_type == 'csv':
        output_path = output_dir / f'report_{timestamp}.csv'
        report_gen.generate_csv_report(detections, str(output_path))
    elif report_type == 'json':
        output_path = output_dir / f'report_{timestamp}.json'
        report_gen.generate_json_report(detections, statistics, str(output_path))
    elif report_type == 'html':
        output_path = output_dir / f'report_{timestamp}.html'
        report_gen.generate_html_report(detections, statistics, str(output_path))
    else:
        return jsonify({'error': 'Invalid report type'}), 400
    
    return jsonify({
        'status': 'success',
        'report_path': str(output_path),
        'report_type': report_type
    })


@app.route('/api/ip-reputation/<ip_address>', methods=['GET'])
def get_ip_reputation(ip_address):
    """Get IP reputation information."""
    reputation = analyzer.get_ip_reputation(ip_address)
    
    # Convert datetime to string
    if reputation.get('first_seen'):
        reputation['first_seen'] = reputation['first_seen'].isoformat()
    if reputation.get('last_seen'):
        reputation['last_seen'] = reputation['last_seen'].isoformat()
    
    return jsonify(reputation)


@app.route('/api/patterns', methods=['GET'])
def get_attack_patterns():
    """Get detected attack patterns."""
    if not monitor:
        return jsonify({'error': 'Monitor not running'}), 400
    
    detections = list(monitor.detection_history)
    patterns = analyzer.detect_attack_patterns(detections)
    
    return jsonify(patterns)


@app.route('/api/mitigation/<attack_type>', methods=['GET'])
def get_mitigation(attack_type):
    """Get mitigation recommendations for attack type."""
    severity = request.args.get('severity', 50, type=float)
    features = request.args.get('features', {})
    
    recommendations = mitigation_advisor.get_recommendations(attack_type, severity, features)
    quick_actions = mitigation_advisor.get_quick_actions(attack_type)
    
    return jsonify({
        'recommendations': recommendations,
        'quick_actions': quick_actions
    })


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    app.run(debug=True, host='0.0.0.0', port=5001)

