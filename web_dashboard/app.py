"""
Web Dashboard for DDoS Detection System
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

from flask import Flask, render_template, jsonify, request
import json
import logging
from datetime import datetime
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.utils import load_config
from src.monitor import TrafficMonitor
from src.report_generator import ReportGenerator
from src.mitigation_advisor import MitigationAdvisor

app = Flask(__name__)
app.config['SECRET_KEY'] = 'ddos-detection-secret-key'

# Global instances
monitor = None
report_gen = ReportGenerator()
mitigation_advisor = MitigationAdvisor()

logger = logging.getLogger(__name__)


@app.route('/')
def index():
    """Main dashboard page."""
    return render_template('index.html')


@app.route('/api/statistics')
def get_statistics():
    """Get monitoring statistics."""
    if monitor:
        stats = monitor.get_statistics()
        return jsonify(stats)
    return jsonify({
        'is_monitoring': False,
        'total_packets': 0,
        'total_detections': 0,
        'attack_types': {}
    })


@app.route('/api/detections')
def get_detections():
    """Get recent detections."""
    limit = request.args.get('limit', 10, type=int)
    if monitor:
        detections = monitor.get_recent_detections(limit)
        # Convert datetime objects to strings
        for detection in detections:
            if isinstance(detection.get('timestamp'), datetime):
                detection['timestamp'] = detection['timestamp'].isoformat()
        return jsonify(detections)
    return jsonify([])


@app.route('/api/start', methods=['POST'])
def start_monitoring():
    """Start traffic monitoring."""
    global monitor
    
    try:
        config = load_config('config.yaml')
        model_path = 'data/models/ddos_model.pkl'
        
        if not Path(model_path).exists():
            return jsonify({'error': 'Model not found. Please train a model first.'}), 400
        
        monitor = TrafficMonitor(
            model_path=model_path,
            config=config,
            interface=request.json.get('interface', 'eth0')
        )
        
        # Start monitoring in background thread
        import threading
        thread = threading.Thread(target=monitor.start_monitoring, daemon=True)
        thread.start()
        
        return jsonify({'status': 'started'})
    except Exception as e:
        logger.error(f"Error starting monitoring: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/stop', methods=['POST'])
def stop_monitoring():
    """Stop traffic monitoring."""
    global monitor
    
    if monitor:
        monitor.stop_monitoring()
        monitor = None
        return jsonify({'status': 'stopped'})
    return jsonify({'status': 'not_running'})


@app.route('/api/report', methods=['POST'])
def generate_report():
    """Generate report in specified format."""
    data = request.json
    report_type = data.get('type', 'csv')
    
    if not monitor:
        return jsonify({'error': 'Monitor not running'}), 400
    
    detections = list(monitor.detection_history)
    statistics = monitor.get_statistics()
    
    from pathlib import Path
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


@app.route('/api/mitigation/<attack_type>', methods=['GET'])
def get_mitigation(attack_type):
    """Get mitigation recommendations."""
    severity = request.args.get('severity', 50, type=float)
    features = {}
    
    recommendations = mitigation_advisor.get_recommendations(attack_type, severity, features)
    quick_actions = mitigation_advisor.get_quick_actions(attack_type)
    
    return jsonify({
        'recommendations': recommendations,
        'quick_actions': quick_actions
    })


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    app.run(debug=True, host='0.0.0.0', port=5000)

