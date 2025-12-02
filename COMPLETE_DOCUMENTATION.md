# DDoS Attack Detection and Mitigation - Complete Documentation

**Machine learning system to detect and classify DDoS attacks in real-time network traffic.**

**RSK World - https://rskworld.in**  
**Founder:** Molla Samser | **Designer & Tester:** Rima Khatun  
**Contact:** help@rskworld.in, support@rskworld.in  
**Phone:** +91 93305 39277

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Features](#features)
3. [Technologies](#technologies)
4. [Project Structure](#project-structure)
5. [Installation & Setup](#installation--setup)
6. [Quick Start Guide](#quick-start-guide)
7. [Usage](#usage)
8. [Advanced Features](#advanced-features)
9. [API Reference](#api-reference)
10. [Configuration](#configuration)
11. [Troubleshooting](#troubleshooting)
12. [Contact & Support](#contact--support)

---

## Project Overview

This project develops a DDoS (Distributed Denial of Service) attack detection system using machine learning. It analyzes network traffic patterns, packet rates, and connection characteristics to identify various types of DDoS attacks including SYN flood, UDP flood, and HTTP flood.

The system provides real-time monitoring, attack classification, severity scoring, pattern detection, and automated mitigation recommendations.

---

## Features

### Core Features
- ✅ Real-time traffic monitoring
- ✅ DDoS attack classification
- ✅ Feature extraction from network flows
- ✅ Multiple attack type detection (SYN flood, UDP flood, HTTP flood, ICMP flood)
- ✅ Performance metrics and alerts
- ✅ Interactive Jupyter notebooks for analysis
- ✅ Pre-trained ML models
- ✅ Web dashboard for visualization

### Advanced Unique Features
- 🚀 **Attack Severity Scoring** - Automatic severity calculation (0-100) with CRITICAL/HIGH/MEDIUM/LOW levels
- 🚀 **Attack Pattern Detection** - Identifies recurring, escalating, and coordinated attacks
- 🚀 **Attack Prediction** - Early warning system predicting attack probability
- 🚀 **IP Reputation System** - Tracks and scores IP addresses based on attack history
- 🚀 **Automated Mitigation Recommendations** - AI-powered suggestions for each attack type
- 🚀 **Multi-Format Reports** - Generate CSV, JSON, and HTML reports
- 🚀 **REST API** - Full RESTful API for integration with other systems
- 🚀 **Attack Timeline Analysis** - Historical attack tracking and statistics
- 🚀 **Attack Simulator** - Test your system with simulated attacks
- 🚀 **Quick Action Commands** - Ready-to-use iptables commands for mitigation
- 🚀 **Bandwidth Monitoring** - Track network bandwidth usage during attacks
- 🚀 **Attack Statistics Dashboard** - Comprehensive statistics and analytics

---

## Technologies

- **Python 3.8+**
- **Scikit-learn** - Machine learning algorithms
- **TensorFlow/Keras** - Deep learning models
- **Pandas** - Data manipulation
- **NumPy** - Numerical computing
- **Jupyter Notebook** - Interactive analysis
- **Matplotlib/Seaborn** - Data visualization
- **Scapy** - Network packet analysis
- **Flask** - Web dashboard
- **Flask-CORS** - API cross-origin support

---

## Project Structure

```
ddos-detection/
├── README.md                 # Main project documentation
├── COMPLETE_DOCUMENTATION.md # This file - all documentation
├── LICENSE                   # MIT License with credits
├── requirements.txt          # Python dependencies
├── config.yaml               # Configuration file
├── .gitignore                # Git ignore rules
│
├── src/                      # Source code
│   ├── __init__.py
│   ├── data_processor.py     # Data loading and preprocessing
│   ├── feature_extractor.py  # Feature extraction from packets
│   ├── monitor.py            # Real-time traffic monitoring
│   ├── alert_system.py       # Alert generation and notification
│   ├── attack_analyzer.py    # Advanced attack analysis
│   ├── report_generator.py   # Report generation
│   ├── mitigation_advisor.py # Mitigation recommendations
│   ├── api_server.py         # REST API server
│   ├── utils.py             # Utility functions
│   └── models/
│       ├── __init__.py
│       ├── classifier.py     # Traditional ML classifiers
│       └── deep_learning.py   # Neural network models
│
├── scripts/                  # Executable scripts
│   ├── generate_data.py      # Generate synthetic training data
│   ├── train_model.py        # Train ML models
│   ├── monitor_traffic.py    # Start real-time monitoring
│   ├── generate_report.py    # Generate reports
│   └── attack_simulator.py   # Attack simulation tool
│
├── notebooks/                # Jupyter notebooks
│   ├── 01_data_exploration.ipynb
│   ├── 02_feature_engineering.ipynb
│   ├── 03_model_training.ipynb
│   └── 04_evaluation.ipynb
│
├── web_dashboard/            # Web interface
│   ├── app.py               # Flask application
│   └── templates/
│       └── index.html       # Dashboard HTML
│
├── tests/                    # Unit tests
│   ├── test_feature_extractor.py
│   └── test_classifier.py
│
└── data/                     # Data directories
    ├── raw/                  # Raw network data
    ├── processed/            # Processed datasets
    ├── models/               # Trained models
    └── reports/              # Generated reports
```

---

## Installation & Setup

### Step 1: Install Dependencies

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Windows:
venv\Scripts\activate
# On Linux/Mac:
source venv/bin/activate

# Install requirements
pip install -r requirements.txt
```

### Step 2: Generate Training Data

```bash
python scripts/generate_data.py
```

This will create synthetic training data in `data/processed/training_data.csv`.

### Step 3: Train the Model

```bash
python scripts/train_model.py --model-type ensemble
```

This will train an ensemble classifier and save it to `data/models/ddos_model.pkl`.

### Step 4: Run Real-time Monitoring

```bash
python scripts/monitor_traffic.py --interface eth0
```

Replace `eth0` with your network interface name.

### Step 5: Start Web Dashboard

```bash
cd web_dashboard
python app.py
```

Then open your browser to `http://localhost:5000`

### Using Jupyter Notebooks

1. Start Jupyter:
```bash
jupyter notebook
```

2. Open notebooks in order:
   - `01_data_exploration.ipynb` - Explore the dataset
   - `02_feature_engineering.ipynb` - Feature selection and engineering
   - `03_model_training.ipynb` - Train ML models
   - `04_evaluation.ipynb` - Evaluate model performance

### Model Types

Available model types:
- `random_forest` - Random Forest classifier
- `svm` - Support Vector Machine
- `naive_bayes` - Naive Bayes classifier
- `ensemble` - Voting classifier (recommended)
- `deep_learning` - Neural network model

### Testing

Run tests:
```bash
pytest tests/
```

---

## Quick Start Guide

### 5-Minute Setup

1. **Install Dependencies:**
```bash
python -m venv venv
venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/Mac
pip install -r requirements.txt
```

2. **Generate Training Data:**
```bash
python scripts/generate_data.py
```

3. **Train Model:**
```bash
python scripts/train_model.py
```

4. **Start Monitoring (Optional):**
```bash
python scripts/monitor_traffic.py
```

5. **Launch Web Dashboard (Optional):**
```bash
cd web_dashboard
python app.py
# Open http://localhost:5000 in browser
```

---

## Usage

### Training the Model

```bash
python scripts/train_model.py
```

With options:
```bash
python scripts/train_model.py --model-type ensemble --data data/processed/training_data.csv
```

### Real-time Monitoring

```bash
python scripts/monitor_traffic.py --interface eth0
```

### Web Dashboard

```bash
cd web_dashboard
python app.py
```

### Jupyter Notebooks

```bash
jupyter notebook
```

Navigate to the `notebooks/` directory for interactive analysis.

### Generate Reports

```bash
# HTML report
python scripts/generate_report.py --format html --time-period 24h

# CSV report
python scripts/generate_report.py --format csv

# JSON report
python scripts/generate_report.py --format json
```

### Attack Simulation

```bash
# Simulate SYN flood
python scripts/attack_simulator.py --attack-type syn_flood --duration 60 --intensity high

# Simulate UDP flood
python scripts/attack_simulator.py --attack-type udp_flood --duration 120 --intensity medium
```

### Start REST API Server

```bash
python src/api_server.py
# API available at http://localhost:5001
```

---

## Advanced Features

### 1. Attack Severity Scoring System

Automatically calculates attack severity (0-100) based on:
- Confidence score
- Packet rate
- Attack duration
- Source IP diversity

**Usage:**
```python
from src.attack_analyzer import AttackAnalyzer

analyzer = AttackAnalyzer()
severity = analyzer.calculate_attack_severity(detection, features)
# Returns: {'severity_score': 85.5, 'severity_level': 'HIGH', ...}
```

### 2. Attack Pattern Detection

Detects various attack patterns:
- **Recurring Attacks** - Same attack type repeated frequently
- **Escalating Attacks** - Increasing severity over time
- **Coordinated Attacks** - Multiple simultaneous attacks
- **Attack Waves** - Burst patterns

**Usage:**
```python
patterns = analyzer.detect_attack_patterns(detections)
```

### 3. Attack Prediction (Early Warning)

Predicts probability of upcoming attacks based on current traffic patterns.

**Usage:**
```python
probability = analyzer.predict_attack_probability(current_features, history)
# Returns: 0.0 to 1.0
```

### 4. IP Reputation System

Tracks IP addresses and assigns reputation scores:
- Tracks attack history per IP
- Scores from 0-100 (higher = more suspicious)
- Tracks first/last seen timestamps

**Usage:**
```python
analyzer.update_ip_reputation('192.168.1.1', is_attack=True)
reputation = analyzer.get_ip_reputation('192.168.1.1')
```

### 5. Automated Mitigation Recommendations

Provides intelligent mitigation suggestions based on:
- Attack type
- Severity level
- Traffic features
- Best practices

**Usage:**
```python
from src.mitigation_advisor import MitigationAdvisor

advisor = MitigationAdvisor()
recommendations = advisor.get_recommendations('syn_flood', 85.0, features)
quick_actions = advisor.get_quick_actions('syn_flood')
```

### 6. Multi-Format Report Generation

Generate comprehensive reports in multiple formats:
- **CSV** - For data analysis
- **JSON** - For API integration
- **HTML** - For human-readable reports

**Usage:**
```bash
python scripts/generate_report.py --format html --time-period 24h
```

Or via API:
```bash
curl -X POST http://localhost:5001/api/report \
  -H "Content-Type: application/json" \
  -d '{"type": "html", "time_period": "24h"}'
```

### 7. Attack Statistics

Comprehensive statistics including:
- Total attacks in time window
- Attack type distribution
- Average and peak severity
- Attack frequency analysis

**Usage:**
```python
stats = analyzer.get_attack_statistics(time_window=3600)
```

---

## API Reference

### REST API Endpoints

The API server runs on `http://localhost:5001` by default.

#### Health Check
```bash
GET /api/health
```
Returns service health status.

#### Get Detections
```bash
GET /api/detections?limit=10&attack_type=syn_flood
```
Get recent attack detections.

#### Get Statistics
```bash
GET /api/statistics?time_window=3600
```
Get monitoring statistics.

#### Predict Attack
```bash
POST /api/predict
Content-Type: application/json

{
  "features": {
    "packet_rate": 5000,
    "unique_src_ips": 500
  }
}
```
Predict attack probability from current features.

#### Generate Report
```bash
POST /api/report
Content-Type: application/json

{
  "type": "html",
  "time_period": "24h"
}
```
Generate report in specified format.

#### Get IP Reputation
```bash
GET /api/ip-reputation/192.168.1.1
```
Get IP reputation information.

#### Get Attack Patterns
```bash
GET /api/patterns
```
Get detected attack patterns.

#### Get Mitigation Recommendations
```bash
GET /api/mitigation/syn_flood?severity=85
```
Get mitigation recommendations for attack type.

### Python Integration Examples

#### Basic Detection
```python
from src.models.classifier import DDoSClassifier
from src.feature_extractor import FeatureExtractor

# Load model
classifier = DDoSClassifier()
classifier.load('data/models/ddos_model.pkl')

# Extract features
extractor = FeatureExtractor()
features = extractor.extract_all_features(packets)

# Predict
predictions, confidence, labels = classifier.predict_with_confidence(features)
```

#### Attack Analysis
```python
from src.attack_analyzer import AttackAnalyzer

analyzer = AttackAnalyzer()
severity = analyzer.calculate_attack_severity(detection, features)
patterns = analyzer.detect_attack_patterns(detections)
probability = analyzer.predict_attack_probability(current_features, history)
```

#### Mitigation
```python
from src.mitigation_advisor import MitigationAdvisor

advisor = MitigationAdvisor()
recommendations = advisor.get_recommendations('syn_flood', 85.0, features)
commands = advisor.get_quick_actions('syn_flood')
```

#### API Integration
```python
import requests

# Get recent detections
response = requests.get('http://localhost:5001/api/detections?limit=10')
detections = response.json()

# Predict attack
response = requests.post('http://localhost:5001/api/predict', json={
    'features': {
        'packet_rate': 5000,
        'unique_src_ips': 500
    }
})
prediction = response.json()
```

---

## Configuration

Edit `config.yaml` to customize all settings:

### Model Configuration
```yaml
model:
  type: "ensemble"  # Options: "random_forest", "svm", "neural_network", "ensemble"
  save_path: "data/models/"
  retrain_interval: 7  # days
```

### Feature Extraction
```yaml
features:
  window_size: 60  # seconds
  packet_features: true
  flow_features: true
  statistical_features: true
```

### Attack Detection Thresholds
```yaml
thresholds:
  syn_flood:
    packet_rate: 1000  # packets per second
    connection_rate: 100  # connections per second
  udp_flood:
    packet_rate: 2000  # packets per second
  http_flood:
    request_rate: 500  # requests per second
  icmp_flood:
    packet_rate: 1000  # packets per second
```

### Alert System
```yaml
alerts:
  enabled: true
  email: "help@rskworld.in"
  threshold: 0.85  # confidence threshold for alerts
  cooldown: 300  # seconds between alerts
```

### Monitoring
```yaml
monitoring:
  interface: "eth0"  # network interface
  sample_rate: 1.0  # 1.0 = 100% of packets
  buffer_size: 10000
```

### Advanced Features
```yaml
advanced:
  attack_analysis: true
  severity_scoring: true
  pattern_detection: true
  attack_prediction: true
  ip_reputation: true
  report_generation: true
  mitigation_recommendations: true
```

### API Server
```yaml
api:
  enabled: true
  port: 5001
  host: "0.0.0.0"
```

---

## Troubleshooting

### Common Issues

1. **Model not found error**
   - Solution: Train a model first using `scripts/train_model.py`

2. **Permission denied for network interface**
   - Solution: Run with sudo/administrator privileges
   ```bash
   sudo python scripts/monitor_traffic.py  # Linux
   # Or run as Administrator on Windows
   ```

3. **Import errors**
   - Solution: Ensure virtual environment is activated and all dependencies are installed
   ```bash
   pip install -r requirements.txt
   ```

4. **Port already in use**
   - Solution: Change port in `config.yaml` or stop the conflicting service

5. **Memory errors during training**
   - Solution: Reduce dataset size or use a smaller model type

---

## Model Performance

Expected performance metrics:
- **Accuracy**: >95%
- **Precision**: >94%
- **Recall**: >93%
- **F1-Score**: >93%

## Attack Types Detected

1. **SYN Flood** - TCP connection exhaustion
2. **UDP Flood** - UDP packet flooding
3. **HTTP Flood** - Application layer attacks
4. **ICMP Flood** - Ping flood attacks
5. **Normal Traffic** - Legitimate network traffic

---

## Quick Reference

### Common Commands

```bash
# Generate training data
python scripts/generate_data.py

# Train model
python scripts/train_model.py --model-type ensemble

# Start monitoring
python scripts/monitor_traffic.py --interface eth0

# Generate HTML report
python scripts/generate_report.py --format html --time-period 24h

# Start REST API
python src/api_server.py

# Simulate attack
python scripts/attack_simulator.py --attack-type syn_flood --duration 60 --intensity high

# Web dashboard
cd web_dashboard && python app.py
```

### API Quick Reference

```bash
# Health check
curl http://localhost:5001/api/health

# Get detections
curl http://localhost:5001/api/detections?limit=10

# Get statistics
curl http://localhost:5001/api/statistics?time_window=3600

# Predict attack
curl -X POST http://localhost:5001/api/predict \
  -H "Content-Type: application/json" \
  -d '{"features": {"packet_rate": 5000}}'

# Get IP reputation
curl http://localhost:5001/api/ip-reputation/192.168.1.1

# Get mitigation recommendations
curl http://localhost:5001/api/mitigation/syn_flood?severity=85

# Generate report
curl -X POST http://localhost:5001/api/report \
  -H "Content-Type: application/json" \
  -d '{"type": "html", "time_period": "24h"}'
```

---

## Contact & Support

**Project Developer:** RSK World

### Team
- **Founder:** Molla Samser
- **Designer & Tester:** Rima Khatun

### Contact Details
- **Email:** 
  - help@rskworld.in
  - support@rskworld.in
  - info@rskworld.com (General inquiries)

- **Phone:** +91 93305 39277

- **Location:**  
  Nutanhat, Mongolkote  
  Purba Burdwan, West Bengal  
  India, 713147

### Support

For technical support, feature requests, or bug reports related to this DDoS Detection project, please contact us at:

- **Email:** help@rskworld.in
- **Support Email:** support@rskworld.in

### Response Time

- **General Inquiries:** 24-48 hours
- **Technical Support:** 1-2 days
- **Content Removal Requests:** 1-2 days

### Follow Us

Visit our website for more projects and resources: https://rskworld.in

---

## License

MIT License - See LICENSE file for details.

## Disclaimer

This project is for educational and research purposes only. Use responsibly and in accordance with applicable laws and regulations.

---

© 2025 RSK World. All rights reserved.

