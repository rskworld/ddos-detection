"""
Attack Simulation Tool
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import sys
import argparse
import time
import random
import logging
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.feature_extractor import FeatureExtractor
from src.models.classifier import DDoSClassifier
from src.attack_analyzer import AttackAnalyzer
from src.utils import setup_logging, load_config

logger = logging.getLogger(__name__)


def simulate_attack(attack_type: str, duration: int, intensity: str):
    """
    Simulate a DDoS attack for testing.
    
    Args:
        attack_type: Type of attack to simulate
        duration: Duration in seconds
        intensity: Attack intensity (low, medium, high)
    """
    logger.info(f"Simulating {attack_type} attack ({intensity} intensity) for {duration} seconds...")
    
    # Load model
    config = load_config()
    model_path = 'data/models/ddos_model.pkl'
    
    try:
        classifier = DDoSClassifier()
        classifier.load(model_path)
    except Exception as e:
        logger.error(f"Could not load model: {e}")
        logger.info("Please train a model first using scripts/train_model.py")
        return
    
    # Initialize components
    feature_extractor = FeatureExtractor()
    analyzer = AttackAnalyzer()
    
    # Generate simulated packets based on attack type
    intensity_multipliers = {
        'low': 0.5,
        'medium': 1.0,
        'high': 2.0
    }
    multiplier = intensity_multipliers.get(intensity, 1.0)
    
    start_time = time.time()
    packet_count = 0
    
    while time.time() - start_time < duration:
        # Generate simulated packet data
        packets = []
        num_packets = int(100 * multiplier * random.uniform(0.8, 1.2))
        
        for _ in range(num_packets):
            packet = {
                'size': random.randint(40, 1500),
                'protocol': 6 if attack_type == 'syn_flood' or attack_type == 'http_flood' else 17,
                'src_ip': f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'dst_ip': '10.0.0.1',
                'src_port': random.randint(1024, 65535),
                'dst_port': 80 if attack_type == 'http_flood' else random.randint(1, 65535),
                'tcp_flags': 2 if attack_type == 'syn_flood' else 0,
                'timestamp': time.time()
            }
            packets.append(packet)
        
        # Extract features and predict
        features_df = feature_extractor.extract_all_features(packets)
        
        if not features_df.empty:
            predictions, confidence_scores, label_names = classifier.predict_with_confidence(features_df)
            
            for pred, conf, label in zip(predictions, confidence_scores, label_names):
                if label != 'normal' and conf > 0.7:
                    detection = {
                        'timestamp': datetime.now(),
                        'attack_type': label,
                        'confidence': float(conf),
                        'features': features_df.iloc[0].to_dict()
                    }
                    
                    # Analyze severity
                    severity = analyzer.calculate_attack_severity(detection, features_df.iloc[0].to_dict())
                    detection.update(severity)
                    
                    logger.warning(
                        f"Attack detected: {label} | "
                        f"Confidence: {conf:.2%} | "
                        f"Severity: {severity['severity_level']} ({severity['severity_score']:.1f})"
                    )
        
        packet_count += num_packets
        time.sleep(1)  # Simulate 1 second intervals
    
    logger.info(f"Simulation complete. Generated {packet_count} packets.")


def main():
    """Main simulation function."""
    parser = argparse.ArgumentParser(description='Simulate DDoS attacks for testing')
    parser.add_argument('--attack-type', type=str, default='syn_flood',
                       choices=['syn_flood', 'udp_flood', 'http_flood', 'icmp_flood'],
                       help='Type of attack to simulate')
    parser.add_argument('--duration', type=int, default=60,
                       help='Duration in seconds')
    parser.add_argument('--intensity', type=str, default='medium',
                       choices=['low', 'medium', 'high'],
                       help='Attack intensity')
    
    args = parser.parse_args()
    
    setup_logging()
    
    logger.info("=" * 60)
    logger.info("DDoS Attack Simulator")
    logger.info("RSK World - https://rskworld.in")
    logger.info("=" * 60)
    logger.info("WARNING: This tool is for testing purposes only!")
    logger.info("=" * 60)
    
    simulate_attack(args.attack_type, args.duration, args.intensity)


if __name__ == '__main__':
    main()

