"""
Real-time Traffic Monitoring Module
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import time
import logging
from typing import Dict, List, Optional, Callable
from datetime import datetime
from collections import deque
import threading
import pandas as pd
import numpy as np

from .feature_extractor import FeatureExtractor
from .models.classifier import DDoSClassifier
from .alert_system import AlertSystem
from .attack_analyzer import AttackAnalyzer

logger = logging.getLogger(__name__)


class TrafficMonitor:
    """
    Real-time network traffic monitoring and DDoS detection.
    """
    
    def __init__(self, model_path: str, config: Dict, interface: str = "eth0"):
        """
        Initialize traffic monitor.
        
        Args:
            model_path: Path to trained model
            config: Configuration dictionary
            interface: Network interface to monitor
        """
        self.config = config
        self.interface = interface
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.feature_extractor = FeatureExtractor(
            window_size=config.get('features', {}).get('window_size', 60)
        )
        
        self.classifier = DDoSClassifier(
            model_type=config.get('model', {}).get('type', 'ensemble')
        )
        self.classifier.load(model_path)
        
        self.alert_system = AlertSystem(config.get('alerts', {}))
        self.attack_analyzer = AttackAnalyzer()
        
        # Monitoring state
        self.is_monitoring = False
        self.packet_buffer = deque(maxlen=10000)
        self.detection_history = deque(maxlen=1000)
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'total_detections': 0,
            'attack_types': {},
            'start_time': None
        }
    
    def start_monitoring(self, packet_callback: Optional[Callable] = None):
        """
        Start real-time traffic monitoring.
        
        Args:
            packet_callback: Optional callback function for each packet
        """
        self.is_monitoring = True
        self.stats['start_time'] = datetime.now()
        self.logger.info(f"Starting traffic monitoring on interface {self.interface}")
        
        # In a real implementation, this would use scapy or similar
        # to capture packets from the network interface
        try:
            while self.is_monitoring:
                # Simulate packet capture (replace with actual packet capture)
                packets = self._capture_packets()
                
                for packet in packets:
                    self._process_packet(packet, packet_callback)
                
                # Process window and detect attacks
                if len(self.packet_buffer) >= 100:
                    self._detect_attacks()
                
                time.sleep(0.1)  # Small delay to prevent CPU overload
                
        except KeyboardInterrupt:
            self.logger.info("Monitoring stopped by user")
            self.stop_monitoring()
        except Exception as e:
            self.logger.error(f"Error during monitoring: {e}")
            self.stop_monitoring()
    
    def stop_monitoring(self):
        """Stop traffic monitoring."""
        self.is_monitoring = False
        self.logger.info("Traffic monitoring stopped")
    
    def _capture_packets(self) -> List[Dict]:
        """
        Capture packets from network interface.
        In production, this would use scapy or similar library.
        
        Returns:
            List of packet dictionaries
        """
        # Placeholder for actual packet capture
        # In real implementation, use:
        # from scapy.all import sniff
        # packets = sniff(iface=self.interface, count=100, timeout=1)
        
        # For demo purposes, return empty list
        # Real implementation would parse scapy packets
        return []
    
    def _process_packet(self, packet: Dict, callback: Optional[Callable] = None):
        """
        Process a single packet.
        
        Args:
            packet: Packet dictionary
            callback: Optional callback function
        """
        # Add timestamp if not present
        if 'timestamp' not in packet:
            packet['timestamp'] = time.time()
        
        # Add to buffer
        self.packet_buffer.append(packet)
        self.stats['total_packets'] += 1
        
        # Call callback if provided
        if callback:
            callback(packet)
    
    def _detect_attacks(self):
        """Detect DDoS attacks in current packet window."""
        if len(self.packet_buffer) < 10:
            return
        
        # Convert buffer to list for processing
        packets = list(self.packet_buffer)
        
        # Extract features
        features_df = self.feature_extractor.extract_all_features(packets)
        
        if features_df.empty:
            return
        
        # Predict
        predictions, confidence_scores, label_names = self.classifier.predict_with_confidence(features_df)
        
        # Check for attacks
        for i, (pred, conf, label) in enumerate(zip(predictions, confidence_scores, label_names)):
            if label != 'normal' and conf >= self.config.get('alerts', {}).get('threshold', 0.85):
                features_dict = features_df.iloc[i].to_dict()
                
                detection = {
                    'timestamp': datetime.now(),
                    'attack_type': label,
                    'confidence': float(conf),
                    'features': features_dict
                }
                
                # Analyze attack severity
                severity = self.attack_analyzer.calculate_attack_severity(detection, features_dict)
                detection.update(severity)
                
                # Add to analyzer history
                self.attack_analyzer.add_detection(detection, features_dict)
                
                self.detection_history.append(detection)
                self.stats['total_detections'] += 1
                self.stats['attack_types'][label] = self.stats['attack_types'].get(label, 0) + 1
                
                # Send alert
                self.alert_system.send_alert(detection)
                
                self.logger.warning(
                    f"DDoS attack detected: {label} | "
                    f"Confidence: {conf:.2%} | "
                    f"Severity: {severity['severity_level']} ({severity['severity_score']:.1f})"
                )
    
    def get_statistics(self) -> Dict:
        """
        Get monitoring statistics.
        
        Returns:
            Dictionary of statistics
        """
        uptime = None
        if self.stats['start_time']:
            uptime = (datetime.now() - self.stats['start_time']).total_seconds()
        
        return {
            **self.stats,
            'uptime_seconds': uptime,
            'packets_in_buffer': len(self.packet_buffer),
            'recent_detections': len(self.detection_history),
            'is_monitoring': self.is_monitoring
        }
    
    def get_recent_detections(self, limit: int = 10) -> List[Dict]:
        """
        Get recent attack detections.
        
        Args:
            limit: Maximum number of detections to return
            
        Returns:
            List of recent detections
        """
        return list(self.detection_history)[-limit:]

