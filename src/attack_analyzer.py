"""
Advanced Attack Analysis Module
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict, deque
import logging

logger = logging.getLogger(__name__)


class AttackAnalyzer:
    """
    Advanced attack analysis including severity scoring, pattern detection, and predictions.
    """
    
    def __init__(self):
        """Initialize attack analyzer."""
        self.logger = logging.getLogger(__name__)
        self.attack_history = deque(maxlen=10000)
        self.ip_reputation = defaultdict(lambda: {'score': 0, 'attacks': 0, 'first_seen': None, 'last_seen': None})
        self.patterns = defaultdict(list)
    
    def calculate_attack_severity(self, detection: Dict, features: Dict) -> Dict[str, float]:
        """
        Calculate attack severity score (0-100).
        
        Args:
            detection: Detection dictionary
            features: Feature dictionary
            
        Returns:
            Dictionary with severity metrics
        """
        attack_type = detection.get('attack_type', 'unknown')
        confidence = detection.get('confidence', 0.0)
        
        # Base severity from confidence
        base_severity = confidence * 50
        
        # Packet rate severity
        packet_rate = features.get('packet_rate', 0)
        if packet_rate > 5000:
            rate_severity = 30
        elif packet_rate > 2000:
            rate_severity = 20
        elif packet_rate > 1000:
            rate_severity = 10
        else:
            rate_severity = 5
        
        # Duration severity (if available)
        duration = features.get('flow_duration', 0)
        if duration > 300:
            duration_severity = 15
        elif duration > 60:
            duration_severity = 10
        else:
            duration_severity = 5
        
        # Source IP diversity (more sources = more severe)
        unique_src_ips = features.get('unique_src_ips', 1)
        if unique_src_ips > 1000:
            diversity_severity = 20
        elif unique_src_ips > 500:
            diversity_severity = 15
        elif unique_src_ips > 100:
            diversity_severity = 10
        else:
            diversity_severity = 5
        
        total_severity = min(100, base_severity + rate_severity + duration_severity + diversity_severity)
        
        # Severity level
        if total_severity >= 80:
            level = 'CRITICAL'
        elif total_severity >= 60:
            level = 'HIGH'
        elif total_severity >= 40:
            level = 'MEDIUM'
        else:
            level = 'LOW'
        
        return {
            'severity_score': total_severity,
            'severity_level': level,
            'base_severity': base_severity,
            'rate_severity': rate_severity,
            'duration_severity': duration_severity,
            'diversity_severity': diversity_severity
        }
    
    def detect_attack_patterns(self, detections: List[Dict]) -> Dict:
        """
        Detect patterns in attack history.
        
        Args:
            detections: List of detection dictionaries
            
        Returns:
            Dictionary of detected patterns
        """
        if len(detections) < 3:
            return {}
        
        patterns = {
            'recurring_attacks': [],
            'escalating_attacks': False,
            'coordinated_attacks': False,
            'attack_waves': []
        }
        
        # Group by attack type
        attack_types = defaultdict(list)
        for det in detections:
            attack_types[det.get('attack_type')].append(det)
        
        # Detect recurring attacks
        for attack_type, attacks in attack_types.items():
            if len(attacks) >= 3:
                time_diffs = []
                for i in range(1, len(attacks)):
                    diff = (attacks[i]['timestamp'] - attacks[i-1]['timestamp']).total_seconds()
                    time_diffs.append(diff)
                
                avg_interval = np.mean(time_diffs) if time_diffs else 0
                if avg_interval < 3600:  # Less than 1 hour between attacks
                    patterns['recurring_attacks'].append({
                        'attack_type': attack_type,
                        'frequency': len(attacks),
                        'avg_interval': avg_interval
                    })
        
        # Detect escalating attacks
        if len(detections) >= 3:
            severities = [d.get('severity_score', 0) for d in detections[-3:]]
            if all(severities[i] < severities[i+1] for i in range(len(severities)-1)):
                patterns['escalating_attacks'] = True
        
        return patterns
    
    def predict_attack_probability(self, current_features: Dict, history: List[Dict]) -> float:
        """
        Predict probability of upcoming attack based on current traffic patterns.
        
        Args:
            current_features: Current traffic features
            history: Recent detection history
            
        Returns:
            Probability score (0-1)
        """
        if not history:
            return 0.0
        
        # Analyze recent patterns
        recent_attacks = [d for d in history if (datetime.now() - d['timestamp']).total_seconds() < 3600]
        
        if not recent_attacks:
            return 0.0
        
        # Calculate indicators
        indicators = 0
        max_indicators = 5
        
        # High packet rate
        if current_features.get('packet_rate', 0) > 1000:
            indicators += 1
        
        # High source IP diversity
        if current_features.get('unique_src_ips', 0) > 100:
            indicators += 1
        
        # Recent attack history
        if len(recent_attacks) > 0:
            indicators += 1
        
        # Unusual protocol distribution
        tcp_ratio = current_features.get('tcp_packets', 0) / max(current_features.get('total_packets', 1), 1)
        if tcp_ratio > 0.9 or tcp_ratio < 0.1:
            indicators += 1
        
        # High SYN/ACK ratio
        syn_ack_ratio = current_features.get('syn_ack_ratio', 1.0)
        if syn_ack_ratio > 10:
            indicators += 1
        
        return indicators / max_indicators
    
    def update_ip_reputation(self, src_ip: str, is_attack: bool):
        """
        Update IP reputation score.
        
        Args:
            src_ip: Source IP address
            is_attack: Whether IP was involved in attack
        """
        now = datetime.now()
        
        if self.ip_reputation[src_ip]['first_seen'] is None:
            self.ip_reputation[src_ip]['first_seen'] = now
        
        self.ip_reputation[src_ip]['last_seen'] = now
        
        if is_attack:
            self.ip_reputation[src_ip]['attacks'] += 1
            self.ip_reputation[src_ip]['score'] = min(100, self.ip_reputation[src_ip]['score'] + 10)
        else:
            # Decay reputation over time
            self.ip_reputation[src_ip]['score'] = max(0, self.ip_reputation[src_ip]['score'] - 1)
    
    def get_ip_reputation(self, src_ip: str) -> Dict:
        """
        Get IP reputation information.
        
        Args:
            src_ip: Source IP address
            
        Returns:
            Reputation dictionary
        """
        return self.ip_reputation.get(src_ip, {'score': 0, 'attacks': 0, 'first_seen': None, 'last_seen': None})
    
    def get_attack_statistics(self, time_window: int = 3600) -> Dict:
        """
        Get attack statistics for time window.
        
        Args:
            time_window: Time window in seconds
            
        Returns:
            Statistics dictionary
        """
        cutoff_time = datetime.now() - timedelta(seconds=time_window)
        recent_attacks = [a for a in self.attack_history if a.get('timestamp', datetime.min) > cutoff_time]
        
        if not recent_attacks:
            return {
                'total_attacks': 0,
                'attack_types': {},
                'avg_severity': 0,
                'peak_severity': 0
            }
        
        attack_types = defaultdict(int)
        severities = []
        
        for attack in recent_attacks:
            attack_type = attack.get('attack_type', 'unknown')
            attack_types[attack_type] += 1
            severities.append(attack.get('severity_score', 0))
        
        return {
            'total_attacks': len(recent_attacks),
            'attack_types': dict(attack_types),
            'avg_severity': np.mean(severities) if severities else 0,
            'peak_severity': max(severities) if severities else 0,
            'time_window_seconds': time_window
        }
    
    def add_detection(self, detection: Dict, features: Dict):
        """
        Add detection to history with analysis.
        
        Args:
            detection: Detection dictionary
            features: Feature dictionary
        """
        # Calculate severity
        severity = self.calculate_attack_severity(detection, features)
        detection.update(severity)
        
        # Update IP reputation
        src_ips = features.get('src_ips', [])
        for src_ip in src_ips:
            self.update_ip_reputation(src_ip, True)
        
        # Add to history
        self.attack_history.append(detection)

