"""
Feature Extraction Module for DDoS Detection
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Optional
from collections import defaultdict
from datetime import datetime, timedelta
import logging

logger = logging.getLogger(__name__)


class FeatureExtractor:
    """
    Extract features from network traffic for DDoS detection.
    """
    
    def __init__(self, window_size: int = 60):
        """
        Initialize feature extractor.
        
        Args:
            window_size: Time window in seconds for feature extraction
        """
        self.window_size = window_size
        self.logger = logging.getLogger(__name__)
        self.packet_buffer = []
        self.flow_stats = defaultdict(lambda: {
            'packet_count': 0,
            'byte_count': 0,
            'start_time': None,
            'end_time': None,
            'src_ips': set(),
            'dst_ips': set(),
            'ports': set()
        })
    
    def extract_packet_features(self, packet_data: Dict) -> Dict[str, float]:
        """
        Extract features from a single packet.
        
        Args:
            packet_data: Dictionary containing packet information
            
        Returns:
            Dictionary of packet features
        """
        features = {
            'packet_size': packet_data.get('size', 0),
            'protocol': packet_data.get('protocol', 0),
            'src_port': packet_data.get('src_port', 0),
            'dst_port': packet_data.get('dst_port', 0),
            'tcp_flags': packet_data.get('tcp_flags', 0),
            'is_syn': 1 if packet_data.get('tcp_flags', 0) & 2 else 0,
            'is_ack': 1 if packet_data.get('tcp_flags', 0) & 16 else 0,
            'is_fin': 1 if packet_data.get('tcp_flags', 0) & 1 else 0,
            'is_rst': 1 if packet_data.get('tcp_flags', 0) & 4 else 0,
        }
        
        return features
    
    def extract_flow_features(self, flow_id: str, packets: List[Dict]) -> Dict[str, float]:
        """
        Extract features from a network flow.
        
        Args:
            flow_id: Unique flow identifier
            packets: List of packets in the flow
            
        Returns:
            Dictionary of flow features
        """
        if not packets:
            return {}
        
        packet_sizes = [p.get('size', 0) for p in packets]
        timestamps = [p.get('timestamp', 0) for p in packets]
        
        # Time-based features
        duration = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 0
        packet_rate = len(packets) / (duration + 1e-6)
        byte_rate = sum(packet_sizes) / (duration + 1e-6)
        
        # Packet size features
        avg_packet_size = np.mean(packet_sizes) if packet_sizes else 0
        std_packet_size = np.std(packet_sizes) if len(packet_sizes) > 1 else 0
        
        # Protocol features
        protocols = [p.get('protocol', 0) for p in packets]
        unique_protocols = len(set(protocols))
        
        # Port features
        src_ports = [p.get('src_port', 0) for p in packets]
        dst_ports = [p.get('dst_port', 0) for p in packets]
        unique_src_ports = len(set(src_ports))
        unique_dst_ports = len(set(dst_ports))
        
        # TCP flag features
        syn_count = sum(1 for p in packets if p.get('tcp_flags', 0) & 2)
        ack_count = sum(1 for p in packets if p.get('tcp_flags', 0) & 16)
        syn_ack_ratio = syn_count / (ack_count + 1e-6)
        
        features = {
            'flow_duration': duration,
            'packet_count': len(packets),
            'byte_count': sum(packet_sizes),
            'packet_rate': packet_rate,
            'byte_rate': byte_rate,
            'avg_packet_size': avg_packet_size,
            'std_packet_size': std_packet_size,
            'unique_protocols': unique_protocols,
            'unique_src_ports': unique_src_ports,
            'unique_dst_ports': unique_dst_ports,
            'syn_count': syn_count,
            'ack_count': ack_count,
            'syn_ack_ratio': syn_ack_ratio,
        }
        
        return features
    
    def extract_statistical_features(self, data: np.ndarray) -> Dict[str, float]:
        """
        Extract statistical features from data array.
        
        Args:
            data: Input data array
            
        Returns:
            Dictionary of statistical features
        """
        if len(data) == 0:
            return {
                'mean': 0.0,
                'std': 0.0,
                'min': 0.0,
                'max': 0.0,
                'median': 0.0,
                'q25': 0.0,
                'q75': 0.0,
                'skewness': 0.0,
                'kurtosis': 0.0
            }
        
        return {
            'mean': float(np.mean(data)),
            'std': float(np.std(data)),
            'min': float(np.min(data)),
            'max': float(np.max(data)),
            'median': float(np.median(data)),
            'q25': float(np.percentile(data, 25)),
            'q75': float(np.percentile(data, 75)),
            'skewness': float(pd.Series(data).skew()),
            'kurtosis': float(pd.Series(data).kurtosis())
        }
    
    def extract_window_features(self, packets: List[Dict]) -> Dict[str, float]:
        """
        Extract features from a time window of packets.
        
        Args:
            packets: List of packets in the time window
            
        Returns:
            Dictionary of window features
        """
        if not packets:
            return {}
        
        # Aggregate packet features
        packet_sizes = [p.get('size', 0) for p in packets]
        packet_rates = []
        
        # Calculate packet rate over time
        if len(packets) > 1:
            timestamps = sorted([p.get('timestamp', 0) for p in packets])
            for i in range(1, len(timestamps)):
                dt = timestamps[i] - timestamps[i-1]
                if dt > 0:
                    packet_rates.append(1.0 / dt)
        
        # Source and destination IP statistics
        src_ips = [p.get('src_ip', '') for p in packets]
        dst_ips = [p.get('dst_ip', '') for p in packets]
        unique_src_ips = len(set(src_ips))
        unique_dst_ips = len(set(dst_ips))
        src_ip_entropy = self._calculate_entropy(src_ips)
        dst_ip_entropy = self._calculate_entropy(dst_ips)
        
        # Protocol distribution
        protocols = [p.get('protocol', 0) for p in packets]
        protocol_counts = pd.Series(protocols).value_counts()
        
        features = {
            'total_packets': len(packets),
            'total_bytes': sum(packet_sizes),
            'avg_packet_size': np.mean(packet_sizes) if packet_sizes else 0,
            'packet_rate': np.mean(packet_rates) if packet_rates else 0,
            'unique_src_ips': unique_src_ips,
            'unique_dst_ips': unique_dst_ips,
            'src_ip_entropy': src_ip_entropy,
            'dst_ip_entropy': dst_ip_entropy,
            'tcp_packets': sum(1 for p in protocols if p == 6),
            'udp_packets': sum(1 for p in protocols if p == 17),
            'icmp_packets': sum(1 for p in protocols if p == 1),
        }
        
        # Add statistical features
        stats = self.extract_statistical_features(np.array(packet_sizes))
        features.update({f'size_{k}': v for k, v in stats.items()})
        
        return features
    
    def _calculate_entropy(self, data: List) -> float:
        """
        Calculate entropy of a data distribution.
        
        Args:
            data: List of values
            
        Returns:
            Entropy value
        """
        if not data:
            return 0.0
        
        value_counts = pd.Series(data).value_counts()
        probabilities = value_counts / len(data)
        entropy = -np.sum(probabilities * np.log2(probabilities + 1e-10))
        
        return float(entropy)
    
    def extract_all_features(self, packets: List[Dict]) -> pd.DataFrame:
        """
        Extract all features from packets and return as DataFrame.
        
        Args:
            packets: List of packet dictionaries
            
        Returns:
            DataFrame with extracted features
        """
        if not packets:
            return pd.DataFrame()
        
        # Extract window-level features
        window_features = self.extract_window_features(packets)
        
        # Extract flow-level features
        flows = defaultdict(list)
        for packet in packets:
            flow_id = f"{packet.get('src_ip', '')}_{packet.get('dst_ip', '')}_{packet.get('src_port', 0)}_{packet.get('dst_port', 0)}"
            flows[flow_id].append(packet)
        
        flow_features_list = []
        for flow_id, flow_packets in flows.items():
            flow_features = self.extract_flow_features(flow_id, flow_packets)
            flow_features_list.append(flow_features)
        
        # Aggregate flow features
        if flow_features_list:
            flow_df = pd.DataFrame(flow_features_list)
            aggregated_flow_features = {
                'num_flows': len(flow_features_list),
                'avg_flow_duration': flow_df['flow_duration'].mean() if 'flow_duration' in flow_df.columns else 0,
                'avg_packet_rate': flow_df['packet_rate'].mean() if 'packet_rate' in flow_df.columns else 0,
                'max_packet_rate': flow_df['packet_rate'].max() if 'packet_rate' in flow_df.columns else 0,
            }
            window_features.update(aggregated_flow_features)
        
        return pd.DataFrame([window_features])

