"""
Tests for Feature Extractor
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import sys
from pathlib import Path
import pytest
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.feature_extractor import FeatureExtractor


def test_feature_extractor_initialization():
    """Test feature extractor initialization."""
    extractor = FeatureExtractor(window_size=60)
    assert extractor.window_size == 60


def test_extract_packet_features():
    """Test packet feature extraction."""
    extractor = FeatureExtractor()
    packet = {
        'size': 1500,
        'protocol': 6,
        'src_port': 80,
        'dst_port': 443,
        'tcp_flags': 18
    }
    
    features = extractor.extract_packet_features(packet)
    assert 'packet_size' in features
    assert features['packet_size'] == 1500
    assert features['is_syn'] == 1


def test_extract_window_features():
    """Test window feature extraction."""
    extractor = FeatureExtractor()
    packets = [
        {
            'size': 100,
            'protocol': 6,
            'src_ip': '192.168.1.1',
            'dst_ip': '10.0.0.1',
            'timestamp': 1000
        },
        {
            'size': 200,
            'protocol': 17,
            'src_ip': '192.168.1.2',
            'dst_ip': '10.0.0.1',
            'timestamp': 1001
        }
    ]
    
    features = extractor.extract_window_features(packets)
    assert 'total_packets' in features
    assert features['total_packets'] == 2
    assert 'total_bytes' in features


def test_extract_statistical_features():
    """Test statistical feature extraction."""
    extractor = FeatureExtractor()
    data = np.array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
    
    stats = extractor.extract_statistical_features(data)
    assert 'mean' in stats
    assert 'std' in stats
    assert 'min' in stats
    assert 'max' in stats
    assert stats['mean'] == 5.5


if __name__ == '__main__':
    pytest.main([__file__])

