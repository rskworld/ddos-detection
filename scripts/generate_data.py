"""
Generate Synthetic Training Data for DDoS Detection
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import sys
import os
import argparse
import logging
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.utils import setup_logging, create_directories

logger = logging.getLogger(__name__)


def generate_normal_traffic(n_samples: int = 1000) -> pd.DataFrame:
    """Generate normal network traffic features."""
    data = {
        'total_packets': np.random.normal(500, 100, n_samples),
        'total_bytes': np.random.normal(50000, 10000, n_samples),
        'avg_packet_size': np.random.normal(100, 20, n_samples),
        'packet_rate': np.random.normal(10, 2, n_samples),
        'unique_src_ips': np.random.randint(10, 50, n_samples),
        'unique_dst_ips': np.random.randint(5, 20, n_samples),
        'src_ip_entropy': np.random.uniform(2.0, 4.0, n_samples),
        'dst_ip_entropy': np.random.uniform(1.5, 3.0, n_samples),
        'tcp_packets': np.random.normal(400, 80, n_samples),
        'udp_packets': np.random.normal(80, 20, n_samples),
        'icmp_packets': np.random.normal(20, 5, n_samples),
        'num_flows': np.random.randint(5, 30, n_samples),
        'avg_flow_duration': np.random.normal(10, 2, n_samples),
        'avg_packet_rate': np.random.normal(8, 1.5, n_samples),
        'max_packet_rate': np.random.normal(15, 3, n_samples),
        'syn_count': np.random.normal(200, 40, n_samples),
        'ack_count': np.random.normal(180, 35, n_samples),
        'syn_ack_ratio': np.random.normal(1.1, 0.2, n_samples),
        'size_mean': np.random.normal(100, 20, n_samples),
        'size_std': np.random.normal(30, 10, n_samples),
        'label': 'normal'
    }
    return pd.DataFrame(data)


def generate_syn_flood(n_samples: int = 800) -> pd.DataFrame:
    """Generate SYN flood attack features."""
    data = {
        'total_packets': np.random.normal(5000, 1000, n_samples),
        'total_bytes': np.random.normal(200000, 50000, n_samples),
        'avg_packet_size': np.random.normal(40, 10, n_samples),
        'packet_rate': np.random.normal(500, 100, n_samples),
        'unique_src_ips': np.random.randint(100, 500, n_samples),
        'unique_dst_ips': np.random.randint(1, 5, n_samples),
        'src_ip_entropy': np.random.uniform(4.0, 6.0, n_samples),
        'dst_ip_entropy': np.random.uniform(0.5, 2.0, n_samples),
        'tcp_packets': np.random.normal(4800, 950, n_samples),
        'udp_packets': np.random.normal(100, 30, n_samples),
        'icmp_packets': np.random.normal(100, 20, n_samples),
        'num_flows': np.random.randint(200, 500, n_samples),
        'avg_flow_duration': np.random.normal(0.5, 0.2, n_samples),
        'avg_packet_rate': np.random.normal(400, 80, n_samples),
        'max_packet_rate': np.random.normal(800, 150, n_samples),
        'syn_count': np.random.normal(4500, 900, n_samples),
        'ack_count': np.random.normal(50, 20, n_samples),
        'syn_ack_ratio': np.random.normal(90, 10, n_samples),
        'size_mean': np.random.normal(40, 10, n_samples),
        'size_std': np.random.normal(15, 5, n_samples),
        'label': 'syn_flood'
    }
    return pd.DataFrame(data)


def generate_udp_flood(n_samples: int = 800) -> pd.DataFrame:
    """Generate UDP flood attack features."""
    data = {
        'total_packets': np.random.normal(8000, 1500, n_samples),
        'total_bytes': np.random.normal(400000, 80000, n_samples),
        'avg_packet_size': np.random.normal(50, 15, n_samples),
        'packet_rate': np.random.normal(800, 150, n_samples),
        'unique_src_ips': np.random.randint(200, 600, n_samples),
        'unique_dst_ips': np.random.randint(1, 3, n_samples),
        'src_ip_entropy': np.random.uniform(5.0, 7.0, n_samples),
        'dst_ip_entropy': np.random.uniform(0.3, 1.5, n_samples),
        'tcp_packets': np.random.normal(100, 30, n_samples),
        'udp_packets': np.random.normal(7800, 1450, n_samples),
        'icmp_packets': np.random.normal(100, 20, n_samples),
        'num_flows': np.random.randint(300, 600, n_samples),
        'avg_flow_duration': np.random.normal(0.3, 0.1, n_samples),
        'avg_packet_rate': np.random.normal(700, 130, n_samples),
        'max_packet_rate': np.random.normal(1200, 200, n_samples),
        'syn_count': np.random.normal(50, 20, n_samples),
        'ack_count': np.random.normal(40, 15, n_samples),
        'syn_ack_ratio': np.random.normal(1.2, 0.3, n_samples),
        'size_mean': np.random.normal(50, 15, n_samples),
        'size_std': np.random.normal(20, 8, n_samples),
        'label': 'udp_flood'
    }
    return pd.DataFrame(data)


def generate_http_flood(n_samples: int = 800) -> pd.DataFrame:
    """Generate HTTP flood attack features."""
    data = {
        'total_packets': np.random.normal(3000, 600, n_samples),
        'total_bytes': np.random.normal(600000, 120000, n_samples),
        'avg_packet_size': np.random.normal(200, 50, n_samples),
        'packet_rate': np.random.normal(300, 60, n_samples),
        'unique_src_ips': np.random.randint(50, 200, n_samples),
        'unique_dst_ips': np.random.randint(1, 10, n_samples),
        'src_ip_entropy': np.random.uniform(3.5, 5.5, n_samples),
        'dst_ip_entropy': np.random.uniform(1.0, 3.0, n_samples),
        'tcp_packets': np.random.normal(2800, 550, n_samples),
        'udp_packets': np.random.normal(100, 30, n_samples),
        'icmp_packets': np.random.normal(100, 20, n_samples),
        'num_flows': np.random.randint(100, 300, n_samples),
        'avg_flow_duration': np.random.normal(2, 0.5, n_samples),
        'avg_packet_rate': np.random.normal(250, 50, n_samples),
        'max_packet_rate': np.random.normal(500, 100, n_samples),
        'syn_count': np.random.normal(1400, 280, n_samples),
        'ack_count': np.random.normal(1200, 250, n_samples),
        'syn_ack_ratio': np.random.normal(1.15, 0.25, n_samples),
        'size_mean': np.random.normal(200, 50, n_samples),
        'size_std': np.random.normal(60, 20, n_samples),
        'label': 'http_flood'
    }
    return pd.DataFrame(data)


def generate_icmp_flood(n_samples: int = 800) -> pd.DataFrame:
    """Generate ICMP flood attack features."""
    data = {
        'total_packets': np.random.normal(6000, 1200, n_samples),
        'total_bytes': np.random.normal(300000, 60000, n_samples),
        'avg_packet_size': np.random.normal(50, 12, n_samples),
        'packet_rate': np.random.normal(600, 120, n_samples),
        'unique_src_ips': np.random.randint(150, 400, n_samples),
        'unique_dst_ips': np.random.randint(1, 5, n_samples),
        'src_ip_entropy': np.random.uniform(4.5, 6.5, n_samples),
        'dst_ip_entropy': np.random.uniform(0.5, 2.0, n_samples),
        'tcp_packets': np.random.normal(100, 30, n_samples),
        'udp_packets': np.random.normal(100, 30, n_samples),
        'icmp_packets': np.random.normal(5800, 1150, n_samples),
        'num_flows': np.random.randint(200, 400, n_samples),
        'avg_flow_duration': np.random.normal(0.4, 0.15, n_samples),
        'avg_packet_rate': np.random.normal(550, 110, n_samples),
        'max_packet_rate': np.random.normal(900, 180, n_samples),
        'syn_count': np.random.normal(50, 20, n_samples),
        'ack_count': np.random.normal(40, 15, n_samples),
        'syn_ack_ratio': np.random.normal(1.2, 0.3, n_samples),
        'size_mean': np.random.normal(50, 12, n_samples),
        'size_std': np.random.normal(18, 6, n_samples),
        'label': 'icmp_flood'
    }
    return pd.DataFrame(data)


def main():
    """Main data generation function."""
    parser = argparse.ArgumentParser(description='Generate synthetic training data')
    parser.add_argument('--output', type=str, default='data/processed/training_data.csv',
                       help='Output path for training data')
    parser.add_argument('--samples-per-class', type=int, default=1000,
                       help='Number of samples per class')
    
    args = parser.parse_args()
    
    # Setup
    setup_logging()
    create_directories()
    
    logger.info("=" * 60)
    logger.info("Generating Synthetic Training Data")
    logger.info("RSK World - https://rskworld.in")
    logger.info("=" * 60)
    
    # Generate data for each class
    logger.info("Generating normal traffic...")
    normal_df = generate_normal_traffic(args.samples_per_class)
    
    logger.info("Generating SYN flood attacks...")
    syn_df = generate_syn_flood(args.samples_per_class)
    
    logger.info("Generating UDP flood attacks...")
    udp_df = generate_udp_flood(args.samples_per_class)
    
    logger.info("Generating HTTP flood attacks...")
    http_df = generate_http_flood(args.samples_per_class)
    
    logger.info("Generating ICMP flood attacks...")
    icmp_df = generate_icmp_flood(args.samples_per_class)
    
    # Combine all data
    logger.info("Combining datasets...")
    combined_df = pd.concat([normal_df, syn_df, udp_df, http_df, icmp_df], ignore_index=True)
    
    # Shuffle
    combined_df = combined_df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # Save
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    combined_df.to_csv(output_path, index=False)
    
    logger.info("=" * 60)
    logger.info(f"Dataset generated successfully!")
    logger.info(f"  Total samples: {len(combined_df)}")
    logger.info(f"  Classes: {combined_df['label'].value_counts().to_dict()}")
    logger.info(f"  Saved to: {args.output}")
    logger.info("=" * 60)


if __name__ == '__main__':
    main()

