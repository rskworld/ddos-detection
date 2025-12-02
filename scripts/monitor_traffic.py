"""
Real-time Traffic Monitoring Script
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import sys
import os
import argparse
import logging
import signal
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.monitor import TrafficMonitor
from src.utils import load_config, setup_logging

logger = logging.getLogger(__name__)

# Global monitor instance for signal handling
monitor = None


def signal_handler(sig, frame):
    """Handle interrupt signal."""
    global monitor
    if monitor:
        logger.info("Stopping monitor...")
        monitor.stop_monitoring()
    sys.exit(0)


def main():
    """Main monitoring function."""
    global monitor
    
    parser = argparse.ArgumentParser(description='Monitor network traffic for DDoS attacks')
    parser.add_argument('--model', type=str, default='data/models/ddos_model.pkl',
                       help='Path to trained model')
    parser.add_argument('--interface', type=str, default='eth0',
                       help='Network interface to monitor')
    parser.add_argument('--config', type=str, default='config.yaml',
                       help='Path to configuration file')
    
    args = parser.parse_args()
    
    # Setup
    setup_logging()
    config = load_config(args.config)
    
    # Register signal handler
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    logger.info("=" * 60)
    logger.info("DDoS Detection - Real-time Monitoring")
    logger.info("RSK World - https://rskworld.in")
    logger.info("=" * 60)
    
    if not os.path.exists(args.model):
        logger.error(f"Model not found: {args.model}")
        logger.info("Please train a model first using scripts/train_model.py")
        return
    
    # Initialize monitor
    monitor = TrafficMonitor(
        model_path=args.model,
        config=config,
        interface=args.interface
    )
    
    # Start monitoring
    try:
        monitor.start_monitoring()
    except KeyboardInterrupt:
        logger.info("Monitoring stopped by user")
    except Exception as e:
        logger.error(f"Error during monitoring: {e}")
    finally:
        if monitor:
            stats = monitor.get_statistics()
            logger.info("=" * 60)
            logger.info("Monitoring Statistics:")
            logger.info(f"  Total Packets: {stats['total_packets']}")
            logger.info(f"  Total Detections: {stats['total_detections']}")
            logger.info(f"  Attack Types: {stats['attack_types']}")
            logger.info("=" * 60)


if __name__ == '__main__':
    main()

