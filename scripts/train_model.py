"""
Training Script for DDoS Detection Model
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import sys
import os
import argparse
import logging
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.data_processor import DataProcessor
from src.feature_extractor import FeatureExtractor
from src.models.classifier import DDoSClassifier
from src.models.deep_learning import DeepLearningModel
from src.utils import load_config, setup_logging, create_directories

logger = logging.getLogger(__name__)


def main():
    """Main training function."""
    parser = argparse.ArgumentParser(description='Train DDoS detection model')
    parser.add_argument('--data', type=str, default='data/processed/training_data.csv',
                       help='Path to training data')
    parser.add_argument('--model-type', type=str, default='ensemble',
                       choices=['random_forest', 'svm', 'naive_bayes', 'ensemble', 'deep_learning'],
                       help='Type of model to train')
    parser.add_argument('--output', type=str, default='data/models/ddos_model.pkl',
                       help='Output path for trained model')
    parser.add_argument('--config', type=str, default='config.yaml',
                       help='Path to configuration file')
    
    args = parser.parse_args()
    
    # Setup
    setup_logging()
    config = load_config(args.config)
    create_directories()
    
    logger.info("=" * 60)
    logger.info("DDoS Detection Model Training")
    logger.info("RSK World - https://rskworld.in")
    logger.info("=" * 60)
    
    # Load and process data
    logger.info("Loading training data...")
    processor = DataProcessor()
    
    if not os.path.exists(args.data):
        logger.error(f"Training data not found: {args.data}")
        logger.info("Please generate training data first using scripts/generate_data.py")
        return
    
    df = processor.load_dataset(args.data)
    df = processor.clean_data(df)
    
    # Split features and labels
    X, y = processor.split_features_labels(df)
    y_encoded = processor.encode_labels(y)
    
    logger.info(f"Dataset shape: {X.shape}")
    logger.info(f"Classes: {set(y)}")
    
    # Train model
    logger.info(f"Training {args.model_type} model...")
    
    if args.model_type == 'deep_learning':
        model = DeepLearningModel()
        metrics = model.train(X, y_encoded, epochs=50, batch_size=32)
    else:
        model = DDoSClassifier(model_type=args.model_type)
        metrics = model.train(X, y_encoded)
    
    # Save model
    logger.info(f"Saving model to {args.output}...")
    model.save(args.output)
    
    # Print results
    logger.info("=" * 60)
    logger.info("Training Results:")
    logger.info(f"  Accuracy:  {metrics['accuracy']:.4f}")
    logger.info(f"  Precision: {metrics['precision']:.4f}")
    logger.info(f"  Recall:    {metrics['recall']:.4f}")
    logger.info(f"  F1-Score:  {metrics['f1_score']:.4f}")
    logger.info("=" * 60)
    logger.info("Training completed successfully!")


if __name__ == '__main__':
    main()

