"""
Tests for DDoS Classifier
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

from src.models.classifier import DDoSClassifier


def test_classifier_initialization():
    """Test classifier initialization."""
    classifier = DDoSClassifier(model_type='random_forest')
    assert classifier.model_type == 'random_forest'
    assert classifier.model is not None


def test_classifier_predict_before_training():
    """Test that prediction fails before training."""
    classifier = DDoSClassifier()
    X = pd.DataFrame({'feature1': [1, 2, 3], 'feature2': [4, 5, 6]})
    
    with pytest.raises(ValueError):
        classifier.predict(X)


def test_classifier_train_and_predict():
    """Test training and prediction."""
    # Create synthetic data
    np.random.seed(42)
    n_samples = 100
    X = pd.DataFrame({
        'feature1': np.random.randn(n_samples),
        'feature2': np.random.randn(n_samples),
        'feature3': np.random.randn(n_samples)
    })
    y = np.random.randint(0, 5, n_samples)
    
    classifier = DDoSClassifier(model_type='random_forest')
    metrics = classifier.train(X, y, test_size=0.3)
    
    assert 'accuracy' in metrics
    assert metrics['accuracy'] > 0
    
    predictions = classifier.predict(X.head(10))
    assert len(predictions) == 10


if __name__ == '__main__':
    pytest.main([__file__])

