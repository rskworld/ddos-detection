"""
Traditional ML Classifiers for DDoS Detection
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import numpy as np
import pandas as pd
import pickle
import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.svm import SVC
from sklearn.naive_bayes import GaussianNB
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)


class DDoSClassifier:
    """
    Ensemble classifier for DDoS attack detection.
    """
    
    def __init__(self, model_type: str = "ensemble"):
        """
        Initialize classifier.
        
        Args:
            model_type: Type of model ("random_forest", "svm", "naive_bayes", "ensemble")
        """
        self.model_type = model_type
        self.model = None
        self.scaler = StandardScaler()
        self.logger = logging.getLogger(__name__)
        self.label_mapping = {
            0: 'normal',
            1: 'syn_flood',
            2: 'udp_flood',
            3: 'http_flood',
            4: 'icmp_flood'
        }
        self._initialize_model()
    
    def _initialize_model(self):
        """Initialize the ML model based on type."""
        if self.model_type == "random_forest":
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                min_samples_split=5,
                min_samples_leaf=2,
                random_state=42,
                n_jobs=-1
            )
        elif self.model_type == "svm":
            self.model = SVC(
                kernel='rbf',
                C=1.0,
                gamma='scale',
                probability=True,
                random_state=42
            )
        elif self.model_type == "naive_bayes":
            self.model = GaussianNB()
        elif self.model_type == "ensemble":
            # Voting classifier with multiple models
            rf = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                random_state=42,
                n_jobs=-1
            )
            svm = SVC(
                kernel='rbf',
                C=1.0,
                gamma='scale',
                probability=True,
                random_state=42
            )
            nb = GaussianNB()
            
            self.model = VotingClassifier(
                estimators=[('rf', rf), ('svm', svm), ('nb', nb)],
                voting='soft',
                weights=[2, 1, 1]
            )
        else:
            raise ValueError(f"Unknown model type: {self.model_type}")
    
    def train(self, X: pd.DataFrame, y: np.ndarray, test_size: float = 0.2) -> Dict[str, float]:
        """
        Train the classifier.
        
        Args:
            X: Feature matrix
            y: Label array
            test_size: Proportion of data for testing
            
        Returns:
            Dictionary of performance metrics
        """
        self.logger.info(f"Training {self.model_type} classifier...")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Train model
        self.model.fit(X_train_scaled, y_train)
        
        # Evaluate
        y_pred = self.model.predict(X_test_scaled)
        y_pred_proba = self.model.predict_proba(X_test_scaled)
        
        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred, average='weighted'),
            'recall': recall_score(y_test, y_pred, average='weighted'),
            'f1_score': f1_score(y_test, y_pred, average='weighted')
        }
        
        self.logger.info(f"Training completed. Accuracy: {metrics['accuracy']:.4f}")
        self.logger.info(f"Classification Report:\n{classification_report(y_test, y_pred)}")
        
        return metrics
    
    def predict(self, X: pd.DataFrame) -> np.ndarray:
        """
        Predict labels for input features.
        
        Args:
            X: Feature matrix
            
        Returns:
            Predicted labels
        """
        if self.model is None:
            raise ValueError("Model not trained. Call train() first.")
        
        X_scaled = self.scaler.transform(X)
        return self.model.predict(X_scaled)
    
    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        """
        Predict class probabilities.
        
        Args:
            X: Feature matrix
            
        Returns:
            Class probabilities
        """
        if self.model is None:
            raise ValueError("Model not trained. Call train() first.")
        
        X_scaled = self.scaler.transform(X)
        return self.model.predict_proba(X_scaled)
    
    def predict_with_confidence(self, X: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray, List[str]]:
        """
        Predict labels with confidence scores.
        
        Args:
            X: Feature matrix
            
        Returns:
            Tuple of (predictions, confidence_scores, label_names)
        """
        predictions = self.predict(X)
        probabilities = self.predict_proba(X)
        confidence_scores = np.max(probabilities, axis=1)
        label_names = [self.label_mapping.get(int(pred), 'unknown') for pred in predictions]
        
        return predictions, confidence_scores, label_names
    
    def save(self, file_path: str):
        """
        Save the trained model to disk.
        
        Args:
            file_path: Path to save the model
        """
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'model_type': self.model_type,
            'label_mapping': self.label_mapping
        }
        
        with open(file_path, 'wb') as f:
            pickle.dump(model_data, f)
        
        self.logger.info(f"Model saved to {file_path}")
    
    def load(self, file_path: str):
        """
        Load a trained model from disk.
        
        Args:
            file_path: Path to the model file
        """
        with open(file_path, 'rb') as f:
            model_data = pickle.load(f)
        
        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.model_type = model_data['model_type']
        self.label_mapping = model_data.get('label_mapping', self.label_mapping)
        
        self.logger.info(f"Model loaded from {file_path}")

