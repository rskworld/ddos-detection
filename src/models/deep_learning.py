"""
Deep Learning Models for DDoS Detection
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import numpy as np
import pandas as pd
import logging
from pathlib import Path
from typing import Dict, Tuple, Optional
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers, models
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

logger = logging.getLogger(__name__)


class DeepLearningModel:
    """
    Deep neural network for DDoS attack detection.
    """
    
    def __init__(self, input_dim: Optional[int] = None):
        """
        Initialize deep learning model.
        
        Args:
            input_dim: Number of input features
        """
        self.model = None
        self.scaler = StandardScaler()
        self.input_dim = input_dim
        self.logger = logging.getLogger(__name__)
        self.label_mapping = {
            0: 'normal',
            1: 'syn_flood',
            2: 'udp_flood',
            3: 'http_flood',
            4: 'icmp_flood'
        }
    
    def build_model(self, input_dim: int, num_classes: int = 5) -> keras.Model:
        """
        Build neural network architecture.
        
        Args:
            input_dim: Number of input features
            num_classes: Number of output classes
            
        Returns:
            Compiled Keras model
        """
        model = models.Sequential([
            layers.Dense(128, activation='relu', input_shape=(input_dim,)),
            layers.BatchNormalization(),
            layers.Dropout(0.3),
            
            layers.Dense(64, activation='relu'),
            layers.BatchNormalization(),
            layers.Dropout(0.3),
            
            layers.Dense(32, activation='relu'),
            layers.Dropout(0.2),
            
            layers.Dense(num_classes, activation='softmax')
        ])
        
        model.compile(
            optimizer=keras.optimizers.Adam(learning_rate=0.001),
            loss='sparse_categorical_crossentropy',
            metrics=['accuracy']
        )
        
        return model
    
    def train(self, X: pd.DataFrame, y: np.ndarray, 
              epochs: int = 50, batch_size: int = 32, 
              validation_split: float = 0.2) -> Dict[str, float]:
        """
        Train the deep learning model.
        
        Args:
            X: Feature matrix
            y: Label array
            epochs: Number of training epochs
            batch_size: Batch size for training
            validation_split: Proportion of data for validation
            
        Returns:
            Dictionary of performance metrics
        """
        self.logger.info("Training deep learning model...")
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        self.input_dim = X_scaled.shape[1]
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X_scaled, y, test_size=validation_split, random_state=42, stratify=y
        )
        
        # Build model
        num_classes = len(np.unique(y))
        self.model = self.build_model(self.input_dim, num_classes)
        
        # Train model
        history = self.model.fit(
            X_train, y_train,
            epochs=epochs,
            batch_size=batch_size,
            validation_data=(X_test, y_test),
            verbose=1,
            callbacks=[
                keras.callbacks.EarlyStopping(
                    monitor='val_loss',
                    patience=10,
                    restore_best_weights=True
                ),
                keras.callbacks.ReduceLROnPlateau(
                    monitor='val_loss',
                    factor=0.5,
                    patience=5,
                    min_lr=1e-6
                )
            ]
        )
        
        # Evaluate
        y_pred_proba = self.model.predict(X_test)
        y_pred = np.argmax(y_pred_proba, axis=1)
        
        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred, average='weighted'),
            'recall': recall_score(y_test, y_pred, average='weighted'),
            'f1_score': f1_score(y_test, y_pred, average='weighted'),
            'val_loss': min(history.history['val_loss']),
            'val_accuracy': max(history.history['val_accuracy'])
        }
        
        self.logger.info(f"Training completed. Accuracy: {metrics['accuracy']:.4f}")
        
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
        y_pred_proba = self.model.predict(X_scaled)
        return np.argmax(y_pred_proba, axis=1)
    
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
        return self.model.predict(X_scaled)
    
    def predict_with_confidence(self, X: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray, list]:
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
        
        # Save Keras model
        model_path = file_path.replace('.pkl', '_model.h5')
        self.model.save(model_path)
        
        # Save scaler and metadata
        import pickle
        model_data = {
            'scaler': self.scaler,
            'input_dim': self.input_dim,
            'label_mapping': self.label_mapping,
            'model_path': model_path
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
        import pickle
        
        with open(file_path, 'rb') as f:
            model_data = pickle.load(f)
        
        self.scaler = model_data['scaler']
        self.input_dim = model_data['input_dim']
        self.label_mapping = model_data.get('label_mapping', self.label_mapping)
        
        # Load Keras model
        model_path = model_data.get('model_path', file_path.replace('.pkl', '_model.h5'))
        self.model = keras.models.load_model(model_path)
        
        self.logger.info(f"Model loaded from {file_path}")

