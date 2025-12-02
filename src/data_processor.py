"""
Data Processing Module for DDoS Detection
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import pandas as pd
import numpy as np
from typing import List, Dict, Optional
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class DataProcessor:
    """
    Process network traffic data for DDoS detection.
    """
    
    def __init__(self):
        """Initialize data processor."""
        self.logger = logging.getLogger(__name__)
    
    def load_dataset(self, file_path: str) -> pd.DataFrame:
        """
        Load dataset from file.
        
        Args:
            file_path: Path to dataset file
            
        Returns:
            Loaded dataframe
        """
        try:
            if file_path.endswith('.csv'):
                df = pd.read_csv(file_path)
            elif file_path.endswith('.pkl'):
                df = pd.read_pickle(file_path)
            else:
                raise ValueError(f"Unsupported file format: {file_path}")
            
            self.logger.info(f"Loaded dataset with {len(df)} records from {file_path}")
            return df
        except Exception as e:
            self.logger.error(f"Error loading dataset: {e}")
            raise
    
    def clean_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Clean and preprocess data.
        
        Args:
            df: Input dataframe
            
        Returns:
            Cleaned dataframe
        """
        df_clean = df.copy()
        
        # Remove duplicates
        df_clean = df_clean.drop_duplicates()
        
        # Handle missing values
        numeric_cols = df_clean.select_dtypes(include=[np.number]).columns
        df_clean[numeric_cols] = df_clean[numeric_cols].fillna(df_clean[numeric_cols].median())
        
        # Remove infinite values
        df_clean = df_clean.replace([np.inf, -np.inf], np.nan)
        df_clean = df_clean.fillna(df_clean.median())
        
        self.logger.info(f"Cleaned data: {len(df_clean)} records remaining")
        return df_clean
    
    def split_features_labels(self, df: pd.DataFrame, label_column: str = 'label') -> tuple:
        """
        Split dataframe into features and labels.
        
        Args:
            df: Input dataframe
            label_column: Name of label column
            
        Returns:
            Tuple of (features, labels)
        """
        if label_column not in df.columns:
            raise ValueError(f"Label column '{label_column}' not found in dataframe")
        
        X = df.drop(columns=[label_column])
        y = df[label_column]
        
        return X, y
    
    def encode_labels(self, labels: pd.Series) -> np.ndarray:
        """
        Encode string labels to numeric values.
        
        Args:
            labels: Series of string labels
            
        Returns:
            Encoded numeric labels
        """
        label_mapping = {
            'normal': 0,
            'syn_flood': 1,
            'udp_flood': 2,
            'http_flood': 3,
            'icmp_flood': 4
        }
        
        return labels.map(label_mapping).values
    
    def decode_labels(self, encoded_labels: np.ndarray) -> List[str]:
        """
        Decode numeric labels to string values.
        
        Args:
            encoded_labels: Array of encoded labels
            
        Returns:
            List of string labels
        """
        label_mapping = {
            0: 'normal',
            1: 'syn_flood',
            2: 'udp_flood',
            3: 'http_flood',
            4: 'icmp_flood'
        }
        
        return [label_mapping.get(int(label), 'unknown') for label in encoded_labels]

