"""
Utility functions for DDoS Detection System
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import yaml
import logging
from pathlib import Path
from typing import Dict, Any
import numpy as np
import pandas as pd


def load_config(config_path: str = "config.yaml") -> Dict[str, Any]:
    """
    Load configuration from YAML file.
    
    Args:
        config_path: Path to configuration file
        
    Returns:
        Dictionary containing configuration
    """
    with open(config_path, 'r') as f:
        config = yaml.safe_load(f)
    return config


def setup_logging(log_level: str = "INFO", log_file: str = "ddos_detection.log"):
    """
    Setup logging configuration.
    
    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR)
        log_file: Path to log file
    """
    logging.basicConfig(
        level=getattr(logging, log_level.upper()),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(log_file),
            logging.StreamHandler()
        ]
    )


def create_directories(base_path: str = "data"):
    """
    Create necessary directories for the project.
    
    Args:
        base_path: Base directory path
    """
    directories = [
        f"{base_path}/raw",
        f"{base_path}/processed",
        f"{base_path}/models"
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)


def normalize_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Normalize features in dataframe.
    
    Args:
        df: Input dataframe
        
    Returns:
        Normalized dataframe
    """
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    df_normalized = df.copy()
    
    for col in numeric_cols:
        if df[col].std() > 0:
            df_normalized[col] = (df[col] - df[col].mean()) / df[col].std()
    
    return df_normalized


def calculate_statistics(data: np.ndarray) -> Dict[str, float]:
    """
    Calculate statistical features from data array.
    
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
            'median': 0.0
        }
    
    return {
        'mean': float(np.mean(data)),
        'std': float(np.std(data)),
        'min': float(np.min(data)),
        'max': float(np.max(data)),
        'median': float(np.median(data))
    }

