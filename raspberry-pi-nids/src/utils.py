"""
Utility functions for the NIDS project.

Author: Vasistha Ved
Created: February 2025
"""

import logging
import os
import ctypes
from typing import Optional

def setup_logging(name: str) -> logging.Logger:
    """Set up logging configuration for the given module"""
    logger = logging.getLogger(name)
    
    # Only add handler if logger doesn't already have handlers
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        
        # Create console handler with formatting
        handler = logging.StreamHandler()
        handler.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        
        # Add handler to logger
        logger.addHandler(handler)
    
    return logger

def is_admin() -> bool:
    """Check if the current process has administrator privileges"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False

def format_bytes(bytes_value: int) -> str:
    """Format bytes into human readable format with appropriate unit"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_value < 1024:
            return f"{bytes_value:.2f} {unit}"
        bytes_value /= 1024
    return f"{bytes_value:.2f} PB"

def validate_ip(ip: str) -> bool:
    """Validate an IP address"""
    try:
        parts = ip.split('.')
        return len(parts) == 4 and all(0 <= int(part) <= 255 for part in parts)
    except (AttributeError, TypeError, ValueError):
        return False

def get_project_root() -> str:
    """Get the root directory of the project"""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def get_config_path() -> str:
    """Get the path to the config directory"""
    return os.path.join(get_project_root(), 'config')

def get_models_path() -> str:
    """Get the path to the models directory"""
    return os.path.join(get_project_root(), 'models')