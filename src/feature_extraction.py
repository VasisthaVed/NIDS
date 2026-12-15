"""
Network Traffic Feature Extraction Module
"""

import os
import json
import time
from functools import wraps
from typing import Dict, Any, Optional, List, Tuple, Union
from collections import defaultdict
import sys
import logging
import numpy as np

# Add src directory to Python path
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.append(current_dir)

import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.feature_selection import mutual_info_classif
import joblib
import psutil
from utils import setup_logging

logger = setup_logging(__name__)

class FeatureCache:
    """Cache for frequently accessed features."""
    
    def __init__(self, max_size: int = 1000):
        self.cache = {}
        self.max_size = max_size
        self.hits = 0
        self.misses = 0
    
    def get(self, key: str) -> Optional[Any]:
        """Get value from cache."""
        if key in self.cache:
            self.hits += 1
            return self.cache[key]
        self.misses += 1
        return None
    
    def put(self, key: str, value: Any):
        """Put value in cache."""
        if len(self.cache) >= self.max_size:
            self.cache.pop(next(iter(self.cache)))
        self.cache[key] = value
    
    def clear(self):
        """Clear the cache."""
        self.cache.clear()
        self.hits = 0
        self.misses = 0
    
    @property
    def hit_rate(self) -> float:
        """Calculate cache hit rate."""
        total = self.hits + self.misses
        return self.hits / total if total > 0 else 0

def monitor_performance(func):
    """Decorator to monitor function performance."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        start_time = time.time()
        start_memory = psutil.Process().memory_info().rss
        
        result = func(*args, **kwargs)
        
        end_time = time.time()
        end_memory = psutil.Process().memory_info().rss
        
        duration = end_time - start_time
        memory_used = end_memory - start_memory
        
        logger.info(f"{func.__name__} performance metrics:")
        logger.info(f"Duration: {duration:.2f} seconds")
        logger.info(f"Memory used: {memory_used / 1024 / 1024:.2f} MB")
        
        return result
    return wrapper

class FeatureExtractor:
    """Feature extraction for network traffic data."""
    
    def __init__(self, scaler_path: Optional[str] = None):
        """Initialize feature extractor."""
        self.scaler = None
        if scaler_path and os.path.exists(scaler_path):
            self.scaler = joblib.load(scaler_path)
            logger.info(f"Loaded scaler features: {self.scaler.feature_names_in_}")
        
        self.label_encoders = {}
        self.feature_columns = [
            'dur', 'proto', 'service', 'state', 'spkts', 'dpkts',
            'sbytes', 'dbytes', 'rate', 'sttl', 'dttl', 'sload',
            'dload', 'sloss', 'dloss', 'sinpkt', 'dinpkt', 'sjit',
            'djit', 'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt',
            'synack', 'ackdat', 'smean', 'dmean', 'trans_depth',
            'response_body_len', 'ct_srv_src', 'ct_state_ttl',
            'ct_dst_ltm', 'ct_src_dport_ltm', 'ct_dst_sport_ltm',
            'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd',
            'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst',
            'is_sm_ips_ports'
        ]
        
        self.categorical_features = ['proto', 'service', 'state']
        self.engineered_features = []
        self.cache = FeatureCache()
        self.performance_metrics = defaultdict(list)
        self.feature_history = defaultdict(list)
        self.window_size = 60  # 60 second window for temporal features
    
    def validate_packet_data(self, packet_data: Dict[str, Any]) -> bool:
        """Validate packet data before processing."""
        required_fields = ['duration', 'protocol', 'src_packets', 'dst_packets']
        
        for field in required_fields:
            if field not in packet_data:
                raise ValueError(f"Missing required field: {field}")
        
        return True
    
    @monitor_performance
    def extract_features(self, packet_data: Union[Dict[str, Any], pd.DataFrame]) -> pd.DataFrame:
        """Extract features from packet data."""
        # Convert DataFrame to dict if necessary
        if isinstance(packet_data, pd.DataFrame):
            packet_dict = packet_data.to_dict('records')[0]
        else:
            packet_dict = packet_data

        # Generate cache key from dictionary
        cache_key = json.dumps(packet_dict, sort_keys=True)
        
        # Check cache
        cached_features = self.cache.get(cache_key)
        if cached_features is not None:
            return cached_features
        
        # Validate packet data
        self.validate_packet_data(packet_dict)
        
        # Extract basic features
        features = {
            'dur': packet_dict.get('duration', 0),
            'proto': packet_dict.get('protocol', 'unknown'),
            'spkts': packet_dict.get('src_packets', 0),
            'dpkts': packet_dict.get('dst_packets', 0),
            'sbytes': packet_dict.get('src_bytes', 0),
            'dbytes': packet_dict.get('dst_bytes', 0),
        }
        
        # Calculate rate
        if features['dur'] > 0:
            features['rate'] = (features['spkts'] + features['dpkts']) / features['dur']
        else:
            features['rate'] = 0
        
        # Add protocol-specific features
        if packet_dict.get('type') == 'TCP':
            features.update(self._extract_tcp_features(packet_dict))
        elif packet_dict.get('type') == 'UDP':
            features.update(self._extract_udp_features(packet_dict))
        
        # Add temporal features
        src_ip = packet_dict.get('src_ip')
        if src_ip:
            temporal_features = self._extract_temporal_features(src_ip, packet_dict)
            features.update(temporal_features)
        
        # Clean up old history
        self._cleanup_history()
        
        df = pd.DataFrame([features])
        
        # Cache results
        self.cache.put(cache_key, df)
        
        return df
    
    def _extract_tcp_features(self, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract TCP-specific features"""
        features = {
            'src_port': packet_data.get('src_port', 0),
            'dst_port': packet_data.get('dst_port', 0),
            'window_size': packet_data.get('window', 0),
            'flags': packet_data.get('flags', 0),
        }
        
        # Add flag-specific features
        flags = packet_data.get('flags', 0)
        if isinstance(flags, int):
            features.update({
                'syn_flag': bool(flags & 0x02),
                'ack_flag': bool(flags & 0x10),
                'rst_flag': bool(flags & 0x04),
                'fin_flag': bool(flags & 0x01)
            })
        
        return features
    
    def _extract_udp_features(self, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract UDP-specific features"""
        return {
            'src_port': packet_data.get('src_port', 0),
            'dst_port': packet_data.get('dst_port', 0),
            'is_udp': True
        }
    
    def _extract_temporal_features(self, src_ip: str, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract temporal features based on recent history"""
        current_time = time.time()
        
        # Add current packet to history
        self.feature_history[src_ip].append({
            'timestamp': current_time,
            'size': packet_data.get('length', 0),
            'dst_port': packet_data.get('dst_port', 0)
        })
        
        # Get packets in the recent window
        window_start = current_time - self.window_size
        recent_packets = [
            p for p in self.feature_history[src_ip]
            if p['timestamp'] > window_start
        ]
        
        if not recent_packets:
            return {
                'packets_per_second': 0,
                'bytes_per_second': 0,
                'unique_ports': 0
            }
        
        # Calculate temporal features
        window_duration = current_time - min(p['timestamp'] for p in recent_packets)
        if window_duration == 0:
            window_duration = 1  # Avoid division by zero
        
        features = {
            'packets_per_second': len(recent_packets) / window_duration,
            'bytes_per_second': sum(p['size'] for p in recent_packets) / window_duration,
            'unique_ports': len(set(p['dst_port'] for p in recent_packets))
        }
        
        return features
    
    def _cleanup_history(self):
        """Remove old entries from feature history"""
        current_time = time.time()
        cutoff_time = current_time - self.window_size
        
        for ip in list(self.feature_history.keys()):
            self.feature_history[ip] = [
                p for p in self.feature_history[ip]
                if p['timestamp'] > cutoff_time
            ]
            
            # Remove IP if no recent packets
            if not self.feature_history[ip]:
                del self.feature_history[ip]
    
    def preprocess_features(self, features_df: pd.DataFrame) -> pd.DataFrame:
        """Preprocess features for model input."""
        df = features_df.copy()
        
        # Handle missing values
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        df[numeric_cols] = df[numeric_cols].fillna(0)
        
        categorical_cols = df.select_dtypes(include=['object']).columns
        df[categorical_cols] = df[categorical_cols].fillna('unknown')
        
        # Encode categorical features
        for cat_feature in self.categorical_features:
            if cat_feature in df.columns:
                if cat_feature not in self.label_encoders:
                    self.label_encoders[cat_feature] = LabelEncoder()
                    df[cat_feature] = self.label_encoders[cat_feature].fit_transform(df[cat_feature])
                else:
                    df[cat_feature] = self.label_encoders[cat_feature].transform(df[cat_feature])
        
        # Scale numerical features
        if self.scaler is None:
            self.scaler = StandardScaler()
            df[numeric_cols] = self.scaler.fit_transform(df[numeric_cols])
        else:
            df[numeric_cols] = self.scaler.transform(df[numeric_cols])
        
        return df
    
    def analyze_feature_importance(self, X: pd.DataFrame, y: pd.Series) -> Dict[str, float]:
        """Analyze feature importance using multiple methods."""
        importance_scores = {}
        
        # Random Forest feature importance
        rf = RandomForestClassifier(n_estimators=100, random_state=42)
        rf.fit(X, y)
        rf_importance = dict(zip(X.columns, rf.feature_importances_))
        
        # Mutual Information
        mi_importance = dict(zip(X.columns, mutual_info_classif(X, y)))
        
        # Combine scores
        for feature in X.columns:
            importance_scores[feature] = {
                'random_forest': rf_importance[feature],
                'mutual_info': mi_importance[feature],
                'combined': (rf_importance[feature] + mi_importance[feature]) / 2
            }
        
        return importance_scores
    
    def save_preprocessor(self, path: str):
        """Save preprocessor state to disk."""
        state = {
            'scaler': self.scaler,
            'label_encoders': self.label_encoders,
            'feature_columns': self.feature_columns,
            'categorical_features': self.categorical_features
        }
        joblib.dump(state, path)
        logger.info(f"Saved preprocessor state to {path}")
    
    def load_preprocessor(self, path: str):
        """Load preprocessor state from disk."""
        state = joblib.load(path)
        self.scaler = state['scaler']
        self.label_encoders = state['label_encoders']
        self.feature_columns = state['feature_columns']
        self.categorical_features = state['categorical_features']
        logger.info(f"Loaded preprocessor state from {path}")