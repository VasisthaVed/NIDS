"""
Network threat detection using XGBoost and rule-based fallback
"""
import logging
import json
import os
import pandas as pd
import numpy as np
from typing import List, Dict, Union, Optional
import xgboost as xgb
from sklearn.preprocessing import StandardScaler
import joblib
from scapy.all import *
import yaml

class ThreatDetector:
    """Detects network threats using ML and rule-based approaches"""
    
    def __init__(self, model_path: Optional[str] = None, scaler_path: Optional[str] = None,
                 feature_columns_path: Optional[str] = None, config_path: str = "config/config.yaml",
                 threshold: float = 0.85):
        self.logger = logging.getLogger(__name__)
        self.threshold = threshold
        
        # Load configuration
        try:
            with open(config_path, 'r') as f:
                self.config = yaml.safe_load(f)['threat_detection']
                self.logger.info("Loaded threat detection configuration")
        except Exception as e:
            self.logger.error(f"Error loading configuration: {e}")
            self.config = {
                'threshold': threshold,
                'batch_size': 10,
                'rule_weights': {},
                'thresholds': {},
                'suspicious_ports': []
            }
        
        # Load model if available
        self.model = None
        self.scaler = None
        self.feature_columns = None
        
        if model_path and os.path.exists(model_path):
            try:
                self.model = joblib.load(model_path)
                self.logger.info("Loaded ML model")
            except Exception as e:
                self.logger.error(f"Error loading model: {e}")
        
        if scaler_path and os.path.exists(scaler_path):
            try:
                self.scaler = joblib.load(scaler_path)
                self.logger.info("Loaded StandardScaler")
            except Exception as e:
                self.logger.error(f"Error loading scaler: {e}")
        
        if feature_columns_path and os.path.exists(feature_columns_path):
            try:
                with open(feature_columns_path, 'r') as f:
                    self.feature_columns = json.load(f)
                self.logger.info("Loaded feature columns")
            except Exception as e:
                self.logger.error(f"Error loading feature columns: {e}")
    
    def extract_features(self, packet) -> Dict:
        """Extract features from a packet"""
        features = {
            'ip_len': 0.0,
            'ip_ttl': 0.0,
            'ip_proto': 0.0,
            'src_ip_1': 0.0,
            'src_ip_2': 0.0,
            'src_ip_3': 0.0,
            'src_ip_4': 0.0,
            'dst_ip_1': 0.0,
            'dst_ip_2': 0.0,
            'dst_ip_3': 0.0,
            'dst_ip_4': 0.0,
            'tcp_sport': 0.0,
            'tcp_dport': 0.0,
            'tcp_flags': 0.0,
            'tcp_window': 0.0,
            'udp_sport': 0.0,
            'udp_dport': 0.0,
            'udp_len': 0.0,
            'is_tcp': 0.0,
            'is_udp': 0.0,
            'payload_len': 0.0,
            'payload_entropy': 0.0
        }
        
        try:
            # Basic IP features
            if packet.haslayer('IP'):
                features['ip_len'] = float(packet['IP'].len)
                features['ip_ttl'] = float(packet['IP'].ttl)
                features['ip_proto'] = float(packet['IP'].proto)
                
                # Convert IP addresses to numerical values
                src_parts = [int(x) for x in packet['IP'].src.split('.')]
                dst_parts = [int(x) for x in packet['IP'].dst.split('.')]
                features['src_ip_1'] = float(src_parts[0])
                features['src_ip_2'] = float(src_parts[1])
                features['src_ip_3'] = float(src_parts[2])
                features['src_ip_4'] = float(src_parts[3])
                features['dst_ip_1'] = float(dst_parts[0])
                features['dst_ip_2'] = float(dst_parts[1])
                features['dst_ip_3'] = float(dst_parts[2])
                features['dst_ip_4'] = float(dst_parts[3])
            
            # TCP features
            if packet.haslayer('TCP'):
                features['tcp_sport'] = float(packet['TCP'].sport)
                features['tcp_dport'] = float(packet['TCP'].dport)
                features['tcp_flags'] = float(int(packet['TCP'].flags))
                features['tcp_window'] = float(packet['TCP'].window)
                features['is_tcp'] = 1.0
                features['is_udp'] = 0.0
            
            # UDP features
            elif packet.haslayer('UDP'):
                features['udp_sport'] = float(packet['UDP'].sport)
                features['udp_dport'] = float(packet['UDP'].dport)
                features['udp_len'] = float(packet['UDP'].len)
                features['is_tcp'] = 0.0
                features['is_udp'] = 1.0
            
            # Payload features
            if packet.haslayer('Raw'):
                payload = bytes(packet['Raw'].load)
                features['payload_len'] = float(len(payload))
                # Calculate entropy of payload
                _, counts = np.unique(list(payload), return_counts=True)
                entropy = -sum((counts/len(payload)) * np.log2(counts/len(payload)))
                features['payload_entropy'] = float(entropy)
            
        except Exception as e:
            self.logger.error(f"Error extracting features: {e}")
        
        return features
    
    def detect_threat(self, features: Dict) -> float:
        """
        Detect if a packet is a threat
        
        Args:
            features: Dictionary of packet features
            
        Returns:
            Threat score between 0 and 1
        """
        try:
            # Convert features to DataFrame
            df = pd.DataFrame([features])
            
            # Scale features if scaler is available
            if self.scaler:
                df = pd.DataFrame(self.scaler.transform(df), columns=df.columns)
            
            # Make prediction using ML model
            if self.model:
                try:
                    # Get probability of threat class
                    probs = self.model.predict_proba(df)
                    threat_score = probs[0][1]  # Probability of threat class
                    return float(threat_score)
                except Exception as e:
                    self.logger.error(f"Error in ML prediction: {e}")
            
            # Fallback to rule-based detection if ML fails
            return self._rule_based_detection(features)
            
        except Exception as e:
            self.logger.error(f"Error in threat detection: {e}")
            return 0.0
    
    def _rule_based_detection(self, features: Dict) -> float:
        """Simple rule-based detection as fallback"""
        score = 0.0
        
        # Get configuration values
        weights = self.config.get('rule_weights', {})
        thresholds = self.config.get('thresholds', {})
        port_ranges = self.config.get('suspicious_ports', [])
        
        # Build set of suspicious ports from ranges
        suspicious_ports = set()
        for start, end in port_ranges:
            suspicious_ports.update(range(start, end + 1))
        
        # Port-based rules
        if 'tcp_dport' in features:
            port = features['tcp_dport']
            if port in suspicious_ports:
                score += weights.get('suspicious_port', 0.3)
            if port < 1024:  # Low ports are more suspicious
                score += weights.get('low_port', 0.1)
        
        if 'udp_dport' in features:
            port = features['udp_dport']
            if port in suspicious_ports:
                score += weights.get('suspicious_port', 0.3)
            if port < 1024:
                score += weights.get('low_port', 0.1)
        
        # Payload-based rules
        if 'payload_len' in features:
            length = features['payload_len']
            if length == 0:  # Empty payload
                score += weights.get('empty_payload', 0.1)
            elif length < thresholds.get('small_payload_size', 20):
                score += weights.get('small_payload', 0.2)
            elif length > thresholds.get('large_payload_size', 1000):
                score += weights.get('large_payload', 0.2)
            elif length > thresholds.get('very_large_payload_size', 5000):
                score += weights.get('very_large_payload', 0.3)
        
        if 'payload_entropy' in features:
            entropy = features['payload_entropy']
            if entropy > thresholds.get('medium_entropy', 4.0):
                score += weights.get('medium_entropy', 0.2)
            if entropy > thresholds.get('high_entropy', 5.0):
                score += weights.get('high_entropy', 0.3)
            if entropy > thresholds.get('very_high_entropy', 6.0):
                score += weights.get('very_high_entropy', 0.4)
        
        # TCP flags-based rules
        if 'tcp_flags' in features and 'is_tcp' in features and features['is_tcp'] > 0:
            flags = int(features['tcp_flags'])
            
            # SYN scan
            if flags == 0x02:
                score += weights.get('syn_scan', 0.3)
            
            # SYN+RST or SYN+FIN (invalid combinations)
            if (flags & 0x02 and flags & 0x04) or (flags & 0x02 and flags & 0x01):
                score += weights.get('invalid_flags', 0.4)
            
            # All flags set (XMAS scan)
            if flags & 0x3F == 0x3F:
                score += weights.get('xmas_scan', 0.5)
            
            # NULL scan (no flags)
            if flags == 0:
                score += weights.get('null_scan', 0.4)
            
            # FIN scan
            if flags == 0x01:
                score += weights.get('fin_scan', 0.3)
        
        # Protocol-based rules
        if 'is_tcp' in features and 'is_udp' in features:
            if features['is_tcp'] == 0 and features['is_udp'] == 0:
                score += weights.get('unusual_protocol', 0.2)
        
        # IP-based rules
        for ip_part in ['src_ip_1', 'src_ip_2', 'src_ip_3', 'src_ip_4']:
            if ip_part in features:
                ip_value = features[ip_part]
                if ip_value == 0 or ip_value == 255:
                    score += weights.get('suspicious_ip', 0.1)
        
        return min(score, 1.0)

# Example usage:
if __name__ == "__main__":
    # Create a mock packet
    packet = IP(dst="192.168.1.1")/TCP(dport=22, flags="S")
    
    # Initialize the threat detector
    detector = ThreatDetector()
    
    # Extract features from packet
    features = detector.extract_features(packet)
    
    # Detect threats
    threat_score = detector.detect_threat(features)
    
    # Print the results
    print(threat_score)