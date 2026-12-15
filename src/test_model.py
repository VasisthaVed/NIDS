#!/usr/bin/env python
import pandas as pd
import numpy as np
from sklearn.mixture import GaussianMixture
from sklearn.preprocessing import StandardScaler
import logging
from ml_model import NetworkIntrusionDetector

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class AttackPatternGenerator:
    def __init__(self):
        # Define attack patterns using GMMs
        self.attack_patterns = {
            'DoS Hulk': {
                'gmm': GaussianMixture(n_components=2, random_state=42),
                'features': {
                    ' Flow Packets/s': {'mean': [1500, 3000], 'std': [200, 400]},
                    'Flow Bytes/s': {'mean': [800000, 1500000], 'std': [100000, 200000]},
                    ' Flow Duration': {'mean': [0.5, 2], 'std': [0.1, 0.3]},
                    ' Flow IAT Mean': {'mean': [0.01, 0.05], 'std': [0.001, 0.005]},
                    ' Flow IAT Std': {'mean': [0.005, 0.02], 'std': [0.001, 0.003]}
                }
            },
            'DDoS': {
                'gmm': GaussianMixture(n_components=2, random_state=42),
                'features': {
                    ' Flow Packets/s': {'mean': [2000, 4000], 'std': [300, 500]},
                    'Flow Bytes/s': {'mean': [600000, 1200000], 'std': [80000, 150000]},
                    ' Flow Duration': {'mean': [0.2, 1], 'std': [0.05, 0.2]},
                    ' Flow IAT Mean': {'mean': [0.02, 0.08], 'std': [0.002, 0.008]},
                    ' Flow IAT Std': {'mean': [0.01, 0.04], 'std': [0.002, 0.006]}
                }
            },
            'PortScan': {
                'gmm': GaussianMixture(n_components=2, random_state=42),
                'features': {
                    ' Flow Packets/s': {'mean': [80, 200], 'std': [20, 40]},
                    'Flow Bytes/s': {'mean': [8000, 20000], 'std': [1000, 3000]},
                    ' Flow Duration': {'mean': [0.05, 0.2], 'std': [0.01, 0.03]},
                    ' Flow IAT Mean': {'mean': [0.005, 0.02], 'std': [0.001, 0.003]},
                    ' Flow IAT Std': {'mean': [0.002, 0.01], 'std': [0.0005, 0.002]}
                }
            },
            'FTP-Patator': {
                'gmm': GaussianMixture(n_components=2, random_state=42),
                'features': {
                    ' Flow Packets/s': {'mean': [10, 30], 'std': [2, 5]},
                    'Flow Bytes/s': {'mean': [1000, 3000], 'std': [200, 500]},
                    ' Flow Duration': {'mean': [0.2, 0.5], 'std': [0.05, 0.1]},
                    ' Flow IAT Mean': {'mean': [0.1, 0.3], 'std': [0.02, 0.05]},
                    ' Flow IAT Std': {'mean': [0.05, 0.15], 'std': [0.01, 0.03]}
                }
            },
            'SSH-Patator': {
                'gmm': GaussianMixture(n_components=2, random_state=42),
                'features': {
                    ' Flow Packets/s': {'mean': [15, 35], 'std': [3, 6]},
                    'Flow Bytes/s': {'mean': [1500, 3500], 'std': [300, 600]},
                    ' Flow Duration': {'mean': [0.15, 0.4], 'std': [0.03, 0.08]},
                    ' Flow IAT Mean': {'mean': [0.08, 0.25], 'std': [0.015, 0.04]},
                    ' Flow IAT Std': {'mean': [0.04, 0.12], 'std': [0.008, 0.025]}
                }
            }
        }
        
        # Initialize GMMs with training data
        for attack_type, pattern in self.attack_patterns.items():
            features = []
            for feature, params in pattern['features'].items():
                # Generate training data using mixture of Gaussians
                n_samples = 1000
                data = []
                for i in range(len(params['mean'])):
                    samples = np.random.normal(
                        params['mean'][i],
                        params['std'][i],
                        n_samples // len(params['mean'])
                    )
                    data.extend(samples)
                features.append(data)
            
            # Fit GMM to the training data
            training_data = np.array(features).T
            pattern['gmm'].fit(training_data)
    
    def generate_attack_sample(self, attack_type):
        """Generate a realistic attack sample using GMM"""
        pattern = self.attack_patterns[attack_type]
        
        # Generate base features using GMM
        features, _ = pattern['gmm'].sample(1)
        features = features[0]
        
        # Create sample with all features
        sample = {}
        for i, (feature, params) in enumerate(pattern['features'].items()):
            sample[feature] = abs(features[i])  # Ensure positive values
        
        return sample

def generate_test_traffic(n_samples=100):
    """Generate test network traffic with realistic attack patterns"""
    # Initialize attack pattern generator
    attack_gen = AttackPatternGenerator()
    
    # Create base features for all samples
    base_features = {
        ' Flow Duration': np.zeros(n_samples),
        ' Total Fwd Packets': np.zeros(n_samples),
        ' Total Backward Packets': np.zeros(n_samples),
        ' Fwd Packet Length Mean': np.zeros(n_samples),
        ' Bwd Packet Length Mean': np.zeros(n_samples),
        ' Fwd Packet Length Std': np.zeros(n_samples),
        ' Bwd Packet Length Std': np.zeros(n_samples),
        'Flow Bytes/s': np.zeros(n_samples),
        ' Flow Packets/s': np.zeros(n_samples),
        ' Destination Port': np.zeros(n_samples),
        'FIN Flag Count': np.zeros(n_samples),
        ' SYN Flag Count': np.zeros(n_samples),
        ' RST Flag Count': np.zeros(n_samples),
        ' PSH Flag Count': np.zeros(n_samples),
        ' ACK Flag Count': np.zeros(n_samples),
        ' URG Flag Count': np.zeros(n_samples),
        'Fwd Packets/s': np.zeros(n_samples),
        ' Bwd Packets/s': np.zeros(n_samples),
        ' Average Packet Size': np.zeros(n_samples),
        ' Avg Fwd Segment Size': np.zeros(n_samples),
        ' Avg Bwd Segment Size': np.zeros(n_samples),
        'Subflow Fwd Packets': np.zeros(n_samples),
        ' Subflow Fwd Bytes': np.zeros(n_samples),
        ' Subflow Bwd Packets': np.zeros(n_samples),
        ' Subflow Bwd Bytes': np.zeros(n_samples),
        ' Flow IAT Mean': np.zeros(n_samples),
        ' Flow IAT Std': np.zeros(n_samples),
        ' Flow IAT Max': np.zeros(n_samples),
        ' Flow IAT Min': np.zeros(n_samples),
        ' Fwd IAT Mean': np.zeros(n_samples),
        ' Fwd IAT Std': np.zeros(n_samples),
        ' Bwd IAT Mean': np.zeros(n_samples),
        ' Bwd IAT Std': np.zeros(n_samples),
        'Active Mean': np.zeros(n_samples),
        ' Active Std': np.zeros(n_samples),
        ' Active Max': np.zeros(n_samples),
        ' Active Min': np.zeros(n_samples),
        'Idle Mean': np.zeros(n_samples),
        ' Idle Std': np.zeros(n_samples),
        ' Idle Max': np.zeros(n_samples),
        ' Idle Min': np.zeros(n_samples),
        'Init_Win_bytes_forward': np.zeros(n_samples),
        ' Init_Win_bytes_backward': np.zeros(n_samples),
        'Flow_Complexity': np.zeros(n_samples),
        'Attack_Surface': np.zeros(n_samples),
        'Connection_Behavior': np.zeros(n_samples),
        'SYN_to_ACK_Ratio': np.zeros(n_samples),
        'Fwd_to_Bwd_Ratio': np.zeros(n_samples),
        'Bytes_per_Packet': np.zeros(n_samples),
        'Packet_Size_Std': np.zeros(n_samples),
        'IAT_Std': np.zeros(n_samples)
    }
    
    # Create DataFrame
    df = pd.DataFrame(base_features)
    
    # Add labels with 30% attack traffic
    attack_types = ['DoS Hulk', 'DDoS', 'PortScan', 'FTP-Patator', 'SSH-Patator']
    labels = ['BENIGN'] * n_samples
    attack_indices = np.random.choice(n_samples, size=int(n_samples * 0.3), replace=False)
    
    for idx in attack_indices:
        attack_type = np.random.choice(attack_types)
        labels[idx] = attack_type
        
        # Generate attack sample
        attack_sample = attack_gen.generate_attack_sample(attack_type)
        
        # Update base features with attack pattern
        for feature, value in attack_sample.items():
            df.at[idx, feature] = value
            
        # Set additional attack-specific features
        if attack_type == 'DoS Hulk':
            df.at[idx, ' SYN Flag Count'] = 1
            df.at[idx, ' Total Fwd Packets'] = np.random.randint(50, 100)
            df.at[idx, ' Total Backward Packets'] = np.random.randint(50, 100)
        elif attack_type == 'PortScan':
            df.at[idx, ' Destination Port'] = np.random.randint(1, 65535)
            df.at[idx, ' SYN Flag Count'] = 1
            df.at[idx, ' RST Flag Count'] = 1
        elif attack_type == 'DDoS':
            df.at[idx, ' SYN Flag Count'] = 1
            df.at[idx, ' Total Fwd Packets'] = np.random.randint(100, 200)
            df.at[idx, ' Total Backward Packets'] = np.random.randint(100, 200)
            df.at[idx, ' ACK Flag Count'] = 0
        elif attack_type in ['FTP-Patator', 'SSH-Patator']:
            df.at[idx, ' Total Fwd Packets'] = np.random.randint(2, 4)
            df.at[idx, ' Total Backward Packets'] = np.random.randint(1, 2)
            df.at[idx, ' PSH Flag Count'] = 1
            df.at[idx, ' ACK Flag Count'] = 1
            
        # Update derived features
        df.at[idx, 'SYN_to_ACK_Ratio'] = np.clip(
            df.at[idx, ' SYN Flag Count'] / (df.at[idx, ' ACK Flag Count'] + 1), 0, 100)
        df.at[idx, 'Fwd_to_Bwd_Ratio'] = np.clip(
            df.at[idx, ' Total Fwd Packets'] / (df.at[idx, ' Total Backward Packets'] + 1), 0, 100)
        df.at[idx, 'Bytes_per_Packet'] = np.clip(
            df.at[idx, 'Flow Bytes/s'] / (df.at[idx, ' Flow Packets/s'] + 1), 0, 10000)
        
        # Update IAT features
        df.at[idx, ' Fwd IAT Mean'] = df.at[idx, ' Flow IAT Mean']
        df.at[idx, ' Bwd IAT Mean'] = df.at[idx, ' Flow IAT Mean']
        df.at[idx, ' Fwd IAT Std'] = df.at[idx, ' Flow IAT Std']
        df.at[idx, ' Bwd IAT Std'] = df.at[idx, ' Flow IAT Std']
        
        # Flow Complexity
        df.at[idx, 'Flow_Complexity'] = np.clip(
            (df.at[idx, ' Flow IAT Std'] * df.at[idx, ' Flow Packets/s']) / 
            (df.at[idx, ' Flow Duration'] + 1), 0, 1000)
        
        # Attack Surface
        df.at[idx, 'Attack_Surface'] = np.clip(
            (df.at[idx, ' SYN Flag Count'] + df.at[idx, ' RST Flag Count']) * 
            df.at[idx, ' Flow Packets/s'], 0, 1000)
        
        # Connection Behavior
        df.at[idx, 'Connection_Behavior'] = np.clip(
            (df.at[idx, ' Flow IAT Mean'] * df.at[idx, ' Flow Packets/s']) / 
            (df.at[idx, ' Flow Duration'] + 1), 0, 1000)
    
    df[' Label'] = labels
    return df

def main():
    """Main test function"""
    try:
        logger.info("Starting model testing...")
        
        # Initialize model
        model = NetworkIntrusionDetector()
        
        # Generate test traffic
        logger.info("Generating test traffic patterns...")
        raw_test_data = generate_test_traffic()
        
        # Get predictions with probabilities
        predictions = model.predict(raw_test_data)
        probabilities = model.predict_proba(raw_test_data)
        
        # Calculate metrics
        actual = (raw_test_data[' Label'] != 'BENIGN').astype(int)
        accuracy = (predictions == actual).mean()
        
        # Print results
        logger.info("-" * 50)
        logger.info("Test Results:")
        logger.info("-" * 50)
        logger.info(f"Total Flows Tested: {len(raw_test_data)}")
        logger.info(f"Normal Flows: {(raw_test_data[' Label'] == 'BENIGN').sum()}")
        logger.info(f"Attack Flows: {(raw_test_data[' Label'] != 'BENIGN').sum()}")
        logger.info(f"Model Accuracy: {accuracy:.2%}")
        
        # Print detailed results for attacks
        logger.info("\nDetailed Results for Attacks:")
        logger.info("-" * 50)
        for i, (pred, prob, true_label) in enumerate(zip(predictions, probabilities, raw_test_data[' Label'])):
            if true_label != 'BENIGN' or pred == 1:
                result = "Correct" if (pred == (true_label != 'BENIGN')) else "Incorrect"
                logger.info(f"Flow {i+1}: Predicted {'Attack' if pred else 'Normal'} "
                           f"(Confidence: {prob[1]:.2%}), Actual: {true_label}, Result: {result}")
        
    except Exception as e:
        logger.error(f"Error during testing: {str(e)}")
        raise

if __name__ == "__main__":
    main()
