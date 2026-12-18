> **Archived (2026-12-18).** Early imported prototype, kept read-only for reference. Model weights are not included in this repo (the `models/` paths below are not shipped - you would need to train/provide your own). Current work: [mcpflight](https://github.com/VasisthaVed/mcpflight) and [siftsec](https://github.com/VasisthaVed/siftsec).

# Network Intrusion Detection System (NIDS)

A machine learning-based network security monitoring tool that detects and analyzes potential cyber threats in real-time.

## Features

- Real-time packet capture and analysis
- Machine learning-based threat detection using XGBoost
- Rule-based fallback detection
- Support for both TCP and UDP traffic
- Extensive feature extraction (42 network flow features)
- Mock packet generation for testing without admin privileges
- Multi-threaded processing for better performance
- Comprehensive logging and error handling

## Components

### 1. Packet Capture (`src/packet_capture.py`)
- Network packet interception using Scapy
- Supports both real and mock packet capture
- Dynamic network interface detection
- Robust error handling
- Packet statistics tracking

### 2. Feature Extraction (Built into Threat Detector)
- IP-based features
- TCP/UDP protocol features
- Payload analysis
- Traffic pattern features
- Entropy calculation

### 3. Threat Detection (`src/threat_detector.py`)
- ML model using XGBoost
- Configurable detection threshold
- Rule-based fallback detection
- Comprehensive threat scoring
- Detailed threat reporting

## Installation

1. Clone the repository
2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Testing Without Admin Privileges
Use the mock mode for testing without requiring administrator access:

```python
from src.packet_capture import PacketCapture
from src.threat_detector import ThreatDetector

# Initialize components in mock mode
capture = PacketCapture(mock_mode=True)
detector = ThreatDetector()

# Capture and analyze packets
packets = capture.capture(timeout=1, max_packets=10)
results = detector.detect_threats(packets)
```

### Production Use
For real network monitoring, run with administrator privileges:

```python
# Initialize with real packet capture
capture = PacketCapture()
detector = ThreatDetector(
    model_path='models/nids_model.pkl',
    scaler_path='models/scaler.joblib',
    feature_columns_path='models/feature_columns.json'
)
```

## Testing

The project includes several test scripts:

1. Basic Packet Capture Test:
```bash
python tests/test_capture.py
```

2. Threat Detection Test:
```bash
python tests/test_detector.py
```

3. Full Integration Test:
```bash
python tests/test_integration.py
```

## Project Structure
```
NIDS/
├── config/              # Configuration files
├── data/               # Training datasets
├── models/             # Trained ML models
├── src/                # Source code
│   ├── packet_capture.py
│   ├── threat_detector.py
│   └── train_nids_model.py
├── tests/              # Test files
│   ├── test_capture.py
│   ├── test_detector.py
│   └── test_integration.py
└── logs/               # Log files
```

## Model Performance

The latest trained model (as of 2025-02-16) achieves exceptional performance on the ISCX dataset:

- **Accuracy**: 99.91%
- **AUC Score**: 0.99996
- **Error Rate**: 0.00090

### Performance Metrics
```
              precision    recall  f1-score   support
Normal          1.00      1.00      1.00    454620
Attack          1.00      1.00      1.00    111529
```

The model shows strong performance in detecting various types of network attacks:
- DDoS Attacks
- Port Scanning
- Web Attacks
- Infiltration Attempts

### Feature Engineering
The model uses sophisticated feature engineering including:
- Network flow statistics
- Protocol-specific metrics
- Temporal patterns
- Behavioral indicators

## Testing the Model

### Using the Dashboard
1. Start the dashboard:
```bash
python src/dashboard.py
```

2. The dashboard will:
   - Load the trained model
   - Monitor network traffic in real-time
   - Display threat detection results
   - Show network statistics and visualizations

### Testing with Sample Traffic
1. To test with sample attack traffic:
```bash
python src/test_model.py
```

2. This will:
   - Generate test network traffic
   - Run detection using the trained model
   - Display detection results and metrics

### Real-time Monitoring
The dashboard provides:
- Real-time threat detection
- Network flow visualization
- Traffic pattern analysis
- Alert management

## Model Details

### Dataset
- Total Samples: 2,830,743
- Normal Traffic: 2,273,097 samples
- Attack Traffic: 557,646 samples
- Source: ISCX IDS 2017 Dataset

### Key Features
- SYN to ACK Ratio
- Forward to Backward Packet Ratio
- Bytes per Packet
- Flow Complexity
- Attack Surface
- Connection Behavior
- IAT (Inter-Arrival Time) Statistics

### Model Architecture
- Algorithm: XGBoost
- Feature Count: 76 engineered features
- Training Time: ~2 minutes on standard hardware

## Performance Metrics

- Model Accuracy: 99.99%
- Precision: 1.00
- Recall: 1.00
- ROC AUC: 0.9999

## Security Considerations

- Requires administrator privileges for real packet capture
- Handles sensitive network data
- Configurable threat detection threshold
- Fallback mechanisms for reliability
- Comprehensive error handling

## Limitations

- Performance varies by network interface
- Potential overhead in high-traffic environments
- Requires careful configuration for optimal performance
- Some features may require admin privileges

## Contributing

1. Fork the repository
2. Create your feature branch
3. Commit your changes
4. Push to the branch
5. Create a new Pull Request

## License

This project is licensed under the MIT License - see the LICENSE file for details.
