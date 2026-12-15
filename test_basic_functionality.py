#!/usr/bin/env python3
"""
Basic functionality test for NIDS system
"""

import sys
import os
import time
import logging

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def test_imports():
    """Test if all required modules can be imported"""
    print("Testing imports...")
    
    try:
        from src.utils import setup_logging, is_admin, format_bytes
        print("✓ Utils module imported successfully")
    except ImportError as e:
        print(f"✗ Failed to import utils: {e}")
        return False
    
    try:
        from src.packet_capture import PacketCapture
        print("✓ PacketCapture module imported successfully")
    except ImportError as e:
        print(f"✗ Failed to import PacketCapture: {e}")
        return False
    
    try:
        from src.threat_detector import ThreatDetector
        print("✓ ThreatDetector module imported successfully")
    except ImportError as e:
        print(f"✗ Failed to import ThreatDetector: {e}")
        return False
    
    try:
        from src.network_monitor import NetworkMonitor
        print("✓ NetworkMonitor module imported successfully")
    except ImportError as e:
        print(f"✗ Failed to import NetworkMonitor: {e}")
        return False
    
    return True

def test_admin_privileges():
    """Test admin privileges"""
    print("\nTesting admin privileges...")
    
    from src.utils import is_admin
    
    if is_admin():
        print("✓ Running with administrator privileges")
        return True
    else:
        print("⚠ Not running with administrator privileges")
        print("  Real packet capture will not work, but mock mode is available")
        return False

def test_packet_capture_mock():
    """Test packet capture in mock mode"""
    print("\nTesting packet capture (mock mode)...")
    
    try:
        from src.packet_capture import PacketCapture
        
        # Test mock mode (doesn't require admin)
        capture = PacketCapture(mock_mode=True)
        print("✓ PacketCapture initialized in mock mode")
        
        # Test interface detection
        interfaces = capture.get_available_interfaces()
        print(f"✓ Available interfaces: {interfaces}")
        
        return True
        
    except Exception as e:
        print(f"✗ PacketCapture test failed: {e}")
        return False

def test_threat_detector():
    """Test threat detector"""
    print("\nTesting threat detector...")
    
    try:
        from src.threat_detector import ThreatDetector
        from scapy.all import IP, TCP
        
        # Initialize detector
        detector = ThreatDetector()
        print("✓ ThreatDetector initialized")
        
        # Create a test packet
        packet = IP(src="192.168.1.100", dst="192.168.1.1")/TCP(sport=12345, dport=80, flags="S")
        
        # Extract features
        features = detector.extract_features(packet)
        print(f"✓ Features extracted: {len(features)} features")
        
        # Test threat detection
        threat_score = detector.detect_threat(features)
        print(f"✓ Threat detection works, score: {threat_score:.3f}")
        
        return True
        
    except Exception as e:
        print(f"✗ ThreatDetector test failed: {e}")
        return False

def test_models():
    """Test if ML models are available"""
    print("\nTesting ML models...")
    
    models_dir = "models"
    required_files = [
        "nids_model.pkl",
        "scaler.joblib", 
        "feature_columns.json"
    ]
    
    all_present = True
    for file in required_files:
        path = os.path.join(models_dir, file)
        if os.path.exists(path):
            print(f"✓ Found {file}")
        else:
            print(f"✗ Missing {file}")
            all_present = False
    
    if all_present:
        print("✓ All required model files are present")
        
        # Test loading models
        try:
            from src.threat_detector import ThreatDetector
            detector = ThreatDetector(
                model_path="models/nids_model.pkl",
                scaler_path="models/scaler.joblib",
                feature_columns_path="models/feature_columns.json"
            )
            print("✓ Models loaded successfully")
            return True
        except Exception as e:
            print(f"✗ Failed to load models: {e}")
            return False
    else:
        print("⚠ Some model files are missing, will use rule-based detection")
        return False

def test_network_monitor():
    """Test network monitor"""
    print("\nTesting network monitor...")
    
    try:
        from src.network_monitor import NetworkMonitor
        
        # Get available interfaces
        monitor = NetworkMonitor()
        interfaces = monitor.get_available_interfaces()
        print(f"✓ NetworkMonitor initialized, found {len(interfaces)} interfaces")
        
        if interfaces:
            print(f"  Available interfaces: {', '.join(interfaces)}")
        else:
            print("  No network interfaces found")
        
        return True
        
    except Exception as e:
        print(f"✗ NetworkMonitor test failed: {e}")
        return False

def main():
    """Run all tests"""
    print("NIDS System Basic Functionality Test")
    print("=" * 40)
    
    tests = [
        ("Import Test", test_imports),
        ("Admin Privileges", test_admin_privileges),
        ("Packet Capture (Mock)", test_packet_capture_mock),
        ("Threat Detector", test_threat_detector),
        ("ML Models", test_models),
        ("Network Monitor", test_network_monitor)
    ]
    
    results = []
    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"✗ {test_name} failed with exception: {e}")
            results.append((test_name, False))
    
    print("\n" + "=" * 40)
    print("Test Results Summary:")
    print("=" * 40)
    
    passed = 0
    for test_name, result in results:
        status = "PASS" if result else "FAIL"
        print(f"{test_name:20} : {status}")
        if result:
            passed += 1
    
    print(f"\nPassed: {passed}/{len(results)} tests")
    
    if passed == len(results):
        print("\n🎉 All tests passed! The NIDS system is ready to use.")
    elif passed >= len(results) - 2:
        print("\n✅ Most tests passed. The system should work with minor limitations.")
    else:
        print("\n⚠️  Several tests failed. Please check the issues above.")
    
    return passed == len(results)

if __name__ == "__main__":
    main()