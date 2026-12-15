#!/usr/bin/env python3
"""
Test dashboard functionality
"""

import sys
import os
import time

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def test_dashboard_imports():
    """Test if dashboard can import all required modules"""
    print("Testing dashboard imports...")
    
    try:
        import streamlit as st
        print("✓ Streamlit imported successfully")
    except ImportError as e:
        print(f"✗ Failed to import streamlit: {e}")
        return False
    
    try:
        from src.network_monitor import NetworkMonitor
        print("✓ NetworkMonitor imported successfully")
    except ImportError as e:
        print(f"✗ Failed to import NetworkMonitor: {e}")
        return False
    
    try:
        from src.utils import format_bytes, setup_logging
        print("✓ Utils imported successfully")
    except ImportError as e:
        print(f"✗ Failed to import utils: {e}")
        return False
    
    return True

def test_network_monitor_mock():
    """Test NetworkMonitor in mock mode"""
    print("\nTesting NetworkMonitor in mock mode...")
    
    try:
        from src.network_monitor import NetworkMonitor
        
        # Initialize in mock mode
        monitor = NetworkMonitor(mock_mode=True)
        print("✓ NetworkMonitor initialized in mock mode")
        
        # Test starting monitoring
        monitor.start_monitoring()
        print("✓ Monitoring started successfully")
        
        # Let it run for a few seconds
        time.sleep(3)
        
        # Check if it's running
        if monitor.is_running():
            print("✓ Monitoring is active")
        else:
            print("✗ Monitoring is not active")
            return False
        
        # Get some stats
        stats = monitor.stats
        print(f"✓ Stats collected: {stats.get('packets_processed', 0)} packets processed")
        
        # Stop monitoring
        monitor.stop_monitoring()
        print("✓ Monitoring stopped successfully")
        
        return True
        
    except Exception as e:
        print(f"✗ NetworkMonitor mock test failed: {e}")
        return False

def main():
    """Run dashboard tests"""
    print("NIDS Dashboard Test")
    print("=" * 30)
    
    tests = [
        ("Dashboard Imports", test_dashboard_imports),
        ("NetworkMonitor Mock", test_network_monitor_mock)
    ]
    
    results = []
    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"✗ {test_name} failed with exception: {e}")
            results.append((test_name, False))
    
    print("\n" + "=" * 30)
    print("Test Results:")
    print("=" * 30)
    
    passed = 0
    for test_name, result in results:
        status = "PASS" if result else "FAIL"
        print(f"{test_name:20} : {status}")
        if result:
            passed += 1
    
    print(f"\nPassed: {passed}/{len(results)} tests")
    
    if passed == len(results):
        print("\n🎉 Dashboard tests passed! You can run the dashboard.")
        print("\nTo start the dashboard, run:")
        print("streamlit run src/dashboard.py")
    else:
        print("\n⚠️ Some dashboard tests failed.")
    
    return passed == len(results)

if __name__ == "__main__":
    main()