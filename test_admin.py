#!/usr/bin/env python3
"""
Test admin privileges and packet capture capabilities
"""

import sys
import os
import ctypes

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def is_admin():
    """Check if running as administrator"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False

def test_packet_capture_real():
    """Test real packet capture"""
    print("Testing real packet capture...")
    
    if not is_admin():
        print("✗ Not running as administrator - cannot test real packet capture")
        print("  To test real packet capture:")
        print("  1. Install Npcap from https://npcap.com/")
        print("  2. Run this script as administrator")
        return False
    
    try:
        from src.packet_capture import PacketCapture
        
        # Try to initialize real packet capture
        capture = PacketCapture(mock_mode=False)
        print("✓ Real packet capture initialized")
        
        # Get available interfaces
        interfaces = capture.get_available_interfaces()
        print(f"✓ Found {len(interfaces)} real interfaces: {interfaces}")
        
        return True
        
    except Exception as e:
        print(f"✗ Real packet capture failed: {e}")
        print("  You may need to install Npcap: https://npcap.com/")
        return False

def main():
    print("NIDS Admin and Packet Capture Test")
    print("=" * 40)
    
    print(f"Running as administrator: {is_admin()}")
    
    if is_admin():
        print("✓ Administrator privileges detected")
        test_packet_capture_real()
    else:
        print("⚠ Not running as administrator")
        print("\nTo run with admin privileges:")
        print("1. Open PowerShell as Administrator")
        print("2. Navigate to this directory")
        print("3. Activate virtual environment: .venv\\Scripts\\Activate.ps1")
        print("4. Run: python test_admin.py")
        print("\nFor packet capture, you also need Npcap:")
        print("- Download from: https://npcap.com/")
        print("- Install with WinPcap compatibility mode")
    
    print("\nCurrent system can use:")
    print("✓ Mock mode packet capture (for testing)")
    print("✓ Rule-based threat detection")
    print("✓ ML-based threat detection")
    print("✓ Dashboard interface")

if __name__ == "__main__":
    main()