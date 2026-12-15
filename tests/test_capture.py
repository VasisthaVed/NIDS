"""
Simple test script for packet capture
"""
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import logging
import time
from src.packet_capture import PacketCapture

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def main():
    """Test packet capture functionality"""
    try:
        # Initialize packet capture in mock mode
        logger.info("Initializing packet capture in mock mode...")
        capture = PacketCapture(mock_mode=True)
        
        # Capture packets for 10 seconds
        logger.info("Starting packet capture...")
        start_time = time.time()
        total_packets = 0
        
        while time.time() - start_time < 10:
            packets = capture.capture(timeout=1, max_packets=10)
            if packets:
                total_packets += len(packets)
                # Log some details about the packets
                for packet in packets:
                    if packet.haslayer('IP'):
                        logger.info(f"Captured packet: {packet['IP'].src} -> {packet['IP'].dst}")
            
        # Print statistics
        logger.info(f"Test complete. Total packets captured: {total_packets}")
        logger.info(f"Statistics: {capture.get_stats()}")
        
    except Exception as e:
        logger.error(f"Error: {str(e)}")

if __name__ == "__main__":
    main()
