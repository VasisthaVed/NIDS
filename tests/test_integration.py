"""
Integration test for NIDS system
"""
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import logging
import time
from src.packet_capture import PacketCapture
from src.threat_detector import ThreatDetector
from queue import Queue
import threading

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def process_packets(packet_queue: Queue, detector: ThreatDetector, stop_event: threading.Event):
    """Process packets from queue and detect threats"""
    packets = []
    while not stop_event.is_set() or not packet_queue.empty():
        try:
            # Get packet from queue with timeout
            packet = packet_queue.get(timeout=1)
            packets.append(packet)
            
            # Process packets in batches of 10
            if len(packets) >= 10:
                results = detector.detect_threats(packets)
                for result in results:
                    if result['is_threat']:
                        logger.warning(f"Threat detected! Score: {result['threat_score']:.3f}")
                        logger.warning(f"Details: {result['src_ip']}:{result.get('src_port', '?')} -> "
                                     f"{result['dst_ip']}:{result.get('dst_port', '?')} "
                                     f"({result['protocol']})")
                packets = []
                
        except Queue.Empty:
            continue
        except Exception as e:
            logger.error(f"Error processing packets: {e}")

def main():
    """Run integration test"""
    try:
        # Initialize components
        logger.info("Initializing NIDS components...")
        packet_queue = Queue()
        stop_event = threading.Event()
        
        # Initialize packet capture in mock mode
        capture = PacketCapture(packet_queue=packet_queue, mock_mode=True)
        
        # Initialize threat detector
        model_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'models')
        detector = ThreatDetector(
            model_path=os.path.join(model_dir, 'nids_model.pkl'),
            scaler_path=os.path.join(model_dir, 'scaler.joblib'),
            feature_columns_path=os.path.join(model_dir, 'feature_columns.json')
        )
        
        # Start packet processing thread
        process_thread = threading.Thread(
            target=process_packets,
            args=(packet_queue, detector, stop_event)
        )
        process_thread.start()
        
        # Capture and analyze packets for 30 seconds
        logger.info("Starting packet capture and analysis...")
        start_time = time.time()
        total_packets = 0
        
        while time.time() - start_time < 30:
            packets = capture.capture(timeout=1, max_packets=10)
            if packets:
                total_packets += len(packets)
                for packet in packets:
                    packet_queue.put(packet)
            
        # Clean shutdown
        logger.info("Stopping packet capture...")
        stop_event.set()
        process_thread.join()
        
        # Print final statistics
        logger.info(f"Test complete. Total packets captured: {total_packets}")
        logger.info(f"Packet capture statistics: {capture.get_stats()}")
        
    except Exception as e:
        logger.error(f"Error in integration test: {e}")
        raise

if __name__ == "__main__":
    main()
