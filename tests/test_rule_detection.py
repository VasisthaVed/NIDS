"""
Test rule-based threat detection
"""
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import logging
import time
from src.packet_capture import PacketCapture
from src.threat_detector import ThreatDetector
from queue import Queue, Empty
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
    total_processed = 0
    threats_detected = 0
    
    logger.info("Starting packet processing thread...")
    
    while not stop_event.is_set() or not packet_queue.empty():
        try:
            # Get packet from queue with timeout
            packet = packet_queue.get(timeout=1)
            packets.append(packet)
            total_processed += 1
            
            # Process packets in batches of 10
            if len(packets) >= 10:
                logger.debug(f"Processing batch of {len(packets)} packets...")
                results = detector.detect_threats(packets)
                for result in results:
                    if result['is_threat']:
                        threats_detected += 1
                        logger.warning(f"Threat detected! Score: {result['threat_score']:.3f}")
                        logger.warning(f"Details: {result['src_ip']}:{result.get('src_port', '?')} -> "
                                     f"{result['dst_ip']}:{result.get('dst_port', '?')} "
                                     f"({result['protocol']})")
                        logger.warning(f"Features: {result['features']}")
                packets = []
                
                # Log progress every 100 packets
                if total_processed % 100 == 0:
                    logger.info(f"Processed {total_processed} packets, detected {threats_detected} threats")
                
        except Empty:
            continue
        except Exception as e:
            logger.error(f"Error processing packets: {e}")
    
    logger.info(f"Packet processing complete. Total processed: {total_processed}, "
               f"Threats detected: {threats_detected}")

def main():
    """Run rule-based detection test"""
    try:
        # Initialize components
        logger.info("Initializing NIDS components...")
        packet_queue = Queue()
        stop_event = threading.Event()
        
        # Initialize packet capture in mock mode
        capture = PacketCapture(packet_queue=packet_queue, mock_mode=True)
        
        # Initialize threat detector (no model, will use rule-based detection)
        detector = ThreatDetector()
        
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
        logger.error(f"Error in rule-based detection test: {e}")
        raise

if __name__ == "__main__":
    main()
