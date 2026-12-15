import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import logging
import time
from src.network_monitor import NetworkMonitor
from src.threat_detector import ThreatDetector
from src.packet_capture import PacketCapture
from src.feature_extraction import FeatureExtractor
import threading
import queue
import pandas as pd
from typing import Optional
from scapy.all import IP, TCP, UDP
import traceback

# Configure logging - reduce verbosity
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Suppress scapy warnings
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

class LiveDetectionTest:
    def __init__(self):
        try:
            self.packet_queue = queue.Queue()
            self.feature_queue = queue.Queue()
            self.stop_event = threading.Event()
            
            # Get available interfaces
            temp_capture = PacketCapture()
            interfaces = temp_capture.get_available_interfaces()
            if not interfaces:
                raise RuntimeError("No network interfaces available")
            
            interface = interfaces[0]
            logger.info(f"Using interface: {interface}")
            
            # Initialize components
            self.packet_capture = PacketCapture(interface=interface, packet_queue=self.packet_queue)
            self.feature_extractor = FeatureExtractor()
            self.threat_detector = ThreatDetector()
            
            # Statistics
            self.total_packets = 0
            self.threats_detected = 0
            self.start_time = None
            self.error_count = 0
            self.MAX_ERRORS = 10  # Only log first 10 errors
            
        except Exception as e:
            logger.error(f"Initialization error: {str(e)}")
            raise
    
    def _should_log_error(self):
        """Determine if we should log this error"""
        if self.error_count < self.MAX_ERRORS:
            self.error_count += 1
            return True
        elif self.error_count == self.MAX_ERRORS:
            self.error_count += 1
            logger.warning("Maximum error count reached. Suppressing further errors.")
        return False
    
    def capture_packets(self):
        """Capture network packets and put them in queue"""
        logger.info("Starting packet capture...")
        self.start_time = time.time()
        
        while not self.stop_event.is_set():
            try:
                packets = self.packet_capture.capture(timeout=1, max_packets=10)
                
                for packet in packets:
                    try:
                        packet_info = self._extract_packet_info(packet)
                        if packet_info:
                            self.packet_queue.put(packet_info)
                            self.total_packets += 1
                    except Exception as e:
                        if self._should_log_error():
                            logger.error(f"Packet processing error: {str(e)}")
                        
            except Exception as e:
                if self._should_log_error():
                    logger.error(f"Packet capture error: {str(e)}")
                time.sleep(1)
    
    def _extract_packet_info(self, packet) -> Optional[dict]:
        """Extract relevant information from a packet"""
        try:
            if IP not in packet:
                return None
            
            duration = int((time.time() - self.start_time) * 1000)
            packet_len = len(packet)
            
            # Basic packet info
            info = {
                'dur': duration,
                'proto': packet[IP].proto,
                'service': 'other',
                'state': 'CON',
                'spkts': 1,
                'dpkts': 0,
                'sbytes': packet_len,
                'dbytes': 0,
                'rate': 1000/duration if duration > 0 else 0,
                'sttl': packet[IP].ttl,
                'dttl': 0,
                'sload': packet_len/duration if duration > 0 else 0,
                'dload': 0,
                'sloss': 0,
                'dloss': 0,
                'sinpkt': duration,
                'dinpkt': 0,
                'sjit': 0,
                'djit': 0,
                'swin': 0,
                'stcpb': 0,
                'dtcpb': 0,
                'dwin': 0,
                'tcprtt': 0,
                'synack': 0,
                'ackdat': 0,
                'smean': packet_len,
                'dmean': 0,
                'trans_depth': 0,
                'response_body_len': 0,
                'ct_srv_src': 1,
                'ct_state_ttl': 1,
                'ct_dst_ltm': 1,
                'ct_src_dport_ltm': 1,
                'ct_dst_sport_ltm': 1,
                'ct_dst_src_ltm': 1,
                'is_ftp_login': 0,
                'ct_ftp_cmd': 0,
                'ct_flw_http_mthd': 0,
                'ct_src_ltm': 1,
                'ct_srv_dst': 1,
                'is_sm_ips_ports': 0
            }
            
            # Add TCP-specific info
            if TCP in packet:
                info.update({
                    'service': 'tcp',
                    'state': 'CON' if packet[TCP].flags & 0x02 else 'EST',
                    'swin': packet[TCP].window,
                    'stcpb': len(packet[TCP]),
                    'dwin': 0,
                    'tcprtt': 0,
                    'synack': 1 if packet[TCP].flags & 0x12 else 0,
                    'ackdat': 1 if packet[TCP].flags & 0x10 else 0
                })
            
            # Add UDP-specific info
            elif UDP in packet:
                info.update({
                    'service': 'udp',
                    'state': 'CON'
                })
            
            return info
            
        except Exception as e:
            if self._should_log_error():
                logger.error(f"Feature extraction error: {str(e)}")
            return None
    
    def extract_features(self):
        """Extract features from captured packets"""
        logger.info("Starting feature extraction...")
        
        while not self.stop_event.is_set():
            try:
                packet_info = self.packet_queue.get(timeout=1)
                df = pd.DataFrame([packet_info])
                self.feature_queue.put(df)
                
            except queue.Empty:
                continue
            except Exception as e:
                if self._should_log_error():
                    logger.error(f"Feature extraction error: {str(e)}")
    
    def detect_threats(self):
        """Detect threats from extracted features"""
        logger.info("Starting threat detection...")
        
        while not self.stop_event.is_set():
            try:
                features = self.feature_queue.get(timeout=1)
                is_threat = self.threat_detector.predict(features)
                
                if is_threat:
                    self.threats_detected += 1
                    logger.warning("Threat detected!")
                    
            except queue.Empty:
                continue
            except Exception as e:
                if self._should_log_error():
                    logger.error(f"Threat detection error: {str(e)}")
    
    def run_test(self, duration=30):
        """Run the live detection test"""
        try:
            logger.info("Starting live detection test...")
            
            threads = [
                threading.Thread(target=self.capture_packets),
                threading.Thread(target=self.extract_features),
                threading.Thread(target=self.detect_threats)
            ]
            
            for thread in threads:
                thread.start()
            
            # Run for specified duration
            time.sleep(duration)
            
            # Stop all threads
            self.stop_event.set()
            
            # Wait for threads to finish
            for thread in threads:
                thread.join()
            
            # Print statistics
            logger.info(f"Test complete. Processed {self.total_packets} packets.")
            logger.info(f"Detected {self.threats_detected} potential threats.")
            
        except KeyboardInterrupt:
            logger.info("Test interrupted by user")
            self.stop_event.set()
            
        except Exception as e:
            logger.error(f"Test error: {str(e)}")
            self.stop_event.set()

def main():
    """Main function"""
    try:
        test = LiveDetectionTest()
        test.run_test(duration=30)
    except Exception as e:
        logger.error(f"Main error: {str(e)}")

if __name__ == "__main__":
    main()
