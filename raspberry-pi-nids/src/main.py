import argparse
import logging
import threading
import queue
from packet_capture import PacketCapture
from feature_extraction import FeatureExtractor
from threat_detector import ThreatDetector
from utils import setup_logging

def parse_args():
    parser = argparse.ArgumentParser(description='ML-based Network Intrusion Detection System')
    parser.add_argument('--interface', required=True, help='Network interface to monitor')
    parser.add_argument('--log-level', default='INFO', help='Logging level')
    parser.add_argument('--model-path', default='models/trained_model.pkl', help='Path to trained model')
    parser.add_argument('--scaler-path', default='models/scaler.pkl', help='Path to trained scaler')
    parser.add_argument('--db-path', default='logs/detection_logs.db', help='Path to logs database')
    return parser.parse_args()

def main():
    args = parse_args()
    logger = setup_logging(args.log_level)
    packet_capture = None
    capture_thread = None
    
    try:
        # Initialize components
        packet_queue = queue.Queue()
        packet_capture = PacketCapture(args.interface, packet_queue)
        feature_extractor = FeatureExtractor()
        threat_detector = ThreatDetector(args.model_path, args.scaler_path, args.db_path)
        
        # Start packet capture in a separate thread
        packet_capture.start()
        
        logger.info(f"Started monitoring on interface {args.interface}")
        
        while True:
            try:
                # Get packet from queue
                packet_info = packet_queue.get(timeout=1)
                
                # Extract features
                features_df = feature_extractor.extract_live_features(packet_info)
                
                # Detect threats
                if features_df is not None and not features_df.empty:
                    result = threat_detector.detect_threats(features_df, packet_info)
                    if result and result.get('threat_detected'):
                        logger.warning(
                            f"Threat detected! Type: {result['type']}, "
                            f"Source IP: {result['source_ip']}, "
                            f"Confidence: {result['confidence']:.2f}"
                        )
                        
            except queue.Empty:
                continue
                
    except KeyboardInterrupt:
        logger.info("Stopping NIDS...")
        if packet_capture:
            packet_capture.stop()
        if capture_thread:
            capture_thread.join()
        logger.info("NIDS stopped successfully")
        
    except Exception as e:
        logger.error(f"Error in main loop: {str(e)}")
        if packet_capture:
            packet_capture.stop()
        if capture_thread:
            capture_thread.join()
        raise

if __name__ == "__main__":
    main()
