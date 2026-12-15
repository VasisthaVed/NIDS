"""
DDoS Attack Simulator for Testing NIDS
"""

import socket
import threading
import time
import random
import logging
from typing import Optional

class DDoSSimulator:
    """Simulates a DDoS attack for testing the NIDS"""
    
    def __init__(self, target_ip: str = "127.0.0.1", target_port: int = 80):
        self.target_ip = target_ip
        self.target_port = target_port
        self.stop_event = threading.Event()
        self.logger = logging.getLogger(__name__)
        
        # Attack parameters
        self.num_threads = 10
        self.packet_size = 1024
        self.threads = []
    
    def _send_packets(self):
        """Send packets to target"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        
        while not self.stop_event.is_set():
            try:
                # Generate random payload
                payload = random.randbytes(self.packet_size)
                
                # Send packet
                sock.sendto(payload, (self.target_ip, self.target_port))
                
                # Small delay to prevent overwhelming the system
                time.sleep(0.001)
                
            except Exception as e:
                self.logger.error(f"Error sending packet: {e}")
                break
        
        sock.close()
    
    def start_attack(self, duration: Optional[int] = None):
        """
        Start the DDoS attack simulation
        
        Args:
            duration: Attack duration in seconds. If None, runs until stop_attack is called.
        """
        self.logger.info(f"Starting DDoS simulation against {self.target_ip}:{self.target_port}")
        
        # Create and start threads
        for _ in range(self.num_threads):
            thread = threading.Thread(target=self._send_packets)
            thread.daemon = True
            thread.start()
            self.threads.append(thread)
        
        if duration:
            time.sleep(duration)
            self.stop_attack()
    
    def stop_attack(self):
        """Stop the DDoS attack simulation"""
        self.logger.info("Stopping DDoS simulation")
        self.stop_event.set()
        
        # Wait for all threads to finish
        for thread in self.threads:
            thread.join()
        
        self.threads = []
        self.stop_event.clear()
