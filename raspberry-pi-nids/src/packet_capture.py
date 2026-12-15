"""
Network packet capture module using Scapy

This module handles network packet capture using Scapy library.
It supports both real packet capture and mock packet generation for testing.

Author: Vasistha Ved
Created: February 2025
License: MIT
"""

import logging
from scapy.all import sniff, IP, TCP, UDP, conf, Ether, Raw, ICMP
from queue import Queue
from typing import List, Optional, Dict
import netifaces
import time
import ctypes
import sys
import os
import random
import threading
from collections import defaultdict
import psutil
from threading import Event
import threading

def setup_logging(name):
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger

def is_admin():
    """Check if the script is running with admin privileges"""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False

class PacketCapture:
    """Captures network packets using Scapy"""
    
    def __init__(self, interface=None, mock_mode=False, callback=None):
        """Initialize packet capture
        
        Args:
            interface: Network interface to capture packets from
            mock_mode: If True, generate mock packets instead of real capture
            callback: Callback function to process captured packets
        """
        # Set up logging first
        self.logger = setup_logging(__name__)
        
        self.interface = interface
        self.mock_mode = mock_mode
        self.callback = callback
        self.stop_flag = Event()
        self.capture_thread = None
        self.packet_queue = Queue()
        
        # Initialize statistics
        self.stats = defaultdict(int)
        self.src_packet_counts = defaultdict(int)
        self.last_cleanup = time.time()
        self.cleanup_interval = 60
        
        if not mock_mode:
            # Check for admin privileges
            if not is_admin():
                self.logger.error("Admin privileges required for packet capture")
                raise PermissionError("Admin privileges required for packet capture")
            
            # Validate interface
            if interface:
                available_interfaces = self._get_available_interfaces()
                if interface not in available_interfaces:
                    raise ValueError(f"Interface {interface} not found. Available interfaces: {', '.join(available_interfaces)}")
                
                # Configure Scapy for the interface
                conf.sniff_promisc = True
                conf.iface = interface
                self.logger.info(f"Configured packet capture for interface: {interface}")
            else:
                available_interfaces = self._get_available_interfaces()
                if not available_interfaces:
                    raise ValueError("No network interfaces available")
                self.interface = available_interfaces[0]
                self.logger.info(f"Using default interface: {self.interface}")
    
    def _get_available_interfaces(self) -> List[str]:
        """Get list of available network interfaces"""
        try:
            # Get all network interfaces
            interfaces = []
            net_if_addrs = psutil.net_if_addrs()
            net_if_stats = psutil.net_if_stats()
            
            # Virtual interface patterns to exclude
            virtual_patterns = [
                'vmware', 'vm', 'virtual', 'veth', 'docker', 
                'bridge', 'lo', 'loop', 'null', 'vbox'
            ]
            
            for iface, addrs in net_if_addrs.items():
                # Check if interface is up
                if iface not in net_if_stats or not net_if_stats[iface].isup:
                    continue
                
                # Check for IPv4 address
                has_ipv4 = False
                for addr in addrs:
                    if addr.family == 2:  # AF_INET (IPv4)
                        has_ipv4 = True
                        break
                
                # Check if interface is not virtual
                is_virtual = any(pattern in iface.lower() for pattern in virtual_patterns)
                
                if has_ipv4 and not is_virtual:
                    interfaces.append(iface)
            
            # Only log if interfaces have changed
            if not hasattr(self, '_last_interfaces') or self._last_interfaces != interfaces:
                self.logger.debug(f"Available network interfaces: {interfaces}")
                self._last_interfaces = interfaces.copy()
            
            return interfaces
        except Exception as e:
            self.logger.error(f"Error getting network interfaces: {str(e)}")
            return []
    
    def start_capture(self):
        """Start packet capture"""
        if self.capture_thread and self.capture_thread.is_alive():
            self.logger.warning("Packet capture already running")
            return

        self.stop_flag.clear()
        
        if self.mock_mode:
            self.capture_thread = threading.Thread(target=self._start_mock_capture, args=(self.stop_flag,))
        else:
            # Use promisc mode and capture on all interfaces if none specified
            if not self.interface:
                self.interface = "any"
            
            self.logger.info(f"Starting capture on interface: {self.interface}")
            self.capture_thread = threading.Thread(
                target=lambda: sniff(
                    iface=self.interface,
                    prn=self._process_packet,
                    store=0,
                    stop_filter=lambda _: self.stop_flag.is_set()
                )
            )
        
        self.capture_thread.daemon = True
        self.capture_thread.start()
        self.logger.info("Packet capture started")

    def _process_packet(self, packet):
        """Process a captured packet and extract relevant information"""
        try:
            # Always process the raw packet first
            if self.callback:
                self.callback(packet)
            
            # Then extract information for our own stats
            if IP in packet:
                # Extract basic IP info
                packet_info = {
                    'timestamp': time.time(),
                    'src_ip': packet[IP].src,
                    'dst_ip': packet[IP].dst,
                    'protocol': packet[IP].proto,
                    'length': len(packet),
                }

                # Update internal stats
                self.stats["packets_processed"] += 1
                self.stats["bytes_processed"] += len(packet)
                
                return packet_info
            
            return None
            
        except Exception as e:
            self.logger.error(f"Error processing packet: {str(e)}")
            return None
    
    def stop_capture(self):
        """Stop packet capture"""
        try:
            self.stop_flag.set()
            
            if self.capture_thread and self.capture_thread.is_alive():
                self.capture_thread.join(timeout=2)
                if self.capture_thread.is_alive():
                    self.logger.warning("Capture thread did not stop gracefully")
            
            self.capture_thread = None
            self.logger.info("Packet capture stopped")
            
        except Exception as e:
            self.logger.error(f"Error stopping packet capture: {str(e)}")
            raise
    
    def _start_mock_capture(self, stop_flag: Event):
        """Start mock packet capture for testing"""
        self.logger.info("Starting mock packet capture")
        while not (stop_flag and stop_flag.is_set()):
            # Create a mock packet
            packet = IP(src="192.168.1.1", dst="192.168.1.2")/TCP(sport=12345, dport=80)
            if self.callback:
                self.callback(packet)
            time.sleep(0.1)  # Simulate packet delay
    
    def get_stats(self) -> dict:
        """Get capture statistics"""
        return dict(self.stats)
    
    def get_available_interfaces(self) -> List[str]:
        """Get list of available network interfaces"""
        if self.mock_mode:
            return ["mock0"]
            
        try:
            interfaces = netifaces.interfaces()
            if not interfaces:
                self.logger.error("No network interfaces found")
                return []
            return interfaces
        except Exception as e:
            self.logger.error(f"Error getting interfaces: {e}")
            return []
