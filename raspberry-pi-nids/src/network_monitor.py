"""
Network monitoring module for NIDS.

Author: Vasistha Ved
Created: February 2025
"""

import os
from scapy.all import IP, TCP, UDP, ICMP, sniff
from collections import defaultdict
from datetime import datetime
import logging
from queue import Queue, Empty
from threading import Thread, Event
from typing import Dict, List, Optional, Tuple
import time
import psutil

from packet_capture import PacketCapture
from utils import setup_logging, is_admin, get_project_root

class NetworkMonitor:
    """Network monitoring class that coordinates packet capture and analysis"""
    
    def __init__(self, interface: str = None, mock_mode: bool = False):
        """Initialize NetworkMonitor"""
        self.interface = interface
        self.mock_mode = mock_mode
        self.logger = logging.getLogger('network_monitor')
        
        # Initialize components
        self.packet_capture = None
        self.analysis_thread = None
        self.stop_flag = Event()
        
        # Initialize statistics
        self.stats = {
            'start_time': time.time(),
            'packets_processed': 0,
            'bytes_processed': 0,
            'security_alerts': [],
            'src_ips': defaultdict(int),
            'dst_ips': defaultdict(int),
            'protocols': defaultdict(int),
            'port_stats': defaultdict(int),
            'active_connections': set(),
            'connection_history': []
        }
        
        # Initialize threat detection parameters
        self._init_threat_detection()
        
        try:
            # Get available interfaces
            self.available_interfaces = self.get_available_interfaces()
            
            if not self.interface and self.available_interfaces:
                self.interface = self._get_default_interface()
                self.logger.info(f"Using default interface: {self.interface}")
            
            # Initialize packet capture
            if self.interface or self.mock_mode:
                self.packet_capture = PacketCapture(
                    interface=self.interface,
                    callback=self.process_packet,
                    mock_mode=self.mock_mode
                )
            
            # Initialize models directory path
            models_dir = os.path.join(get_project_root(), 'models')
            os.makedirs(models_dir, exist_ok=True)
            
            self.logger.info(f"NetworkMonitor initialized on interface {self.interface}")
            
        except Exception as e:
            self.logger.error(f"Failed to initialize components: {str(e)}")
            raise
    
    def _init_threat_detection(self):
        """Initialize threat detection parameters"""
        self.threat_params = {
            'dos_threshold': 50,  # packets per second
            'port_scan_threshold': 10,  # unique ports per second
            'syn_flood_threshold': 20,  # SYN packets per second
            'ip_blacklist': set(),  # Known malicious IPs
            'alert_cooldown': 30,  # seconds between alerts for same IP
            'last_alerts': defaultdict(float),  # Last alert time per IP
            'connection_tracking': defaultdict(lambda: {
                'syn_count': 0,
                'port_count': set(),
                'packet_count': 0,
                'last_reset': time.time()
            })
        }

    def _get_default_interface(self) -> str:
        """Get the default network interface"""
        try:
            # Get all active interfaces
            interfaces = self.get_available_interfaces()
            if not interfaces:
                raise Exception("No active network interfaces found")
            
            # Get interface statistics
            net_io = psutil.net_io_counters(pernic=True)
            
            # Find the interface with the most traffic
            max_bytes = 0
            default_iface = interfaces[0]
            
            for iface in interfaces:
                if iface in net_io:
                    total_bytes = net_io[iface].bytes_sent + net_io[iface].bytes_recv
                    if total_bytes > max_bytes:
                        max_bytes = total_bytes
                        default_iface = iface
            
            self.logger.info(f"Selected default interface: {default_iface}")
            return default_iface
            
        except Exception as e:
            self.logger.error(f"Error getting default interface: {str(e)}")
            if interfaces:
                return interfaces[0]
            raise Exception("No network interfaces available")

    def get_available_interfaces(self) -> List[str]:
        """Get list of available network interfaces"""
        try:
            # Get all interfaces
            interfaces = []
            for iface in psutil.net_if_addrs().keys():
                # Skip loopback and virtual interfaces
                if (
                    not iface.startswith(('lo', 'veth', 'docker', 'br-', 'tun', 'tap'))
                    and 'Loopback' not in iface
                ):
                    interfaces.append(iface)
            
            self.logger.info(f"Found {len(interfaces)} network interfaces")
            return interfaces
            
        except Exception as e:
            self.logger.error(f"Error getting network interfaces: {str(e)}")
            return []
    
    def is_running(self) -> bool:
        """Check if monitoring is active"""
        return (
            self.packet_capture is not None 
            and self.packet_capture.capture_thread is not None 
            and self.packet_capture.capture_thread.is_alive()
        )

    def start_monitoring(self):
        """Start network monitoring"""
        try:
            if self.is_running():
                self.logger.warning("Monitoring already active")
                return
            
            # Start packet capture
            if not self.packet_capture:
                self.packet_capture = PacketCapture(
                    interface=self.interface,
                    callback=self.process_packet,
                    mock_mode=self.mock_mode
                )
            
            # Reset stop flag
            self.stop_flag.clear()
            
            # Start packet capture
            self.packet_capture.start_capture()
            
            # Log start time
            self.stats['start_time'] = time.time()
            self.logger.info("Network monitoring started")
            
        except Exception as e:
            self.logger.error(f"Failed to start monitoring: {str(e)}")
            raise

    def stop_monitoring(self):
        """Stop network monitoring"""
        try:
            if not self.is_running():
                self.logger.warning("Monitoring not active")
                return
            
            # Set stop flag
            self.stop_flag.set()
            
            # Stop packet capture
            if self.packet_capture:
                self.packet_capture.stop_capture()
            
            self.logger.info("Network monitoring stopped")
            
        except Exception as e:
            self.logger.error(f"Failed to stop monitoring: {str(e)}")
            raise
    
    def _analyze_packets(self):
        """Analyze packets from the packet queue"""
        while not self.stop_flag.is_set():
            try:
                # Get packet with timeout to allow checking stop_flag
                packet = self.packet_capture.packet_queue.get(timeout=1)
                if packet:
                    self.process_packet(packet)
            except Empty:
                # No packets available, continue checking stop_flag
                continue
            except Exception as e:
                self.logger.error(f"Error in packet analysis: {str(e)}")
                continue  # Continue to next iteration
    
    def _analyze_traffic(self):
        """Analyze network traffic in real-time"""
        while not self.stop_flag.is_set():
            try:
                # Get packet from queue with timeout
                try:
                    packet_info = self.packet_capture.packet_queue.get(timeout=1.0)
                except Empty:
                    continue
                
                if not packet_info:
                    continue
                
                # Update duration
                current_time = time.time()
                packet_info['duration'] = current_time - packet_info.get('timestamp', current_time)
                
                # Update basic statistics
                self.stats["packets_total"] += 1
                self.stats["bytes_total"] += packet_info.get("length", 0)
                
                # Update protocol statistics
                protocol = packet_info.get("protocol", "UNKNOWN")
                if isinstance(protocol, int):
                    # Convert protocol number to name
                    protocol_map = {6: "TCP", 17: "UDP"}
                    protocol = protocol_map.get(protocol, "UNKNOWN")
                
                self.stats["packets_per_protocol"][protocol] += 1
                self.stats["bytes_per_protocol"][protocol] += packet_info.get("length", 0)
                
                # Update connection tracking
                src = packet_info.get("src_ip")
                dst = packet_info.get("dst_ip")
                sport = packet_info.get("src_port")
                dport = packet_info.get("dst_port")
                
                if all([src, dst, sport, dport]):
                    # Include protocol in connection tuple
                    conn = (src, sport, dst, dport, protocol)
                    self.stats["active_connections"].add(conn)
                
                # Extract features and detect threats
                features = self.feature_extractor.extract_features(packet_info)
                if features is not None:
                    threat_score = self.threat_detector.detect_threat(features)
                    
                    if threat_score > self.threat_detector.threshold:
                        self.stats["threats_detected"] += 1
                        self.stats["suspicious_ips"].add(src)
                        
                        # Add to recent threats
                        threat_info = {
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "src_ip": src,
                            "dst_ip": dst,
                            "threat_score": float(f"{threat_score:.3f}"),
                            "protocol": protocol,
                            "src_port": sport,
                            "dst_port": dport,
                            "duration": packet_info['duration']
                        }
                        self.stats["recent_threats"].append(threat_info)
                        
                        # Keep only the most recent threats
                        if len(self.stats["recent_threats"]) > self.stats['max_recent_threats']:
                            self.stats["recent_threats"] = self.stats["recent_threats"][-self.stats['max_recent_threats']:]
                
                # Calculate rates
                elapsed = current_time - self.stats.get("start_time", current_time)
                if elapsed > 0:
                    self.stats["packets_per_sec"] = self.stats["packets_total"] / elapsed
                    self.stats["bytes_per_sec"] = self.stats["bytes_total"] / elapsed
                
            except Exception as e:
                self.logger.error(f"Error processing packet: {e}")
                continue
    
    def _update_traffic_history(self, packet_info: Dict):
        """Update traffic history for time-based analysis"""
        current_time = time.time()
        
        # Add new traffic data point
        self.stats['traffic_history'].append({
            'timestamp': current_time,
            'bytes': packet_info.get('length', 0),
            'is_threat': packet_info.get('is_threat', False)
        })
        
        # Remove old data points
        cutoff_time = current_time - self.stats['traffic_window']
        self.stats['traffic_history'] = [
            point for point in self.stats['traffic_history'] 
            if point['timestamp'] > cutoff_time
        ]
    
    def get_traffic_stats(self) -> Dict:
        """Get current traffic statistics"""
        if not self.stats["start_time"]:
            return {}
            
        current_time = time.time()
        window_start = current_time - self.stats['traffic_window']
        
        # Calculate recent traffic stats
        recent_traffic = [
            point for point in self.stats['traffic_history'] 
            if point['timestamp'] > window_start
        ]
        
        bytes_per_second = (
            sum(point['bytes'] for point in recent_traffic) / 
            self.stats['traffic_window'] if recent_traffic else 0
        )
        
        return {
            'uptime': current_time - self.stats["start_time"],
            'packets_total': self.stats["packets_total"],
            'bytes_total': self.stats["bytes_total"],
            'bytes_per_second': bytes_per_second,
            'threats_detected': self.stats["threats_detected"],
            'active_connections': len(self.stats["active_connections"]),
            'suspicious_ips': list(self.stats["suspicious_ips"]),
            'protocols': dict(self.stats["packets_per_protocol"]),
            'recent_threats': self.stats["recent_threats"]
        }
    
    def process_packet(self, packet):
        """Process a single packet and update statistics"""
        try:
            if IP in packet:
                # Extract IP layer
                ip_layer = packet[IP]
                
                # Update packet counts
                self.stats['packets_processed'] = self.stats.get('packets_processed', 0) + 1
                self.stats['bytes_processed'] = self.stats.get('bytes_processed', 0) + len(packet)
                
                # Update IP statistics
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst
                
                # Update IP counts
                self.stats['src_ips'][src_ip] += 1
                self.stats['dst_ips'][dst_ip] += 1
                
                # Process TCP packets
                if TCP in packet:
                    tcp_layer = packet[TCP]
                    self.stats['protocols']['TCP'] = self.stats['protocols'].get('TCP', 0) + 1
                    
                    # Track TCP connections
                    conn_id = f"TCP:{src_ip}:{tcp_layer.sport}->{dst_ip}:{tcp_layer.dport}"
                    if tcp_layer.flags & 0x02:  # SYN flag
                        self.stats['active_connections'].add(conn_id)
                    elif tcp_layer.flags & 0x01:  # FIN flag
                        self.stats['active_connections'].discard(conn_id)
                    
                    # Update connection history
                    self.stats['connection_history'].append({
                        'timestamp': time.time(),
                        'protocol': 'TCP',
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'src_port': tcp_layer.sport,
                        'dst_port': tcp_layer.dport,
                        'size': len(packet)
                    })
                
                # Process UDP packets
                elif UDP in packet:
                    udp_layer = packet[UDP]
                    self.stats['protocols']['UDP'] = self.stats['protocols'].get('UDP', 0) + 1
                    
                    # Track UDP connections
                    conn_id = f"UDP:{src_ip}:{udp_layer.sport}->{dst_ip}:{udp_layer.dport}"
                    self.stats['active_connections'].add(conn_id)
                    
                    # Update connection history
                    self.stats['connection_history'].append({
                        'timestamp': time.time(),
                        'protocol': 'UDP',
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'src_port': udp_layer.sport,
                        'dst_port': udp_layer.dport,
                        'size': len(packet)
                    })
                
                # Process ICMP packets
                elif ICMP in packet:
                    self.stats['protocols']['ICMP'] = self.stats['protocols'].get('ICMP', 0) + 1
                    icmp_layer = packet[ICMP]
                    
                    # Track ICMP connections
                    conn_id = f"ICMP:{src_ip}->{dst_ip}"
                    self.stats['active_connections'].add(conn_id)
                    
                    # Update connection history
                    self.stats['connection_history'].append({
                        'timestamp': time.time(),
                        'protocol': 'ICMP',
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'type': icmp_layer.type,
                        'size': len(packet)
                    })
                
                else:
                    self.stats['protocols']['Other'] = self.stats['protocols'].get('Other', 0) + 1
                
                # Check for potential threats
                self._check_threats(packet)
            
        except Exception as e:
            self.logger.error(f"Error processing packet: {str(e)}")
    
    def _check_threats(self, packet):
        """Check packet for potential threats"""
        try:
            current_time = time.time()
            if IP in packet:
                src_ip = packet[IP].src
                tracking = self.threat_params['connection_tracking'][src_ip]
                
                # Reset counters if window expired
                if current_time - tracking['last_reset'] > 1:  # 1 second window
                    tracking['syn_count'] = 0
                    tracking['port_count'] = set()
                    tracking['packet_count'] = 0
                    tracking['last_reset'] = current_time

                # Update counters
                tracking['packet_count'] += 1
                
                # Check for port scan
                if TCP in packet or UDP in packet:
                    port = packet[TCP].dport if TCP in packet else packet[UDP].dport
                    tracking['port_count'].add(port)
                    
                    if len(tracking['port_count']) > self.threat_params['port_scan_threshold']:
                        self._add_alert(
                            src_ip=src_ip,
                            threat_type="Port Scan",
                            details=f"Accessed {len(tracking['port_count'])} ports in 1 second"
                        )

                # Check for SYN flood
                if TCP in packet and packet[TCP].flags & 0x02:  # SYN flag
                    tracking['syn_count'] += 1
                    if tracking['syn_count'] > self.threat_params['syn_flood_threshold']:
                        self._add_alert(
                            src_ip=src_ip,
                            threat_type="SYN Flood",
                            details=f"{tracking['syn_count']} SYN packets in 1 second"
                        )

                # Check for DoS
                if tracking['packet_count'] > self.threat_params['dos_threshold']:
                    self._add_alert(
                        src_ip=src_ip,
                        threat_type="DoS Attack",
                        details=f"{tracking['packet_count']} packets in 1 second"
                    )

                # Check blacklisted IPs
                if src_ip in self.threat_params['ip_blacklist']:
                    self._add_alert(
                        src_ip=src_ip,
                        threat_type="Blacklisted IP",
                        details="Communication from known malicious IP"
                    )

        except Exception as e:
            self.logger.error(f"Error checking threats: {str(e)}")

    def _add_alert(self, src_ip: str, threat_type: str, details: str):
        """Add a security alert if cooldown has expired"""
        current_time = time.time()
        
        # Check cooldown
        if current_time - self.threat_params['last_alerts'].get(src_ip, 0) < self.threat_params['alert_cooldown']:
            return
            
        # Add alert
        alert = {
            'timestamp': current_time,
            'src_ip': src_ip,
            'threat_type': threat_type,
            'details': details
        }
        
        self.stats['security_alerts'].append(alert)
        self.threat_params['last_alerts'][src_ip] = current_time
        
        # Log alert
        self.logger.warning(
            f"Security Alert: {threat_type} from {src_ip} - {details}"
        )

    def add_to_blacklist(self, ip: str):
        """Add an IP to the blacklist"""
        self.threat_params['ip_blacklist'].add(ip)
        self.logger.info(f"Added {ip} to blacklist")

    def remove_from_blacklist(self, ip: str):
        """Remove an IP from the blacklist"""
        self.threat_params['ip_blacklist'].discard(ip)
        self.logger.info(f"Removed {ip} from blacklist")
