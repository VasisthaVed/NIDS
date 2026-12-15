"""
Test Traffic Generator
Simulates various network traffic patterns for testing NIDS
"""

from scapy.all import IP, TCP, UDP, send
import time
import random
import argparse

class TrafficGenerator:
    def __init__(self, target_ip: str = "127.0.0.1"):
        self.target_ip = target_ip
    
    def generate_port_scan(self, num_ports: int = 20, delay: float = 0.1):
        """Simulate a port scan attack"""
        print(f"Simulating port scan to {self.target_ip}")
        for port in range(20, 20 + num_ports):
            packet = IP(dst=self.target_ip)/TCP(dport=port, flags="S")
            send(packet, verbose=False)
            time.sleep(delay)
    
    def generate_ddos(self, num_packets: int = 1000, delay: float = 0.001):
        """Simulate a DDoS attack"""
        print(f"Simulating DDoS to {self.target_ip}")
        for _ in range(num_packets):
            packet = IP(dst=self.target_ip)/UDP(dport=random.randint(1, 65535))
            send(packet, verbose=False)
            time.sleep(delay)
    
    def generate_brute_force(self, port: int = 22, num_attempts: int = 10, delay: float = 0.5):
        """Simulate a brute force attack on a specific port"""
        print(f"Simulating brute force attack on port {port}")
        for _ in range(num_attempts):
            packet = IP(dst=self.target_ip)/TCP(dport=port, flags="S")
            send(packet, verbose=False)
            time.sleep(delay)
    
    def generate_normal_traffic(self, duration: int = 60):
        """Generate normal background traffic"""
        print("Generating normal background traffic")
        end_time = time.time() + duration
        while time.time() < end_time:
            # HTTP-like traffic
            if random.random() < 0.7:
                packet = IP(dst=self.target_ip)/TCP(dport=80, flags="S")
            # HTTPS-like traffic
            else:
                packet = IP(dst=self.target_ip)/TCP(dport=443, flags="S")
            send(packet, verbose=False)
            time.sleep(random.uniform(0.1, 1.0))

def main():
    parser = argparse.ArgumentParser(description="Generate test network traffic")
    parser.add_argument("--target", default="127.0.0.1", help="Target IP address")
    parser.add_argument("--attack", choices=["portscan", "ddos", "bruteforce", "normal"], 
                      required=True, help="Type of traffic to generate")
    args = parser.parse_args()
    
    generator = TrafficGenerator(args.target)
    
    if args.attack == "portscan":
        generator.generate_port_scan()
    elif args.attack == "ddos":
        generator.generate_ddos()
    elif args.attack == "bruteforce":
        generator.generate_brute_force()
    else:
        generator.generate_normal_traffic()

if __name__ == "__main__":
    main()
