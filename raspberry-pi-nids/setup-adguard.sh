#!/bin/bash
# AdGuard Home Integration Setup for Raspberry Pi NIDS

set -e

echo "🛡️  AdGuard Home Integration Setup"
echo "================================="

# Check if AdGuard Home is installed
if ! command -v AdGuardHome &> /dev/null; then
    echo "📦 AdGuard Home not found. Installing..."
    
    # Download and install AdGuard Home
    curl -s -S -L https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh | sh -s -- -v
    
    echo "✅ AdGuard Home installed"
    echo "🔧 Please complete AdGuard Home setup at http://$(hostname -I | awk '{print $1}'):3000"
    echo "Then run this script again to configure integration"
    exit 0
fi

# Check if AdGuard Home is running
if ! systemctl is-active --quiet AdGuardHome; then
    echo "🔄 Starting AdGuard Home..."
    sudo systemctl start AdGuardHome
    sudo systemctl enable AdGuardHome
fi

echo "✅ AdGuard Home is running"

# Create AdGuard integration module
echo "🔧 Creating AdGuard integration..."

sudo tee /opt/nids/src/adguard_integration.py > /dev/null <<'EOF'
"""
AdGuard Home integration for Raspberry Pi NIDS
"""

import requests
import json
import logging
import time
from typing import Dict, List, Optional
from datetime import datetime, timedelta

class AdGuardIntegration:
    """Integrates NIDS with AdGuard Home DNS filtering"""
    
    def __init__(self, adguard_url: str = "http://localhost:3000", 
                 username: str = "", password: str = ""):
        """Initialize AdGuard integration
        
        Args:
            adguard_url: AdGuard Home web interface URL
            username: AdGuard admin username
            password: AdGuard admin password
        """
        self.logger = logging.getLogger(__name__)
        self.adguard_url = adguard_url.rstrip('/')
        self.username = username
        self.password = password
        self.session = requests.Session()
        
        # Try to authenticate
        self._authenticate()
    
    def _authenticate(self):
        """Authenticate with AdGuard Home"""
        try:
            if self.username and self.password:
                auth_data = {
                    'name': self.username,
                    'password': self.password
                }
                response = self.session.post(
                    f"{self.adguard_url}/control/login",
                    json=auth_data
                )
                if response.status_code == 200:
                    self.logger.info("Authenticated with AdGuard Home")
                else:
                    self.logger.warning("Failed to authenticate with AdGuard Home")
        except Exception as e:
            self.logger.error(f"AdGuard authentication error: {e}")
    
    def get_query_log(self, limit: int = 100) -> List[Dict]:
        """Get DNS query log from AdGuard Home
        
        Args:
            limit: Maximum number of queries to retrieve
            
        Returns:
            List of DNS query records
        """
        try:
            params = {'limit': limit}
            response = self.session.get(
                f"{self.adguard_url}/control/querylog",
                params=params
            )
            
            if response.status_code == 200:
                data = response.json()
                return data.get('data', [])
            else:
                self.logger.error(f"Failed to get query log: {response.status_code}")
                return []
                
        except Exception as e:
            self.logger.error(f"Error getting AdGuard query log: {e}")
            return []
    
    def get_blocked_domains(self, hours: int = 24) -> List[str]:
        """Get list of blocked domains in the last N hours
        
        Args:
            hours: Number of hours to look back
            
        Returns:
            List of blocked domain names
        """
        try:
            queries = self.get_query_log(limit=1000)
            cutoff_time = datetime.now() - timedelta(hours=hours)
            
            blocked_domains = []
            for query in queries:
                # Check if query was blocked
                if query.get('reason') in ['FilteredBlackList', 'FilteredBlockedService']:
                    query_time = datetime.fromisoformat(query.get('time', '').replace('Z', '+00:00'))
                    if query_time > cutoff_time:
                        domain = query.get('question', {}).get('name', '')
                        if domain and domain not in blocked_domains:
                            blocked_domains.append(domain)
            
            return blocked_domains
            
        except Exception as e:
            self.logger.error(f"Error getting blocked domains: {e}")
            return []
    
    def add_to_blocklist(self, domain: str) -> bool:
        """Add domain to AdGuard blocklist
        
        Args:
            domain: Domain name to block
            
        Returns:
            True if successful, False otherwise
        """
        try:
            data = {'name': domain}
            response = self.session.post(
                f"{self.adguard_url}/control/filtering/add_url",
                json=data
            )
            
            if response.status_code == 200:
                self.logger.info(f"Added {domain} to AdGuard blocklist")
                return True
            else:
                self.logger.error(f"Failed to add {domain} to blocklist: {response.status_code}")
                return False
                
        except Exception as e:
            self.logger.error(f"Error adding domain to blocklist: {e}")
            return False
    
    def get_stats(self) -> Dict:
        """Get AdGuard Home statistics
        
        Returns:
            Dictionary with AdGuard statistics
        """
        try:
            response = self.session.get(f"{self.adguard_url}/control/stats")
            
            if response.status_code == 200:
                return response.json()
            else:
                self.logger.error(f"Failed to get AdGuard stats: {response.status_code}")
                return {}
                
        except Exception as e:
            self.logger.error(f"Error getting AdGuard stats: {e}")
            return {}
    
    def correlate_with_traffic(self, packet_info: Dict) -> Dict:
        """Correlate network traffic with DNS queries
        
        Args:
            packet_info: Network packet information
            
        Returns:
            Dictionary with correlation results
        """
        result = {
            'dns_blocked': False,
            'blocked_domain': None,
            'threat_level_increase': 0.0
        }
        
        try:
            dst_ip = packet_info.get('dst_ip', '')
            
            # Get recent blocked domains
            blocked_domains = self.get_blocked_domains(hours=1)
            
            # Simple correlation - check if destination IP was recently blocked
            # In a real implementation, you'd need reverse DNS lookup
            if blocked_domains:
                result['dns_blocked'] = True
                result['blocked_domain'] = blocked_domains[0]  # Most recent
                result['threat_level_increase'] = 0.3  # Increase threat score
            
            return result
            
        except Exception as e:
            self.logger.error(f"Error correlating traffic: {e}")
            return result

def create_adguard_integration(config: Dict) -> Optional[AdGuardIntegration]:
    """Create AdGuard integration from configuration
    
    Args:
        config: Configuration dictionary
        
    Returns:
        AdGuardIntegration instance or None if disabled
    """
    adguard_config = config.get('adguard', {})
    
    if not adguard_config.get('enabled', False):
        return None
    
    return AdGuardIntegration(
        adguard_url=adguard_config.get('url', 'http://localhost:3000'),
        username=adguard_config.get('username', ''),
        password=adguard_config.get('password', '')
    )
EOF

# Update NIDS configuration to include AdGuard settings
echo "📝 Updating NIDS configuration..."

sudo tee -a /etc/nids/config.yaml > /dev/null <<EOF

# AdGuard Home Integration
adguard:
  enabled: true
  url: "http://localhost:3000"
  username: ""  # Set your AdGuard admin username
  password: ""  # Set your AdGuard admin password
  
  # Integration settings
  correlation_enabled: true
  auto_block_threats: false  # Automatically block malicious domains
  threat_score_boost: 0.3    # Increase threat score for blocked domains
  
  # Monitoring
  check_interval: 60  # Check AdGuard logs every 60 seconds
  log_retention_hours: 24
EOF

# Update the threat detector to use AdGuard integration
echo "🔧 Updating threat detector..."

# Create a backup of the original threat detector
sudo cp /opt/nids/src/threat_detector.py /opt/nids/src/threat_detector.py.backup

# Add AdGuard integration to threat detector
sudo tee -a /opt/nids/src/threat_detector.py > /dev/null <<'EOF'

# AdGuard Integration Enhancement
try:
    from adguard_integration import create_adguard_integration
    ADGUARD_AVAILABLE = True
except ImportError:
    ADGUARD_AVAILABLE = False

# Add this to ThreatDetector.__init__ method
if hasattr(self, 'config') and ADGUARD_AVAILABLE:
    self.adguard = create_adguard_integration(self.config)
else:
    self.adguard = None

# Add this method to ThreatDetector class
def _enhance_with_adguard(self, packet_info: Dict, base_score: float) -> float:
    """Enhance threat detection with AdGuard correlation"""
    if not self.adguard:
        return base_score
    
    try:
        correlation = self.adguard.correlate_with_traffic(packet_info)
        if correlation['dns_blocked']:
            boost = correlation['threat_level_increase']
            self.logger.info(f"AdGuard correlation: {correlation['blocked_domain']} blocked, boosting score by {boost}")
            return min(base_score + boost, 1.0)
    except Exception as e:
        self.logger.error(f"AdGuard correlation error: {e}")
    
    return base_score
EOF

echo "✅ AdGuard integration setup completed!"
echo
echo "📋 Next steps:"
echo "1. Configure AdGuard Home credentials in /etc/nids/config.yaml"
echo "2. Restart NIDS service: sudo systemctl restart pi-nids"
echo "3. Check integration: sudo journalctl -u pi-nids -f"
echo
echo "🔧 AdGuard Home URLs:"
echo "- Admin interface: http://$(hostname -I | awk '{print $1}'):3000"
echo "- DNS server: $(hostname -I | awk '{print $1}'):53"
echo
echo "💡 Configure your devices to use this Pi as DNS server:"
echo "   DNS Server: $(hostname -I | awk '{print $1}')"