"""
Threat Intelligence Feed Integration Module
Real-time ransomware data from multiple threat sources
"""

import requests
from datetime import datetime, timedelta
import random

class ThreatIntelligenceFeed:
    """Base class for threat intelligence feeds"""
    
    def __init__(self):
        self.last_update = None
        self.data = []
    
    def fetch_data(self):
        """Fetch data from threat source"""
        raise NotImplementedError

class MyCERTFeed(ThreatIntelligenceFeed):
    """
    MyCERT Malaysia - National cybersecurity center
    Endpoint: https://www.cert.gov.my/
    """
    def __init__(self):
        super().__init__()
        self.name = "MyCERT Malaysia"
        self.url = "https://www.cert.gov.my/api/incidents"  # Mock endpoint
    
    def fetch_data(self):
        """
        Fetch Malaysian healthcare ransomware incidents
        In production: Use actual MyCERT API
        """
        try:
            # Mock data - Replace with actual API call in production
            mock_incidents = [
                {
                    "year": 2026,
                    "ransomware_family": "LockBit",
                    "attack_type": "Double Extortion",
                    "impact_level": "High",
                    "sector": "Healthcare",
                    "country": "Malaysia",
                    "source": "MyCERT"
                },
                {
                    "year": 2026,
                    "ransomware_family": "RansomHub",
                    "attack_type": "Double Extortion",
                    "impact_level": "High",
                    "sector": "Healthcare",
                    "country": "Malaysia",
                    "source": "MyCERT"
                }
            ]
            self.last_update = datetime.now()
            self.data = mock_incidents
            return mock_incidents
        except Exception as e:
            print(f"MyCERT Feed Error: {e}")
            return []

class ENISAFeed(ThreatIntelligenceFeed):
    """
    ENISA - European Cybersecurity Agency
    Endpoint: https://www.enisa.europa.eu/
    """
    def __init__(self):
        super().__init__()
        self.name = "ENISA (Europe)"
        self.url = "https://www.enisa.europa.eu/api/threats"  # Mock endpoint
    
    def fetch_data(self):
        """
        Fetch ransomware reports (can include Malaysia incidents)
        In production: Parse ENISA reports or use API
        """
        try:
            mock_incidents = [
                {
                    "year": 2026,
                    "ransomware_family": "BlackBasta",
                    "attack_type": "Double Extortion",
                    "impact_level": "High",
                    "sector": "Healthcare",
                    "country": "Malaysia",
                    "source": "ENISA"
                },
                {
                    "year": 2026,
                    "ransomware_family": "Play",
                    "attack_type": "Data Exfiltration",
                    "impact_level": "High",
                    "sector": "Healthcare",
                    "country": "Malaysia",
                    "source": "ENISA"
                }
            ]
            self.last_update = datetime.now()
            self.data = mock_incidents
            return mock_incidents
        except Exception as e:
            print(f"ENISA Feed Error: {e}")
            return []

class IBMXForceFeed(ThreatIntelligenceFeed):
    """
    IBM X-Force Exchange
    Endpoint: https://api.xforce.ibmcloud.com
    Requires: API Key
    """
    def __init__(self, api_key=None):
        super().__init__()
        self.name = "IBM X-Force Exchange"
        self.url = "https://api.xforce.ibmcloud.com/threats"
        self.api_key = api_key
    
    def fetch_data(self):
        """
        Fetch ransomware threat data from IBM X-Force
        In production: Use actual API with proper authentication
        """
        try:
            # Mock data - Replace with actual API call
            mock_incidents = [
                {
                    "year": 2026,
                    "ransomware_family": "Akira",
                    "attack_type": "Data Encryption",
                    "impact_level": "Medium",
                    "sector": "Healthcare",
                    "country": "Malaysia",
                    "source": "IBM X-Force"
                }
            ]
            self.last_update = datetime.now()
            self.data = mock_incidents
            return mock_incidents
        except Exception as e:
            print(f"IBM X-Force Feed Error: {e}")
            return []

class GreyNoiseFeed(ThreatIntelligenceFeed):
    """
    GreyNoise - Real-time threat intelligence
    Endpoint: https://api.greynoise.io
    Requires: API Key
    """
    def __init__(self, api_key=None):
        super().__init__()
        self.name = "GreyNoise"
        self.url = "https://api.greynoise.io/api/v3/ransomware"
        self.api_key = api_key
    
    def fetch_data(self):
        """
        Fetch ransomware activity data
        In production: Use actual API with proper authentication
        """
        try:
            mock_incidents = [
                {
                    "year": 2026,
                    "ransomware_family": "Medusa",
                    "attack_type": "Data Exfiltration",
                    "impact_level": "Medium",
                    "sector": "Healthcare",
                    "country": "Malaysia",
                    "source": "GreyNoise"
                }
            ]
            self.last_update = datetime.now()
            self.data = mock_incidents
            return mock_incidents
        except Exception as e:
            print(f"GreyNoise Feed Error: {e}")
            return []

class RecordedFutureFeed(ThreatIntelligenceFeed):
    """
    Recorded Future - Commercial threat intelligence
    Endpoint: https://api.recordedfuture.com
    Requires: API Key (Premium service)
    """
    def __init__(self, api_key=None):
        super().__init__()
        self.name = "Recorded Future"
        self.url = "https://api.recordedfuture.com/gw/public/v2/malware/search"
        self.api_key = api_key
    
    def fetch_data(self):
        """
        Fetch ransomware threat data
        In production: Use actual API with proper authentication
        """
        try:
            mock_incidents = [
                {
                    "year": 2026,
                    "ransomware_family": "Cl0p",
                    "attack_type": "Data Exfiltration",
                    "impact_level": "Medium",
                    "sector": "Healthcare",
                    "country": "Malaysia",
                    "source": "Recorded Future"
                }
            ]
            self.last_update = datetime.now()
            self.data = mock_incidents
            return mock_incidents
        except Exception as e:
            print(f"Recorded Future Feed Error: {e}")
            return []

class ThreatFeedAggregator:
    """
    Aggregates data from multiple threat intelligence feeds
    Provides unified ransomware incident data
    """
    def __init__(self):
        self.feeds = {
            'mycert': MyCERTFeed(),
            'enisa': ENISAFeed(),
            'ibm_xforce': IBMXForceFeed(),
            'greynoise': GreyNoiseFeed(),
            'recorded_future': RecordedFutureFeed()
        }
        self.aggregated_data = []
        self.last_aggregation = None
    
    def fetch_all_feeds(self):
        """
        Fetch data from all available threat feeds
        Returns: Combined list of incidents from all sources
        """
        print(f"[{datetime.now()}] Fetching data from all threat feeds...")
        self.aggregated_data = []
        
        for feed_name, feed in self.feeds.items():
            try:
                data = feed.fetch_data()
                self.aggregated_data.extend(data)
                print(f"[OK] {feed.name}: {len(data)} incidents fetched")
            except Exception as e:
                print(f"[FAILED] {feed.name}: {e}")
        
        self.last_aggregation = datetime.now()
        print(f"[{datetime.now()}] Total incidents aggregated: {len(self.aggregated_data)}")
        return self.aggregated_data
    
    def get_aggregated_data(self):
        """Get latest aggregated data"""
        return self.aggregated_data
    
    def get_update_status(self):
        """Get status of data aggregation"""
        return {
            'total_incidents': len(self.aggregated_data),
            'last_update': self.last_aggregation,
            'sources': len(self.feeds),
            'update_interval': 'Hourly (Default: 3600 seconds)'
        }

# Initialize global aggregator
threat_aggregator = ThreatFeedAggregator()
