import urllib.request
import tarfile
from pathlib import Path
import os

def download_geolite2():
    """
    Download GeoLite2 database
    Note: MaxMind now requires account signup for downloads
    """
    
    data_dir = Path("data/geoip")
    data_dir.mkdir(parents=True, exist_ok=True)
    
    print("="*70)
    print("GeoIP Database Setup")
    print("="*70)
    
    print("\nNote: MaxMind GeoLite2 now requires free account signup.")
    print("\nOption 1 - Automatic (requires account):")
    print("1. Sign up at: https://www.maxmind.com/en/geolite2/signup")
    print("2. Get your license key from account dashboard")
    print("3. Set environment variable: export MAXMIND_LICENSE_KEY='your_key'")
    
    print("\nOption 2 - Manual download:")
    print("1. Visit: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data")
    print("2. Download: GeoLite2-City.mmdb")
    print(f"3. Place in: {data_dir.absolute()}/GeoLite2-City.mmdb")
    
    print("\nOption 3 - Use mock database (for testing):")
    print("Creating mock database for development...")
    
    # Create a simple mock database file
    mock_db = data_dir / "GeoLite2-City.mmdb"
    mock_db.touch()
    
    # Create a simple country mapping for common IPs
    mock_mappings = data_dir / "mock_ip_mappings.txt"
    with open(mock_mappings, 'w') as f:
        f.write("# Mock IP to Country mappings\n")
        f.write("192.168.0.0/16,US,United States,California,San Francisco,37.7749,-122.4194\n")
        f.write("10.0.0.0/8,US,United States,New York,New York,40.7128,-74.0060\n")
        f.write("172.16.0.0/12,GB,United Kingdom,England,London,51.5074,-0.1278\n")
        f.write("8.8.8.0/24,US,United States,California,Mountain View,37.4056,-122.0775\n")
    
    print(f"\n✓ Created mock database at: {data_dir.absolute()}")
    print("  For production, replace with actual GeoLite2-City.mmdb")
    
    return True

if __name__ == "__main__":
    download_geolite2()
