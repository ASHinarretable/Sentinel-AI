
import os
import urllib.request
import zipfile
import gzip
import shutil
import requests
from pathlib import Path
from tqdm import tqdm
import pandas as pd

class DatasetDownloader:
    def __init__(self, data_dir="data/raw"):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
    
    def download_with_progress(self, url, destination):
        """Download file with progress bar"""
        try:
            response = requests.get(url, stream=True, timeout=30)
            total_size = int(response.headers.get('content-length', 0))
            
            with open(destination, 'wb') as file, tqdm(
                desc=destination.name,
                total=total_size,
                unit='iB',
                unit_scale=True,
                unit_divisor=1024,
            ) as progress_bar:
                for data in response.iter_content(chunk_size=1024):
                    size = file.write(data)
                    progress_bar.update(size)
            
            return True
        except Exception as e:
            print(f"Error downloading {url}: {e}")
            return False
    
    def download_csic_2010(self):
        """Download CSIC 2010 HTTP Dataset"""
        print("\n" + "="*70)
        print("CSIC 2010 HTTP Dataset")
        print("="*70)
        
        # Create subdirectory
        csic_dir = self.data_dir / "csic_2010"
        csic_dir.mkdir(exist_ok=True)
        
        print("\nNote: CSIC 2010 dataset requires manual download.")
        print("Please follow these steps:")
        print("\n1. Visit: http://www.isi.csic.es/dataset/")
        print("2. Download the following files:")
        print("   - normalTrafficTraining.txt")
        print("   - anomalousTrafficTest.txt")
        print("   - normalTrafficTest.txt")
        print(f"3. Place them in: {csic_dir.absolute()}")
        
        # Alternative: GitHub mirror
        print("\n" + "-"*70)
        print("Alternative: Download from GitHub mirror")
        print("-"*70)
        
        github_urls = {
            "normalTrafficTraining.txt": "https://raw.githubusercontent.com/Morzeux/CSIC-2010/master/dataset/normalTrafficTraining.txt",
            "anomalousTrafficTest.txt": "https://raw.githubusercontent.com/Morzeux/CSIC-2010/master/dataset/anomalousTrafficTest.txt",
            "normalTrafficTest.txt": "https://raw.githubusercontent.com/Morzeux/CSIC-2010/master/dataset/normalTrafficTest.txt"
        }
        
        print("\nAttempting to download from GitHub mirror...")
        success_count = 0
        
        for filename, url in github_urls.items():
            dest_file = csic_dir / filename
            if dest_file.exists():
                print(f"✓ {filename} already exists")
                success_count += 1
            else:
                print(f"\nDownloading {filename}...")
                if self.download_with_progress(url, dest_file):
                    print(f"✓ Successfully downloaded {filename}")
                    success_count += 1
                else:
                    print(f"✗ Failed to download {filename}")
        
        if success_count == 3:
            print("\n✓ CSIC 2010 dataset ready!")
            return True
        else:
            print(f"\n⚠ Only {success_count}/3 files downloaded")
            return False
    
    def download_unsw_nb15(self):
        """Download UNSW-NB15 Dataset"""
        print("\n" + "="*70)
        print("UNSW-NB15 Network Intrusion Dataset")
        print("="*70)
        
        unsw_dir = self.data_dir / "unsw_nb15"
        unsw_dir.mkdir(exist_ok=True)
        
        # UNSW-NB15 CSV files
        base_url = "https://cloudstor.aarnet.edu.au/plus/s/2DhnLGDdEECo4ys/download?path=%2FUNSW-NB15%20-%20CSV%20Files&files="
        
        files = [
            "UNSW-NB15_1.csv",
            "UNSW-NB15_2.csv",
            "UNSW-NB15_3.csv",
            "UNSW-NB15_4.csv"
        ]
        
        print("\nNote: UNSW-NB15 requires direct download from official source.")
        print("Visit: https://research.unsw.edu.au/projects/unsw-nb15-dataset")
        print(f"Save CSV files to: {unsw_dir.absolute()}")
        
        # Alternative: Use Kaggle API if available
        print("\n" + "-"*70)
        print("Alternative: Download from Kaggle")
        print("-"*70)
        print("1. Install Kaggle CLI: pip install kaggle")
        print("2. Set up API credentials: https://www.kaggle.com/docs/api")
        print("3. Run: kaggle datasets download -d mrwellsdavid/unsw-nb15")
        
        return False
    
    def create_sample_datasets(self):
        """Create sample datasets for immediate testing"""
        print("\n" + "="*70)
        print("Creating Sample Datasets for Testing")
        print("="*70)
        
        sample_dir = self.data_dir / "samples"
        sample_dir.mkdir(exist_ok=True)
        
        # Create sample CSIC-like data
        csic_sample = self.data_dir / "csic_2010" / "sample_data.txt"
        csic_sample.parent.mkdir(exist_ok=True)
        
        with open(csic_sample, 'w') as f:
            # Normal requests
            f.write("GET http://localhost:8080/index.html HTTP/1.1\n")
            f.write("User-Agent: Mozilla/5.0\n\n")
            
            f.write("POST http://localhost:8080/login HTTP/1.1\n")
            f.write("User-Agent: Mozilla/5.0\n")
            f.write("Content-Length: 50\n\n")
            
            # Attack requests
            f.write("GET http://localhost:8080/login?user=admin' OR '1'='1 HTTP/1.1\n")
            f.write("User-Agent: sqlmap\n\n")
            
            f.write("GET http://localhost:8080/search?q=<script>alert(1)</script> HTTP/1.1\n")
            f.write("User-Agent: Mozilla/5.0\n\n")
        
        print(f"✓ Created sample CSIC data: {csic_sample}")
        
        return True

def main():
    print("\n" + "="*70)
    print("SENTINEL-AI Dataset Downloader")
    print("="*70)
    
    downloader = DatasetDownloader()
    
    # Download CSIC 2010
    csic_success = downloader.download_csic_2010()
    
    # Download UNSW-NB15
    unsw_success = downloader.download_unsw_nb15()
    
    # Create sample data
    sample_success = downloader.create_sample_datasets()

if __name__ == "__main__":
    main()


