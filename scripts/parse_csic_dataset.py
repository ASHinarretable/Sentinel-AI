import re
import pandas as pd
from pathlib import Path
from datetime import datetime, timedelta
import random

class CSICParser:
    def __init__(self):
        self.request_pattern = re.compile(r'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(.+?)\s+HTTP/(\d\.\d)')
        self.header_pattern = re.compile(r'^(.+?):\s*(.+)$')
    
    def parse_request(self, request_text):
        """Parse a single HTTP request from CSIC format"""
        lines = request_text.strip().split('\n')
        
        if not lines:
            return None
        
        # Parse request line
        request_match = self.request_pattern.match(lines[0])
        if not request_match:
            return None
        
        method = request_match.group(1)
        url = request_match.group(2)
        http_version = request_match.group(3)
        
        # Parse headers
        headers = {}
        body = ""
        in_body = False
        
        for line in lines[1:]:
            if not line.strip():
                in_body = True
                continue
            
            if in_body:
                body += line + "\n"
            else:
                header_match = self.header_pattern.match(line)
                if header_match:
                    headers[header_match.group(1)] = header_match.group(2)
        
        # Extract URL components
        url_parts = url.split('?', 1)
        path = url_parts[0]
        query = url_parts[1] if len(url_parts) > 1 else ""
        
        return {
            'method': method,
            'url': url,
            'path': path,
            'query': query,
            'http_version': http_version,
            'headers': headers,
            'body': body.strip(),
            'user_agent': headers.get('User-Agent', ''),
            'content_length': headers.get('Content-Length', '0'),
            'host': headers.get('Host', ''),
        }
    
    def parse_file(self, file_path, label='normal'):
        """Parse entire CSIC dataset file"""
        print(f"Parsing {file_path}...")
        
        with open(file_path, 'r', encoding='latin-1', errors='ignore') as f:
            content = f.read()
        
        # Split by double newline (request separator in CSIC format)
        requests = content.split('\n\n')
        
        parsed_requests = []
        start_time = datetime.now() - timedelta(days=30)
        
        for idx, request_text in enumerate(requests):
            if not request_text.strip():
                continue
            
            parsed = self.parse_request(request_text)
            if parsed:
                # Add metadata
                parsed['label'] = label
                parsed['timestamp'] = (start_time + timedelta(seconds=idx*5)).isoformat()
                parsed['source_ip'] = f"192.168.{random.randint(1,255)}.{random.randint(1,255)}"
                parsed['response_size'] = random.randint(100, 50000)
                parsed['response_time'] = round(random.uniform(0.01, 2.0), 3)
                parsed['status_code'] = 200 if label == 'normal' else random.choice([400, 403, 404, 500])
                
                parsed_requests.append(parsed)
        
        print(f"  Parsed {len(parsed_requests)} requests")
        return parsed_requests
    
    def process_csic_dataset(self, csic_dir):
        """Process all CSIC dataset files"""
        csic_dir = Path(csic_dir)
        
        all_requests = []
        
        # Normal training data
        normal_train = csic_dir / "normalTrafficTraining.txt"
        if normal_train.exists():
            all_requests.extend(self.parse_file(normal_train, 'normal'))
        
        # Normal test data
        normal_test = csic_dir / "normalTrafficTest.txt"
        if normal_test.exists():
            all_requests.extend(self.parse_file(normal_test, 'normal'))
        
        # Anomalous test data
        anomalous_test = csic_dir / "anomalousTrafficTest.txt"
        if anomalous_test.exists():
            all_requests.extend(self.parse_file(anomalous_test, 'attack'))
        
        # Sample data (if others don't exist)
        sample_data = csic_dir / "sample_data.txt"
        if sample_data.exists() and not all_requests:
            all_requests.extend(self.parse_file(sample_data, 'mixed'))
        
        return pd.DataFrame(all_requests)

def main():
    parser = CSICParser()
    
    # Parse CSIC dataset
    csic_dir = Path("data/raw/csic_2010")
    
    if not csic_dir.exists():
        print(f"Error: CSIC directory not found at {csic_dir}")
        print("Run download_all_datasets.py first")
        return
    
    print("\n" + "="*70)
    print("Parsing CSIC 2010 Dataset")
    print("="*70 + "\n")
    
    df = parser.process_csic_dataset(csic_dir)
    
    if df.empty:
        print("No data parsed. Check if dataset files exist.")
        return
    
    # Save to CSV
    output_path = Path("data/raw/csic_parsed.csv")
    df.to_csv(output_path, index=False)
    
    print("\n" + "="*70)
    print("Parsing Complete")
    print("="*70)
    print(f"Total requests: {len(df)}")
    print(f"\nLabel distribution:")
    print(df['label'].value_counts())
    print(f"\nMethod distribution:")
    print(df['method'].value_counts())
    print(f"\nSaved to: {output_path}")

if __name__ == "__main__":
    main()


