import pandas as pd
import numpy as np
from urllib.parse import urlparse, parse_qs
import re
from datetime import datetime
from collections import Counter
import hashlib

class AdvancedHTTPFeatureExtractor:
    """Extract comprehensive features from HTTP traffic"""
    
    def __init__(self):
        # Suspicious patterns
        self.sql_keywords = ['union', 'select', 'insert', 'drop', 'delete', 'update', 'exec', 'execute']
        self.xss_patterns = ['script', 'onerror', 'onload', 'alert', 'eval', 'iframe', 'svg', 'img']
        self.traversal_patterns = ['../','..\\','etc/passwd','windows/system','/bin/','/etc/']
        self.command_patterns = [';', '|', '&&', '||', '`', '$', 'wget', 'curl', 'nc', 'bash']

        # Initialize session tracking
        self.ip_request_counts = Counter()
        self.ip_last_request_time = {}
    
def extract_url_features(self, url):
    """Extract detailed URL features"""
    features = {}
    
    # Basic URL metrics
    features['url_length'] = len(url)
    features['url_num_dots'] = url.count('.')
    features['url_num_slashes'] = url.count('/')
    features['url_num_dashes'] = url.count('-')
    features['url_num_underscores'] = url.count('_')
    features['url_num_question_marks'] = url.count('?')
    features['url_num_ampersands'] = url.count('&')
    features['url_num_equals'] = url.count('=')
    features['url_num_percent'] = url.count('%')
    
    # Entropy (measure of randomness)
    if url:
        char_counts = Counter(url)
        features['url_entropy'] = -sum((count/len(url)) * np.log2(count/len(url)) 
                                      for count in char_counts.values())
    else:
        features['url_entropy'] = 0
    
    # Parse URL components
    try:
        parsed = urlparse(url)
        
        # Path features
        features['path_length'] = len(parsed.path)
        features['path_depth'] = len([p for p in parsed.path.split('/') if p])
        
        # Query features
        features['has_query'] = 1 if parsed.query else 0
        features['query_length'] = len(parsed.query)
        
        query_params = parse_qs(parsed.query)
        features['num_query_params'] = len(query_params)
        
        # Average parameter length
        if query_params:
            all_values = [v for values in query_params.values() for v in values]
            features['avg_param_length'] = np.mean([len(v) for v in all_values]) if all_values else 0
            features['max_param_length'] = max([len(v) for v in all_values]) if all_values else 0
        else:
            features['avg_param_length'] = 0
            features['max_param_length'] = 0
            
    except Exception as e:
        # If parsing fails, use defaults
        features['path_length'] = 0
        features['path_depth'] = 0
        features['has_query'] = 0
        features['query_length'] = 0
        features['num_query_params'] = 0
        features['avg_param_length'] = 0
        features['max_param_length'] = 0
    
    # Attack pattern detection
    url_lower = url.lower()
    
    # SQL injection indicators
    features['sql_keyword_count'] = sum(1 for kw in self.sql_keywords if kw in url_lower)
    features['has_sql_comment'] = 1 if ('--' in url or '/*' in url or '*/' in url) else 0
    features['has_union'] = 1 if 'union' in url_lower else 0
    features['has_select'] = 1 if 'select' in url_lower else 0
    
    # XSS indicators
    features['xss_pattern_count'] = sum(1 for pattern in self.xss_patterns if pattern in url_lower)
    features['has_script_tag'] = 1 if '<script' in url_lower or '</script>' in url_lower else 0
    features['has_event_handler'] = 1 if re.search(r'on(load|error|click|mouse)', url_lower) else 0
    features['has_html_tags'] = 1 if re.search(r'<[^>]+>', url) else 0
    
    # Path traversal indicators
    features['traversal_pattern_count'] = sum(1 for pattern in self.traversal_patterns if pattern in url_lower)
    features['has_dot_dot_slash'] = 1 if ('../' in url or '..\\' in url) else 0
    features['has_etc_passwd'] = 1 if 'etc/passwd' in url_lower else 0
    
    # Command injection indicators
    features['command_pattern_count'] = sum(1 for pattern in self.command_patterns if pattern in url)
    features['has_semicolon'] = 1 if ';' in url else 0
    features['has_pipe'] = 1 if '|' in url else 0
    features['has_ampersand_double'] = 1 if '&&' in url else 0
    
    # Encoding indicators
    features['has_hex_encoding'] = 1 if re.search(r'%[0-9a-fA-F]{2}', url) else 0
    features['hex_encoding_count'] = len(re.findall(r'%[0-9a-fA-F]{2}', url))
    features['has_unicode_encoding'] = 1 if re.search(r'\\u[0-9a-fA-F]{4}', url) else 0
    
    # Suspicious character combinations
    features['has_null_byte'] = 1 if '%00' in url else 0
    features['has_carriage_return'] = 1 if ('%0d' in url_lower or '%0a' in url_lower) else 0
    
    return features

def extract_method_features(self, method):
    """Extract features from HTTP method"""
    features = {}
    
    method_mapping = {
        'GET': 0, 'POST': 1, 'PUT': 2, 'DELETE': 3,
        'HEAD': 4, 'OPTIONS': 5, 'PATCH': 6, 'TRACE': 7, 'CONNECT': 8
    }
    
    features['method_encoded'] = method_mapping.get(method, -1)
    features['is_get'] = 1 if method == 'GET' else 0
    features['is_post'] = 1 if method == 'POST' else 0
    features['is_delete'] = 1 if method == 'DELETE' else 0
    features['is_put'] = 1 if method == 'PUT' else 0
    
    return features

def extract_status_features(self, status_code):
    """Extract features from status code"""
    features = {}
    
    features['status_code'] = status_code
    features['is_success'] = 1 if 200 <= status_code < 300 else 0
    features['is_redirect'] = 1 if 300 <= status_code < 400 else 0
    features['is_client_error'] = 1 if 400 <= status_code < 500 else 0
    features['is_server_error'] = 1 if 500 <= status_code < 600 else 0
    features['is_not_found'] = 1 if status_code == 404 else 0
    features['is_forbidden'] = 1 if status_code == 403 else 0
    features['is_unauthorized'] = 1 if status_code == 401 else 0
    
    return features

def extract_user_agent_features(self, user_agent):
    """Extract features from User-Agent string"""
    features = {}
    
    ua_lower = user_agent.lower()
    
    features['user_agent_length'] = len(user_agent)
    
    # Browser detection
    features['is_chrome'] = 1 if 'chrome' in ua_lower else 0
    features['is_firefox'] = 1 if 'firefox' in ua_lower else 0
    features['is_safari'] = 1 if 'safari' in ua_lower and 'chrome' not in ua_lower else 0
    features['is_edge'] = 1 if 'edge' in ua_lower or 'edg' in ua_lower else 0
    
    # Device detection
    features['is_mobile'] = 1 if any(x in ua_lower for x in ['mobile', 'android', 'iphone', 'ipad']) else 0
    features['is_desktop'] = 1 if any(x in ua_lower for x in ['windows', 'macintosh', 'linux', 'x11']) else 0
    
    # Bot detection
    bot_indicators = ['bot', 'crawler', 'spider', 'scraper', 'curl', 'python', 'java', 'wget']
    features['is_bot'] = 1 if any(bot in ua_lower for bot in bot_indicators) else 0
    features['is_curl'] = 1 if 'curl' in ua_lower else 0
    features['is_python'] = 1 if 'python' in ua_lower else 0
    
    # Suspicious user agents
    features['is_empty_ua'] = 1 if not user_agent or user_agent.strip() == '' else 0
    features['is_short_ua'] = 1 if len(user_agent) < 20 else 0
    
    return features

def extract_timing_features(self, timestamp, source_ip):
    """Extract time-based features"""
    features = {}
    
    try:
        if isinstance(timestamp, str):
            dt = pd.to_datetime(timestamp)
        else:
            dt = timestamp
        
        # Time of day features
        features['hour'] = dt.hour
        features['day_of_week'] = dt.weekday()
        features['is_weekend'] = 1 if dt.weekday() >= 5 else 0
        features['is_business_hours'] = 1 if 9 <= dt.hour <= 17 else 0
        features['is_night'] = 1 if dt.hour >= 22 or dt.hour <= 6 else 0
        
        # Request rate calculation (requires tracking)
        current_time = dt.timestamp()
        
        self.ip_request_counts[source_ip] += 1
        features['ip_request_count'] = self.ip_request_counts[source_ip]
        
        # Time since last request from this IP
        if source_ip in self.ip_last_request_time:
            time_diff = current_time - self.ip_last_request_time[source_ip]
            features['time_since_last_request'] = time_diff
            features['request_rate'] = 1.0 / max(time_diff, 0.001)  # requests per second
        else:
            features['time_since_last_request'] = 0
            features['request_rate'] = 0
        
        self.ip_last_request_time[source_ip] = current_time
        
    except Exception as e:
        # Default values if parsing fails
        features['hour'] = 12
        features['day_of_week'] = 0
        features['is_weekend'] = 0
        features['is_business_hours'] = 1
        features['is_night'] = 0
        features['ip_request_count'] = 1
        features['time_since_last_request'] = 0
        features['request_rate'] = 0
    
    return features

def extract_response_features(self, response_size, response_time):
    """Extract response metrics features"""
    features = {}
    
    features['response_size'] = response_size
    features['response_time'] = response_time
    
    # Byte size distribution categories
    features['is_small_response'] = 1 if response_size < 1000 else 0
    features['is_medium_response'] = 1 if 1000 <= response_size < 10000 else 0
    features['is_large_response'] = 1 if response_size >= 10000 else 0
    
    # Response time categories
    features['is_fast_response'] = 1 if response_time < 0.1 else 0
    features['is_slow_response'] = 1 if response_time > 1.0 else 0
    
    # Throughput (bytes per second)
    if response_time > 0:
        features['throughput'] = response_size / response_time
    else:
        features['throughput'] = 0
    
    return features

def extract_ip_features(self, source_ip):
    """Extract IP address features"""
    features = {}
    
    # IP type detection
    features['is_private_ip'] = 1 if source_ip.startswith(('192.168.', '10.', '172.')) else 0
    features['is_localhost'] = 1 if source_ip.startswith('127.') else 0
    
    # IP hash (for anonymization while keeping uniqueness)
    features['ip_hash'] = int(hashlib.md5(source_ip.encode()).hexdigest()[:8], 16) % 10000
    
    return features

def extract_session_features(self, record):
    """Extract session-level features"""
    features = {}
    
    session_id = record.get('session_id', '')
    features['has_session'] = 1 if session_id else 0
    
    return features

def extract_all_features(self, record):
    """Extract all features from a single request"""
    features = {}
    
    # URL features
    url = record.get('url', '')
    features.update(self.extract_url_features(url))
    
    # Method features
    method = record.get('method', 'GET')
    features.update(self.extract_method_features(method))
    
    # Status code features
    status_code = record.get('status_code', 200)
    features.update(self.extract_status_features(status_code))
    
    # User agent features
    user_agent = record.get('user_agent', '')
    features.update(self.extract_user_agent_features(user_agent))
    
    # Timing features
    timestamp = record.get('timestamp', datetime.now())
    source_ip = record.get('source_ip', '0.0.0.0')
    features.update(self.extract_timing_features(timestamp, source_ip))
    
    # Response features
    response_size = record.get('response_size', 0)
    response_time = record.get('response_time', 0)
    features.update(self.extract_response_features(response_size, response_time))
    
    # IP features
    features.update(self.extract_ip_features(source_ip))
    
    # Session features
    features.update(self.extract_session_features(record))
    
    # TLS/Encryption indicator
    features['is_encrypted'] = record.get('is_encrypted', 0)
    
    return features

def extract_features_batch(self, df):
    """Extract features for entire dataframe"""
    print(f"Extracting advanced features from {len(df)} requests...")
    
    # Reset tracking for batch processing
    self.ip_request_counts.clear()
    self.ip_last_request_time.clear()
    
    # Sort by timestamp for proper rate calculation
    if 'timestamp' in df.columns:
        df = df.sort_values('timestamp').reset_index(drop=True)
    
    feature_list = []
    for idx, row in df.iterrows():
        if idx % 1000 == 0:
            print(f"  Processed {idx}/{len(df)} requests...")
        
        features = self.extract_all_features(row.to_dict())
        feature_list.append(features)
    
    features_df = pd.DataFrame(feature_list)
    
    print(f"✓ Extracted {len(features_df.columns)} features")
    
    return features_df

    if name == "main":
            # Load synthetic data
            data_path = Path("data/raw/synthetic_traffic_train.csv")
    if not data_path.exists():
        print(f"Error: {data_path} not found")
        print("Run generate_synthetic_traffic.py first")
    else:
        print("Loading data...")
    df = pd.read_csv(data_path)
    
    print(f"Loaded {len(df)} requests")
    print(f"Columns: {df.columns.tolist()}")
    
    # Extract features
    extractor = AdvancedHTTPFeatureExtractor()
    features_df = extractor.extract_features_batch(df.head(100))
    
    print("\n" + "="*70)
    print("Feature Extraction Results")
    print("="*70)
    print(f"Number of features: {len(features_df.columns)}")
    print(f"\nFeature names:")
    for i, col in enumerate(features_df.columns, 1):
        print(f"  {i:2d}. {col}")
    
    # Show sample
    print("\n" + "="*70)
    print("Sample Features (first 5 rows):")
    print("="*70)
    print(features_df.head())
    
    # Save sample
    output_path = Path("data/processed/features_sample.csv")
    output_path.parent.mkdir(exist_ok=True)
    features_df.to_csv(output_path, index=False)
    print(f"\n✓ Saved sample to {output_path}")        
        
