import pandas as pd
import numpy as np
from urllib.parse import urlparse, parse_qs, unquote
import re
from datetime import datetime, timedelta
from collections import Counter, defaultdict
import hashlib
from pathlib import Path
import ipaddress
import tldextract

# Try to import geoip2, fall back to mock if not available
try:
    import geoip2.database
    GEOIP_AVAILABLE = True
except ImportError:
    GEOIP_AVAILABLE = False
    print("Warning: geoip2 not available, using mock geographic data")


class CompleteFeatureExtractor:
    """
    Extract ALL required features from HTTP traffic:
    - Request rate & byte size distribution
    - URL patterns & query parameters  
    - HTTP methods & status codes
    - User-Agent patterns
    - Session behavior metrics
    - Time-based features
    - Geographic patterns
    - TLS/encryption indicators
    """
    
    def __init__(self, geoip_db_path=None):
        # Attack pattern keywords
        self.sql_keywords = ['union', 'select', 'insert', 'drop', 'delete', 'update', 
                            'exec', 'execute', 'cast', 'concat', 'substring']
        self.xss_patterns = ['script', 'onerror', 'onload', 'alert', 'eval', 'iframe', 
                            'svg', 'img', 'onclick', 'oninput']
        self.traversal_patterns = ['../', '..\\', 'etc/passwd', 'etc/shadow', 
                                  'windows/system', '/bin/', '/etc/', 'boot.ini']
        self.command_patterns = [';', '|', '&&', '||', '`', '$', 'wget', 'curl', 
                               'nc', 'bash', 'sh', 'cmd', 'powershell']
        
        # Initialize tracking for behavioral analysis
        self.ip_history = defaultdict(lambda: {
            'request_count': 0,
            'last_request_time': None,
            'urls_accessed': set(),
            'methods_used': Counter(),
            'status_codes': Counter(),
            'total_bytes_sent': 0,
            'total_bytes_received': 0,
            'failed_requests': 0,
            'request_times': []
        })
        
        self.session_history = defaultdict(lambda: {
            'request_count': 0,
            'start_time': None,
            'last_time': None,
            'urls': [],
            'methods': []
        })
        
        # Initialize GeoIP
        self.geoip_reader = None
        if GEOIP_AVAILABLE and geoip_db_path:
            try:
                db_path = Path(geoip_db_path)
                if db_path.exists() and db_path.stat().st_size > 0:
                    self.geoip_reader = geoip2.database.Reader(str(db_path))
                    print("✓ GeoIP database loaded")
            except Exception as e:
                print(f"Warning: Could not load GeoIP database: {e}")
    
    # ==================== URL PATTERN FEATURES ====================
    
    def extract_url_pattern_features(self, url):
        """Extract detailed URL pattern features"""
        features = {}
        
        # Basic metrics
        features['url_length'] = len(url)
        features['url_digit_ratio'] = sum(c.isdigit() for c in url) / max(len(url), 1)
        features['url_letter_ratio'] = sum(c.isalpha() for c in url) / max(len(url), 1)
        
        # Special character counts
        special_chars = {
            'dots': '.', 'slashes': '/', 'dashes': '-', 'underscores': '_',
            'questions': '?', 'ampersands': '&', 'equals': '=', 'percent': '%',
            'semicolons': ';', 'colons': ':', 'at_signs': '@', 'exclamations': '!',
            'hashes': '#', 'tildes': '~', 'pipes': '|', 'backslashes': '\\'
        }
        
        for name, char in special_chars.items():
            features[f'url_num_{name}'] = url.count(char)
        
        # Entropy calculation (randomness measure)
        if url:
            char_counts = Counter(url)
            features['url_entropy'] = -sum(
                (count/len(url)) * np.log2(count/len(url)) 
                for count in char_counts.values()
            )
        else:
            features['url_entropy'] = 0
        
        # Longest character sequence
        if url:
            max_seq = max((len(list(g)) for _, g in __import__('itertools').groupby(url)), default=0)
            features['url_max_char_sequence'] = max_seq
        else:
            features['url_max_char_sequence'] = 0
        
        # Parse URL components
        try:
            parsed = urlparse(unquote(url))
            
            # Domain/Host features
            if parsed.netloc:
                features['has_host'] = 1
                features['host_length'] = len(parsed.netloc)
                features['host_num_dots'] = parsed.netloc.count('.')
                
                # TLD extraction
                extracted = tldextract.extract(url)
                features['has_subdomain'] = 1 if extracted.subdomain else 0
                features['subdomain_length'] = len(extracted.subdomain)
                features['domain_length'] = len(extracted.domain)
                features['tld_length'] = len(extracted.suffix)
            else:
                features['has_host'] = 0
                features['host_length'] = 0
                features['host_num_dots'] = 0
                features['has_subdomain'] = 0
                features['subdomain_length'] = 0
                features['domain_length'] = 0
                features['tld_length'] = 0
            
            # Path features
            features['path_length'] = len(parsed.path)
            path_parts = [p for p in parsed.path.split('/') if p]
            features['path_depth'] = len(path_parts)
            features['path_num_segments'] = len(path_parts)
            
            if path_parts:
                features['avg_path_segment_length'] = np.mean([len(p) for p in path_parts])
                features['max_path_segment_length'] = max([len(p) for p in path_parts])
            else:
                features['avg_path_segment_length'] = 0
                features['max_path_segment_length'] = 0
            
            # File extension detection
            if path_parts:
                last_segment = path_parts[-1]
                if '.' in last_segment:
                    ext = last_segment.split('.')[-1].lower()
                    features['has_file_extension'] = 1
                    features['is_executable_ext'] = 1 if ext in ['exe', 'bat', 'sh', 'cmd', 'dll'] else 0
                    features['is_script_ext'] = 1 if ext in ['php', 'asp', 'jsp', 'cgi', 'py', 'pl'] else 0
                    features['is_static_ext'] = 1 if ext in ['html', 'css', 'js', 'jpg', 'png', 'gif'] else 0
                else:
                    features['has_file_extension'] = 0
                    features['is_executable_ext'] = 0
                    features['is_script_ext'] = 0
                    features['is_static_ext'] = 0
            else:
                features['has_file_extension'] = 0
                features['is_executable_ext'] = 0
                features['is_script_ext'] = 0
                features['is_static_ext'] = 0
                
        except Exception as e:
            # Set defaults if parsing fails
            for key in ['has_host', 'host_length', 'host_num_dots', 'has_subdomain',
                       'subdomain_length', 'domain_length', 'tld_length', 'path_length',
                       'path_depth', 'path_num_segments', 'avg_path_segment_length',
                       'max_path_segment_length', 'has_file_extension', 'is_executable_ext',
                       'is_script_ext', 'is_static_ext']:
                features[key] = 0
        
        return features
    
    # ==================== QUERY PARAMETER FEATURES ====================
    
    def extract_query_parameter_features(self, url):
        """Extract detailed query parameter features"""
        features = {}
        
        try:
            parsed = urlparse(url)
            query_params = parse_qs(parsed.query, keep_blank_values=True)
            
            features['has_query'] = 1 if parsed.query else 0
            features['query_length'] = len(parsed.query)
            features['num_query_params'] = len(query_params)
            
            if query_params:
                # Parameter name features
                param_names = list(query_params.keys())
                features['avg_param_name_length'] = np.mean([len(name) for name in param_names])
                features['max_param_name_length'] = max([len(name) for name in param_names])
                
                # Parameter value features
                all_values = [v for values in query_params.values() for v in values]
                if all_values:
                    value_lengths = [len(str(v)) for v in all_values]
                    features['avg_param_value_length'] = np.mean(value_lengths)
                    features['max_param_value_length'] = max(value_lengths)
                    features['min_param_value_length'] = min(value_lengths)
                    features['total_param_value_length'] = sum(value_lengths)
                    
                    # Empty values
                    features['num_empty_params'] = sum(1 for v in all_values if not v)
                    
                    # Encoded values
                    features['num_encoded_params'] = sum(1 for v in all_values if '%' in str(v))
                else:
                    features.update({
                        'avg_param_value_length': 0,
                        'max_param_value_length': 0,
                        'min_param_value_length': 0,
                        'total_param_value_length': 0,
                        'num_empty_params': 0,
                        'num_encoded_params': 0
                    })
            else:
                features.update({
                    'avg_param_name_length': 0,
                    'max_param_name_length': 0,
                    'avg_param_value_length': 0,
                    'max_param_value_length': 0,
                    'min_param_value_length': 0,
                    'total_param_value_length': 0,
                    'num_empty_params': 0,
                    'num_encoded_params': 0
                })
                
        except Exception as e:
            # Set defaults
            features = {
                'has_query': 0, 'query_length': 0, 'num_query_params': 0,
                'avg_param_name_length': 0, 'max_param_name_length': 0,
                'avg_param_value_length': 0, 'max_param_value_length': 0,
                'min_param_value_length': 0, 'total_param_value_length': 0,
                'num_empty_params': 0, 'num_encoded_params': 0
            }
        
        return features
    
    # ==================== REQUEST RATE & BYTE DISTRIBUTION ====================
    
    def extract_request_rate_features(self, record, source_ip, timestamp):
        """Extract request rate and byte distribution features"""
        features = {}
        
        ip_data = self.ip_history[source_ip]
        
        # Update IP history
        ip_data['request_count'] += 1
        features['ip_total_requests'] = ip_data['request_count']
        
        # Calculate request rate
        if ip_data['last_request_time']:
            time_diff = (timestamp - ip_data['last_request_time']).total_seconds()
            if time_diff > 0:
                features['request_rate'] = 1.0 / time_diff
                features['time_since_last_request'] = time_diff
                
                # Add to request times for velocity calculation
                ip_data['request_times'].append(timestamp)
                
                # Keep only last 100 requests for memory efficiency
                if len(ip_data['request_times']) > 100:
                    ip_data['request_times'] = ip_data['request_times'][-100:]
                
                # Request velocity over last N requests
                if len(ip_data['request_times']) >= 10:
                    recent_times = ip_data['request_times'][-10:]
                    time_span = (recent_times[-1] - recent_times[0]).total_seconds()
                    features['request_velocity_10'] = 10 / max(time_span, 0.001)
                else:
                    features['request_velocity_10'] = 0
            else:
                features['request_rate'] = 0
                features['time_since_last_request'] = 0
                features['request_velocity_10'] = 0
        else:
            features['request_rate'] = 0
            features['time_since_last_request'] = 0
            features['request_velocity_10'] = 0
            ip_data['request_times'].append(timestamp)
        
        ip_data['last_request_time'] = timestamp
        
        # Byte distribution features
        response_size = record.get('response_size', 0)
        features['response_size'] = response_size
        features['response_size_log'] = np.log1p(response_size)
        
        # Update byte counters
        ip_data['total_bytes_received'] += response_size
        features['ip_total_bytes_received'] = ip_data['total_bytes_received']
        features['ip_avg_bytes_per_request'] = ip_data['total_bytes_received'] / ip_data['request_count']
        
        # Byte size categories
        features['is_tiny_response'] = 1 if response_size < 100 else 0
        features['is_small_response'] = 1 if 100 <= response_size < 1000 else 0
        features['is_medium_response'] = 1 if 1000 <= response_size < 10000 else 0
        features['is_large_response'] = 1 if 10000 <= response_size < 100000 else 0
        features['is_huge_response'] = 1 if response_size >= 100000 else 0
        
        return features
    
    # ==================== SESSION BEHAVIOR METRICS ====================
    
    def extract_session_behavior_features(self, record):
        """Extract session-level behavioral features"""
        features = {}
        
        session_id = record.get('session_id', '')
        
        if session_id:
            features['has_session'] = 1
            session_data = self.session_history[session_id]
            
            # Update session data
            session_data['request_count'] += 1
            features['session_request_count'] = session_data['request_count']
            
            current_time = pd.to_datetime(record.get('timestamp'))
            
            if session_data['start_time'] is None:
                session_data['start_time'] = current_time
                session_data['last_time'] = current_time
                features['session_duration'] = 0
                features['session_avg_request_interval'] = 0
            else:
                session_duration = (current_time - session_data['start_time']).total_seconds()
                features['session_duration'] = session_duration
                
                # Average interval between requests
                if session_data['request_count'] > 1:
                    features['session_avg_request_interval'] = session_duration / (session_data['request_count'] - 1)
                else:
                    features['session_avg_request_interval'] = 0
                
                session_data['last_time'] = current_time
            
            # Track URLs and methods in session
            url = record.get('url', '')
            method = record.get('method', '')
            
            session_data['urls'].append(url)
            session_data['methods'].append(method)
            
            # Unique URLs in session
            features['session_unique_urls'] = len(set(session_data['urls']))
            
            # Method diversity in session
            features['session_unique_methods'] = len(set(session_data['methods']))
            
            # URL repetition (indicator of bot/scanner)
            if session_data['urls']:
                url_counts = Counter(session_data['urls'])
                features['session_max_url_repetition'] = max(url_counts.values())
                features['session_url_repetition_ratio'] = features['session_max_url_repetition'] / len(session_data['urls'])
            else:
                features['session_max_url_repetition'] = 0
                features['session_url_repetition_ratio'] = 0
        else:
            # No session
            features = {
                'has_session': 0,
                'session_request_count': 0,
                'session_duration': 0,
                'session_avg_request_interval': 0,
                'session_unique_urls': 0,
                'session_unique_methods': 0,
                'session_max_url_repetition': 0,
                'session_url_repetition_ratio': 0
            }
        
        return features
    
    # ==================== TIME-BASED FEATURES ====================
    
    def extract_time_features(self, timestamp):
        """Extract comprehensive time-based features"""
        features = {}
        
        try:
            if isinstance(timestamp, str):
                dt = pd.to_datetime(timestamp)
            else:
                dt = timestamp
            
            # Basic time features
            features['hour'] = dt.hour
            features['minute'] = dt.minute
            features['day_of_week'] = dt.weekday()
            features['day_of_month'] = dt.day
            features['month'] = dt.month
            features['year'] = dt.year
            
            # Derived time features
            features['is_weekend'] = 1 if dt.weekday() >= 5 else 0
            features['is_weekday'] = 1 if dt.weekday() < 5 else 0
            
            # Business hours (9 AM - 5 PM on weekdays)
            features['is_business_hours'] = 1 if (dt.weekday() < 5 and 9 <= dt.hour < 17) else 0
            
            # Time of day categories
            features['is_early_morning'] = 1 if 0 <= dt.hour < 6 else 0  # 12 AM - 6 AM
            features['is_morning'] = 1 if 6 <= dt.hour < 12 else 0        # 6 AM - 12 PM
            features['is_afternoon'] = 1 if 12 <= dt.hour < 17 else 0     # 12 PM - 5 PM
            features['is_evening'] = 1 if 17 <= dt.hour < 21 else 0       # 5 PM - 9 PM
            features['is_night'] = 1 if 21 <= dt.hour < 24 else 0         # 9 PM - 12 AM
            
            # Suspicious time indicators (attacks often happen off-hours)
            features['is_suspicious_hour'] = 1 if (dt.hour >= 22 or dt.hour <= 5) else 0
            
            # Cyclical encoding for hour and day (preserves cyclical nature)
            features['hour_sin'] = np.sin(2 * np.pi * dt.hour / 24)
            features['hour_cos'] = np.cos(2 * np.pi * dt.hour / 24)
            features['day_sin'] = np.sin(2 * np.pi * dt.weekday() / 7)
            features['day_cos'] = np.cos(2 * np.pi * dt.weekday() / 7)
            
        except Exception as e:
            # Defaults
            features = {
                'hour': 12, 'minute': 0, 'day_of_week': 0, 'day_of_month': 1,
                'month': 1, 'year': 2024, 'is_weekend': 0, 'is_weekday': 1,
                'is_business_hours': 1, 'is_early_morning': 0, 'is_morning': 0,
                'is_afternoon': 1, 'is_evening': 0, 'is_night': 0,
                'is_suspicious_hour': 0, 'hour_sin': 0, 'hour_cos': 1,
                'day_sin': 0, 'day_cos': 1
            }
        
        return features
    
    # ==================== GEOGRAPHIC PATTERNS ====================
    
    def extract_geographic_features(self, source_ip):
        """Extract geographic patterns from IP address"""
        features = {}
        
        # IP type detection
        try:
            ip_obj = ipaddress.ip_address(source_ip)
            features['is_ipv4'] = 1 if isinstance(ip_obj, ipaddress.IPv4Address) else 0
            features['is_ipv6'] = 1 if isinstance(ip_obj, ipaddress.IPv6Address) else 0
            features['is_private_ip'] = 1 if ip_obj.is_private else 0
            features['is_loopback'] = 1 if ip_obj.is_loopback else 0
            features['is_multicast'] = 1 if ip_obj.is_multicast else 0
            features['is_reserved'] = 1 if ip_obj.is_reserved else 0
        except:
            features['is_ipv4'] = 1
            features['is_ipv6'] = 0
            features['is_private_ip'] = 0
            features['is_loopback'] = 0
            features['is_multicast'] = 0
            features['is_reserved'] = 0
        
        # GeoIP lookup (if available)
        if self.geoip_reader and not features['is_private_ip']:
            try:
                response = self.geoip_reader.city(source_ip)
                
                # Country features
                features['has_country'] = 1
                features['country_iso'] = hash(response.country.iso_code) % 1000 if response.country.iso_code else 0
                features['continent_code'] = hash(response.continent.code) % 100 if response.continent.code else 0
                
                # City features
                features['has_city'] = 1 if response.city.name else 0
                features['city_hash'] = hash(response.city.name) % 10000 if response.city.name else 0
                
                # Location coordinates
                if response.location.latitude and response.location.longitude:
                    features['latitude'] = response.location.latitude
                    features['longitude'] = response.location.longitude
                    features['has_coordinates'] = 1
                    
                    # Distance from equator
                    features['distance_from_equator'] = abs(response.location.latitude)
                else:
                    features['latitude'] = 0
                    features['longitude'] = 0
                    features['has_coordinates'] = 0
                    features['distance_from_equator'] = 0
                
                # Time zone
                features['has_timezone'] = 1 if response.location.time_zone else 0
                
                # High-risk countries (simplified example - adjust based on threat intel)
                high_risk_countries = {'CN', 'RU', 'KP', 'IR'}
                features['is_high_risk_country'] = 1 if response.country.iso_code in high_risk_countries else 0
                
            except Exception as e:
                # GeoIP lookup failed - use defaults
                features.update({
                    'has_country': 0, 'country_iso': 0, 'continent_code': 0,
                    'has_city': 0, 'city_hash': 0, 'latitude': 0, 'longitude': 0,
                    'has_coordinates': 0, 'distance_from_equator': 0,
                    'has_timezone': 0, 'is_high_risk_country': 0
                })
        else:
            # No GeoIP or private IP - use mock/defaults
            features.update({
                'has_country': 0, 'country_iso': 0, 'continent_code': 0,
                'has_city': 0, 'city_hash': 0, 'latitude': 0, 'longitude': 0,
                'has_coordinates': 0, 'distance_from_equator': 0,
                'has_timezone': 0, 'is_high_risk_country': 0
            })
        
        # IP reputation (simplified - would use threat intelligence in production)
        # Hash IP for anonymization while preserving uniqueness
        features['ip_hash'] = int(hashlib.md5(source_ip.encode()).hexdigest()[:8], 16) % 100000
        
        # ASN (Autonomous System Number) - would be from GeoIP in production
        features['has_asn'] = 0  # Placeholder
        
        return features
    
    # ==================== HTTP METHOD & STATUS CODE FEATURES ====================
    
    def extract_method_status_features(self, record, source_ip):
        """Extract HTTP method and status code features"""
        features = {}
        
        method = record.get('method', 'GET')
        status_code = record.get('status_code', 200)
        
        # Method encoding
        method_mapping = {
            'GET': 0, 'POST': 1, 'PUT': 2, 'DELETE': 3,
            'HEAD': 4, 'OPTIONS': 5, 'PATCH': 6, 'TRACE': 7, 'CONNECT': 8
        }
        features['method_encoded'] = method_mapping.get(method, -1)
        
        # Method flags
        features['is_get'] = 1 if method == 'GET' else 0
        features['is_post'] = 1 if method == 'POST' else 0
        features['is_put'] = 1 if method == 'PUT' else 0
        features['is_delete'] = 1 if method == 'DELETE' else 0
        features['is_head'] = 1 if method == 'HEAD' else 0
        features['is_options'] = 1 if method == 'OPTIONS' else 0
        
        # Track method usage per IP
        ip_data = self.ip_history[source_ip]
        ip_data['methods_used'][method] += 1
        features['ip_method_diversity'] = len(ip_data['methods_used'])
        features['ip_method_entropy'] = self._calculate_entropy(list(ip_data['methods_used'].values()))
        
        # Status code features
        features['status_code'] = status_code
        features['status_code_category'] = status_code // 100
        
        # Status code flags
        features['is_success'] = 1 if 200 <= status_code < 300 else 0
        features['is_redirect'] = 1 if 300 <= status_code < 400 else 0
        features['is_client_error'] = 1 if 400 <= status_code < 500 else 0
        features['is_server_error'] = 1 if 500 <= status_code < 600 else 0
        
        # Specific status codes
        features['is_ok'] = 1 if status_code == 200 else 0
        features['is_created'] = 1 if status_code == 201 else 0
        features['is_not_found'] = 1 if status_code == 404 else 0
        features['is_forbidden'] = 1 if status_code == 403 else 0
        features['is_unauthorized'] = 1 if status_code == 401 else 0
        features['is_bad_request'] = 1 if status_code == 400 else 0
        features['is_internal_error'] = 1 if status_code == 500 else 0
        
        # Track failed requests per IP
        if status_code >= 400:
            ip_data['failed_requests'] += 1
        
        features['ip_failure_rate'] = ip_data['failed_requests'] / max(ip_data['request_count'], 1)
        
        # Track status codes per IP
        ip_data['status_codes'][status_code] += 1
        features['ip_status_diversity'] = len(ip_data['status_codes'])
        
        return features
    
    # ==================== USER-AGENT PATTERNS ====================

def extract_user_agent_features(self, user_agent):
    """Extract detailed User-Agent pattern features"""
    features = {}
    
    ua_lower = user_agent.lower() if user_agent else ''
    
    # Basic metrics
    features['user_agent_length'] = len(user_agent)
    features['user_agent_word_count'] = len(user_agent.split())
    features['user_agent_num_slashes'] = user_agent.count('/')
    features['user_agent_num_parentheses'] = user_agent.count('(') + user_agent.count(')')
    
    # Browser detection
    features['is_chrome'] = 1 if 'chrome' in ua_lower and 'edg' not in ua_lower else 0
    features['is_firefox'] = 1 if 'firefox' in ua_lower else 0
    features['is_safari'] = 1 if 'safari' in ua_lower and 'chrome' not in ua_lower else 0
    features['is_edge'] = 1 if ('edge' in ua_lower or 'edg/' in ua_lower) else 0
    features['is_ie'] = 1 if 'msie' in ua_lower or 'trident' in ua_lower else 0
    features['is_opera'] = 1 if 'opera' in ua_lower or 'opr/' in ua_lower else 0
    
    # Platform/OS detection
    features['is_windows'] = 1 if 'windows' in ua_lower else 0
    features['is_mac'] = 1 if 'macintosh' in ua_lower or 'mac os' in ua_lower else 0
    features['is_linux'] = 1 if 'linux' in ua_lower and 'android' not in ua_lower else 0
    features['is_android'] = 1 if 'android' in ua_lower else 0
    features['is_ios'] = 1 if ('iphone' in ua_lower or 'ipad' in ua_lower) else 0
    
    # Device type
    features['is_mobile'] = 1 if any(x in ua_lower for x in ['mobile', 'android', 'iphone', 'ipad', 'ipod']) else 0
    features['is_tablet'] = 1 if 'tablet' in ua_lower or 'ipad' in ua_lower else 0
    features['is_desktop'] = 1 if features['is_windows'] or features['is_mac'] or features['is_linux'] else 0
    
    # Bot/Crawler detection
    bot_keywords = [
        'bot', 'crawler', 'spider', 'scraper', 'curl', 'wget', 'python',
        'java', 'perl', 'ruby', 'go-http', 'okhttp', 'httpclient',
        'scrapy', 'selenium', 'phantomjs', 'headless'
    ]
    features['bot_keyword_count'] = sum(1 for kw in bot_keywords if kw in ua_lower)
    features['is_bot'] = 1 if features['bot_keyword_count'] > 0 else 0
    
    # Specific bots
    features['is_googlebot'] = 1 if 'googlebot' in ua_lower else 0
    features['is_bingbot'] = 1 if 'bingbot' in ua_lower else 0
    features['is_curl'] = 1 if 'curl' in ua_lower else 0
    features['is_wget'] = 1 if 'wget' in ua_lower else 0
    features['is_python_requests'] = 1 if 'python' in ua_lower and 'requests' in ua_lower else 0
    
    # Suspicious patterns
    features['is_empty_ua'] = 1 if not user_agent or user_agent.strip() == '' else 0
    features['is_short_ua'] = 1 if len(user_agent) < 20 else 0
    features['is_long_ua'] = 1 if len(user_agent) > 500 else 0
    features['has_suspicious_ua'] = 1 if any(x in ua_lower for x in ['attack', 'hack', 'scan', 'exploit']) else 0
    
    # Version detection (simplified)
    version_pattern = re.findall(r'/(\d+\.\d+)', user_agent)
    features['num_versions'] = len(version_pattern)
    
    return features

# ==================== TLS/ENCRYPTION INDICATORS ====================

def extract_tls_encryption_features(self, record):
    """Extract TLS and encryption indicator features"""
    features = {}
    
    # From record
    features['is_encrypted'] = record.get('is_encrypted', 0)
    features['is_https'] = features['is_encrypted']
    features['is_http'] = 1 - features['is_encrypted']
    
    # Port inference (if available in URL)
    url = record.get('url', '')
    if ':443' in url or url.startswith('https://'):
        features['uses_https_port'] = 1
    elif ':80' in url or url.startswith('http://'):
        features['uses_http_port'] = 1
    else:
        features['uses_https_port'] = 0
        features['uses_http_port'] = 0
    
    # Suspicious: sensitive endpoints without encryption
    sensitive_paths = ['/login', '/admin', '/password', '/account', '/payment', '/checkout']
    url_lower = url.lower()
    features['is_sensitive_endpoint'] = 1 if any(path in url_lower for path in sensitive_paths) else 0
    features['sensitive_without_encryption'] = 1 if (features['is_sensitive_endpoint'] and not features['is_encrypted']) else 0
    
    return features

# ==================== ATTACK PATTERN DETECTION ====================

def extract_attack_patterns(self, url):
    """Detect various attack patterns"""
    features = {}
    
    url_lower = url.lower()
    
    # SQL Injection
    features['sql_keyword_count'] = sum(1 for kw in self.sql_keywords if kw in url_lower)
    features['has_sql_comment'] = 1 if ('--' in url or '/*' in url or '*/' in url) else 0
    features['has_union'] = 1 if 'union' in url_lower else 0
    features['has_select'] = 1 if 'select' in url_lower else 0
    features['has_sql_quote'] = 1 if ("'" in url or '"' in url) else 0
    
    # XSS (Cross-Site Scripting)
    features['xss_keyword_count'] = sum(1 for kw in self.xss_patterns if kw in url_lower)
    features['has_script_tag'] = 1 if ('<script' in url_lower or '</script>' in url_lower) else 0
    features['has_event_handler'] = 1 if re.search(r'on(load|error|click|mouse|key)', url_lower) else 0
    features['has_html_tags'] = 1 if re.search(r'<[^>]+>', url) else 0
    features['has_javascript'] = 1 if 'javascript:' in url_lower else 0
    
    # Path Traversal
    features['traversal_keyword_count'] = sum(1 for kw in self.traversal_patterns if kw in url_lower)
    features['has_dot_dot_slash'] = 1 if ('../' in url or '..\\' in url) else 0
    features['has_etc_passwd'] = 1 if 'etc/passwd' in url_lower else 0
    features['has_system_path'] = 1 if any(x in url_lower for x in ['/bin/', '/etc/', '/var/', 'windows/system']) else 0
    
    # Command Injection
    features['command_keyword_count'] = sum(1 for kw in self.command_patterns if kw in url)
    features['has_semicolon'] = 1 if ';' in url else 0
    features['has_pipe'] = 1 if '|' in url else 0
    features['has_ampersand_double'] = 1 if '&&' in url else 0
    features['has_backtick'] = 1 if '`' in url else 0
    
    # Encoding attacks
    features['has_hex_encoding'] = 1 if re.search(r'%[0-9a-fA-F]{2}', url) else 0
    features['hex_encoding_count'] = len(re.findall(r'%[0-9a-fA-F]{2}', url))
    features['has_unicode_encoding'] = 1 if re.search(r'\\u[0-9a-fA-F]{4}', url) else 0
    features['has_null_byte'] = 1 if '%00' in url else 0
    features['has_crlf'] = 1 if ('%0d' in url_lower or '%0a' in url_lower or '\r' in url or '\n' in url) else 0
    
    # LDAP Injection
    features['has_ldap_chars'] = 1 if any(c in url for c in ['*', '(', ')', '\\']) else 0
    
    # XML Injection
    features['has_xml_tags'] = 1 if re.search(r'<\?xml|<!DOCTYPE|<!ENTITY', url, re.IGNORECASE) else 0
    
    # Overall attack score
    features['total_attack_indicators'] = (
        features['sql_keyword_count'] +
        features['xss_keyword_count'] +
        features['traversal_keyword_count'] +
        features['command_keyword_count'] +
        features['has_sql_comment'] +
        features['has_script_tag'] +
        features['has_dot_dot_slash']
    )
    
    return features

# ==================== HELPER METHODS ====================

def _calculate_entropy(self, values):
    """Calculate entropy of a list of values"""
    if not values or sum(values) == 0:
        return 0
    
    total = sum(values)
    probabilities = [v/total for v in values if v > 0]
    entropy = -sum(p * np.log2(p) for p in probabilities)
    return entropy

# ==================== MAIN EXTRACTION METHOD ====================

def extract_all_features(self, record):
    """Extract ALL features from a single HTTP request"""
    features = {}
    
    # Get basic fields
    url = record.get('url', '')
    source_ip = record.get('source_ip', '0.0.0.0')
    timestamp = pd.to_datetime(record.get('timestamp', datetime.now()))
    user_agent = record.get('user_agent', '')
    
    # Extract all feature groups
    features.update(self.extract_url_pattern_features(url))
    features.update(self.extract_query_parameter_features(url))
    features.update(self.extract_request_rate_features(record, source_ip, timestamp))
    features.update(self.extract_session_behavior_features(record))
    features.update(self.extract_time_features(timestamp))
    features.update(self.extract_geographic_features(source_ip))
    features.update(self.extract_method_status_features(record, source_ip))
    features.update(self.extract_user_agent_features(user_agent))
    features.update(self.extract_tls_encryption_features(record))
    features.update(self.extract_attack_patterns(url))
    
    # Response time features
    response_time = record.get('response_time', 0)
    features['response_time'] = response_time
    features['response_time_log'] = np.log1p(response_time)
    features['is_fast_response'] = 1 if response_time < 0.1 else 0
    features['is_normal_response'] = 1 if 0.1 <= response_time < 1.0 else 0
    features['is_slow_response'] = 1 if response_time >= 1.0 else 0
    
    # Throughput
    response_size = features.get('response_size', 0)
    if response_time > 0:
        features['throughput'] = response_size / response_time
        features['throughput_log'] = np.log1p(features['throughput'])
    else:
        features['throughput'] = 0
        features['throughput_log'] = 0
    
    return features

def extract_features_batch(self, df):
    """Extract features for entire dataframe"""
    print(f"\nExtracting COMPLETE feature set from {len(df)} requests...")
    print("="*70)
    
    # Reset tracking
    self.ip_history.clear()
    self.session_history.clear()
    
    # Sort by timestamp for proper sequential analysis
    if 'timestamp' in df.columns:
        df = df.sort_values('timestamp').reset_index(drop=True)
    
    feature_list = []
    for idx, row in df.iterrows():
        if idx % 1000 == 0 and idx > 0:
            print(f"  Progress: {idx}/{len(df)} ({idx/len(df)*100:.1f}%)")
        
        try:
            features = self.extract_all_features(row.to_dict())
            feature_list.append(features)
        except Exception as e:
            print(f"  Warning: Error processing row {idx}: {e}")
            # Add empty features
            feature_list.append({})
    
    features_df = pd.DataFrame(feature_list)
    
    print("="*70)
    print(f"✓ Feature extraction complete!")
    print(f"  Total features: {len(features_df.columns)}")
    print(f"  Total records: {len(features_df)}")
    
    return features_df

    if name == "main":
        from pathlib import Path
        print("\n" + "="*70)
print("SENTINEL-AI: Complete Feature Extractor Test")
print("="*70)

# Load data
data_path = Path("data/raw/synthetic_traffic_train.csv")

if not data_path.exists():
    print(f"\nError: {data_path} not found")
    print("Run generate_synthetic_traffic.py first")
else:
    print(f"\nLoading data from {data_path}...")
    df = pd.read_csv(data_path)
    print(f"✓ Loaded {len(df)} requests")
    
    # Initialize extractor
    geoip_path = Path("data/geoip/GeoLite2-City.mmdb")
    extractor = CompleteFeatureExtractor(
        geoip_db_path=geoip_path if geoip_path.exists() else None
    )
    
    # Extract features from sample
    print(f"\nExtracting features from first 500 requests...")
    features_df = extractor.extract_features_batch(df.head(500))
    
    # Display results
    print("\n" + "="*70)
    print("Feature Extraction Results")
    print("="*70)
    
    print(f"\nTotal Features: {len(features_df.columns)}")
    
    # Group features by category
    categories = {
        'URL Patterns': [c for c in features_df.columns if c.startswith('url_') or c.startswith('path_')],
        'Query Parameters': [c for c in features_df.columns if 'param' in c or 'query' in c],
        'Request Rate & Bytes': [c for c in features_df.columns if 'rate' in c or 'bytes' in c or 'response_size' in c],
        'Session Behavior': [c for c in features_df.columns if 'session' in c],
        'Time-based': [c for c in features_df.columns if any(x in c for x in ['hour', 'day', 'weekend', 'morning', 'night', 'business'])],
        'Geographic': [c for c in features_df.columns if any(x in c for x in ['country', 'city', 'latitude', 'longitude', 'continent'])],
        'HTTP Method & Status': [c for c in features_df.columns if 'method' in c or 'status' in c],
        'User-Agent': [c for c in features_df.columns if 'user_agent' in c or 'bot' in c or any(x in c for x in ['chrome', 'firefox', 'safari'])],
        'TLS/Encryption': [c for c in features_df.columns if 'encrypt' in c or 'https' in c or 'tls' in c],
        'Attack Patterns': [c for c in features_df.columns if any(x in c for x in ['sql', 'xss', 'traversal', 'command', 'attack'])]
    }
    
    print("\nFeatures by Category:")
    for category, features in categories.items():
        if features:
            print(f"\n{category}: {len(features)} features")
            for f in features[:5]:  # Show first 5
                print(f"  - {f}")
            if len(features) > 5:
                print(f"  ... and {len(features)-5} more")
    
    # Show sample data
    print("\n" + "="*70)
    print("Sample Features (first 3 rows, selected columns):")
    print("="*70)
    sample_cols = ['url_length', 'request_rate', 'hour', 'is_bot', 'is_encrypted', 'total_attack_indicators']
    sample_cols = [c for c in sample_cols if c in features_df.columns]
    print(features_df[sample_cols].head(3))
    
    # Save sample
    output_path = Path("data/processed/complete_features_sample.csv")
    output_path.parent.mkdir(exist_ok=True, parents=True)
    features_df.to_csv(output_path, index=False)
    print(f"\n✓ Saved sample features to {output_path}")
    
    # Feature statistics
    print("\n" + "="*70)
    print("Feature Statistics:")
    print("="*70)
    print(f"Total features extracted: {len(features_df.columns)}")
    print(f"Non-null values: {features_df.notna().sum().sum()}/{features_df.size}")
    print(f"Memory usage: {features_df.memory_usage(deep=True).sum() / 1024**2:.2f} MB")



