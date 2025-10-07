"""
WebScanPro Configuration Settings
"""

import os
from typing import Dict, Any

# Default configuration
DEFAULT_CONFIG = {
    "crawler": {
        "max_pages": 50,
        "delay": 0.5,
        "timeout": 10,
        "user_agent": "WebScanPro/1.0 (+https://github.com/webscanpro)"
    },
    "scanner": {
        "timeout": 12,
        "rate_limit": 0.4,
        "acknowledge_required": True
    },
    "sql_injection": {
        "payloads": [
            "' OR '1'='1",
            "\" OR \"1\"=\"1",
            "' OR 'a'='a",
            "1 OR 1=1",
            "' UNION SELECT NULL--",
            "' OR SLEEP(5)--"
        ],
        "time_delay_threshold": 3.0,
        "content_diff_ratio": 0.25
    },
    "xss": {
        "payloads": [
            "<script>alert(1)</script>",
            "\"'><script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "<svg onload=alert(1)>"
        ]
    },
    "access_control": {
        "rate_limit_secs": 0.2,
        "sensitive_keys": [
            'email', 'ssn', 'social', 'dob', 'date_of_birth', 
            'token', 'password', 'credit_card', 'cc_number'
        ]
    },
    "reporting": {
        "output_dir": "reports",
        "formats": ["html", "json", "csv"],
        "enhanced_reporting": True
    }
}

class Config:
    """Configuration manager for WebScanPro"""
    
    def __init__(self, config_file: str = None):
        self.config = DEFAULT_CONFIG.copy()
        
        # Load custom config if provided
        if config_file and os.path.exists(config_file):
            self._load_config_file(config_file)
    
    def _load_config_file(self, config_file: str):
        """Load configuration from JSON file"""
        try:
            import json
            with open(config_file, 'r') as f:
                custom_config = json.load(f)
                self._deep_update(self.config, custom_config)
        except Exception as e:
            print(f"Warning: Could not load config file {config_file}: {e}")
    
    def _deep_update(self, original: Dict, update: Dict):
        """Recursively update nested dictionaries"""
        for key, value in update.items():
            if isinstance(value, dict) and key in original and isinstance(original[key], dict):
                self._deep_update(original[key], value)
            else:
                original[key] = value
    
    def get(self, key: str, default=None):
        """Get configuration value using dot notation"""
        keys = key.split('.')
        value = self.config
        try:
            for k in keys:
                value = value[k]
            return value
        except (KeyError, TypeError):
            return default
    
    def set(self, key: str, value: Any):
        """Set configuration value using dot notation"""
        keys = key.split('.')
        config = self.config
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        config[keys[-1]] = value

# Global configuration instance
config = Config()