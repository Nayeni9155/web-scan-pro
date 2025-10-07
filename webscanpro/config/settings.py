"""
WebScanPro Configuration Settings
"""

# Default configuration
DEFAULT_CONFIG = {
    "crawler": {
        "max_pages": 50,
        "delay": 0.5,
        "timeout": 10,
    },
    "scanner": {
        "timeout": 12,
        "rate_limit": 0.4,
    },
    "reporting": {
        "output_dir": "reports",
        "enhanced_reporting": True
    }
}

class Config:
    """Configuration manager for WebScanPro"""
    
    def __init__(self):
        self.config = DEFAULT_CONFIG.copy()
    
    def get(self, key: str, default=None):
        """Get configuration value"""
        keys = key.split('.')
        value = self.config
        try:
            for k in keys:
                value = value[k]
            return value
        except (KeyError, TypeError):
            return default

    def set(self, key: str, value):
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