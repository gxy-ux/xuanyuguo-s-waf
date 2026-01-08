import re
import json
import hashlib
import ipaddress
import logging
import time
import pickle
import threading
import asyncio
import base64
import struct
import socket
import secrets
import subprocess
import sys
import os
import yaml
import requests
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, deque, OrderedDict
from typing import Dict, List, Tuple, Set, Optional, Any, Callable, Union
from dataclasses import dataclass, field, asdict
from enum import Enum, IntEnum
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor
import hashlib
import hmac
import random
import uuid
import urllib.parse
import inspect
import zipfile
import io
import signal
import platform
import ssl
import tempfile
import warnings
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
import xml.etree.ElementTree as ET
import csv
import statistics
import math
from urllib.parse import urlparse, parse_qs

class ThreatLevel(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4
    EMERGENCY = 5

@dataclass
class WAFConfig:
    waf_name: str = "EnterpriseWAF"
    waf_version: str = "2.0.0"
    waf_mode: str = "reverse_proxy"
    ip_ban_enabled: bool = True
    auto_ban_enabled: bool = True
    ban_duration: Dict[int, int] = field(default_factory=lambda: {
        ThreatLevel.LOW: 300,
        ThreatLevel.MEDIUM: 1800,
        ThreatLevel.HIGH: 7200,
        ThreatLevel.CRITICAL: 86400,
        ThreatLevel.EMERGENCY: 2592000
    })
    max_violations_before_ban: int = 3
    threat_score_threshold: float = 0.7
    rate_limit_enabled: bool = True
    max_requests_per_minute: int = 300
    max_requests_per_hour: int = 5000
    max_requests_per_day: int = 50000
    detection_sensitivity: Dict[str, int] = field(default_factory=lambda: {
        "sql_injection": 5,
        "xss": 5,
        "command_injection": 5,
        "path_traversal": 4,
        "file_inclusion": 4,
        "xxe": 4,
        "ssrf": 4,
        "csrf": 3,
        "idor": 3,
        "auth_bypass": 5,
        "deserialization": 5,
        "ssti": 4,
        "nosql_injection": 4,
        "ldap_injection": 4,
        "xml_injection": 4,
        "header_injection": 3,
        "open_redirect": 3,
        "clickjacking": 2,
        "cors_misconfig": 2,
        "jwt_attack": 4,
        "graphql_injection": 4,
        "websocket_attack": 3,
        "api_abuse": 3,
        "data_exfiltration": 4,
        "crypto_attack": 5
    })
    enable_ml_detection: bool = True
    enable_behavior_analysis: bool = True
    enable_session_protection: bool = True
    enable_zero_day_protection: bool = True
    enable_threat_intelligence: bool = True
    enable_geo_blocking: bool = False
    deployment_mode: str = "standalone"
    server_host: str = "0.0.0.0"
    server_port: int = 8080
    backend_host: str = "localhost"
    backend_port: int = 8000
    ssl_enabled: bool = False
    ssl_cert: Optional[str] = None
    ssl_key: Optional[str] = None
    enable_detailed_logging: bool = True
    log_all_requests: bool = False
    log_file: str = "waf.log"
    log_rotation: str = "daily"
    log_retention_days: int = 30
    enable_email_alerts: bool = False
    enable_sms_alerts: bool = False
    enable_webhook_alerts: bool = True
    alert_threshold: ThreatLevel = ThreatLevel.HIGH
    worker_threads: int = 4
    cache_enabled: bool = True
    cache_size: int = 10000
    compression_enabled: bool = True

    def to_dict(self) -> Dict:
        return asdict(self)
    
    def save(self, filepath: str):
        with open(filepath, 'w') as f:
            yaml.dump(self.to_dict(), f)
    
    @classmethod
    def load(cls, filepath: str) -> 'WAFConfig':
        with open(filepath, 'r') as f:
            data = yaml.safe_load(f)
        return cls(**data)

@dataclass
class ThreatSignature:
    id: str
    name: str
    description: str
    pattern: str
    regex: re.Pattern
    level: ThreatLevel
    category: str
    tags: List[str]
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    mitigation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.now)
    
    def match(self, input_str: str) -> Optional[Dict]:
        match = self.regex.search(input_str)
        if match:
            return {
                'signature_id': self.id,
                'name': self.name,
                'level': self.level,
                'category': self.category,
                'matched': match.group(0),
                'position': match.start()
            }
        return None

class WAFLogger:
    def __init__(self, config: WAFConfig):
        self.config = config
        self.logger = logging.getLogger("EnterpriseWAF")
        self.logger.setLevel(logging.DEBUG)
        
        if not self.logger.handlers:
            file_handler = logging.FileHandler(config.log_file)
            file_handler.setLevel(logging.DEBUG)
            
            console_handler = logging.StreamHandler()
            console_handler.setLevel(logging.INFO)
            
            detailed_formatter = logging.Formatter(
                '%(asctime)s.%(msecs)03d | %(levelname)8s | %(name)s | '
                'PID:%(process)d | TID:%(thread)d | %(filename)s:%(lineno)d | %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            
            simple_formatter = logging.Formatter(
                '%(asctime)s | %(levelname)8s | %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            
            file_handler.setFormatter(detailed_formatter)
            console_handler.setFormatter(simple_formatter)
            
            self.logger.addHandler(file_handler)
            self.logger.addHandler(console_handler)
        
        self.audit_logger = logging.getLogger("WAF_Audit")
        audit_handler = logging.FileHandler("waf_audit.log")
        audit_handler.setFormatter(detailed_formatter)
        self.audit_logger.addHandler(audit_handler)
        self.audit_logger.setLevel(logging.INFO)
        
        self.stats = {
            'total_requests': 0,
            'blocked_requests': 0,
            'threats_detected': defaultdict(int),
            'ips_blocked': 0,
            'start_time': datetime.now()
        }
    
    def log_request(self, ip: str, method: str, url: str, status: int, 
                   user_agent: str = "", response_time: float = 0.0):
        if self.config.log_all_requests:
            self.audit_logger.info(
                f"REQ | {ip} | {method} {url} | Status:{status} | "
                f"UA:{user_agent[:50]} | Time:{response_time:.3f}s"
            )
        self.stats['total_requests'] += 1
    
    def log_threat(self, threat_data: Dict):
        level_name = threat_data.get('level', 'UNKNOWN')
        category = threat_data.get('category', 'UNKNOWN')
        ip = threat_data.get('ip', 'UNKNOWN')
        signature = threat_data.get('signature', 'UNKNOWN')
        
        self.logger.warning(
            f"THREAT | {level_name} | {category} | IP:{ip} | "
            f"Sig:{signature} | Data:{threat_data.get('data', '')[:100]}"
        )
        
        self.stats['threats_detected'][category] += 1
        
        if threat_data.get('level_value', 0) >= ThreatLevel.HIGH:
            self.audit_logger.error(
                f"HIGH_THREAT | IP:{ip} | {category}:{signature} | "
                f"URL:{threat_data.get('url', '')} | "
                f"Payload:{threat_data.get('data', '')[:200]}"
            )
    
    def log_ip_block(self, ip: str, reason: str, duration: int, threat_level: ThreatLevel):
        self.logger.error(
            f"IP_BLOCKED | {ip} | Reason:{reason} | "
            f"Duration:{duration}s | Level:{threat_level.name}"
        )
        self.stats['ips_blocked'] += 1
        self.stats['blocked_requests'] += 1
        
        if threat_level >= self.config.alert_threshold:
            self._send_alert(f"IP {ip} blocked: {reason}")
    
    def _send_alert(self, message: str):
        self.logger.critical(f"ALERT: {message}")
    
    def get_stats(self) -> Dict:
        uptime = datetime.now() - self.stats['start_time']
        self.stats['uptime'] = str(uptime)
        return self.stats.copy()

class IPManager:
    def __init__(self, config: WAFConfig):
        self.config = config
        self.banned_ips: Dict[str, Dict] = {}
        self.suspicious_ips: Dict[str, Dict] = {}
        self.whitelist: Set[str] = set()
        self.blacklist: Set[str] = set()
        self.geo_blocks: Set[str] = set()
        
        self._load_data()
        
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()
    
    def _load_data(self):
        try:
            if os.path.exists("ip_data.pkl"):
                with open("ip_data.pkl", "rb") as f:
                    data = pickle.load(f)
                    self.banned_ips = data.get('banned_ips', {})
                    self.whitelist = set(data.get('whitelist', []))
                    self.blacklist = set(data.get('blacklist', []))
        except Exception as e:
            print(f"加载IP数据失败: {e}")
    
    def _save_data(self):
        try:
            data = {
                'banned_ips': self.banned_ips,
                'whitelist': list(self.whitelist),
                'blacklist': list(self.blacklist)
            }
            with open("ip_data.pkl", "wb") as f:
                pickle.dump(data, f)
        except Exception as e:
            print(f"保存IP数据失败: {e}")
    
    def is_ip_banned(self, ip: str) -> bool:
        if ip in self.whitelist:
            return False
        
        if ip in self.blacklist:
            return True
        
        if ip in self.banned_ips:
            ban_info = self.banned_ips[ip]
            if time.time() < ban_info['until']:
                return True
            else:
                del self.banned_ips[ip]
                return False
        return False
    
    def ban_ip(self, ip: str, reason: str, threat_level: ThreatLevel, duration: Optional[int] = None):
        if not self.config.ip_ban_enabled or not self.config.auto_ban_enabled:
            return False
        
        if ip in self.whitelist:
            return False
        
        if duration is None:
            duration = self.config.ban_duration.get(threat_level, 3600)
        
        until = time.time() + duration
        
        self.banned_ips[ip] = {
            'until': until,
            'reason': reason,
            'level': threat_level,
            'timestamp': time.time()
        }
        
        self._save_data()
        return True
    
    def add_to_whitelist(self, ip: str):
        self.whitelist.add(ip)
        if ip in self.banned_ips:
            del self.banned_ips[ip]
        self._save_data()
    
    def add_to_blacklist(self, ip: str):
        self.blacklist.add(ip)
        self.banned_ips[ip] = {
            'until': float('inf'),
            'reason': 'Manual blacklist',
            'level': ThreatLevel.CRITICAL,
            'timestamp': time.time()
        }
        self._save_data()
    
    def record_suspicious_activity(self, ip: str, threat_level: ThreatLevel):
        if ip not in self.suspicious_ips:
            self.suspicious_ips[ip] = {
                'count': 0,
                'first_seen': time.time(),
                'last_seen': time.time(),
                'max_level': threat_level
            }
        
        self.suspicious_ips[ip]['count'] += 1
        self.suspicious_ips[ip]['last_seen'] = time.time()
        
        if threat_level > self.suspicious_ips[ip]['max_level']:
            self.suspicious_ips[ip]['max_level'] = threat_level
        
        if self.suspicious_ips[ip]['count'] >= self.config.max_violations_before_ban:
            level = self.suspicious_ips[ip]['max_level']
            self.ban_ip(ip, f"Multiple violations ({self.suspicious_ips[ip]['count']})", level)
            del self.suspicious_ips[ip]
    
    def get_ip_info(self, ip: str) -> Dict:
        info = {
            'ip': ip,
            'is_banned': self.is_ip_banned(ip),
            'in_whitelist': ip in self.whitelist,
            'in_blacklist': ip in self.blacklist
        }
        
        if ip in self.banned_ips:
            ban_info = self.banned_ips[ip]
            info['ban_info'] = {
                'until': datetime.fromtimestamp(ban_info['until']).isoformat(),
                'reason': ban_info['reason'],
                'level': ban_info['level'].name
            }
        
        if ip in self.suspicious_ips:
            sus_info = self.suspicious_ips[ip]
            info['suspicious_info'] = sus_info.copy()
        
        return info
    
    def _cleanup_loop(self):
        while True:
            time.sleep(300)
            now = time.time()
            
            expired = [ip for ip, info in self.banned_ips.items() 
                      if info['until'] < now and info['until'] != float('inf')]
            for ip in expired:
                del self.banned_ips[ip]
            
            expired_sus = [ip for ip, info in self.suspicious_ips.items() 
                          if now - info['last_seen'] > 86400]
            for ip in expired_sus:
                del self.suspicious_ips[ip]
            
            self._save_data()

class ThreatDetector:
    def __init__(self, config: WAFConfig):
        self.config = config
        self.signatures: Dict[str, ThreatSignature] = {}
        self.ml_model = None
        self.behavior_profiles = defaultdict(dict)
        
        self._load_signatures()
        
        if config.enable_ml_detection:
            self._init_ml_model()
    
    def _load_signatures(self):
        sql_patterns = [
            ("SQL001", "Basic SQL Injection", r"(\'|\")(\s*)(\b)(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|EXEC|ALTER|CREATE|TRUNCATE)(\b)", ThreatLevel.HIGH, "sql_injection"),
            ("SQL002", "SQL Comment Bypass", r"--(\s|$)|/\*.*?\*/", ThreatLevel.MEDIUM, "sql_injection"),
            ("SQL003", "Always True Condition", r"(\b)(OR|AND)(\s+)(\d+)(\s*)(=)(\s*)(\d+)", ThreatLevel.HIGH, "sql_injection"),
            ("SQL004", "Time-based SQLi", r"(\b)(WAITFOR|DELAY|SLEEP|BENCHMARK)(\s*)(\()", ThreatLevel.CRITICAL, "sql_injection"),
            ("SQL005", "Extended Procedure", r"(\b)(xp_|sp_|sys)(\w*)", ThreatLevel.HIGH, "sql_injection"),
            ("SQL006", "Union Select", r"UNION\s+ALL\s+SELECT|UNION\s+SELECT", ThreatLevel.HIGH, "sql_injection"),
            ("SQL007", "Error-based SQLi", r"CONVERT|CAST|EXTRACTVALUE|UPDATEXML", ThreatLevel.HIGH, "sql_injection"),
            ("SQL008", "Boolean-based SQLi", r"\d\s*=\s*\d|\'\s*=\s*\'", ThreatLevel.MEDIUM, "sql_injection"),
        ]
        
        xss_patterns = [
            ("XSS001", "Script Tag Injection", r"<script[^>]*>.*?</script>", ThreatLevel.HIGH, "xss"),
            ("XSS002", "JavaScript Protocol", r"javascript:", ThreatLevel.HIGH, "xss"),
            ("XSS003", "Event Handlers", r"on(error|load|click|mouse|key|focus|blur|submit|change)", ThreatLevel.HIGH, "xss"),
            ("XSS004", "Iframe Injection", r"<iframe|<embed|<object|<applet", ThreatLevel.HIGH, "xss"),
            ("XSS005", "JavaScript Functions", r"eval\(|alert\(|confirm\(|prompt\(|document\.|window\.|location\.", ThreatLevel.MEDIUM, "xss"),
            ("XSS006", "HTML Entities Bypass", r"&#[xX]?[0-9a-fA-F]+;", ThreatLevel.LOW, "xss"),
            ("XSS007", "SVG XSS", r"<svg|<animate|<set", ThreatLevel.MEDIUM, "xss"),
            ("XSS008", "Data URI", r"data:text/html|data:image/svg\+xml", ThreatLevel.MEDIUM, "xss"),
        ]
        
        cmd_patterns = [
            ("CMD001", "System Commands", r"(\b)(ping|nc|netcat|wget|curl|bash|sh|cmd|powershell|python|perl|php|ruby|java)(\b|\s)", ThreatLevel.CRITICAL, "command_injection"),
            ("CMD002", "Pipe Character", r"(\||\;|\&|\`|\>\>?|\<\<?)", ThreatLevel.HIGH, "command_injection"),
            ("CMD003", "Command Chaining", r"(&&|\|\|)", ThreatLevel.HIGH, "command_injection"),
            ("CMD004", "Subshell", r"\$\(.*\)", ThreatLevel.HIGH, "command_injection"),
            ("CMD005", "Environment Variables", r"\$\w+", ThreatLevel.MEDIUM, "command_injection"),
        ]
        
        path_patterns = [
            ("PATH001", "Directory Traversal", r"\.\./(\.\./)*|\.\.\\", ThreatLevel.HIGH, "path_traversal"),
            ("PATH002", "Sensitive Files", r"etc/passwd|boot\.ini|win\.ini|\.htpasswd|\.htaccess", ThreatLevel.CRITICAL, "path_traversal"),
            ("PATH003", "Absolute Path", r"/(etc|usr|var|home|root|windows|program)/", ThreatLevel.MEDIUM, "path_traversal"),
            ("PATH004", "Null Byte", r"%00|\x00", ThreatLevel.HIGH, "path_traversal"),
        ]
        
        file_patterns = [
            ("FILE001", "File Inclusion", r"(include|require|include_once|require_once)[\s\(]+[\"']?[^\"']*\.(php|inc|txt)", ThreatLevel.HIGH, "file_inclusion"),
            ("FILE002", "RFI/LFI", r"(php://|zip://|data://|expect://|input://|glob://)", ThreatLevel.CRITICAL, "file_inclusion"),
            ("FILE003", "File Upload Bypass", r"\.(php|jsp|asp|aspx|exe|bat|sh|pl|py|cgi|dll|so)(\.|$|\?|#)", ThreatLevel.HIGH, "file_inclusion"),
        ]
        
        xxe_patterns = [
            ("XXE001", "XML External Entity", r"<!ENTITY|SYSTEM|PUBLIC", ThreatLevel.CRITICAL, "xxe"),
            ("XXE002", "XXE Payload", r"%[a-zA-Z0-9]{2,4};", ThreatLevel.HIGH, "xxe"),
        ]
        
        ssrf_patterns = [
            ("SSRF001", "Internal IP", r"(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)", ThreatLevel.HIGH, "ssrf"),
            ("SSRF002", "Localhost", r"localhost|0\.0\.0\.0|\[::\]", ThreatLevel.MEDIUM, "ssrf"),
            ("SSRF003", "URL Schemes", r"(file|gopher|dict|ftp)://", ThreatLevel.HIGH, "ssrf"),
        ]
        
        deserialize_patterns = [
            ("DESER001", "PHP Deserialization", r"(O:|C:|a:|s:|i:|d:|b:)[0-9]+:", ThreatLevel.CRITICAL, "deserialization"),
            ("DESER002", "Java Deserialization", r"(rO0|ac ed|fe ff|ff fe)", ThreatLevel.CRITICAL, "deserialization"),
            ("DESER003", "Python Pickle", r"(c__builtin__\n|S'|dp\d)", ThreatLevel.CRITICAL, "deserialization"),
        ]
        
        nosql_patterns = [
            ("NOSQL001", "MongoDB Injection", r"\$where|\$ne|\$gt|\$lt|\$in|\$nin", ThreatLevel.HIGH, "nosql_injection"),
            ("NOSQL002", "JSON Injection", r"\$\w+", ThreatLevel.MEDIUM, "nosql_injection"),
        ]
        
        ssti_patterns = [
            ("SSTI001", "Template Injection", r"\{\{.*\}\}|\{%.*%\}|\[\[.*\]\]", ThreatLevel.HIGH, "ssti"),
            ("SSTI002", "Jinja2 SSTI", r"__class__|__mro__|__subclasses__", ThreatLevel.CRITICAL, "ssti"),
        ]
        
        all_patterns = (sql_patterns + xss_patterns + cmd_patterns + 
                        path_patterns + file_patterns + xxe_patterns +
                        ssrf_patterns + deserialize_patterns + nosql_patterns +
                        ssti_patterns)
        
        for pattern_id, name, pattern, level, category in all_patterns:
            try:
                regex = re.compile(pattern, re.IGNORECASE | re.DOTALL)
                signature = ThreatSignature(
                    id=pattern_id,
                    name=name,
                    description=f"{name} pattern",
                    pattern=pattern,
                    regex=regex,
                    level=level,
                    category=category,
                    tags=[category]
                )
                self.signatures[pattern_id] = signature
            except Exception as e:
                print(f"编译正则表达式失败 {pattern_id}: {e}")
    
    def _init_ml_model(self):
        self.ml_model = {"loaded": True}
    
    def detect_sql_injection(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        threats = []
        
        sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 
                       'UNION', 'EXEC', 'ALTER', 'CREATE', 'TRUNCATE',
                       'GRANT', 'REVOKE', 'MERGE', 'CALL', 'EXECUTE',
                       'DECLARE', 'FETCH', 'OPEN', 'CLOSE']
        
        for keyword in sql_keywords:
            if re.search(rf'\b{keyword}\b', input_str, re.IGNORECASE):
                threats.append({
                    'signature': f"SQL_KW_{keyword}",
                    'category': 'sql_injection',
                    'level': ThreatLevel.HIGH if sensitivity >= 3 else ThreatLevel.MEDIUM,
                    'data': input_str,
                    'detail': f'检测到SQL关键字: {keyword}'
                })
        
        if re.search(r'\d\s*=\s*\d', input_str) or re.search(r'\'\s*=\s*\'' , input_str):
            threats.append({
                'signature': 'SQL_ALWAYS_TRUE',
                'category': 'sql_injection',
                'level': ThreatLevel.MEDIUM,
                'data': input_str,
                'detail': '检测到永真条件'
            })
        
        if '--' in input_str or '/*' in input_str or '#' in input_str:
            threats.append({
                'signature': 'SQL_COMMENT',
                'category': 'sql_injection',
                'level': ThreatLevel.MEDIUM,
                'data': input_str,
                'detail': '检测到SQL注释符'
            })
        
        if re.search(r'UNION\s+(ALL\s+)?SELECT', input_str, re.IGNORECASE):
            threats.append({
                'signature': 'SQL_UNION_SELECT',
                'category': 'sql_injection',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到UNION SELECT'
            })
        
        return threats
    
    def detect_xss(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        threats = []
        
        if re.search(r'<script[^>]*>', input_str, re.IGNORECASE):
            threats.append({
                'signature': 'XSS_SCRIPT_TAG',
                'category': 'xss',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到<script>标签'
            })
        
        event_handlers = ['onload', 'onerror', 'onclick', 'onmouse', 'onkey',
                         'onfocus', 'onblur', 'onsubmit', 'onchange', 'oninput']
        for handler in event_handlers:
            if handler in input_str.lower():
                threats.append({
                    'signature': f'XSS_EVENT_{handler.upper()}',
                    'category': 'xss',
                    'level': ThreatLevel.HIGH,
                    'data': input_str,
                    'detail': f'检测到事件处理器: {handler}'
                })
        
        if 'javascript:' in input_str.lower():
            threats.append({
                'signature': 'XSS_JAVASCRIPT_PROTOCOL',
                'category': 'xss',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到javascript:协议'
            })
        
        encoded_patterns = [
            (r'&#[xX]?[0-9a-fA-F]+;', 'HTML实体编码'),
            (r'%3C|%3E|%22|%27|%28|%29', 'URL编码'),
            (r'\\x3C|\\x3E|\\x22|\\x27', '十六进制编码')
        ]
        
        for pattern, desc in encoded_patterns:
            if re.search(pattern, input_str):
                threats.append({
                    'signature': f'XSS_ENCODED_{desc}',
                    'category': 'xss',
                    'level': ThreatLevel.MEDIUM,
                    'data': input_str,
                    'detail': f'检测到{desc}的XSS载荷'
                })
        
        return threats
    
    def detect_command_injection(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        threats = []
        
        system_commands = ['ping', 'nc', 'netcat', 'wget', 'curl', 'bash',
                          'sh', 'cmd', 'powershell', 'python', 'perl',
                          'php', 'ruby', 'java', 'whoami', 'ls', 'dir',
                          'cat', 'type', 'echo', 'printf']
        
        for cmd in system_commands:
            if re.search(rf'\b{cmd}\b', input_str, re.IGNORECASE):
                threats.append({
                    'signature': f'CMD_{cmd.upper()}',
                    'category': 'command_injection',
                    'level': ThreatLevel.CRITICAL,
                    'data': input_str,
                    'detail': f'检测到系统命令: {cmd}'
                })
        
        separators = [';', '|', '&', '`', '&&', '||', '\n', '\r\n']
        for sep in separators:
            if sep in input_str:
                threats.append({
                    'signature': f'CMD_SEPARATOR_{sep}',
                    'category': 'command_injection',
                    'level': ThreatLevel.HIGH,
                    'data': input_str,
                    'detail': f'检测到命令分隔符: {repr(sep)}'
                })
        
        if '>' in input_str or '>>' in input_str or '<' in input_str:
            threats.append({
                'signature': 'CMD_REDIRECTION',
                'category': 'command_injection',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到重定向操作符'
            })
        
        return threats
    
    def detect_path_traversal(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        threats = []
        
        if '..' in input_str or '../' in input_str or '..\\' in input_str:
            threats.append({
                'signature': 'PATH_TRAVERSAL_DOTS',
                'category': 'path_traversal',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到目录遍历序列(..)'
            })
        
        sensitive_files = ['/etc/passwd', '/etc/shadow', '/etc/hosts',
                          'boot.ini', 'win.ini', '.htpasswd', '.htaccess',
                          'web.config', 'wp-config.php']
        
        for file in sensitive_files:
            if file in input_str:
                threats.append({
                    'signature': f'PATH_SENSITIVE_{file.replace(".", "_").replace("/", "_")}',
                    'category': 'path_traversal',
                    'level': ThreatLevel.CRITICAL,
                    'data': input_str,
                    'detail': f'检测到敏感文件引用: {file}'
                })
        
        if input_str.startswith('/') or ':/' in input_str or ':\\\\' in input_str:
            threats.append({
                'signature': 'PATH_ABSOLUTE',
                'category': 'path_traversal',
                'level': ThreatLevel.MEDIUM,
                'data': input_str,
                'detail': '检测到绝对路径'
            })
        
        return threats
    
    def detect_file_inclusion(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        threats = []
        
        include_funcs = ['include', 'require', 'include_once', 'require_once',
                        'fopen', 'file_get_contents', 'readfile']
        
        for func in include_funcs:
            if func in input_str.lower():
                threats.append({
                    'signature': f'FILE_INCLUDE_{func.upper()}',
                    'category': 'file_inclusion',
                    'level': ThreatLevel.HIGH,
                    'data': input_str,
                    'detail': f'检测到文件包含函数: {func}'
                })
        
        wrappers = ['php://', 'file://', 'data://', 'zip://', 'phar://',
                   'expect://', 'input://', 'glob://']
        
        for wrapper in wrappers:
            if wrapper in input_str.lower():
                threats.append({
                    'signature': f'FILE_WRAPPER_{wrapper.replace("://", "").upper()}',
                    'category': 'file_inclusion',
                    'level': ThreatLevel.CRITICAL,
                    'data': input_str,
                    'detail': f'检测到协议包装器: {wrapper}'
                })
        
        return threats
    
    def detect_xxe(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        threats = []
        
        if '<!ENTITY' in input_str or '<!DOCTYPE' in input_str:
            threats.append({
                'signature': 'XXE_ENTITY',
                'category': 'xxe',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到XML实体定义'
            })
        
        if 'SYSTEM' in input_str or 'PUBLIC' in input_str:
            threats.append({
                'signature': 'XXE_EXTERNAL',
                'category': 'xxe',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到外部实体引用'
            })
        
        return threats
    
    def detect_ssrf(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        threats = []
        
        internal_ips = ['127.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
                        '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                        '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                        '172.30.', '172.31.', '192.168.']
        
        for ip_prefix in internal_ips:
            if ip_prefix in input_str:
                threats.append({
                    'signature': 'SSRF_INTERNAL_IP',
                    'category': 'ssrf',
                    'level': ThreatLevel.HIGH,
                    'data': input_str,
                    'detail': f'检测到内部IP地址: {ip_prefix}'
                })
        
        if 'localhost' in input_str.lower() or '0.0.0.0' in input_str or '[::]' in input_str:
            threats.append({
                'signature': 'SSRF_LOCALHOST',
                'category': 'ssrf',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到本地主机引用'
            })
        
        special_protocols = ['file://', 'gopher://', 'dict://', 'ftp://']
        
        for protocol in special_protocols:
            if protocol in input_str.lower():
                threats.append({
                    'signature': f'SSRF_PROTOCOL_{protocol.replace("://", "").upper()}',
                    'category': 'ssrf',
                    'level': ThreatLevel.HIGH,
                    'data': input_str,
                    'detail': f'检测到特殊协议: {protocol}'
                })
        
        return threats
    
    def detect_deserialization(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        threats = []
        
        if re.search(r'(O:|C:|a:|s:|i:|d:|b:)[0-9]+:', input_str):
            threats.append({
                'signature': 'DESERIALIZE_PHP',
                'category': 'deserialization',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到PHP序列化数据'
            })
        
        if re.search(r'(rO0|ac ed|fe ff|ff fe)', input_str, re.IGNORECASE):
            threats.append({
                'signature': 'DESERIALIZE_JAVA',
                'category': 'deserialization',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到Java序列化数据'
            })
        
        if re.search(r'(c__builtin__\n|S'|dp\d)', input_str):
            threats.append({
                'signature': 'DESERIALIZE_PYTHON',
                'category': 'deserialization',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到Python pickle数据'
            })
        
        return threats
    
    def detect_by_signature(self, input_str: str) -> List[Dict]:
        threats = []
        
        for sig_id, signature in self.signatures.items():
            match = signature.match(input_str)
            if match:
                threats.append({
                    'signature': sig_id,
                    'category': signature.category,
                    'level': signature.level,
                    'data': input_str,
                    'detail': f'匹配签名: {signature.name}',
                    'matched': match['matched'],
                    'position': match['position']
                })
        
        return threats
    
    def ml_detect(self, input_str: str) -> float:
        if not self.config.enable_ml_detection or not self.ml_model:
            return 0.0
        
        score = 0.0
        
        if len(input_str) > 1000:
            score += 0.2
        
        special_chars = sum(1 for c in input_str if not c.isalnum() and not c.isspace())
        if len(input_str) > 0:
            special_ratio = special_chars / len(input_str)
            if special_ratio > 0.5:
                score += 0.3
        
        encoded_patterns = ['%', '\\x', '\\u', '&']
        for pattern in encoded_patterns:
            if pattern in input_str:
                score += 0.1
        
        return min(score, 1.0)
    
    def behavior_analysis(self, ip: str, request_data: Dict) -> float:
        if not self.config.enable_behavior_analysis:
            return 0.0
        
        if ip not in self.behavior_profiles:
            self.behavior_profiles[ip] = {
                'request_count': 0,
                'last_request': time.time(),
                'request_types': defaultdict(int),
                'suspicious_actions': 0
            }
        
        profile = self.behavior_profiles[ip]
        profile['request_count'] += 1
        
        anomaly_score = 0.0
        
        if profile['request_count'] > 100:
            anomaly_score += 0.3
        
        if len(profile['request_types']) > 10:
            anomaly_score += 0.2
        
        return min(anomaly_score, 1.0)
    
    def detect_all(self, input_str: str, ip: str = "", request_data: Dict = None) -> List[Dict]:
        all_threats = []
        
        sig_threats = self.detect_by_signature(input_str)
        all_threats.extend(sig_threats)
        
        sensitivity = self.config.detection_sensitivity
        
        detection_methods = [
            (self.detect_sql_injection, 'sql_injection'),
            (self.detect_xss, 'xss'),
            (self.detect_command_injection, 'command_injection'),
            (self.detect_path_traversal, 'path_traversal'),
            (self.detect_file_inclusion, 'file_inclusion'),
            (self.detect_xxe, 'xxe'),
            (self.detect_ssrf, 'ssrf'),
            (self.detect_deserialization, 'deserialization')
        ]
        
        for method, category in detection_methods:
            if self.config.detection_sensitivity.get(category, 3) > 0:
                threats = method(input_str, self.config.detection_sensitivity.get(category, 3))
                all_threats.extend(threats)
        
        ml_score = self.ml_detect(input_str)
        if ml_score > 0.5:
            all_threats.append({
                'signature': 'ML_ANOMALY',
                'category': 'machine_learning',
                'level': ThreatLevel.MEDIUM,
                'data': input_str,
                'detail': f'机器学习检测异常，置信度: {ml_score:.2f}',
                'confidence': ml_score
            })
        
        if ip and request_data:
            behavior_score = self.behavior_analysis(ip, request_data)
            if behavior_score > 0.6:
                all_threats.append({
                    'signature': 'BEHAVIOR_ANOMALY',
                    'category': 'behavior_analysis',
                    'level': ThreatLevel.MEDIUM,
                    'data': input_str,
                    'detail': f'行为分析异常，评分: {behavior_score:.2f}',
                    'confidence': behavior_score
                })
        
        seen = set()
        unique_threats = []
        for threat in all_threats:
            key = (threat.get('signature'), threat.get('category'), threat.get('detail'))
            if key not in seen:
                seen.add(key)
                unique_threats.append(threat)
        
        return unique_threats

class EnterpriseWAF:
    def __init__(self, config: Optional[WAFConfig] = None):
        self.config = config or WAFConfig()
        self.logger = WAFLogger(self.config)
        self.ip_manager = IPManager(self.config)
        self.detector = ThreatDetector(self.config)
        
        self.request_counts = defaultdict(list)
        self.lock = threading.RLock()
        
        self.stats = {
            'start_time': datetime.now(),
            'total_requests': 0,
            'blocked_requests': 0,
            'threats_detected': defaultdict(int),
            'false_positives': 0
        }
        
        self.logger.logger.info(f"EnterpriseWAF v{self.config.waf_version} 初始化完成")
    
    def check_rate_limit(self, ip: str) -> bool:
        if not self.config.rate_limit_enabled:
            return True
        
        now = time.time()
        
        with self.lock:
            self.request_counts[ip] = [
                timestamp for timestamp in self.request_counts[ip]
                if now - timestamp < 60
            ]
            
            if len(self.request_counts[ip]) >= self.config.max_requests_per_minute:
                return False
            
            self.request_counts[ip].append(now)
        
        return True
    
    def analyze_request(self, request_data: Dict) -> Dict:
        ip = request_data.get('ip', '')
        method = request_data.get('method', '')
        url = request_data.get('url', '')
        headers = request_data.get('headers', {})
        params = request_data.get('params', {})
        body = request_data.get('body', '')
        cookies = request_data.get('cookies', {})
        
        all_threats = []
        
        if self.ip_manager.is_ip_banned(ip):
            return {
                'block': True,
                'reason': 'IP已被封禁',
                'threats': [],
                'threat_score': 1.0
            }
        
        if not self.check_rate_limit(ip):
            return {
                'block': True,
                'reason': '速率限制',
                'threats': [],
                'threat_score': 0.0
            }
        
        inputs_to_check = []
        
        inputs_to_check.append(('url', url))
        
        for key, value in params.items():
            if isinstance(value, str):
                inputs_to_check.append((f'param_{key}', value))
        
        for key, value in headers.items():
            if isinstance(value, str):
                inputs_to_check.append((f'header_{key}', value))
        
        for key, value in cookies.items():
            if isinstance(value, str):
                inputs_to_check.append((f'cookie_{key}', value))
        
        if body and isinstance(body, str):
            inputs_to_check.append(('body', body))
        
        for input_name, input_value in inputs_to_check:
            threats = self.detector.detect_all(input_value, ip, request_data)
            for threat in threats:
                threat.update({
                    'input_source': input_name,
                    'ip': ip,
                    'url': url,
                    'method': method
                })
                all_threats.append(threat)
        
        threat_score = 0.0
        if all_threats:
            max_level = max(threat.get('level', ThreatLevel.LOW) for threat in all_threats)
            threat_score = max_level.value / ThreatLevel.EMERGENCY.value
        
        should_block = False
        block_reason = ""
        
        if threat_score >= self.config.threat_score_threshold:
            should_block = True
            block_reason = f"威胁评分过高: {threat_score:.2f}"
        elif any(threat.get('level', ThreatLevel.LOW) >= ThreatLevel.HIGH for threat in all_threats):
            should_block = True
            block_reason = "检测到高危威胁"
        elif len(all_threats) >= 3:
            should_block = True
            block_reason = f"检测到多个威胁: {len(all_threats)}个"
        
        if all_threats:
            max_threat_level = max(threat.get('level', ThreatLevel.LOW) for threat in all_threats)
            self.ip_manager.record_suspicious_activity(ip, max_threat_level)
        
        if should_block and self.config.auto_ban_enabled:
            if threat_score >= 0.9:
                ban_duration = self.config.ban_duration.get(ThreatLevel.CRITICAL, 86400)
                self.ip_manager.ban_ip(ip, f"高危攻击: {block_reason}", ThreatLevel.CRITICAL, ban_duration)
                self.logger.log_ip_block(ip, block_reason, ban_duration, ThreatLevel.CRITICAL)
            elif threat_score >= 0.7:
                ban_duration = self.config.ban_duration.get(ThreatLevel.HIGH, 7200)
                self.ip_manager.ban_ip(ip, f"严重攻击: {block_reason}", ThreatLevel.HIGH, ban_duration)
                self.logger.log_ip_block(ip, block_reason, ban_duration, ThreatLevel.HIGH)
        
        for threat in all_threats:
            self.logger.log_threat(threat)
            category = threat.get('category', 'unknown')
            self.stats['threats_detected'][category] += 1
        
        self.stats['total_requests'] += 1
        if should_block:
            self.stats['blocked_requests'] += 1
        
        return {
            'block': should_block,
            'reason': block_reason,
            'threats': all_threats,
            'threat_score': threat_score
        }
    
    def get_stats(self) -> Dict:
        stats = self.stats.copy()
        stats.update(self.logger.get_stats())
        stats['uptime'] = str(datetime.now() - stats['start_time'])
        stats['banned_ips'] = len(self.ip_manager.banned_ips)
        stats['whitelisted_ips'] = len(self.ip_manager.whitelist)
        stats['suspicious_ips'] = len(self.ip_manager.suspicious_ips)
        return stats

class DeploymentManager:
    def __init__(self, config: WAFConfig):
        self.config = config
        self.install_dir = Path.cwd() / "waf_deployment"
        self.install_dir.mkdir(exist_ok=True)
    
    def generate_deployment_scripts(self):
        dockerfile = """FROM python:3.9-slim

RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY . /app

RUN pip install --no-cache-dir -r requirements.txt

RUN useradd -m -u 1000 wafuser
USER wafuser

EXPOSE 8080

CMD ["python", "waf_server.py"]
"""
        
        docker_compose = """version: '3.8'

services:
  waf:
    build: .
    ports:
      - "8080:8080"
    environment:
      - WAF_MODE=reverse_proxy
      - BACKEND_HOST=backend
      - BACKEND_PORT=8000
    volumes:
      - ./logs:/app/logs
      - ./config:/app/config
    restart: unless-stopped
    networks:
      - waf-network

  backend:
    image: nginx:alpine
    ports:
      - "8000:80"
    networks:
      - waf-network

networks:
  waf-network:
    driver: bridge
"""
        
        systemd_service = """[Unit]
Description=Enterprise WAF Service
After=network.target

[Service]
Type=simple
User=wafuser
WorkingDirectory=/opt/waf
ExecStart=/usr/bin/python3 /opt/waf/waf_server.py
Restart=on-failure
RestartSec=5
StandardOutput=syslog
StandardError=syslog
SyslogIdentifier=enterprise-waf

[Install]
WantedBy=multi-user.target
"""
        
        nginx_config = """server {
    listen 80;
    server_name _;
    
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        
        proxy_connect_timeout 60s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
    }
}
"""
        
        scripts = {
            "Dockerfile": dockerfile,
            "docker-compose.yml": docker_compose,
            "waf.service": systemd_service,
            "nginx-waf.conf": nginx_config
        }
        
        for filename, content in scripts.items():
            filepath = self.install_dir / filename
            filepath.write_text(content)
            print(f"✓ 已生成: {filepath}")
    
    def deploy_as_service(self):
        if platform.system() == "Linux":
            if Path("/usr/lib/systemd/system").exists():
                service_file = Path("/etc/systemd/system/enterprise-waf.service")
                service_content = f"""[Unit]
Description=Enterprise WAF
After=network.target

[Service]
Type=simple
ExecStart={sys.executable} {Path.cwd() / "waf_server.py"}
WorkingDirectory={Path.cwd()}
Restart=always
User=root
Group=root
Environment=PATH=/usr/bin:/usr/local/bin

[Install]
WantedBy=multi-user.target
"""
                
                try:
                    service_file.write_text(service_content)
                    subprocess.run(["systemctl", "daemon-reload"], check=True)
                    subprocess.run(["systemctl", "enable", "enterprise-waf.service"], check=True)
                    subprocess.run(["systemctl", "start", "enterprise-waf.service"], check=True)
                    print("✓ WAF已部署为系统服务")
                    print("  启动: systemctl start enterprise-waf")
                    print("  状态: systemctl status enterprise-waf")
                    print("  日志: journalctl -u enterprise-waf -f")
                except Exception as e:
                    print(f"✗ 部署服务失败: {e}")
            else:
                print("⚠  systemd不可用，无法部署为服务")
        else:
            print("⚠  当前系统不支持服务部署")
    
    def deploy_as_reverse_proxy(self, backend_url: str = "http://localhost:8000"):
        config_file = self.install_dir / "reverse_proxy_config.yaml"
        config = {
            "mode": "reverse_proxy",
            "listen_host": "0.0.0.0",
            "listen_port": 8080,
            "backend_url": backend_url,
            "ssl": {
                "enabled": False,
                "certfile": None,
                "keyfile": None
            }
        }
        
        with open(config_file, "w") as f:
            yaml.dump(config, f)
        
        print(f"✓ 反向代理配置已保存: {config_file}")
        print(f"  WAF将监听: 0.0.0.0:8080")
        print(f"  后端服务: {backend_url}")
    
    def generate_requirements(self):
        requirements = """aiohttp>=3.8.0
aiohttp[speedups]
pyyaml>=6.0
requests>=2.28.0
uvloop>=0.17.0
colorlog>=6.7.0
python-json-logger>=2.0.0
"""
        
        req_file = self.install_dir / "requirements.txt"
        req_file.write_text(requirements)
        print(f"✓ 依赖文件已生成: {req_file}")

class WAFServer:
    def __init__(self, waf: EnterpriseWAF, host: str = "0.0.0.0", port: int = 8080):
        self.waf = waf
        self.host = host
        self.port = port
        self.server = None
        self.running = False
    
    def start(self):
        class WAFHandler(BaseHTTPRequestHandler):
            waf_instance = self.waf
            
            def do_GET(self):
                self._handle_request('GET')
            
            def do_POST(self):
                self._handle_request('POST')
            
            def do_PUT(self):
                self._handle_request('PUT')
            
            def do_DELETE(self):
                self._handle_request('DELETE')
            
            def do_HEAD(self):
                self._handle_request('HEAD')
            
            def do_OPTIONS(self):
                self._handle_request('OPTIONS')
            
            def _parse_cookies(self):
                cookies = {}
                if 'Cookie' in self.headers:
                    cookie_str = self.headers['Cookie']
                    for cookie in cookie_str.split(';'):
                        parts = cookie.strip().split('=', 1)
                        if len(parts) == 2:
                            cookies[parts[0]] = parts[1]
                return cookies
            
            def _handle_request(self, method):
                start_time = time.time()
                
                if 'X-Forwarded-For' in self.headers:
                    ip = self.headers['X-Forwarded-For'].split(',')[0].strip()
                elif 'X-Real-IP' in self.headers:
                    ip = self.headers['X-Real-IP']
                else:
                    ip = self.client_address[0]
                
                url = self.path
                parsed_url = urllib.parse.urlparse(url)
                query_params = urllib.parse.parse_qs(parsed_url.query)
                
                content_length = int(self.headers.get('Content-Length', 0))
                body = self.rfile.read(content_length) if content_length > 0 else b''
                
                request_data = {
                    'ip': ip,
                    'method': method,
                    'url': url,
                    'headers': dict(self.headers),
                    'params': query_params,
                    'body': body.decode('utf-8', errors='ignore') if body else '',
                    'cookies': self._parse_cookies(),
                    'timestamp': datetime.now().isoformat()
                }
                
                result = self.waf_instance.analyze_request(request_data)
                
                response_time = time.time() - start_time
                
                if result['block']:
                    self.send_response(403)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    
                    response_data = {
                        'blocked': True,
                        'reason': result['reason'],
                        'threats': result['threats'],
                        'threat_score': result['threat_score'],
                        'timestamp': datetime.now().isoformat()
                    }
                    
                    self.wfile.write(json.dumps(response_data, ensure_ascii=False, indent=2).encode('utf-8'))
                    
                    self.waf_instance.logger.log_request(
                        ip, method, url, 403,
                        self.headers.get('User-Agent', ''),
                        response_time
                    )
                else:
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    
                    response_data = {
                        'allowed': True,
                        'message': 'Request passed WAF inspection',
                        'threats': result['threats'],
                        'threat_score': result['threat_score'],
                        'timestamp': datetime.now().isoformat()
                    }
                    
                    self.wfile.write(json.dumps(response_data, ensure_ascii=False, indent=2).encode('utf-8'))
                    
                    self.waf_instance.logger.log_request(
                        ip, method, url, 200,
                        self.headers.get('User-Agent', ''),
                        response_time
                    )
            
            def log_message(self, format, *args):
                pass
        
        class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
            pass
        
        self.server = ThreadedHTTPServer((self.host, self.port), WAFHandler)
        self.running = True
        
        print(f"🚀 Enterprise WAF 服务器启动")
        print(f"📡 监听地址: {self.host}:{self.port}")
        print(f"🔒 模式: {self.waf.config.waf_mode}")
        print(f"✅ 自动IP封禁: {'启用' if self.waf.config.auto_ban_enabled else '禁用'}")
        print(f"📊 当前封禁IP数: {len(self.waf.ip_manager.banned_ips)}")
        print("=" * 50)
        
        try:
            self.server.serve_forever()
        except KeyboardInterrupt:
            print("\n🛑 收到停止信号，正在关闭服务器...")
            self.stop()
    
    def stop(self):
        if self.server and self.running:
            self.server.shutdown()
            self.running = False
            print("✅ 服务器已停止")

def main():
    print("=" * 60)
    print("        WAF系统")
    print("=" * 60)
    print()
    
    if len(sys.argv) > 1:
        command = sys.argv[1]
        
        if command == "deploy":
            config = WAFConfig()
            waf = EnterpriseWAF(config)
            deployment = DeploymentManager(config)
            
            if len(sys.argv) > 2:
                mode = sys.argv[2]
                if mode == "docker":
                    deployment.generate_deployment_scripts()
                    deployment.generate_requirements()
                    print("✅ Docker部署文件已生成")
                    print("  运行: docker-compose up -d")
                elif mode == "service":
                    deployment.deploy_as_service()
                elif mode == "reverse_proxy":
                    backend = sys.argv[3] if len(sys.argv) > 3 else "http://localhost:8000"
                    deployment.deploy_as_reverse_proxy(backend)
                elif mode == "all":
                    deployment.generate_deployment_scripts()
                    deployment.generate_requirements()
                    print("✅ 所有部署文件已生成")
                else:
                    print(f"❌ 未知部署模式: {mode}")
            else:
                deployment.generate_deployment_scripts()
                deployment.generate_requirements()
                print("✅ 基础部署文件已生成")
                print()
                print("使用说明:")
                print("  python waf_server.py deploy docker      # 生成Docker部署文件")
                print("  python waf_server.py deploy service     # 部署为系统服务")
                print("  python waf_server.py deploy all         # 生成所有部署文件")
        
        elif command == "start":
            config = WAFConfig()
            waf = EnterpriseWAF(config)
            server = WAFServer(waf, config.server_host, config.server_port)
            server.start()
        
        elif command == "status":
            config = WAFConfig()
            waf = EnterpriseWAF(config)
            stats = waf.get_stats()
            
            print("📊 WAF 状态报告")
            print("=" * 40)
            print(f"运行时间: {stats['uptime']}")
            print(f"总请求数: {stats['total_requests']}")
            print(f"拦截请求: {stats['blocked_requests']}")
            print(f"封禁IP数: {stats['ips_blocked']}")
            print()
            print("威胁检测统计:")
            for category, count in stats['threats_detected'].items():
                print(f"  {category}: {count}")
        
        elif command == "unblock":
            if len(sys.argv) > 2:
                ip = sys.argv[2]
                config = WAFConfig()
                waf = EnterpriseWAF(config)
                
                if ip in waf.ip_manager.banned_ips:
                    del waf.ip_manager.banned_ips[ip]
                    waf.ip_manager._save_data()
                    print(f"✅ IP {ip} 已解封")
                else:
                    print(f"ℹ️  IP {ip} 未在封禁列表中")
            else:
                print("❌ 请提供要解封的IP地址")
                print("   用法: python waf_server.py unblock <IP地址>")
        
        else:
            print(f"❌ 未知命令: {command}")
            print()
            print("可用命令:")
            print("  start          启动WAF服务器")
            print("  deploy <mode>  部署WAF (docker/service/reverse_proxy/all)")
            print("  status         查看WAF状态")
            print("  unblock <ip>   解封指定IP")
    else:
        print("🚀 启动WAF服务器...")
        config = WAFConfig()
        waf = EnterpriseWAF(config)
        server = WAFServer(waf, config.server_host, config.server_port)
        server.start()

if __name__ == "__main__":
    main()
