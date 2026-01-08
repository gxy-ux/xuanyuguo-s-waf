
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
from abc import ABC, abstractmethod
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

# ========== 配置系统 ==========
class ThreatLevel(IntEnum):
    """威胁级别枚举 - 从低危到高危"""
    INFO = 0        # 信息性记录
    LOW = 1         # 低危 - 可疑行为
    MEDIUM = 2      # 中危 - 攻击尝试
    HIGH = 3        # 高危 - 严重攻击
    CRITICAL = 4    # 严重 - 危险攻击
    EMERGENCY = 5   # 紧急 - 系统级攻击

@dataclass
class WAFConfig:
    """WAF配置类"""
    # 基本配置
    waf_name: str = "EnterpriseWAF"
    waf_version: str = "2.0.0"
    waf_mode: str = "reverse_proxy"  # reverse_proxy, api_gateway, middleware
    
    # IP封禁配置
    ip_ban_enabled: bool = True
    auto_ban_enabled: bool = True
    ban_duration: Dict[int, int] = field(default_factory=lambda: {
        ThreatLevel.LOW: 300,        # 5分钟
        ThreatLevel.MEDIUM: 1800,    # 30分钟
        ThreatLevel.HIGH: 7200,      # 2小时
        ThreatLevel.CRITICAL: 86400,  # 24小时
        ThreatLevel.EMERGENCY: 2592000  # 30天
    })
    max_violations_before_ban: int = 3
    threat_score_threshold: float = 0.7
    
    # 速率限制
    rate_limit_enabled: bool = True
    max_requests_per_minute: int = 300
    max_requests_per_hour: int = 5000
    max_requests_per_day: int = 50000
    
    # 检测灵敏度 (1-5, 5为最严格)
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
    
    # 高级功能
    enable_ml_detection: bool = True
    enable_behavior_analysis: bool = True
    enable_session_protection: bool = True
    enable_zero_day_protection: bool = True
    enable_threat_intelligence: bool = True
    enable_geo_blocking: bool = False
    
    # 部署配置
    deployment_mode: str = "standalone"  # standalone, docker, kubernetes, cloud
    server_host: str = "0.0.0.0"
    server_port: int = 8080
    backend_host: str = "localhost"
    backend_port: int = 8000
    ssl_enabled: bool = False
    ssl_cert: Optional[str] = None
    ssl_key: Optional[str] = None
    
    # 日志记录
    enable_detailed_logging: bool = True
    log_all_requests: bool = False
    log_file: str = "waf.log"
    log_rotation: str = "daily"  # daily, weekly, monthly
    log_retention_days: int = 30
    
    # 告警配置
    enable_email_alerts: bool = False
    enable_sms_alerts: bool = False
    enable_webhook_alerts: bool = True
    alert_threshold: ThreatLevel = ThreatLevel.HIGH
    
    # 性能优化
    worker_threads: int = 4
    cache_enabled: bool = True
    cache_size: int = 10000
    compression_enabled: bool = True
    
    def to_dict(self) -> Dict:
        """转换为字典"""
        return asdict(self)
    
    def save(self, filepath: str):
        """保存配置到文件"""
        with open(filepath, 'w') as f:
            yaml.dump(self.to_dict(), f)
    
    @classmethod
    def load(cls, filepath: str) -> 'WAFConfig':
        """从文件加载配置"""
        with open(filepath, 'r') as f:
            data = yaml.safe_load(f)
        return cls(**data)

# ========== 威胁模型 ==========
@dataclass
class ThreatSignature:
    """威胁签名"""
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
        """检查输入是否匹配此签名"""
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

# ========== 日志系统 ==========
class WAFLogger:
    """企业级WAF日志系统"""
    
    def __init__(self, config: WAFConfig):
        self.config = config
        self.logger = logging.getLogger("EnterpriseWAF")
        self.logger.setLevel(logging.DEBUG)
        
        # 避免重复添加处理器
        if not self.logger.handlers:
            # 文件处理器
            file_handler = logging.FileHandler(config.log_file)
            file_handler.setLevel(logging.DEBUG)
            
            # 控制台处理器
            console_handler = logging.StreamHandler()
            console_handler.setLevel(logging.INFO)
            
            # 详细格式
            detailed_formatter = logging.Formatter(
                '%(asctime)s.%(msecs)03d | %(levelname)8s | %(name)s | '
                'PID:%(process)d | TID:%(thread)d | %(filename)s:%(lineno)d | %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            
            # 简单格式
            simple_formatter = logging.Formatter(
                '%(asctime)s | %(levelname)8s | %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            
            file_handler.setFormatter(detailed_formatter)
            console_handler.setFormatter(simple_formatter)
            
            self.logger.addHandler(file_handler)
            self.logger.addHandler(console_handler)
        
        # 审计日志
        self.audit_logger = logging.getLogger("WAF_Audit")
        audit_handler = logging.FileHandler("waf_audit.log")
        audit_handler.setFormatter(detailed_formatter)
        self.audit_logger.addHandler(audit_handler)
        self.audit_logger.setLevel(logging.INFO)
        
        # 统计信息
        self.stats = {
            'total_requests': 0,
            'blocked_requests': 0,
            'threats_detected': defaultdict(int),
            'ips_blocked': 0,
            'start_time': datetime.now()
        }
    
    def log_request(self, ip: str, method: str, url: str, status: int, 
                   user_agent: str = "", response_time: float = 0.0):
        """记录请求日志"""
        if self.config.log_all_requests:
            self.audit_logger.info(
                f"REQ | {ip} | {method} {url} | Status:{status} | "
                f"UA:{user_agent[:50]} | Time:{response_time:.3f}s"
            )
        self.stats['total_requests'] += 1
    
    def log_threat(self, threat_data: Dict):
        """记录威胁日志"""
        level_name = threat_data.get('level', 'UNKNOWN')
        category = threat_data.get('category', 'UNKNOWN')
        ip = threat_data.get('ip', 'UNKNOWN')
        signature = threat_data.get('signature', 'UNKNOWN')
        
        self.logger.warning(
            f"THREAT | {level_name} | {category} | IP:{ip} | "
            f"Sig:{signature} | Data:{threat_data.get('data', '')[:100]}"
        )
        
        self.stats['threats_detected'][category] += 1
        
        # 如果威胁等级高，额外记录到审计日志
        if threat_data.get('level_value', 0) >= ThreatLevel.HIGH:
            self.audit_logger.error(
                f"HIGH_THREAT | IP:{ip} | {category}:{signature} | "
                f"URL:{threat_data.get('url', '')} | "
                f"Payload:{threat_data.get('data', '')[:200]}"
            )
    
    def log_ip_block(self, ip: str, reason: str, duration: int, threat_level: ThreatLevel):
        """记录IP封禁"""
        self.logger.error(
            f"IP_BLOCKED | {ip} | Reason:{reason} | "
            f"Duration:{duration}s | Level:{threat_level.name}"
        )
        self.stats['ips_blocked'] += 1
        self.stats['blocked_requests'] += 1
        
        # 发送告警
        if threat_level >= self.config.alert_threshold:
            self._send_alert(f"IP {ip} blocked: {reason}")
    
    def _send_alert(self, message: str):
        """发送告警"""
        # 这里可以集成邮件、短信、Webhook等告警方式
        self.logger.critical(f"ALERT: {message}")
    
    def get_stats(self) -> Dict:
        """获取统计信息"""
        uptime = datetime.now() - self.stats['start_time']
        self.stats['uptime'] = str(uptime)
        return self.stats.copy()

# ========== IP管理系统 ==========
class IPManager:
    """IP地址管理系统"""
    
    def __init__(self, config: WAFConfig):
        self.config = config
        self.banned_ips: Dict[str, Dict] = {}  # ip -> {until: timestamp, reason: str, level: ThreatLevel}
        self.suspicious_ips: Dict[str, Dict] = {}  # ip -> {count: int, first_seen: datetime, last_seen: datetime}
        self.whitelist: Set[str] = set()
        self.blacklist: Set[str] = set()
        self.geo_blocks: Set[str] = set()  # 国家代码
        
        # 加载持久化数据
        self._load_data()
        
        # 启动清理线程
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()
    
    def _load_data(self):
        """加载持久化数据"""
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
        """保存数据到文件"""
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
        """检查IP是否被封禁"""
        # 检查白名单
        if ip in self.whitelist:
            return False
        
        # 检查手动黑名单
        if ip in self.blacklist:
            return True
        
        # 检查自动封禁
        if ip in self.banned_ips:
            ban_info = self.banned_ips[ip]
            if time.time() < ban_info['until']:
                return True
            else:
                # 封禁过期，移除
                del self.banned_ips[ip]
                return False
        return False
    
    def ban_ip(self, ip: str, reason: str, threat_level: ThreatLevel, duration: Optional[int] = None):
        """封禁IP地址"""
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
        
        # 保存数据
        self._save_data()
        return True
    
    def add_to_whitelist(self, ip: str):
        """添加到白名单"""
        self.whitelist.add(ip)
        # 如果IP被封禁，解除封禁
        if ip in self.banned_ips:
            del self.banned_ips[ip]
        self._save_data()
    
    def add_to_blacklist(self, ip: str):
        """添加到黑名单（永久封禁）"""
        self.blacklist.add(ip)
        self.banned_ips[ip] = {
            'until': float('inf'),
            'reason': 'Manual blacklist',
            'level': ThreatLevel.CRITICAL,
            'timestamp': time.time()
        }
        self._save_data()
    
    def record_suspicious_activity(self, ip: str, threat_level: ThreatLevel):
        """记录可疑活动"""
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
        
        # 如果达到阈值，自动封禁
        if self.suspicious_ips[ip]['count'] >= self.config.max_violations_before_ban:
            level = self.suspicious_ips[ip]['max_level']
            self.ban_ip(ip, f"Multiple violations ({self.suspicious_ips[ip]['count']})", level)
            del self.suspicious_ips[ip]
    
    def get_ip_info(self, ip: str) -> Dict:
        """获取IP信息"""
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
        """清理过期数据的循环"""
        while True:
            time.sleep(300)  # 5分钟清理一次
            now = time.time()
            
            # 清理过期的封禁
            expired = [ip for ip, info in self.banned_ips.items() 
                      if info['until'] < now and info['until'] != float('inf')]
            for ip in expired:
                del self.banned_ips[ip]
            
            # 清理旧的可疑记录（24小时前的）
            expired_sus = [ip for ip, info in self.suspicious_ips.items() 
                          if now - info['last_seen'] > 86400]
            for ip in expired_sus:
                del self.suspicious_ips[ip]
            
            # 定期保存
            self._save_data()

# ========== 威胁检测引擎 ==========
class ThreatDetector:
    """多层威胁检测引擎"""
    
    def __init__(self, config: WAFConfig):
        self.config = config
        self.signatures: Dict[str, ThreatSignature] = {}
        self.ml_model = None
        self.behavior_profiles = defaultdict(dict)
        
        # 加载所有威胁签名
        self._load_signatures()
        
        # 初始化机器学习模型
        if config.enable_ml_detection:
            self._init_ml_model()
    
    def _load_signatures(self):
        """加载威胁签名库"""
        # SQL注入签名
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
        
        # XSS签名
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
        
        # 命令注入签名
        cmd_patterns = [
            ("CMD001", "System Commands", r"(\b)(ping|nc|netcat|wget|curl|bash|sh|cmd|powershell|python|perl|php|ruby|java)(\b|\s)", ThreatLevel.CRITICAL, "command_injection"),
            ("CMD002", "Pipe Character", r"(\||\;|\&|\`|\>\>?|\<\<?)", ThreatLevel.HIGH, "command_injection"),
            ("CMD003", "Command Chaining", r"(&&|\|\|)", ThreatLevel.HIGH, "command_injection"),
            ("CMD004", "Subshell", r"\$\(.*\)", ThreatLevel.HIGH, "command_injection"),
            ("CMD005", "Environment Variables", r"\$\w+", ThreatLevel.MEDIUM, "command_injection"),
        ]
        
        # 路径遍历签名
        path_patterns = [
            ("PATH001", "Directory Traversal", r"\.\./(\.\./)*|\.\.\\", ThreatLevel.HIGH, "path_traversal"),
            ("PATH002", "Sensitive Files", r"etc/passwd|boot\.ini|win\.ini|\.htpasswd|\.htaccess", ThreatLevel.CRITICAL, "path_traversal"),
            ("PATH003", "Absolute Path", r"/(etc|usr|var|home|root|windows|program)/", ThreatLevel.MEDIUM, "path_traversal"),
            ("PATH004", "Null Byte", r"%00|\x00", ThreatLevel.HIGH, "path_traversal"),
        ]
        
        # 文件包含签名
        file_patterns = [
            ("FILE001", "File Inclusion", r"(include|require|include_once|require_once)[\s\(]+[\"']?[^\"']*\.(php|inc|txt)", ThreatLevel.HIGH, "file_inclusion"),
            ("FILE002", "RFI/LFI", r"(php://|zip://|data://|expect://|input://|glob://)", ThreatLevel.CRITICAL, "file_inclusion"),
            ("FILE003", "File Upload Bypass", r"\.(php|jsp|asp|aspx|exe|bat|sh|pl|py|cgi|dll|so)(\.|$|\?|#)", ThreatLevel.HIGH, "file_inclusion"),
        ]
        
        # XXE签名
        xxe_patterns = [
            ("XXE001", "XML External Entity", r"<!ENTITY|SYSTEM|PUBLIC", ThreatLevel.CRITICAL, "xxe"),
            ("XXE002", "XXE Payload", r"%[a-zA-Z0-9]{2,4};", ThreatLevel.HIGH, "xxe"),
        ]
        
        # SSRF签名
        ssrf_patterns = [
            ("SSRF001", "Internal IP", r"(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)", ThreatLevel.HIGH, "ssrf"),
            ("SSRF002", "Localhost", r"localhost|0\.0\.0\.0|\[::\]", ThreatLevel.MEDIUM, "ssrf"),
            ("SSRF003", "URL Schemes", r"(file|gopher|dict|ftp)://", ThreatLevel.HIGH, "ssrf"),
        ]
        
        # 反序列化签名
        deserialize_patterns = [
            ("DESER001", "PHP Deserialization", r"(O:|C:|a:|s:|i:|d:|b:)[0-9]+:", ThreatLevel.CRITICAL, "deserialization"),
            ("DESER002", "Java Deserialization", r"(rO0|ac ed|fe ff|ff fe)", ThreatLevel.CRITICAL, "deserialization"),
            ("DESER003", "Python Pickle", r"(c__builtin__\n|S'|dp\d)", ThreatLevel.CRITICAL, "deserialization"),
        ]
        
        # NoSQL注入签名
        nosql_patterns = [
            ("NOSQL001", "MongoDB Injection", r"\$where|\$ne|\$gt|\$lt|\$in|\$nin", ThreatLevel.HIGH, "nosql_injection"),
            ("NOSQL002", "JSON Injection", r"\$\w+", ThreatLevel.MEDIUM, "nosql_injection"),
        ]
        
        # 模板注入签名
        ssti_patterns = [
            ("SSTI001", "Template Injection", r"\{\{.*\}\}|\{%.*%\}|\[\[.*\]\]", ThreatLevel.HIGH, "ssti"),
            ("SSTI002", "Jinja2 SSTI", r"__class__|__mro__|__subclasses__", ThreatLevel.CRITICAL, "ssti"),
        ]
        
        # 将所有模式合并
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
        """初始化机器学习模型（简化版）"""
        # 在实际部署中，这里应该加载训练好的模型
        # 这里只是一个占位符
        self.ml_model = {"loaded": True}
    
    def detect_sql_injection(self, input_str: str, sensitivity: int = 5) -> List[Dict]:
        """深度SQL注入检测"""
        threats = []
        
        # 1. 关键字检测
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
        
        # 2. 永真条件检测
        if re.search(r'\d\s*=\s*\d', input_str) or re.search(r'\'\s*=\s*\'' , input_str):
            threats.append({
                'signature': 'SQL_ALWAYS_TRUE',
                'category': 'sql_injection',
                'level': ThreatLevel.MEDIUM,
                'data': input_str,
                'detail': '检测到永真条件'
            })
        
        # 3. 注释符检测
        if '--' in input_str or '/*' in input_str or '#' in input_str:
            threats.append({
                'signature': 'SQL_COMMENT',
                'category': 'sql_injection',
                'level': ThreatLevel.MEDIUM,
                'data': input_str,
                'detail': '检测到SQL注释符'
            })
        
        # 4. 联合查询检测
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
        """深度XSS检测"""
        threats = []
        
        # 1. 脚本标签检测
        if re.search(r'<script[^>]*>', input_str, re.IGNORECASE):
            threats.append({
                'signature': 'XSS_SCRIPT_TAG',
                'category': 'xss',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到<script>标签'
            })
        
        # 2. 事件处理器检测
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
        
        # 3. JavaScript协议检测
        if 'javascript:' in input_str.lower():
            threats.append({
                'signature': 'XSS_JAVASCRIPT_PROTOCOL',
                'category': 'xss',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到javascript:协议'
            })
        
        # 4. 编码绕过检测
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
        """命令注入检测"""
        threats = []
        
        # 1. 系统命令检测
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
        
        # 2. 命令分隔符检测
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
        
        # 3. 重定向检测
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
        """路径遍历检测"""
        threats = []
        
        # 1. 目录遍历模式
        if '..' in input_str or '../' in input_str or '..\\' in input_str:
            threats.append({
                'signature': 'PATH_TRAVERSAL_DOTS',
                'category': 'path_traversal',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到目录遍历序列(..)'
            })
        
        # 2. 敏感文件检测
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
        
        # 3. 绝对路径检测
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
        """文件包含检测"""
        threats = []
        
        # 1. 包含函数检测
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
        
        # 2. 协议包装器检测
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
        """XXE检测"""
        threats = []
        
        # 1. XML实体检测
        if '<!ENTITY' in input_str or '<!DOCTYPE' in input_str:
            threats.append({
                'signature': 'XXE_ENTITY',
                'category': 'xxe',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到XML实体定义'
            })
        
        # 2. 外部实体检测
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
        """SSRF检测"""
        threats = []
        
        # 1. 内部IP检测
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
        
        # 2. 本地主机检测
        if 'localhost' in input_str.lower() or '0.0.0.0' in input_str or '[::]' in input_str:
            threats.append({
                'signature': 'SSRF_LOCALHOST',
                'category': 'ssrf',
                'level': ThreatLevel.HIGH,
                'data': input_str,
                'detail': '检测到本地主机引用'
            })
        
        # 3. 特殊协议检测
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
        """反序列化攻击检测"""
        threats = []
        
        # 1. PHP序列化
        if re.search(r'(O:|C:|a:|s:|i:|d:|b:)[0-9]+:', input_str):
            threats.append({
                'signature': 'DESERIALIZE_PHP',
                'category': 'deserialization',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到PHP序列化数据'
            })
        
        # 2. Java序列化
        if re.search(r'(rO0|ac ed|fe ff|ff fe)', input_str, re.IGNORECASE):
            threats.append({
                'signature': 'DESERIALIZE_JAVA',
                'category': 'deserialization',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到Java序列化数据'
            })
        
        # 3. Python pickle
        if re.search(r'(c__builtin__\n|S\'|dp\d)', input_str):
            threats.append({
                'signature': 'DESERIALIZE_PYTHON',
                'category': 'deserialization',
                'level': ThreatLevel.CRITICAL,
                'data': input_str,
                'detail': '检测到Python pickle数据'
            })
        
        return threats
    
    def detect_by_signature(self, input_str: str) -> List[Dict]:
        """基于签名的威胁检测"""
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
        """机器学习检测（简化版）"""
        if not self.config.enable_ml_detection or not self.ml_model:
            return 0.0
        
        # 在实际部署中，这里应该调用ML模型
        # 这里使用启发式规则作为示例
        score = 0.0
        
        # 基于长度的异常检测
        if len(input_str) > 1000:
            score += 0.2
        
        # 特殊字符比例
        special_chars = sum(1 for c in input_str if not c.isalnum() and not c.isspace())
        if len(input_str) > 0:
            special_ratio = special_chars / len(input_str)
            if special_ratio > 0.5:
                score += 0.3
        
        # 编码检测
        encoded_patterns = ['%', '\\x', '\\u', '&']
        for pattern in encoded_patterns:
            if pattern in input_str:
                score += 0.1
        
        return min(score, 1.0)
    
    def behavior_analysis(self, ip: str, request_data: Dict) -> float:
        """行为分析"""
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
        
        # 检测异常行为
        anomaly_score = 0.0
        
        # 高频请求
        if profile['request_count'] > 100:  # 短时间内大量请求
            anomaly_score += 0.3
        
        # 多种请求类型
        if len(profile['request_types']) > 10:
            anomaly_score += 0.2
        
        return min(anomaly_score, 1.0)
    
    def detect_all(self, input_str: str, ip: str = "", request_data: Dict = None) -> List[Dict]:
        """综合威胁检测"""
        all_threats = []
        
        # 1. 基于签名的检测
        sig_threats = self.detect_by_signature(input_str)
        all_threats.extend(sig_threats)
        
        # 2. 深度检测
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
        
        # 3. 机器学习检测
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
        
        # 4. 行为分析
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
        
        # 去重
        seen = set()
        unique_threats = []
        for threat in all_threats:
            key = (threat.get('signature'), threat.get('category'), threat.get('detail'))
            if key not in seen:
                seen.add(key)
                unique_threats.append(threat)
        
        return unique_threats

# ========== 部署系统 ==========
class DeploymentManager:
    """WAF部署管理器"""
    
    def __init__(self, config: WAFConfig):
        self.config = config
        self.install_dir = Path.cwd() / "waf_deployment"
        self.install_dir.mkdir(exist_ok=True)
        
    def generate_deployment_scripts(self):
        """生成部署脚本"""
        
        # Docker部署文件
        dockerfile = """FROM python:3.9-slim

# 安装系统依赖
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    && rm -rf /var/lib/apt/lists/*

# 设置工作目录
WORKDIR /app

# 复制WAF文件
COPY . /app

# 安装Python依赖
RUN pip install --no-cache-dir -r requirements.txt

# 创建非root用户
RUN useradd -m -u 1000 wafuser
USER wafuser

# 暴露端口
EXPOSE 8080

# 启动WAF
CMD ["python", "waf_server.py"]
"""
        
        # docker-compose.yml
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
        
        # systemd服务文件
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
        
        # Nginx配置
        nginx_config = """# Enterprise WAF - Nginx Configuration
server {
    listen 80;
    server_name _;
    
    # WAF监听端口
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        
        # 超时设置
        proxy_connect_timeout 60s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
    }
}
"""
        
        # 保存文件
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
        """部署为系统服务"""
        if platform.system() == "Linux":
            # 检查systemd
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
        """部署为反向代理"""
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
        
        import yaml
        with open(config_file, "w") as f:
            yaml.dump(config, f)
        
        print(f"✓ 反向代理配置已保存: {config_file}")
        print(f"  WAF将监听: 0.0.0.0:8080")
        print(f"  后端服务: {backend_url}")
    
    def generate_requirements(self):
        """生成requirements.txt"""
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
    
    def create_install_script(self):
        """创建安装脚本"""
        if platform.system() == "Linux":
            script = """#!/bin/bash

# Enterprise WAF 安装脚本
set -e

echo "开始安装 Enterprise WAF..."

# 检查Python版本
if ! command -v python3 &> /dev/null; then
    echo "错误: 未找到Python3"
    exit 1
fi

PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
echo "Python版本: $PYTHON_VERSION"

# 创建安装目录
INSTALL_DIR="/opt/enterprise-waf"
echo "安装目录: $INSTALL_DIR"

if [ -d "$INSTALL_DIR" ]; then
    echo "警告: 目录已存在，将备份旧版本"
    BACKUP_DIR="${INSTALL_DIR}_backup_$(date +%Y%m%d_%H%M%S)"
    mv "$INSTALL_DIR" "$BACKUP_DIR"
fi

mkdir -p "$INSTALL_DIR"
cd "$INSTALL_DIR"

# 复制文件
echo "复制文件..."
# 这里应该复制所有WAF文件到安装目录
# cp -r /path/to/waf/* "$INSTALL_DIR/"

# 安装依赖
echo "安装Python依赖..."
pip3 install -r requirements.txt

# 创建配置
echo "创建配置文件..."
cat > config.yaml << 'EOF'
# Enterprise WAF 配置
waf_mode: "reverse_proxy"
server_host: "0.0.0.0"
server_port: 8080
backend_host: "localhost"
backend_port: 8000

# 安全设置
auto_ban_enabled: true
ban_duration: 3600
max_requests_per_minute: 300

# 日志设置
enable_detailed_logging: true
log_file: "/var/log/enterprise-waf.log"
EOF

# 创建用户和组
echo "创建系统用户..."
if ! id "wafuser" &>/dev/null; then
    useradd -r -s /bin/false wafuser
fi

# 设置权限
chown -R wafuser:wafuser "$INSTALL_DIR"
chmod 750 "$INSTALL_DIR"

# 创建日志目录
mkdir -p /var/log/enterprise-waf
chown wafuser:wafuser /var/log/enterprise-waf

echo "安装完成！"
echo ""
echo "启动命令:"
echo "  cd $INSTALL_DIR && python3 waf_server.py"
echo ""
echo "或作为服务启动:"
echo "  systemctl start enterprise-waf"
"""
            
            install_script = self.install_dir / "install.sh"
            install_script.write_text(script)
            install_script.chmod(0o755)
            print(f"✓ 安装脚本已生成: {install_script}")
        
        elif platform.system() == "Windows":
            script = """@echo off
REM Enterprise WAF Windows 安装脚本

echo 开始安装 Enterprise WAF...

REM 检查Python
python --version >nul 2>&1
if errorlevel 1 (
    echo 错误: 未找到Python
    pause
    exit /b 1
)

REM 创建安装目录
set INSTALL_DIR=C:\\EnterpriseWAF
echo 安装目录: %INSTALL_DIR%

if exist "%INSTALL_DIR%" (
    echo 警告: 目录已存在，将备份旧版本
    set BACKUP_DIR=%INSTALL_DIR%_backup_%DATE:~0,4%%DATE:~5,2%%DATE:~8,2%_%TIME:~0,2%%TIME:~3,2%
    ren "%INSTALL_DIR%" "%BACKUP_DIR%"
)

mkdir "%INSTALL_DIR%"
cd /d "%INSTALL_DIR%"

REM 复制文件
echo 复制文件...
REM xcopy /E /I "C:\\path\\to\\waf\\*" "%INSTALL_DIR%\\"

REM 安装依赖
echo 安装Python依赖...
pip install -r requirements.txt

REM 创建配置文件
echo 创建配置文件...
echo # Enterprise WAF 配置 > config.yaml
echo waf_mode: "reverse_proxy" >> config.yaml
echo server_host: "0.0.0.0" >> config.yaml
echo server_port: 8080 >> config.yaml
echo backend_host: "localhost" >> config.yaml
echo backend_port: 8000 >> config.yaml
echo. >> config.yaml
echo # 安全设置 >> config.yaml
echo auto_ban_enabled: true >> config.yaml
echo ban_duration: 3600 >> config.yaml
echo max_requests_per_minute: 300 >> config.yaml

REM 创建启动脚本
echo 创建启动脚本...
echo @echo off > start_waf.bat
echo echo 启动 Enterprise WAF... >> start_waf.bat
echo python waf_server.py >> start_waf.bat
echo pause >> start_waf.bat

echo 安装完成！
echo.
echo 启动WAF:
echo  双击 start_waf.bat
echo 或
echo  打开cmd并运行:
echo  cd /d %INSTALL_DIR%
echo  python waf_server.py
pause
"""
            
            install_script = self.install_dir / "install.bat"
            install_script.write_text(script)
            print(f"✓ Windows安装脚本已生成: {install_script}")

# ========== 主WAF类 ==========
class EnterpriseWAF:
    """企业级WAF主类"""
    
    def __init__(self, config: Optional[WAFConfig] = None):
        self.config = config or WAFConfig()
        self.logger = WAFLogger(self.config)
        self.ip_manager = IPManager(self.config)
        self.detector = ThreatDetector(self.config)
        self.deployment = DeploymentManager(self.config)
        
        # 速率限制
        self.request_counts = defaultdict(list)
        self.lock = threading.RLock()
        
        # 统计
        self.stats = {
            'start_time': datetime.now(),
            'total_requests': 0,
            'blocked_requests': 0,
            'threats_detected': defaultdict(int),
            'false_positives': 0
        }
        
        self.logger.logger.info(f"EnterpriseWAF v{self.config.waf_version} 初始化完成")
    
    def check_rate_limit(self, ip: str) -> bool:
        """检查速率限制"""
        if not self.config.rate_limit_enabled:
            return True
        
        now = time.time()
        
        with self.lock:
            # 清理旧记录
            self.request_counts[ip] = [
                timestamp for timestamp in self.request_counts[ip]
                if now - timestamp < 60  # 只保留最近60秒
            ]
            
            # 检查分钟级限制
            if len(self.request_counts[ip]) >= self.config.max_requests_per_minute:
                return False
            
            # 添加新请求
            self.request_counts[ip].append(now)
        
        return True
    
    def analyze_request(self, request_data: Dict) -> Dict:
        """分析HTTP请求"""
        ip = request_data.get('ip', '')
        method = request_data.get('method', '')
        url = request_data.get('url', '')
        headers = request_data.get('headers', {})
        params = request_data.get('params', {})
        body = request_data.get('body', '')
        cookies = request_data.get('cookies', {})
        
        all_threats = []
        
        # 检查IP是否被封禁
        if self.ip_manager.is_ip_banned(ip):
            return {
                'block': True,
                'reason': 'IP已被封禁',
                'threats': [],
                'threat_score': 1.0
            }
        
        # 检查速率限制
        if not self.check_rate_limit(ip):
            return {
                'block': True,
                'reason': '速率限制',
                'threats': [],
                'threat_score': 0.0
            }
        
        # 检查所有输入
        inputs_to_check = []
        
        # URL
        inputs_to_check.append(('url', url))
        
        # 查询参数
        for key, value in params.items():
            if isinstance(value, str):
                inputs_to_check.append((f'param_{key}', value))
        
        # 请求头
        for key, value in headers.items():
            if isinstance(value, str):
                inputs_to_check.append((f'header_{key}', value))
        
        # Cookie
        for key, value in cookies.items():
            if isinstance(value, str):
                inputs_to_check.append((f'cookie_{key}', value))
        
        # 请求体
        if body and isinstance(body, str):
            inputs_to_check.append(('body', body))
        
        # 检测威胁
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
        
        # 计算威胁评分
        threat_score = 0.0
        if all_threats:
            max_level = max(threat.get('level', ThreatLevel.LOW) for threat in all_threats)
            threat_score = max_level.value / ThreatLevel.EMERGENCY.value
        
        # 决定是否拦截
        should_block = False
        block_reason = ""
        
        if threat_score >= self.config.threat_score_threshold:
            should_block = True
            block_reason = f"威胁评分过高: {threat_score:.2f}"
        elif any(threat.get('level', ThreatLevel.LOW) >= ThreatLevel.HIGH for threat in all_threats):
            should_block = True
            block_reason = "检测到高危威胁"
        elif len(all_threats) >= 3:  # 多个中危威胁
            should_block = True
            block_reason = f"检测到多个威胁: {len(all_threats)}个"
        
        # 记录可疑活动
        if all_threats:
            max_threat_level = max(threat.get('level', ThreatLevel.LOW) for threat in all_threats)
            self.ip_manager.record_suspicious_activity(ip, max_threat_level)
        
        # 自动封禁IP
        if should_block and self.config.auto_ban_enabled:
            if threat_score >= 0.9:  # 极高威胁评分
                ban_duration = self.config.ban_duration.get(ThreatLevel.CRITICAL, 86400)
                self.ip_manager.ban_ip(ip, f"高危攻击: {block_reason}", ThreatLevel.CRITICAL, ban_duration)
                self.logger.log_ip_block(ip, block_reason, ban_duration, ThreatLevel.CRITICAL)
            elif threat_score >= 0.7:  # 高威胁评分
                ban_duration = self.config.ban_duration.get(ThreatLevel.HIGH, 7200)
                self.ip_manager.ban_ip(ip, f"严重攻击: {block_reason}", ThreatLevel.HIGH, ban_duration)
                self.logger.log_ip_block(ip, block_reason, ban_duration, ThreatLevel.HIGH)
        
        # 记录威胁
        for threat in all_threats:
            self.logger.log_threat(threat)
            category = threat.get('category', 'unknown')
            self.stats['threats_detected'][category] += 1
        
        # 更新统计
        self.stats['total_requests'] += 1
        if should_block:
            self.stats['blocked_requests'] += 1
        
        return {
            'block': should_block,
            'reason': block_reason,
            'threats': all_threats,
            'threat_score': threat_score
        }
    
    def deploy(self, mode: str = "standalone", **kwargs):
        """部署WAF"""
        print("=" * 60)
        print("Enterprise WAF 部署工具")
        print("=" * 60)
        
        if mode == "standalone":
            print("模式: 独立部署")
            self.deployment.generate_deployment_scripts()
            self.deployment.generate_requirements()
            print("✓ 部署文件已生成")
            print(f"📁 目录: {self.deployment.install_dir}")
            print()
            print("下一步:")
            print("1. 安装依赖: pip install -r requirements.txt")
            print("2. 启动WAF: python waf_server.py")
            print("3. 配置后端服务")
        
        elif mode == "reverse_proxy":
            backend_url = kwargs.get('backend_url', 'http://localhost:8000')
            print(f"模式: 反向代理 (后端: {backend_url})")
            self.deployment.deploy_as_reverse_proxy(backend_url)
            self.deployment.generate_deployment_scripts()
            self.deployment.generate_requirements()
            print("✓ 反向代理配置已生成")
            print()
            print("启动命令:")
            print(f"  python waf_server.py --mode reverse_proxy --backend {backend_url}")
        
        elif mode == "docker":
            print("模式: Docker部署")
            self.deployment.generate_deployment_scripts()
            self.deployment.generate_requirements()
            print("✓ Docker配置已生成")
            print()
            print("启动命令:")
            print("  docker-compose up -d")
            print("  # 或")
            print("  docker build -t enterprise-waf .")
            print("  docker run -p 8080:8080 enterprise-waf")
        
        elif mode == "service":
            print("模式: 系统服务")
            self.deployment.deploy_as_service()
        
        elif mode == "all":
            print("模式: 完整部署")
            self.deployment.generate_deployment_scripts()
            self.deployment.generate_requirements()
            self.deployment.create_install_script()
            print("✓ 所有部署文件已生成")
            print()
            print("请查看 waf_deployment/ 目录:")
            print("  - Dockerfile: Docker镜像构建文件")
            print("  - docker-compose.yml: Docker Compose配置")
            print("  - install.sh: Linux安装脚本")
            print("  - install.bat: Windows安装脚本")
            print("  - requirements.txt: Python依赖")
        
        else:
            print(f"❌ 未知部署模式: {mode}")
            return
        
        print()
        print("✅ 部署完成!")
        print("=" * 60)
    
    def get_stats(self) -> Dict:
        """获取统计信息"""
        stats = self.stats.copy()
        stats.update(self.logger.get_stats())
        stats['uptime'] = str(datetime.now() - stats['start_time'])
        stats['banned_ips'] = len(self.ip_manager.banned_ips)
        stats['whitelisted_ips'] = len(self.ip_manager.whitelist)
        stats['suspicious_ips'] = len(self.ip_manager.suspicious_ips)
        return stats

# ========== HTTP服务器 ==========
class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """多线程HTTP服务器"""
    pass

class WAFRequestHandler(BaseHTTPRequestHandler):
    """WAF HTTP请求处理器"""
    
    def __init__(self, *args, waf_instance=None, **kwargs):
        self.waf = waf_instance
        super().__init__(*args, **kwargs)
    
    def do_GET(self):
        """处理GET请求"""
        self._handle_request('GET')
    
    def do_POST(self):
        """处理POST请求"""
        self._handle_request('POST')
    
    def do_PUT(self):
        """处理PUT请求"""
        self._handle_request('PUT')
    
    def do_DELETE(self):
        """处理DELETE请求"""
        self._handle_request('DELETE')
    
    def do_HEAD(self):
        """处理HEAD请求"""
        self._handle_request('HEAD')
    
    def do_OPTIONS(self):
        """处理OPTIONS请求"""
        self._handle_request('OPTIONS')
    
    def _handle_request(self, method):
        """处理HTTP请求"""
        start_time = time.time()
        
        # 获取客户端IP
        if 'X-Forwarded-For' in self.headers:
            ip = self.headers['X-Forwarded-For'].split(',')[0].strip()
        elif 'X-Real-IP' in self.headers:
            ip = self.headers['X-Real-IP']
        else:
            ip = self.client_address[0]
        
        # 解析URL
        url = self.path
        parsed_url = urllib.parse.urlparse(url)
        query_params = urllib.parse.parse_qs(parsed_url.query)
        
        # 读取请求体
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length) if content_length > 0 else b''
        
        # 构建请求数据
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
        
        # 分析请求
        result = self.waf.
