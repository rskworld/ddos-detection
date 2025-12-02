"""
Automated Mitigation Recommendations Module
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

from typing import Dict, List
import logging

logger = logging.getLogger(__name__)


class MitigationAdvisor:
    """
    Provide automated mitigation recommendations based on attack type and severity.
    """
    
    def __init__(self):
        """Initialize mitigation advisor."""
        self.logger = logging.getLogger(__name__)
        self.mitigation_strategies = {
            'syn_flood': [
                'Enable SYN cookies on your firewall/load balancer',
                'Reduce SYN-RECEIVED timeout',
                'Increase TCP connection queue size',
                'Implement rate limiting on SYN packets',
                'Use DDoS protection service (Cloudflare, AWS Shield)',
                'Block suspicious source IPs'
            ],
            'udp_flood': [
                'Enable UDP flood protection on firewall',
                'Implement rate limiting on UDP packets',
                'Block UDP traffic from suspicious sources',
                'Use UDP connection tracking',
                'Enable ICMP rate limiting',
                'Consider using DDoS mitigation service'
            ],
            'http_flood': [
                'Enable HTTP rate limiting',
                'Implement CAPTCHA for suspicious requests',
                'Use Web Application Firewall (WAF)',
                'Enable request throttling',
                'Block suspicious User-Agents',
                'Implement IP-based rate limiting',
                'Use CDN with DDoS protection'
            ],
            'icmp_flood': [
                'Disable ICMP echo replies (ping)',
                'Rate limit ICMP packets',
                'Block ICMP traffic from external sources',
                'Use firewall rules to filter ICMP',
                'Enable ICMP flood protection'
            ]
        }
    
    def get_recommendations(self, attack_type: str, severity_score: float, features: Dict) -> List[Dict]:
        """
        Get mitigation recommendations for an attack.
        
        Args:
            attack_type: Type of attack
            severity_score: Severity score (0-100)
            features: Attack features
            
        Returns:
            List of recommendation dictionaries
        """
        recommendations = []
        
        # Base recommendations for attack type
        base_recommendations = self.mitigation_strategies.get(attack_type, [
            'Enable general DDoS protection',
            'Contact network administrator',
            'Monitor traffic patterns'
        ])
        
        for i, rec in enumerate(base_recommendations):
            priority = 'HIGH' if i < 3 else 'MEDIUM'
            recommendations.append({
                'recommendation': rec,
                'priority': priority,
                'category': 'general'
            })
        
        # Severity-based recommendations
        if severity_score >= 80:
            recommendations.append({
                'recommendation': 'IMMEDIATE ACTION REQUIRED: Consider emergency mitigation procedures',
                'priority': 'CRITICAL',
                'category': 'emergency'
            })
            recommendations.append({
                'recommendation': 'Contact security team and ISP immediately',
                'priority': 'CRITICAL',
                'category': 'emergency'
            })
        
        # Feature-based recommendations
        packet_rate = features.get('packet_rate', 0)
        if packet_rate > 5000:
            recommendations.append({
                'recommendation': 'Implement aggressive rate limiting - packet rate exceeds 5000 pps',
                'priority': 'HIGH',
                'category': 'rate_limiting'
            })
        
        unique_src_ips = features.get('unique_src_ips', 0)
        if unique_src_ips > 1000:
            recommendations.append({
                'recommendation': 'Consider blocking entire IP ranges - high source diversity detected',
                'priority': 'HIGH',
                'category': 'ip_blocking'
            })
        
        # Add timestamp
        for rec in recommendations:
            rec['generated_at'] = str(logger.handlers[0].formatter.formatTime(logger.makeRecord('', 0, '', 0, '', (), None)) if logger.handlers else '')
        
        return recommendations
    
    def get_quick_actions(self, attack_type: str) -> List[str]:
        """
        Get quick action commands for common mitigation.
        
        Args:
            attack_type: Type of attack
            
        Returns:
            List of command strings
        """
        actions = {
            'syn_flood': [
                'sysctl -w net.ipv4.tcp_syncookies=1',
                'iptables -A INPUT -p tcp --syn -m limit --limit 1/s -j ACCEPT',
                'iptables -A INPUT -p tcp --syn -j DROP'
            ],
            'udp_flood': [
                'iptables -A INPUT -p udp -m limit --limit 100/s -j ACCEPT',
                'iptables -A INPUT -p udp -j DROP'
            ],
            'http_flood': [
                'iptables -A INPUT -p tcp --dport 80 -m limit --limit 25/minute --limit-burst 100 -j ACCEPT',
                'iptables -A INPUT -p tcp --dport 443 -m limit --limit 25/minute --limit-burst 100 -j ACCEPT'
            ],
            'icmp_flood': [
                'iptables -A INPUT -p icmp -m limit --limit 1/s -j ACCEPT',
                'iptables -A INPUT -p icmp -j DROP'
            ]
        }
        
        return actions.get(attack_type, [
            'iptables -A INPUT -m limit --limit 50/s -j ACCEPT',
            'iptables -A INPUT -j DROP'
        ])

