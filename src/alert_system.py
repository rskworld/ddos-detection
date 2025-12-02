"""
Alert System for DDoS Detection
RSK World - https://rskworld.in
Founder: Molla Samser | Designer & Tester: Rima Khatun

Contact: help@rskworld.in, support@rskworld.in
Phone: +91 93305 39277
"""

import logging
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import deque

logger = logging.getLogger(__name__)


class AlertSystem:
    """
    Alert system for DDoS attack notifications.
    """
    
    def __init__(self, config: Dict):
        """
        Initialize alert system.
        
        Args:
            config: Alert configuration dictionary
        """
        self.config = config
        self.enabled = config.get('enabled', True)
        self.email = config.get('email', 'help@rskworld.in')
        self.threshold = config.get('threshold', 0.85)
        self.cooldown = config.get('cooldown', 300)  # seconds
        
        self.logger = logging.getLogger(__name__)
        self.alert_history = deque(maxlen=100)
        self.last_alert_time = {}
    
    def send_alert(self, detection: Dict):
        """
        Send alert for detected attack.
        
        Args:
            detection: Detection dictionary with attack information
        """
        if not self.enabled:
            return
        
        attack_type = detection.get('attack_type', 'unknown')
        confidence = detection.get('confidence', 0.0)
        timestamp = detection.get('timestamp', datetime.now())
        
        # Check cooldown
        if self._is_in_cooldown(attack_type, timestamp):
            self.logger.debug(f"Alert for {attack_type} in cooldown period")
            return
        
        # Create alert message
        message = self._create_alert_message(detection)
        
        # Send via email
        try:
            self._send_email_alert(message, detection)
        except Exception as e:
            self.logger.error(f"Failed to send email alert: {e}")
        
        # Log alert
        alert_record = {
            'timestamp': timestamp,
            'attack_type': attack_type,
            'confidence': confidence,
            'sent': True
        }
        self.alert_history.append(alert_record)
        self.last_alert_time[attack_type] = timestamp
        
        self.logger.warning(f"Alert sent for {attack_type} attack (confidence: {confidence:.2f})")
    
    def _is_in_cooldown(self, attack_type: str, current_time: datetime) -> bool:
        """
        Check if alert is in cooldown period.
        
        Args:
            attack_type: Type of attack
            current_time: Current timestamp
            
        Returns:
            True if in cooldown, False otherwise
        """
        if attack_type not in self.last_alert_time:
            return False
        
        last_alert = self.last_alert_time[attack_type]
        time_diff = (current_time - last_alert).total_seconds()
        
        return time_diff < self.cooldown
    
    def _create_alert_message(self, detection: Dict) -> str:
        """
        Create alert message text.
        
        Args:
            detection: Detection dictionary
            
        Returns:
            Alert message string
        """
        attack_type = detection.get('attack_type', 'unknown')
        confidence = detection.get('confidence', 0.0)
        timestamp = detection.get('timestamp', datetime.now())
        
        message = f"""
DDoS Attack Detected!

Attack Type: {attack_type.upper()}
Confidence: {confidence:.2%}
Timestamp: {timestamp.strftime('%Y-%m-%d %H:%M:%S')}

This is an automated alert from the DDoS Detection System.

For support, contact:
- Email: help@rskworld.in, support@rskworld.in
- Phone: +91 93305 39277
- Website: https://rskworld.in

RSK World - DDoS Detection System
Founder: Molla Samser | Designer & Tester: Rima Khatun
"""
        return message
    
    def _send_email_alert(self, message: str, detection: Dict):
        """
        Send email alert.
        
        Args:
            message: Alert message text
            detection: Detection dictionary
        """
        # In production, configure SMTP settings
        # For now, just log the alert
        self.logger.info(f"Email alert would be sent to {self.email}")
        self.logger.info(f"Alert message:\n{message}")
        
        # Example SMTP implementation (commented out - requires SMTP configuration):
        # msg = MIMEMultipart()
        # msg['From'] = 'ddos-detection@rskworld.in'
        # msg['To'] = self.email
        # msg['Subject'] = f"DDoS Attack Detected: {detection.get('attack_type', 'unknown')}"
        # msg.attach(MIMEText(message, 'plain'))
        # 
        # server = smtplib.SMTP('smtp.gmail.com', 587)
        # server.starttls()
        # server.login('username', 'password')
        # server.send_message(msg)
        # server.quit()
    
    def get_alert_history(self, limit: int = 50) -> List[Dict]:
        """
        Get alert history.
        
        Args:
            limit: Maximum number of alerts to return
            
        Returns:
            List of alert records
        """
        return list(self.alert_history)[-limit:]

