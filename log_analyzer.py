import re
import os
from collections import Counter, defaultdict
from datetime import datetime
import time
import threading

import utils.transport
import utils.session
class LogAnalyzer:
    def __init__(self):
        self.logs = []
        self.ip_counter = Counter()
        self.status_counter = Counter()
        self.endpoint_counter = Counter()
        self.response_times = []
        
    def parse_log_line(self, line):
        """Parse a single log line"""
        pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\d+\.\d+\.\d+\.\d+) (\w+) (\S+) (\d+) ([\d.]+)'
        match = re.match(pattern, line.strip())
        
        if match:
            return {
                'timestamp': match.group(1),
                'ip': match.group(2),
                'method': match.group(3),
                'endpoint': match.group(4),
                'status': int(match.group(5)),
                'response_time': float(match.group(6))
            }
        return None
    
    def load_logs(self, filepath):
        """Load and parse log file"""
        count = 0
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    log = self.parse_log_line(line)
                    if log:
                        self.logs.append(log)
                        self.ip_counter[log['ip']] += 1
                        self.status_counter[log['status']] += 1
                        self.endpoint_counter[log['endpoint']] += 1
                        self.response_times.append(log['response_time'])
                        count += 1
        except FileNotFoundError:
            return 0
        return count
    
    def top_k_ips(self, k=5):
        """Get top K most frequent IP addresses"""
        return self.ip_counter.most_common(k)
    
    def detect_anomalies(self):
        """Detect anomalies in logs"""
        anomalies = []
        
        # Anomaly 1: High response time (> 1 second)
        for log in self.logs:
            if log['response_time'] > 1.0:
                anomalies.append({
                    'type': 'High Response Time',
                    'ip': log['ip'],
                    'endpoint': log['endpoint'],
                    'value': f"{log['response_time']}s",
                    'timestamp': log['timestamp']
                })
        
        # Anomaly 2: Error status codes (4xx, 5xx)
        for log in self.logs:
            if log['status'] >= 400:
                anomalies.append({
                    'type': 'Error Status',
                    'ip': log['ip'],
                    'endpoint': log['endpoint'],
                    'value': log['status'],
                    'timestamp': log['timestamp']
                })
        
        # Anomaly 3: Suspicious activity (too many requests from single IP)
        for ip, count in self.ip_counter.items():
            if count > 10:
                anomalies.append({
                    'type': 'High Request Rate',
                    'ip': ip,
                    'endpoint': 'Multiple',
                    'value': f"{count} requests",
                    'timestamp': 'Multiple'
                })
        
        return anomalies
    
    def get_statistics(self):
        """Get overall statistics"""
        if not self.logs:
            return None
        
        avg_response = sum(self.response_times) / len(self.response_times)
        max_response = max(self.response_times)
        min_response = min(self.response_times)
        
        return {
            'total_requests': len(self.logs),
            'unique_ips': len(self.ip_counter),
            'avg_response_time': round(avg_response, 3),
            'max_response_time': round(max_response, 3),
            'min_response_time': round(min_response, 3),
            'error_rate': sum(1 for log in self.logs if log['status'] >= 400) / len(self.logs) * 100
        }
    
    def stream_logs(self, filepath, callback):
        """Real-time log streaming simulation"""
        print("Starting real-time log streaming... (Press Ctrl+C to stop)\n")
        
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    log = self.parse_log_line(line)
                    if log:
                        callback(log)
                        time.sleep(0.5)  # Simulate real-time delay
        except KeyboardInterrupt:
            print("\nStopped streaming")

def display_top_ips(analyzer, k=5):
    """Display top K IPs"""
    top_ips = analyzer.top_k_ips(k)
    print(f"Top {k} Most Frequent IP Addresses:\n")
    for i, (ip, count) in enumerate(top_ips, 1):
        print(f"{i}. {ip}: {count} requests")
    print()

def display_anomalies(analyzer):
    """Display detected anomalies"""
    anomalies = analyzer.detect_anomalies()
    print(f"Detected {len(anomalies)} Anomalies:\n")
    
    anomaly_types = defaultdict(list)
    for anomaly in anomalies:
        anomaly_types[anomaly['type']].append(anomaly)
    
    for anom_type, items in anomaly_types.items():
        print(f"{anom_type}: {len(items)} occurrence(s)")
        for item in items[:3]:  # Show first 3
            print(f"  - IP: {item['ip']}, Endpoint: {item['endpoint']}, Value: {item['value']}")
        if len(items) > 3:
            print(f"  ... and {len(items) - 3} more")
        print()

def display_statistics(analyzer):
    """Display statistics"""
    stats = analyzer.get_statistics()
    if not stats:
        print("No statistics available\n")
        return
    
    print("Log Statistics:\n")
    print(f"Total Requests: {stats['total_requests']}")
    print(f"Unique IPs: {stats['unique_ips']}")
    print(f"Avg Response Time: {stats['avg_response_time']}s")
    print(f"Max Response Time: {stats['max_response_time']}s")
    print(f"Min Response Time: {stats['min_response_time']}s")
    print(f"Error Rate: {stats['error_rate']:.2f}%")
    print()

def stream_callback(log):
    """Callback for real-time streaming"""
    status_color = "ERROR" if log['status'] >= 400 else "OK"
    print(f"[{log['timestamp']}] {log['ip']} {log['method']} {log['endpoint']} - {log['status']} ({status_color}) - {log['response_time']}s")

def main():
    print("=== Log Analyzer ===\n")
    
    analyzer = LogAnalyzer()
    
    print("Commands:")
    print("  load <file>     - Load and parse log file")
    print("  topips [k]      - Show top K frequent IPs (default: 5)")
    print("  anomalies       - Detect and show anomalies")
    print("  stats           - Show statistics")
    print("  stream <file>   - Real-time log streaming")
    print("  exit            - Quit\n")
    
    while True:
        try:
            cmd = input("log> ").strip().split()
            
            if not cmd:
                continue
            
            if cmd[0] == 'exit':
                break
            
            elif cmd[0] == 'load' and len(cmd) > 1:
                filepath = cmd[1]
                count = analyzer.load_logs(filepath)
                if count > 0:
                    print(f"Loaded {count} log entries from '{filepath}'\n")
                else:
                    print(f"Error: Could not load '{filepath}'\n")
            
            elif cmd[0] == 'topips':
                k = int(cmd[1]) if len(cmd) > 1 else 5
                display_top_ips(analyzer, k)
            
            elif cmd[0] == 'anomalies':
                display_anomalies(analyzer)
            
            elif cmd[0] == 'stats':
                display_statistics(analyzer)
            
            elif cmd[0] == 'stream' and len(cmd) > 1:
                analyzer.stream_logs(cmd[1], stream_callback)
                print()
            
            else:
                print("Invalid command or missing arguments\n")
                
        except KeyboardInterrupt:
            print("\n\nExiting...")
            break
        except Exception as e:
            print(f"Error: {e}\n")

if __name__ == '__main__':
    main()
