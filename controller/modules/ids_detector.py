import time
from collections import defaultdict, deque

class IDSDetector:
    def __init__(self, controller):
        self.controller = controller
        
        # Port scan detection
        self.scanned_ports = defaultdict(lambda: {
            'ports': set(),
            'first_seen': None,
            'packet_count': 0,
            'timestamps': deque(maxlen=1000)
        })
        
        # SYN flood detection
        self.syn_timestamps = defaultdict(lambda: deque(maxlen=1000))
        
        # ICMP flood detection
        self.icmp_timestamps = defaultdict(lambda: deque(maxlen=1000))
        
        # Thresholds (adjust based on your network)
        self.PORT_SCAN_THRESHOLD = 10      # Different ports in 10 seconds
        self.SYN_FLOOD_THRESHOLD = 100     # SYN packets per second
        self.ICMP_FLOOD_THRESHOLD = 200    # ICMP packets per second
        
        print(f"[IDS] Detector initialized - Port scan threshold: {self.PORT_SCAN_THRESHOLD} ports/10s")
        
    def analyze_packet(self, pkt_info, dpid, in_port):
        """Analyze packet for security threats"""
        result = {'action': None, 'alert': None, 'src_ip': None}
        
        # Extract source IP
        src_ip = pkt_info.get('ip_src')
        if not src_ip:
            return result
            
        # TCP-based detection
        if pkt_info.get('ip_proto') == 6:  # TCP
            tcp_flags = pkt_info.get('tcp_flags', 0)
            
            # SYN packet detection (port scans, SYN floods)
            if tcp_flags & 0x02:  # SYN flag
                # Check for SYN flood
                syn_result = self._detect_syn_flood(src_ip)
                if syn_result:
                    return syn_result
                
                # Check for port scan
                port_result = self._detect_port_scan(pkt_info, src_ip)
                if port_result:
                    return port_result
                
                # Log SYN packets for analysis
                dst_port = pkt_info.get('tcp_dst_port')
                if dst_port in [21, 22, 23, 25, 139, 445]:
                    print(f"[MONITOR] {src_ip} attempted connection to port {dst_port}")
            
        # ICMP-based detection
        elif pkt_info.get('ip_proto') == 1:  # ICMP
            icmp_result = self._detect_icmp_flood(src_ip)
            if icmp_result:
                return icmp_result
                
        # ARP-based detection
        elif pkt_info.get('arp_opcode'):
            arp_result = self._detect_arp_attack(pkt_info, src_ip)
            if arp_result:
                return arp_result
                
        return result
        
    def _detect_port_scan(self, pkt_info, src_ip):
        """Detect port scanning activity"""
        dst_port = pkt_info.get('tcp_dst_port')
        if not dst_port:
            return None
            
        current_time = time.time()
        scan_data = self.scanned_ports[src_ip]
        
        # Initialize first seen time
        if scan_data['first_seen'] is None:
            scan_data['first_seen'] = current_time
            
        # Track this port
        scan_data['ports'].add(dst_port)
        scan_data['packet_count'] += 1
        scan_data['timestamps'].append(current_time)
        
        # Calculate time window
        time_window = current_time - scan_data['first_seen']
        
        # Print debug info every 5 unique ports
        if len(scan_data['ports']) % 5 == 0:
            print(f"[SCAN] {src_ip}: {len(scan_data['ports'])} unique ports in {time_window:.1f}s")
        
        # DETECTION: More than threshold ports in less than 10 seconds
        if (len(scan_data['ports']) >= self.PORT_SCAN_THRESHOLD and 
            time_window < 10):
            
            print(f"╔{'═'*60}╗")
            print(f"║{'PORT SCAN DETECTED!':^60}║")
            print(f"╠{'═'*60}╣")
            print(f"║ Source IP: {src_ip:50} ║")
            print(f"║ Ports scanned: {len(scan_data['ports']):47} ║")
            print(f"║ Time window: {time_window:.2f} seconds{' ':36} ║")
            print(f"║ Rate: {len(scan_data['ports'])/time_window:.1f} ports/sec{' ':39} ║")
            print(f"╚{'═'*60}╝")
            
            return {
                'action': 'block_host',
                'src_ip': src_ip,
                'alert': f"Port scan: {len(scan_data['ports'])} ports in {time_window:.1f}s"
            }
            
        return None
        
    def _detect_syn_flood(self, src_ip):
        """Detect SYN flood attacks"""
        current_time = time.time()
        
        # Clean old timestamps (keep last 1 second)
        while (self.syn_timestamps[src_ip] and 
               current_time - self.syn_timestamps[src_ip][0] > 1.0):
            self.syn_timestamps[src_ip].popleft()
            
        # Add current timestamp
        self.syn_timestamps[src_ip].append(current_time)
        
        # Check rate
        syn_rate = len(self.syn_timestamps[src_ip])
        
        if syn_rate > self.SYN_FLOOD_THRESHOLD:
            print(f"╔{'═'*60}╗")
            print(f"║{'SYN FLOOD DETECTED!':^60}║")
            print(f"╠{'═'*60}╣")
            print(f"║ Source IP: {src_ip:50} ║")
            print(f"║ SYN rate: {syn_rate} packets/sec{' ':38} ║")
            print(f"╚{'═'*60}╝")
            
            return {
                'action': 'block_host',
                'src_ip': src_ip,
                'alert': f"SYN flood: {syn_rate} SYN/sec"
            }
            
        return None
        
    def _detect_icmp_flood(self, src_ip):
        """Detect ICMP flood (Ping of Death) attacks"""
        current_time = time.time()
        
        # Clean old timestamps (keep last 1 second)
        while (self.icmp_timestamps[src_ip] and 
               current_time - self.icmp_timestamps[src_ip][0] > 1.0):
            self.icmp_timestamps[src_ip].popleft()
            
        # Add current timestamp
        self.icmp_timestamps[src_ip].append(current_time)
        
        # Check rate
        icmp_rate = len(self.icmp_timestamps[src_ip])
        
        if icmp_rate > self.ICMP_FLOOD_THRESHOLD:
            print(f"[ALERT] ICMP flood from {src_ip}: {icmp_rate} ICMP/sec")
            return {
                'action': 'block_host',
                'src_ip': src_ip,
                'alert': f"ICMP flood: {icmp_rate} ICMP/sec"
            }
            
        return None
        
    def _detect_arp_attack(self, pkt_info, src_ip):
        """Detect ARP spoofing/poisoning attacks"""
        arp_opcode = pkt_info.get('arp_opcode')
        
        if arp_opcode == 1:  # ARP request
            # Too many ARP requests could indicate poisoning
            # (simplified detection)
            pass
            
        elif arp_opcode == 2:  # ARP reply
            # Check for ARP spoofing (IP-MAC mismatch)
            # Would need to track legitimate IP-MAC bindings
            pass
            
        return None
        
    def reset_stats(self, ip=None):
        """Reset detection statistics"""
        if ip:
            if ip in self.scanned_ports:
                del self.scanned_ports[ip]
            if ip in self.syn_timestamps:
                del self.syn_timestamps[ip]
            if ip in self.icmp_timestamps:
                del self.icmp_timestamps[ip]
            print(f"[IDS] Reset stats for {ip}")
        else:
            self.scanned_ports.clear()
            self.syn_timestamps.clear()
            self.icmp_timestamps.clear()
            print("[IDS] All stats reset")