import time
from collections import defaultdict

class StatsMonitor:
    def __init__(self, controller):
        self.controller = controller
        
        # Statistics
        self.packet_count = 0
        self.start_time = time.time()
        self.protocol_stats = defaultdict(int)
        self.learned_macs = set()
        
        # Per-switch statistics
        self.switch_stats = defaultdict(lambda: {
            'packet_count': 0,
            'flow_count': 0,
            'mac_count': 0
        })
        
    def update_stats(self, pkt_info):
        """Update statistics with new packet"""
        self.packet_count += 1
        
        # Update protocol statistics
        if pkt_info.get('ip_proto') == 6:
            self.protocol_stats['tcp'] += 1
        elif pkt_info.get('ip_proto') == 17:
            self.protocol_stats['udp'] += 1
        elif pkt_info.get('arp_opcode'):
            self.protocol_stats['arp'] += 1
        elif pkt_info.get('ip_proto') == 1:
            self.protocol_stats['icmp'] += 1
            
        # Print stats every 20 packets
        if self.packet_count % 20 == 0:
            self.print_stats()
            
    def add_learned_mac(self, mac):
        """Add MAC address to learned set"""
        if mac not in self.learned_macs:
            self.learned_macs.add(mac)
            
    def update_switch_stats(self, dpid, stat_type):
        """Update switch-specific statistics"""
        if stat_type == 'packet':
            self.switch_stats[dpid]['packet_count'] += 1
        elif stat_type == 'flow':
            self.switch_stats[dpid]['flow_count'] += 1
        elif stat_type == 'mac':
            self.switch_stats[dpid]['mac_count'] += 1
            
    def print_stats(self):
        """Print current statistics"""
        elapsed = time.time() - self.start_time
        rate = self.packet_count / elapsed if elapsed > 0 else 0
        
        print("\n" + "="*60)
        print("SYSTEM STATISTICS")
        print("="*60)
        print(f"Total packets: {self.packet_count}")
        print(f"Uptime: {elapsed:.1f} seconds")
        print(f"Packet rate: {rate:.2f} packets/sec")
        print(f"Learned MACs: {len(self.learned_macs)}")
        
        print("\nProtocol Distribution:")
        for proto, count in self.protocol_stats.items():
            percentage = (count / self.packet_count * 100) if self.packet_count > 0 else 0
            print(f"  {proto.upper()}: {count} ({percentage:.1f}%)")
            
        print("\nSwitch Statistics:")
        for dpid, stats in self.switch_stats.items():
            if stats['packet_count'] > 0:
                print(f"  Switch {dpid}: {stats['packet_count']} packets, "
                      f"{stats['flow_count']} flows, {stats['mac_count']} MACs")
                      
    def get_alerts(self):
        """Generate system alerts based on statistics"""
        alerts = []
        
        # Check for abnormal packet rate
        elapsed = time.time() - self.start_time
        if elapsed > 10:  # Only check after warmup
            rate = self.packet_count / elapsed
            
            if rate > 1000:  # More than 1000 packets/sec
                alerts.append(f"High packet rate: {rate:.1f} packets/sec")
                
            if self.protocol_stats['icmp'] / self.packet_count > 0.5:
                alerts.append("High ICMP traffic (possible ping flood)")
                
        return alerts