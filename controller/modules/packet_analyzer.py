from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, arp, icmp

class PacketAnalyzer:
    def __init__(self, controller):
        self.controller = controller
        
    def parse_packet(self, data):
        """Parse packet and extract relevant information for IDS"""
        try:
            pkt = packet.Packet(data)
            pkt_info = {}
            
            # Ethernet layer
            eth = pkt.get_protocol(ethernet.ethernet)
            if not eth:
                return None
                
            pkt_info['eth_src'] = eth.src
            pkt_info['eth_dst'] = eth.dst
            pkt_info['eth_type'] = eth.ethertype
            
            # IP layer
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if ip_pkt:
                pkt_info['ip_src'] = ip_pkt.src
                pkt_info['ip_dst'] = ip_pkt.dst
                pkt_info['ip_proto'] = ip_pkt.proto
                
            # TCP layer
            tcp_pkt = pkt.get_protocol(tcp.tcp)
            if tcp_pkt:
                pkt_info['tcp_src_port'] = tcp_pkt.src_port
                pkt_info['tcp_dst_port'] = tcp_pkt.dst_port
                pkt_info['tcp_flags'] = tcp_pkt.bits
                
            # UDP layer
            udp_pkt = pkt.get_protocol(udp.udp)
            if udp_pkt:
                pkt_info['udp_src_port'] = udp_pkt.src_port
                pkt_info['udp_dst_port'] = udp_pkt.dst_port
                
            # ARP layer
            arp_pkt = pkt.get_protocol(arp.arp)
            if arp_pkt:
                pkt_info['arp_src_ip'] = arp_pkt.src_ip
                pkt_info['arp_src_mac'] = arp_pkt.src_mac
                pkt_info['arp_dst_ip'] = arp_pkt.dst_ip
                pkt_info['arp_opcode'] = arp_pkt.opcode
                
            # ICMP layer
            icmp_pkt = pkt.get_protocol(icmp.icmp)
            if icmp_pkt:
                pkt_info['icmp_type'] = icmp_pkt.type
                pkt_info['icmp_code'] = icmp_pkt.code
                
            return pkt_info
            
        except Exception as e:
            # Don't print errors for every malformed packet
            # print(f"[ERROR] Failed to parse packet: {e}")
            return None