#!/usr/bin/env python

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

# Import modules
from flow_manager import FlowManager
from ids_detector import IDSDetector
from security_rules import SecurityRules
from packet_analyzer import PacketAnalyzer
from stats_monitor import StatsMonitor

class SecurityController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SecurityController, self).__init__(*args, **kwargs)
        
        # Initialize modules
        self.flow_manager = FlowManager(self)
        self.ids_detector = IDSDetector(self)
        self.security_rules = SecurityRules(self)
        self.packet_analyzer = PacketAnalyzer(self)
        self.stats_monitor = StatsMonitor(self)
        
        # MAC learning table
        self.mac_to_port = {}
        
        print("=" * 60)
        print("SDN INTRUSION DETECTION SYSTEM (IDS)")
        print("Version: 2.0 - Dynamic Detection")
        print("Features: Port scan detection, SYN flood protection")
        print("Mode: Monitoring -> Detection -> Dynamic Blocking")
        print("Listening on OpenFlow port 6653")
        print("=" * 60)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """When a switch connects to the controller"""
        datapath = ev.msg.datapath
        dpid = datapath.id
        
        print(f"[IDS] Switch connected! DPID: {dpid}")
        
        # Initialize MAC table for this switch
        self.mac_to_port.setdefault(dpid, {})
        
        # Install IDS monitoring rules (NO static blocking)
        self.security_rules.install_all_rules(datapath)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """Handle packets from switches - IDS analysis"""
        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        
        try:
            in_port = msg.match['in_port']
        except KeyError:
            print("[ERROR] Could not get in_port from msg.match")
            return
            
        # Parse packet
        pkt_info = self.packet_analyzer.parse_packet(msg.data)
        
        if not pkt_info:
            return
            
        # MAC learning
        self._learn_mac_address(dpid, pkt_info['eth_src'], in_port)
        
        # INTRUSION DETECTION - Core IDS functionality
        detection_result = self.ids_detector.analyze_packet(pkt_info, dpid, in_port)
        
        # Update statistics
        self.stats_monitor.update_stats(pkt_info)
        
        # HANDLE DETECTION RESULTS - Dynamic Response
        if detection_result.get('action') == 'block_host':
            src_ip = detection_result['src_ip']
            alert_msg = detection_result['alert']
            
            print(f"[ACTION] Blocking {src_ip} - {alert_msg}")
            self.security_rules.block_host(datapath, src_ip, alert_msg)
            
            # Don't forward malicious packets
            return
            
        elif detection_result.get('alert'):
            print(f"[ALERT] {detection_result['alert']}")
        
        # Forward packet based on MAC learning (normal traffic)
        self._forward_packet(datapath, msg, pkt_info, in_port)

    def _learn_mac_address(self, dpid, mac, port):
        """Learn MAC address and port mapping"""
        if mac not in self.mac_to_port[dpid]:
            self.mac_to_port[dpid][mac] = port
            self.stats_monitor.add_learned_mac(mac)
            print(f"[LEARN] MAC {mac} on port {port}")

    def _forward_packet(self, datapath, msg, pkt_info, in_port):
        """Forward packet based on MAC learning or flood"""
        dpid = datapath.id
        eth_dst = pkt_info['eth_dst']
        
        # Determine output port
        if eth_dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][eth_dst]
            # Install flow rule for efficiency
            self.flow_manager.install_mac_flow(datapath, eth_dst, out_port)
        else:
            out_port = datapath.ofproto.OFPP_FLOOD
            
        # Send packet out
        self.flow_manager.send_packet_out(datapath, msg, in_port, out_port)

if __name__ == '__main__':
    print("Starting SDN Intrusion Detection System...")