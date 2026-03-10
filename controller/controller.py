#!/usr/bin/env python

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, arp
import time

class SecurityController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SecurityController, self).__init__(*args, **kwargs)
        print("=" * 60)
        print("SDN Security & Intrusion Detection Controller")
        print("Version: 1.0")
        print("Listening on OpenFlow port 6653")
        print("=" * 60)

        # MAC learning table
        self.mac_to_port = {}

        # Security monitoring
        self.packet_count = 0
        self.start_time = time.time()

        # Suspicious IP tracking (for IDS extension)
        self.suspicious_ips = set()

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """When a switch connects to the controller"""
        datapath = ev.msg.datapath
        dpid = datapath.id

        self.mac_to_port.setdefault(dpid, {})

        print(f"[SECURITY] Switch connected! DPID: {dpid}")

        # Default table-miss flow: flood unknown packets
        self.install_default_flow(datapath)

    def install_default_flow(self, datapath):
        """Flood unknown packets (table-miss flow)"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=0,  # lowest priority
            match=match,
            instructions=inst
        )
        datapath.send_msg(mod)
        print(f"[SECURITY] Default flood rule installed on switch {datapath.id}")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """Handle unknown packets and perform MAC learning"""
        self.packet_count += 1

        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.in_port

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if not eth:
            return

        # MAC learning
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        # Security inspection
        self.inspect_packet(pkt, dpid, in_port)

        # Determine output port
        out_port = ofproto.OFPP_FLOOD
        if eth.dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][eth.dst]

        # Install MAC-learning flow
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(eth_dst=eth.dst)
            actions = [parser.OFPActionOutput(out_port)]
            self.add_flow(datapath, 10, match, actions)
            print(f"[FLOW] Installed rule: {eth.dst} -> port {out_port}")

        # Send the packet
        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        )
        datapath.send_msg(out)

    def inspect_packet(self, pkt, dpid, in_port):
        """Basic packet inspection and logging"""
        eth = pkt.get_protocol(ethernet.ethernet)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        arp_pkt = pkt.get_protocol(arp.arp)

        log_msg = f"[PKT {self.packet_count}] Switch {dpid}, Port {in_port}: {eth.src} -> {eth.dst}"

        if ip_pkt:
            log_msg += f" | IP: {ip_pkt.src} -> {ip_pkt.dst}"
            if tcp_pkt and tcp_pkt.dst_port in [21, 22, 23, 25, 80, 443]:
                log_msg += " | [ALERT] Connection attempt to service port"

        if arp_pkt:
            log_msg += f" | ARP: {arp_pkt.src_ip} -> {arp_pkt.dst_ip}"
            if arp_pkt.opcode == arp.ARP_REQUEST:
                log_msg += " | [MONITOR] ARP request"

        print(log_msg)

        # Packet rate every 10 packets
        if self.packet_count % 10 == 0:
            elapsed = time.time() - self.start_time
            rate = self.packet_count / elapsed if elapsed > 0 else 0
            print(f"[STATS] Packet rate: {rate:.2f} packets/sec")

    def add_flow(self, datapath, priority, match, actions):
        """Install MAC-learning flow with no expiration (pingall-friendly)"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=0,  # never remove automatically
            hard_timeout=0
        )
        datapath.send_msg(mod)

    def block_host(self, datapath, ip_address):
        """Block a specific IP address"""
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip_address)
        actions = []  # drop
        self.add_flow(datapath, 100, match, actions)
        print(f"[SECURITY] Blocked IP: {ip_address}")


if __name__ == '__main__':
    print("Starting SDN Security Controller...")
