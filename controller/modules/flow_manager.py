from ryu.ofproto import ofproto_v1_3
import time

class FlowManager:
    def __init__(self, controller):
        self.controller = controller
        self.installed_flows = {}
        
    def install_default_flow(self, datapath):
        """Install table-miss flow entry (lowest priority)"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
        
        self._add_flow(datapath, 0, match, actions)
        print(f"[FLOW] Default flood rule installed on switch {datapath.id}")
        
    def install_mac_flow(self, datapath, dst_mac, out_port, priority=10):
        """Install MAC-based forwarding flow"""
        parser = datapath.ofproto_parser
        
        match = parser.OFPMatch(eth_dst=dst_mac)
        actions = [parser.OFPActionOutput(out_port)]
        
        self._add_flow(datapath, priority, match, actions)
        print(f"[FLOW] Installed: {dst_mac} -> port {out_port}")
        
    def install_security_flow(self, datapath, priority, match, actions, description=""):
        """Install security-related flow rule"""
        self._add_flow(datapath, priority, match, actions)
        if description:
            print(f"[SECURITY] {description} installed")
            
    def _add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0,cookie=0):
        """Internal method to add flow rule"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            cookie=cookie
        )
        datapath.send_msg(mod)
        
        # Track installed flows
        flow_key = f"{datapath.id}-{priority}-{str(match)}"
        self.installed_flows[flow_key] = {
            'timestamp': time.time(),
            'datapath': datapath.id,
            'priority': priority,
            'match': str(match),
            'cookie': cookie
        }
        
    def send_packet_out(self, datapath, msg, in_port, out_port):
        """Send packet out of specified port"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        )
        datapath.send_msg(out)
        
    def list_flows(self, datapath_id=None):
        """List installed flows"""
        print("\n" + "="*60)
        print("INSTALLED FLOW RULES")
        print("="*60)
        
        for key, flow in self.installed_flows.items():
            if datapath_id and flow['datapath'] != datapath_id:
                continue
                
            age = time.time() - flow['timestamp']
            print(f"DPID: {flow['datapath']}, Priority: {flow['priority']}, "
                  f"Match: {flow['match']}, Age: {age:.1f}s")