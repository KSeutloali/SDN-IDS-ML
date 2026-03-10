from ryu.ofproto import ofproto_v1_3
import threading
import time
from collections import defaultdict, deque

class SecurityRules:
    def __init__(self, controller):
        """
        Enhanced Security Rules with ICMP rate limiting and intelligent blocking.
        
        Args:
            controller: Reference to the main controller for flow management
        """
        self.controller = controller
        self.blocked_ips = {}  # {ip: {timer, reason, block_time, unblock_time, icmp_blocked}}
        
        # ICMP rate limiting - track packets per source IP
        self.icmp_counts = defaultdict(lambda: deque(maxlen=1000))
        self.icmp_limits = {
            'echo_request': 20,    # Max 20 ping requests/second per source
            'echo_reply': 100,     # More lenient for ping replies
            'other_icmp': 50       # Other ICMP types (errors, etc.)
        }
        
        # SYN flood detection
        self.syn_counts = {}       # {src_ip: count}
        self.last_syn_time = {}    # {src_ip: timestamp}
        
        print("[SECURITY] Initialized: Dynamic IDS with ICMP rate limiting")
        
    def install_all_rules(self, datapath):
        """
        Install all security rules on the datapath in correct priority order.
        
        Priority order (highest to lowest):
        1. ICMP rate limiting (2000)
        2. Established TCP (1900)
        3. DNS (1800)
        4. Dynamic blocks (1500) - added when needed
        5. Monitoring (1000)
        6. Default flood (0)
        """
        print(f"[SECURITY] Installing IDS rules on switch {datapath.id}")
        
        # Clear all tracking data
        self._clear_all_tracking()
        
        # 1. ICMP rules (rate limited)
        self._install_rate_limited_icmp(datapath)
        
        # 2. Other whitelist rules
        self._install_other_whitelist_rules(datapath)
        
        # 3. Monitoring rules
        self._install_monitoring_rules(datapath)
        
        # 4. Dynamic block rules will be added as needed by block_host()
        
        # 5. Default flood rule
        self.controller.flow_manager.install_default_flow(datapath)
        
        print("[SECURITY] Rules installed. ICMP rate limiting: 20 pings/sec max")
        
    def _install_rate_limited_icmp(self, datapath):
        """
        Install ICMP rules that forward to controller for rate limiting.
        
        All ICMP packets are sent to controller first, then forwarded if
        they pass rate limits.
        """
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        
        # Send ALL ICMP traffic to controller for rate limiting
        # Priority 2000 ensures this matches before other rules
        match = parser.OFPMatch(eth_type=0x0800, ip_proto=1)  # ICMP protocol
        actions = [
            parser.OFPActionOutput(ofproto.OFPP_CONTROLLER),  # Check rate limits
            parser.OFPActionOutput(ofproto.OFPP_NORMAL)       # Forward if allowed
        ]
        
        self.controller.flow_manager.install_security_flow(
            datapath, 2000, match, actions, 
            "Rate-limited ICMP: All ICMP to controller"
        )
        
    def _install_other_whitelist_rules(self, datapath):
        """
        Install rules for other whitelisted traffic types.
        """
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        
        # Allow established TCP connections (ACK flag set)
        # Priority 1900 - lower than ICMP but higher than blocks
        match = parser.OFPMatch(
            eth_type=0x0800, 
            ip_proto=6, 
            tcp_flags=(0x10, 0x10)  # ACK flag
        )
        actions = [parser.OFPActionOutput(ofproto.OFPP_NORMAL)]
        self.controller.flow_manager.install_security_flow(
            datapath, 1900, match, actions, 
            "Allow established TCP connections"
        )
        
        # Allow DNS traffic
        # Priority 1800
        match = parser.OFPMatch(eth_type=0x0800, ip_proto=17, udp_src=53)
        actions = [parser.OFPActionOutput(ofproto.OFPP_NORMAL)]
        self.controller.flow_manager.install_security_flow(
            datapath, 1800, match, actions, 
            "Allow DNS responses"
        )
        
        match = parser.OFPMatch(eth_type=0x0800, ip_proto=17, udp_dst=53)
        self.controller.flow_manager.install_security_flow(
            datapath, 1800, match, actions, 
            "Allow DNS queries"
        )
        
    def _install_monitoring_rules(self, datapath):
        """
        Install rules to monitor suspicious traffic patterns.
        """
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        
        # Monitor SYN packets for flood detection
        # Priority 1000 - lower than whitelist but higher than default
        match = parser.OFPMatch(
            eth_type=0x0800, 
            ip_proto=6, 
            tcp_flags=(0x02, 0x02)  # SYN flag only
        )
        actions = [
            parser.OFPActionOutput(ofproto.OFPP_CONTROLLER),  # Monitor
            parser.OFPActionOutput(ofproto.OFPP_NORMAL)       # Forward
        ]
        self.controller.flow_manager.install_security_flow(
            datapath, 1000, match, actions, 
            "Monitor SYN packets for flood detection"
        )
        
        # Monitor access to sensitive ports
        sensitive_ports = [21, 22, 23, 25, 80, 139, 445, 3389]
        for port in sensitive_ports:
            match = parser.OFPMatch(eth_type=0x0800, ip_proto=6, tcp_dst=port)
            actions = [
                parser.OFPActionOutput(ofproto.OFPP_CONTROLLER),
                parser.OFPActionOutput(ofproto.OFPP_NORMAL)
            ]
            self.controller.flow_manager.install_security_flow(
                datapath, 1000, match, actions, 
                f"Monitor access to port {port}"
            )
    
    def handle_packet_in(self, msg, pkt, ipv4_pkt, icmp_pkt=None, tcp_pkt=None):
        """
        Process incoming packets for threat detection and rate limiting.
        
        Args:
            msg: The PacketIn message
            pkt: Parsed packet
            ipv4_pkt: IPv4 header (if present)
            icmp_pkt: ICMP header (if present)
            tcp_pkt: TCP header (if present)
        """
        if not ipv4_pkt:
            return  # Not an IPv4 packet
            
        src_ip = ipv4_pkt.src
        current_time = time.time()
        
        # Check if this IP is already blocked
        if src_ip in self.blocked_ips:
            return  # Ignore packets from blocked IPs
            
        # Handle ICMP packets for rate limiting
        if icmp_pkt:
            self._handle_icmp_rate_limit(msg, src_ip, icmp_pkt, current_time)
        
        # Handle TCP SYN packets for flood detection
        elif tcp_pkt:
            self._handle_tcp_packet(msg, src_ip, tcp_pkt, current_time)
    
    def _handle_icmp_rate_limit(self, msg, src_ip, icmp_pkt, current_time):
        """
        Check ICMP rate limits and block if exceeded.
        
        Args:
            msg: PacketIn message
            src_ip: Source IP address
            icmp_pkt: ICMP packet
            current_time: Current timestamp
        """
        icmp_type = icmp_pkt.type
        
        # Record this ICMP packet timestamp
        self.icmp_counts[src_ip].append(current_time)
        
        # Determine limit based on ICMP type
        limit = self.icmp_limits['other_icmp']
        if icmp_type == 8:  # Echo Request (ping)
            limit = self.icmp_limits['echo_request']
        elif icmp_type == 0:  # Echo Reply
            limit = self.icmp_limits['echo_reply']
        
        # Count packets in the last 1 second
        one_second_ago = current_time - 1.0
        recent_count = sum(1 for t in self.icmp_counts[src_ip] if t > one_second_ago)
        
        # Check if rate limit exceeded
        if recent_count > limit:
            print(f"[ALERT] ICMP flood from {src_ip}: {recent_count} packets/sec (limit: {limit})")
            
            # Block with ICMP also blocked
            self.block_host(
                msg.datapath, 
                src_ip, 
                f"ICMP flood (type {icmp_type}, {recent_count}/sec)",
                block_icmp=True,  # Block ICMP too for ICMP floods
                timeout=300
            )
    
    def _handle_tcp_packet(self, msg, src_ip, tcp_pkt, current_time):
        """
        Handle TCP packets for SYN flood detection.
        
        Args:
            msg: PacketIn message
            src_ip: Source IP address
            tcp_pkt: TCP packet
            current_time: Current timestamp
        """
        # Only check SYN packets (SYN flag set, ACK flag not set)
        if tcp_pkt.has_flag(tcp_pkt.SYN) and not tcp_pkt.has_flag(tcp_pkt.ACK):
            self._detect_syn_flood(msg, src_ip, current_time)
    
    def _detect_syn_flood(self, msg, src_ip, current_time):
        """
        Detect SYN flood attacks based on packet rate.
        
        Args:
            msg: PacketIn message
            src_ip: Source IP address
            current_time: Current timestamp
        """
        if src_ip not in self.syn_counts:
            # First SYN from this IP
            self.syn_counts[src_ip] = 1
            self.last_syn_time[src_ip] = current_time
        else:
            # Update count
            self.syn_counts[src_ip] += 1
            time_diff = current_time - self.last_syn_time[src_ip]
            
            # Check if threshold exceeded within time window
            if time_diff < 1.0 and self.syn_counts[src_ip] > 100:
                print(f"[ALERT] SYN flood from {src_ip}: {self.syn_counts[src_ip]} SYNs in {time_diff:.2f}s")
                
                # Block without ICMP blocking (allow diagnostics)
                self.block_host(
                    msg.datapath, 
                    src_ip, 
                    f"SYN flood ({self.syn_counts[src_ip]} SYNs/sec)",
                    block_icmp=False,  # Don't block ICMP for SYN floods
                    timeout=300
                )
                
                # Reset counters
                del self.syn_counts[src_ip]
                del self.last_syn_time[src_ip]
                
            elif time_diff >= 1.0:
                # Reset counter if time window passed
                self.syn_counts[src_ip] = 1
                self.last_syn_time[src_ip] = current_time
    
    def block_host(self, datapath, ip_address, reason="malicious activity", 
                   timeout=300, block_icmp=False):
        """
        Block traffic from a specific IP address.
        
        Args:
            datapath: Switch datapath
            ip_address: IP address to block
            reason: Reason for blocking
            timeout: Block duration in seconds
            block_icmp: Whether to also block ICMP traffic
        """
        if ip_address in self.blocked_ips:
            print(f"[SECURITY] {ip_address} is already blocked")
            return
            
        parser = datapath.ofproto_parser
        print(f"[SECURITY] Blocking {ip_address} for {timeout}s - Reason: {reason}")
        
        # Convert IP to simple cookie value (last octet)
        # 10.0.0.1 -> cookie base = 1, 10.0.0.2 -> cookie base = 2, etc.
        try:
            ip_parts = ip_address.split('.')
            base_cookie = int(ip_parts[3])
        except (IndexError, ValueError):
            base_cookie = 1  # Default if IP parsing fails
        
        # Block TCP traffic (always blocked)
        match_tcp = parser.OFPMatch(
            eth_type=0x0800,
            ipv4_src=ip_address,
            ip_proto=6  # TCP
        )
        self.controller.flow_manager._add_flow(
            datapath, 
            1500,  # Priority 1500 (between whitelist and monitoring)
            match_tcp, 
            [],    # Empty actions = DROP
            idle_timeout=0,
            hard_timeout=timeout,
            cookie=base_cookie * 100 + 1  # Simple TCP cookie
        )
        
        # Block UDP traffic (always blocked)
        match_udp = parser.OFPMatch(
            eth_type=0x0800,
            ipv4_src=ip_address,
            ip_proto=17  # UDP
        )
        self.controller.flow_manager._add_flow(
            datapath, 
            1500, 
            match_udp, 
            [],
            idle_timeout=0,
            hard_timeout=timeout,
            cookie=base_cookie * 100 + 2  # Simple UDP cookie
        )
        
        # Conditionally block ICMP
        if block_icmp:
            match_icmp = parser.OFPMatch(
                eth_type=0x0800,
                ipv4_src=ip_address,
                ip_proto=1  # ICMP
            )
            self.controller.flow_manager._add_flow(
                datapath, 
                1500, 
                match_icmp, 
                [],
                idle_timeout=0,
                hard_timeout=timeout,
                cookie=base_cookie * 100 + 3  # Simple ICMP cookie
            )
            print(f"[SECURITY] ICMP also blocked from {ip_address}")
        
        # Create auto-unblock timer
        timer = threading.Timer(
            timeout, 
            self._auto_unblock_host, 
            [datapath, ip_address]
        )
        timer.daemon = True
        
        # Store blocking information
        self.blocked_ips[ip_address] = {
            'timer': timer,
            'reason': reason,
            'block_time': time.time(),
            'unblock_time': time.time() + timeout,
            'icmp_blocked': block_icmp,
            'datapath_id': datapath.id
        }
        
        # Start the timer
        timer.start()
        
        icmp_status = "ICMP blocked" if block_icmp else "ICMP allowed"
        print(f"[SECURITY] Successfully blocked {ip_address}. {icmp_status}.")
    
    def _auto_unblock_host(self, datapath, ip_address):
        """
        Automatically unblock a host after timeout (called by timer).
        
        Args:
            datapath: Switch datapath
            ip_address: IP address to unblock
        """
        if ip_address in self.blocked_ips:
            # Remove from tracking
            del self.blocked_ips[ip_address]
            
            # Clear rate limiting counters
            if ip_address in self.icmp_counts:
                del self.icmp_counts[ip_address]
            if ip_address in self.syn_counts:
                del self.syn_counts[ip_address]
            if ip_address in self.last_syn_time:
                del self.last_syn_time[ip_address]
                
            print(f"[SECURITY] Auto-unblocked {ip_address} (timeout expired)")
    
    def unblock_host(self, datapath, ip_address):
        """
        Manually unblock a host before timeout.
        
        Args:
            datapath: Switch datapath
            ip_address: IP address to unblock
        """
        if ip_address in self.blocked_ips:
            # Cancel the auto-unblock timer
            self.blocked_ips[ip_address]['timer'].cancel()
            
            # Note: Flows will auto-remove due to hard_timeout
            # But we stop tracking immediately
            
            # Clear tracking data
            del self.blocked_ips[ip_address]
            if ip_address in self.icmp_counts:
                del self.icmp_counts[ip_address]
            if ip_address in self.syn_counts:
                del self.syn_counts[ip_address]
            if ip_address in self.last_syn_time:
                del self.last_syn_time[ip_address]
                
            print(f"[SECURITY] Manually unblocked {ip_address}")
        else:
            print(f"[SECURITY] IP {ip_address} is not currently blocked")
    
    def _clear_all_tracking(self):
        """
        Clear all tracking data (counters, timers, etc.).
        """
        # Cancel all timers
        for ip, info in list(self.blocked_ips.items()):
            if 'timer' in info:
                info['timer'].cancel()
        
        # Clear all data structures
        self.blocked_ips.clear()
        self.syn_counts.clear()
        self.last_syn_time.clear()
        self.icmp_counts.clear()
        
        print("[SECURITY] Cleared all tracking data")
    
    def list_blocked_ips(self, detailed=False):
        """
        List all currently blocked IP addresses.
        
        Args:
            detailed: If True, show detailed information
        """
        if not self.blocked_ips:
            print("[SECURITY] No IP addresses are currently blocked")
            return
        
        print("\n" + "="*70)
        print("BLOCKED IP ADDRESSES")
        print("="*70)
        
        current_time = time.time()
        
        for ip, info in self.blocked_ips.items():
            time_left = info['unblock_time'] - current_time
            
            if detailed:
                icmp_status = "ICMP blocked" if info['icmp_blocked'] else "ICMP allowed"
                block_duration = current_time - info['block_time']
                
                print(f"\n  IP: {ip}")
                print(f"    Reason: {info['reason']}")
                print(f"    Blocked for: {block_duration:.0f}s")
                print(f"    Time left: {time_left:.0f}s")
                print(f"    Status: {icmp_status}")
                print(f"    Switch: {info.get('datapath_id', 'Unknown')}")
            else:
                icmp_status = "(ICMP blocked)" if info['icmp_blocked'] else "(ICMP allowed)"
                print(f"  {ip} - {time_left:.0f}s left {icmp_status} - {info['reason']}")
        
        print("="*70)
        print(f"Total blocked: {len(self.blocked_ips)} IPs")
    
    def get_security_stats(self):
        """
        Get current security statistics.
        
        Returns:
            Dictionary with security statistics
        """
        current_time = time.time()
        
        # Calculate active threats
        active_syn_sources = len(self.syn_counts)
        active_icmp_sources = len(self.icmp_counts)
        
        # Calculate rates for monitored IPs
        syn_rates = {}
        for ip, count in self.syn_counts.items():
            if ip in self.last_syn_time:
                time_diff = current_time - self.last_syn_time[ip]
                if time_diff > 0:
                    syn_rates[ip] = count / time_diff
        
        icmp_rates = {}
        for ip, timestamps in self.icmp_counts.items():
            if timestamps:
                recent = sum(1 for t in timestamps if current_time - t <= 1.0)
                icmp_rates[ip] = recent
        
        return {
            'blocked_ips_count': len(self.blocked_ips),
            'blocked_ips': list(self.blocked_ips.keys()),
            'active_syn_sources': active_syn_sources,
            'active_icmp_sources': active_icmp_sources,
            'syn_rates': syn_rates,
            'icmp_rates': icmp_rates,
            'limits': self.icmp_limits.copy()
        }
    
    def print_security_status(self):
        """
        Print a comprehensive security status report.
        """
        stats = self.get_security_stats()
        
        print("\n" + "="*70)
        print("SECURITY STATUS REPORT")
        print("="*70)
        
        print(f"\nBlocked IPs: {stats['blocked_ips_count']}")
        if stats['blocked_ips_count'] > 0:
            print("  " + ", ".join(stats['blocked_ips'][:5]))
            if len(stats['blocked_ips']) > 5:
                print(f"  ... and {len(stats['blocked_ips']) - 5} more")
        
        print(f"\nActive Monitoring:")
        print(f"  SYN sources: {stats['active_syn_sources']}")
        print(f"  ICMP sources: {stats['active_icmp_sources']}")
        
        print(f"\nRate Limits:")
        for limit_type, value in stats['limits'].items():
            print(f"  {limit_type}: {value} packets/sec")
        
        if stats['syn_rates']:
            print(f"\nHigh SYN Rates:")
            for ip, rate in stats['syn_rates'].items():
                if rate > 10:  # Only show suspicious rates
                    print(f"  {ip}: {rate:.1f} SYNs/sec")
        
        if stats['icmp_rates']:
            print(f"\nHigh ICMP Rates:")
            for ip, rate in stats['icmp_rates'].items():
                if rate > self.icmp_limits['echo_request'] / 2:  # Half of limit
                    print(f"  {ip}: {rate} ICMP packets/sec")
        
        print("\n" + "="*70)
    
    def reset_all_blocks(self, datapath):
        """
        Reset all blocks and reinstall rules.
        
        Args:
            datapath: Switch datapath
        """
        print("[SECURITY] Resetting all blocks and rules...")
        
        # Clear all tracking and timers
        self._clear_all_tracking()
        
        # Reinstall all rules
        self.install_all_rules(datapath)
        
        print("[SECURITY] All blocks reset and rules reinstalled")