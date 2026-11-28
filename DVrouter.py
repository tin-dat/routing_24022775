####################################################
# DVrouter.py
# Name: tin-dat
# HUID: 24022775
#####################################################

import json
from router import Router
from packet import Packet


class DVrouter(Router):

    MAX_METRIC = 16

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self._ifaces = {}
        self._rib = {self.addr: (0, None)}

    def _evaluate_target(self, target):
        if target == self.addr:
            return (0, None)

        chosen_metric = self.MAX_METRIC
        chosen_port = None

        for port in sorted(self._ifaces.keys()):
            peer_addr, link_weight, peer_vec = self._ifaces[port]

            if peer_addr == target and link_weight < chosen_metric:
                chosen_metric = link_weight
                chosen_port = port

            for adv_target, adv_metric in peer_vec:
                if adv_target == target:
                    total = link_weight + adv_metric
                    if total < chosen_metric:
                        chosen_metric = total
                        chosen_port = port
                    break

        return (chosen_metric, chosen_port)

    def _converge_rib(self):
        known_targets = {self.addr}
        for peer_addr, _, peer_vec in self._ifaces.values():
            known_targets.add(peer_addr)
            for adv_target, _ in peer_vec:
                known_targets.add(adv_target)

        updated_rib = {self.addr: (0, None)}
        for target in known_targets:
            if target == self.addr:
                continue
            metric, port = self._evaluate_target(target)
            if metric < self.MAX_METRIC and port is not None:
                updated_rib[target] = (metric, port)

        has_changed = updated_rib != self._rib
        self._rib = updated_rib
        return has_changed

    def _build_payload_for_port(self, egress_port):
        vector_entries = []
        for target, (metric, route_port) in self._rib.items():
            if target != self.addr and route_port == egress_port:
                exported_metric = self.MAX_METRIC
            else:
                exported_metric = metric
            vector_entries.append([target, exported_metric])
        return json.dumps(vector_entries)

    def _announce_vectors(self):
        for port, (peer_addr, _, _) in self._ifaces.items():
            payload = self._build_payload_for_port(port)
            ctrl_pkt = Packet(Packet.ROUTING, self.addr, peer_addr, content=payload)
            self.send(port, ctrl_pkt)

    def handle_packet(self, port, packet):
        if packet.is_traceroute:
            route_info = self._rib.get(packet.dst_addr)
            if route_info is not None and route_info[1] is not None:
                self.send(route_info[1], packet)
            return

        if port not in self._ifaces or not packet.content:
            return

        incoming_pairs = json.loads(packet.content)
        current_iface = self._ifaces[port]
        if current_iface[2] != incoming_pairs:
            current_iface[2] = incoming_pairs
            if self._converge_rib():
                self._announce_vectors()

    def handle_new_link(self, port, endpoint, cost):
        self._ifaces[port] = [endpoint, cost, [[endpoint, 0]]]
        self._converge_rib()
        self._announce_vectors()

    def handle_remove_link(self, port):
        self._ifaces.pop(port, None)
        self._converge_rib()
        self._announce_vectors()

    def handle_time(self, time_ms):
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._announce_vectors()

    def __repr__(self):
        lines = [f"DVrouter(node={self.addr})"]
        for dst, (cost, out_p) in sorted(self._rib.items()):
            lines.append(f"  {dst}: cost={cost} via port={out_p}")
        return "\n".join(lines)
