####################################################
# LSrouter.py
# Name: tin-dat
# HUID: 24022775
#####################################################

import json
from router import Router
from packet import Packet


class LSrouter(Router):

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self._local_ports = {}
        self._ticket_no = 0
        self._version_tracker = {self.addr: 0}
        self._topology_adj = {self.addr: []}
        self._nexthop_port = {}

    def _snapshot_local_adjacency(self):
        best_by_peer = {}
        for _, (peer_addr, metric) in sorted(self._local_ports.items()):
            if peer_addr not in best_by_peer or metric < best_by_peer[peer_addr]:
                best_by_peer[peer_addr] = metric
        return [[peer, best_by_peer[peer]] for peer in sorted(best_by_peer.keys())]

    def _compute_shortest_paths(self):
        self._topology_adj[self.addr] = self._snapshot_local_adjacency()

        cost_map = {self.addr: 0}
        entry_port = {}
        unvisited = set()

        for port in sorted(self._local_ports.keys()):
            peer_addr, weight = self._local_ports[port]
            if weight < cost_map.get(peer_addr, float("inf")):
                cost_map[peer_addr] = weight
                entry_port[peer_addr] = port
                unvisited.add(peer_addr)

        while unvisited:
            curr = min(unvisited, key=lambda node: (cost_map[node], node))
            unvisited.remove(curr)
            base_cost = cost_map[curr]
            root_port = entry_port[curr]

            for adj_node, edge_w in self._topology_adj.get(curr, ()):
                if adj_node == self.addr:
                    continue
                alt_cost = base_cost + edge_w
                if alt_cost < cost_map.get(adj_node, float("inf")):
                    cost_map[adj_node] = alt_cost
                    entry_port[adj_node] = root_port
                    unvisited.add(adj_node)

        self._nexthop_port = entry_port

    def _publish_local_state(self):
        self._ticket_no += 1
        adj_pairs = self._snapshot_local_adjacency()
        self._version_tracker[self.addr] = self._ticket_no
        self._topology_adj[self.addr] = adj_pairs

        raw_payload = json.dumps([self.addr, self._ticket_no, adj_pairs])
        for port, (peer_addr, _) in self._local_ports.items():
            lsa_pkt = Packet(Packet.ROUTING, self.addr, peer_addr, content=raw_payload)
            self.send(port, lsa_pkt)

    def _relay_lsa(self, ingress_port, raw_payload):
        for out_port, (peer_addr, _) in self._local_ports.items():
            if out_port != ingress_port:
                relay_pkt = Packet(
                    Packet.ROUTING, self.addr, peer_addr, content=raw_payload
                )
                self.send(out_port, relay_pkt)

    def handle_packet(self, port, packet):
        if packet.is_traceroute:
            egress_port = self._nexthop_port.get(packet.dst_addr)
            if egress_port is not None:
                self.send(egress_port, packet)
            return

        if not packet.content:
            return

        issuer, ticket_no, adj_pairs = json.loads(packet.content)
        if issuer == self.addr:
            return

        known_ticket = self._version_tracker.get(issuer, -1)
        if ticket_no > known_ticket:
            prev_adj = self._topology_adj.get(issuer)
            self._version_tracker[issuer] = ticket_no
            self._topology_adj[issuer] = adj_pairs
            if prev_adj != adj_pairs:
                self._compute_shortest_paths()
            self._relay_lsa(port, packet.content)

    def handle_new_link(self, port, endpoint, cost):
        self._local_ports[port] = (endpoint, cost)
        self._compute_shortest_paths()
        self._publish_local_state()

    def handle_remove_link(self, port):
        self._local_ports.pop(port, None)
        self._compute_shortest_paths()
        self._publish_local_state()

    def handle_time(self, time_ms):
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._publish_local_state()

    def __repr__(self):
        return (
            f"LSrouter(node={self.addr}, ticket={self._ticket_no}, "
            f"nexthops={self._nexthop_port})"
        )
