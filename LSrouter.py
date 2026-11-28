####################################################
# LSrouter.py
# Name:
# HUID:
#####################################################

import heapq
import json
from router import Router
from packet import Packet


class LSrouter(Router):
    """Link state routing protocol implementation.

    Add your own class fields and initialization code (e.g. to create forwarding table
    data structures). See the `Router` base class for docstrings of the methods to
    override.
    """

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        # port -> (endpoint_addr, cost)
        self.port_to_neighbor = {}
        # Sequence number for this router's link-state advertisements
        self.seq_num = 0
        # Link-state database: router_addr -> {"seq": seq_num, "links": {neighbor_addr: cost}}
        self.lsdb = {self.addr: {"seq": self.seq_num, "links": {}}}
        # dest_addr -> out_port
        self.forwarding_table = {}

    def _get_local_links(self):
        """Return a dict mapping each direct neighbor address to the minimum link cost."""
        links = {}
        for _, (endpoint, cost) in sorted(self.port_to_neighbor.items()):
            if endpoint not in links or cost < links[endpoint]:
                links[endpoint] = cost
        return links

    def _run_dijkstra(self):
        """Compute shortest paths from self.addr using Dijkstra's algorithm and update forwarding table."""
        self.lsdb[self.addr]["links"] = self._get_local_links()

        dist = {self.addr: 0}
        first_port = {}
        pq = []

        for port in sorted(self.port_to_neighbor.keys()):
            neighbor, cost = self.port_to_neighbor[port]
            if neighbor not in dist or cost < dist[neighbor]:
                dist[neighbor] = cost
                first_port[neighbor] = port
                heapq.heappush(pq, (cost, neighbor, port))

        while pq:
            d, u, port = heapq.heappop(pq)
            if d > dist.get(u, float("inf")):
                continue
            if u in self.lsdb:
                for v, weight in sorted(self.lsdb[u]["links"].items()):
                    nd = d + weight
                    if nd < dist.get(v, float("inf")):
                        dist[v] = nd
                        first_port[v] = port
                        heapq.heappush(pq, (nd, v, port))

        self.forwarding_table = first_port

    def _broadcast_own_lsa(self):
        """Increment sequence number, update own LSDB entry, and flood LSA to all neighbors."""
        self.seq_num += 1
        local_links = self._get_local_links()
        self.lsdb[self.addr] = {"seq": self.seq_num, "links": local_links}
        content = json.dumps(
            {
                "origin": self.addr,
                "seq": self.seq_num,
                "links": local_links,
            }
        )
        for port, (neighbor_addr, _) in self.port_to_neighbor.items():
            pkt = Packet(Packet.ROUTING, self.addr, neighbor_addr, content=content)
            self.send(port, pkt)

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out_port = self.forwarding_table.get(packet.dst_addr)
            if out_port is not None:
                self.send(out_port, packet)
        else:
            if not packet.content:
                return
            data = json.loads(packet.content)
            origin = data["origin"]
            seq = data["seq"]
            links = data["links"]

            if origin == self.addr:
                return

            prev_entry = self.lsdb.get(origin)
            if prev_entry is None or seq > prev_entry["seq"]:
                links_changed = (prev_entry is None) or (prev_entry["links"] != links)
                self.lsdb[origin] = {"seq": seq, "links": links}
                if links_changed:
                    self._run_dijkstra()
                for out_port, (neighbor_addr, _) in self.port_to_neighbor.items():
                    if out_port != port:
                        fwd_pkt = Packet(
                            Packet.ROUTING,
                            self.addr,
                            neighbor_addr,
                            content=packet.content,
                        )
                        self.send(out_port, fwd_pkt)

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.port_to_neighbor[port] = (endpoint, cost)
        self._run_dijkstra()
        self._broadcast_own_lsa()

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port in self.port_to_neighbor:
            del self.port_to_neighbor[port]
        self._run_dijkstra()
        self._broadcast_own_lsa()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._broadcast_own_lsa()

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return f"LSrouter(addr={self.addr}, seq={self.seq_num}, ft={self.forwarding_table})"
