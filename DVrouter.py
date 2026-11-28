####################################################
# DVrouter.py
# Name:
# HUID:
#####################################################

import json
from router import Router
from packet import Packet


class DVrouter(Router):
    """Distance vector routing protocol implementation.

    Add your own class fields and initialization code (e.g. to create forwarding table
    data structures). See the `Router` base class for docstrings of the methods to
    override.
    """

    INFINITY = 16

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        # port -> (endpoint_addr, link_cost)
        self.port_to_neighbor = {}
        # port -> {dest_addr: cost} received from the neighbor on that port
        self.neighbor_dvs = {}
        # dest_addr -> cost (this router's distance vector)
        self.dv = {self.addr: 0}
        # dest_addr -> out_port (forwarding table)
        self.forwarding_table = {}

    def _recompute_dv(self):
        """Recompute this router's distance vector and forwarding table using Bellman-Ford.

        Returns True if the distance vector or forwarding table changed, False otherwise.
        """
        all_dests = {self.addr}
        for endpoint, _ in self.port_to_neighbor.values():
            all_dests.add(endpoint)
        for ndv in self.neighbor_dvs.values():
            all_dests.update(ndv.keys())

        new_dv = {self.addr: 0}
        new_ft = {}

        sorted_ports = sorted(self.port_to_neighbor.keys())

        for dest in all_dests:
            if dest == self.addr:
                continue

            best_cost = self.INFINITY
            best_port = None

            for port in sorted_ports:
                endpoint, link_cost = self.port_to_neighbor[port]

                # Direct link to destination
                if endpoint == dest and link_cost < best_cost:
                    best_cost = link_cost
                    best_port = port

                # Path through neighbor's advertised distance vector
                ndv = self.neighbor_dvs.get(port)
                if ndv and dest in ndv:
                    cand_cost = link_cost + ndv[dest]
                    if cand_cost < best_cost:
                        best_cost = cand_cost
                        best_port = port

            if best_cost < self.INFINITY and best_port is not None:
                new_dv[dest] = best_cost
                new_ft[dest] = best_port

        changed = (new_dv != self.dv) or (new_ft != self.forwarding_table)
        self.dv = new_dv
        self.forwarding_table = new_ft
        return changed

    def _broadcast_dv(self):
        """Send this router's distance vector (with Poison Reverse) to all neighbors."""
        for port, (neighbor_addr, _) in self.port_to_neighbor.items():
            dv_to_send = {}
            for dest, cost in self.dv.items():
                if dest != self.addr and self.forwarding_table.get(dest) == port:
                    dv_to_send[dest] = self.INFINITY
                else:
                    dv_to_send[dest] = cost
            pkt = Packet(
                Packet.ROUTING,
                self.addr,
                neighbor_addr,
                content=json.dumps(dv_to_send),
            )
            self.send(port, pkt)

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out_port = self.forwarding_table.get(packet.dst_addr)
            if out_port is not None:
                self.send(out_port, packet)
        else:
            if port not in self.port_to_neighbor or not packet.content:
                return
            received_dv = json.loads(packet.content)
            if self.neighbor_dvs.get(port) != received_dv:
                self.neighbor_dvs[port] = received_dv
                if self._recompute_dv():
                    self._broadcast_dv()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.port_to_neighbor[port] = (endpoint, cost)
        self.neighbor_dvs[port] = {endpoint: 0}
        self._recompute_dv()
        self._broadcast_dv()

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port in self.port_to_neighbor:
            del self.port_to_neighbor[port]
        if port in self.neighbor_dvs:
            del self.neighbor_dvs[port]
        self._recompute_dv()
        self._broadcast_dv()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._broadcast_dv()

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return f"DVrouter(addr={self.addr}, dv={self.dv}, ft={self.forwarding_table})"
