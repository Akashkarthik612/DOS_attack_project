import os
import sys
import ctypes
import threading
from scapy.layers.inet import TCP, IP, ICMP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import sniff
from scapy.config import conf
from scapy.arch import get_if_hwaddr
from scapy.packet import Raw
from queue import Queue

class SniffnDetect():
    def __init__(self):
        self.INTERFACE = conf.iface
        self.MY_IP = [x[4] for x in conf.route.routes if x[2] != '0.0.0.0' and x[3] == self.INTERFACE][0]
        self.MY_MAC = get_if_hwaddr(self.INTERFACE)
        self.PACKETS_QUEUE = Queue()
        self.MAC_TABLE = {}
        self.RECENT_ACTIVITIES = []
        self.FILTERED_ACTIVITIES = {
            'TCP-SYN': {'flag': False, 'activities': [], 'attacker-mac': []},
            'ICMP-FLOOD': {'flag': False, 'activities': [], 'attacker-mac': []},
            'UDP-FLOOD': {'flag': False, 'activities': [], 'attacker-mac': []},  # Add UDP flood tracking
        }
        self.flag = False

    def sniffer_threader(self):
        while self.flag:
            pkt = sniff(count=1)
            with threading.Lock():
                self.PACKETS_QUEUE.put(pkt[0])

    def analyze_threader(self):
        while self.flag:
            pkt = self.PACKETS_QUEUE.get()
            self.analyze_packet(pkt)
            self.PACKETS_QUEUE.task_done()

    def check_avg_time(self, activities):
        """ Check time interval between packets to detect flood """
        if len(activities) < 30:
            return False
        time = 0
        for i in range(1, len(activities)):
            time += activities[i][0] - activities[i-1][0]
        time /= len(activities)
        return time < 1  # if the average time between packets is less than 1 second, likely an attack

    def find_attackers(self, category):
        """ Find and return attackers' MAC addresses """
        data = []
        for mac in self.FILTERED_ACTIVITIES[category]['attacker-mac']:
            data.append(
                f"({self.MAC_TABLE[mac]}, {mac})" if mac in self.MAC_TABLE else f"(Unknown IP, {mac})")
        return category + ' Attackers :<br>' + "<br>".join(data) + '<br><br>'

    def set_flags(self):
        """ Set flags for SYN, ICMP, or UDP flood attacks """
        for category in self.FILTERED_ACTIVITIES:
            if len(self.FILTERED_ACTIVITIES[category]['activities']) > 30:
                self.FILTERED_ACTIVITIES[category]['flag'] = self.check_avg_time(self.FILTERED_ACTIVITIES[category]['activities'])
                if self.FILTERED_ACTIVITIES[category]['flag']:
                    self.FILTERED_ACTIVITIES[category]['attacker-mac'] = list(
                        set([i[3] for i in self.FILTERED_ACTIVITIES[category]['activities']]))  # Extract attacker MACs

    def analyze_packet(self, pkt):
        src_ip, dst_ip, src_port, dst_port, tcp_flags, icmp_type = None, None, None, None, None, None
        protocol = []

        if len(self.RECENT_ACTIVITIES) > 15:
            self.RECENT_ACTIVITIES = self.RECENT_ACTIVITIES[-15:]

        for category in self.FILTERED_ACTIVITIES:
            if len(self.FILTERED_ACTIVITIES[category]['activities']) > 30:
                self.FILTERED_ACTIVITIES[category]['activities'] = self.FILTERED_ACTIVITIES[category]['activities'][-30:]

        self.set_flags()

        src_mac = pkt[Ether].src if Ether in pkt else None
        dst_mac = pkt[Ether].dst if Ether in pkt else None

        if IP in pkt:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
        if TCP in pkt:
            protocol.append("TCP")
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            tcp_flags = pkt[TCP].flags.flagrepr()
        if ICMP in pkt:
            protocol.append("ICMP")
            icmp_type = pkt[ICMP].type
        if UDP in pkt:
            protocol.append("UDP")
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

        attack_type = None

        if ICMP in pkt and dst_ip == self.MY_IP:
            # Detect ICMP Flood (lots of ICMP requests in a short period)
            self.FILTERED_ACTIVITIES['ICMP-FLOOD']['activities'].append([pkt.time, src_ip, dst_ip, src_mac])
            attack_type = 'ICMP-FLOOD PACKET'

        if TCP in pkt and dst_ip == self.MY_IP:
            # Detect SYN Flood (lots of SYN requests in a short period)
            if tcp_flags == "S":
                self.FILTERED_ACTIVITIES['TCP-SYN']['activities'].append([pkt.time, src_ip, dst_ip, src_mac])
                attack_type = 'TCP-SYN PACKET'

        if UDP in pkt and dst_ip == self.MY_IP:
            # Detect UDP Flood (lots of UDP packets in a short period)
            self.FILTERED_ACTIVITIES['UDP-FLOOD']['activities'].append([pkt.time, src_ip, dst_ip, src_mac])
            attack_type = 'UDP-FLOOD PACKET'

        self.RECENT_ACTIVITIES.append(
            [pkt.time, protocol, src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port, attack_type])

    def start(self):
        if not self.flag:
            self.flag = True
            sniff_thread = threading.Thread(target=self.sniffer_threader)
            sniff_thread.daemon = True
            sniff_thread.start()
            analyze_thread = threading.Thread(target=self.analyze_threader)
            analyze_thread.daemon = True
            analyze_thread.start()
        return self.flag

    def stop(self):
        self.flag = False
        self.PACKETS_QUEUE = Queue()
        self.RECENT_ACTIVITIES = []
        self.FILTERED_ACTIVITIES = {
            'TCP-SYN': {'flag': False, 'activities': [], 'attacker-mac': []},
            'ICMP-FLOOD': {'flag': False, 'activities': [], 'attacker-mac': []},
            'UDP-FLOOD': {'flag': False, 'activities': [], 'attacker-mac': []},  # Reset UDP flood tracking
        }
        return self.flag
