from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI

class MyTopo(Topo):
    def __init__(self):
        # Initialize topology
        Topo.__init__(self)

        # Initialize hosts for user zone
        h1 = self.addHost('h1', ip='10.0.0.50/24')
        h2 = self.addHost('h2', ip='10.0.0.51/24')

        # Initialize switch for user zone
        sw1 = self.addSwitch('sw1', dpid="1")
        
        # Connect hosts to user zone switch
        self.addLink(h1, sw1)
        self.addLink(h2, sw1)

        # Initialize NAPT switch
        napt = self.addSwitch('napt', dpid="4")
        self.addLink(sw1, napt)

        # Initialize access/core switch for inferencing zone
        sw2 = self.addSwitch('sw2', dpid="2")
        self.addLink(napt, sw2)

        # Initialize IDS switch
        ids = self.addSwitch('ids', dpid="5")
        self.addLink(sw2, ids)

        # Initialize inspection server
        insp = self.addHost('insp', ip='100.0.0.30/24')
        self.addLink(insp, ids)

        # Initialize load balancer
        lb1 = self.addSwitch('lb1', dpid="6")
        self.addLink(ids, lb1)

        # Initialize server-side switch
        sw3 = self.addSwitch('sw3', dpid="3")
        self.addLink(lb1, sw3)

        # Initialize inferencing servers
        llm1 = self.addHost('llm1', ip='100.0.0.40/24')
        llm2 = self.addHost('llm2', ip='100.0.0.41/24')
        llm3 = self.addHost('llm3', ip='100.0.0.42/24')

        self.addLink(llm1, sw3)
        self.addLink(llm2, sw3)
        self.addLink(llm3, sw3)

def startup_services(net):
    print("*** Configuring default gateways, MACs, and starting web servers")
        


    napt = net.get('napt')
    # Set MACs for napt interfaces
    napt.intf('napt-eth1').setMAC('00:00:00:00:00:01')
    napt.intf('napt-eth2').setMAC('00:00:00:00:00:02')

    napt.setIP('10.0.0.1/24', intf='napt-eth1')
    napt.setIP('100.0.0.1/24', intf='napt-eth2')


    h1 = net.get('h1')
    h2 = net.get('h2')
    insp = net.get('insp')
    llm1 = net.get('llm1')
    llm2 = net.get('llm2')
    llm3 = net.get('llm3')

    h1.setMAC("00:00:00:00:00:11", intf="h1-eth0")
    h2.setMAC("00:00:00:00:00:12", intf="h2-eth0")
    insp.setMAC("00:00:00:00:00:13", intf="insp-eth0")
    llm1.setMAC("00:00:00:00:00:21", intf="llm1-eth0")
    llm2.setMAC("00:00:00:00:00:22", intf="llm2-eth0")
    llm3.setMAC("00:00:00:00:00:23", intf="llm3-eth0")

    # Configure default routes
    h1.cmd("ip route add default via 10.0.0.1")
    h2.cmd("ip route add default via 10.0.0.1")
    insp.cmd("ip route add default via 100.0.0.1")
    llm1.cmd("ip route add default via 100.0.0.1")
    llm2.cmd("ip route add default via 100.0.0.1")
    llm3.cmd("ip route add default via 100.0.0.1")

    # Start HTTP servers
    print("*** Starting HTTP servers on llm1, llm2, llm3")
    llm1.cmd('mkdir -p llm1_www && cd llm1_www && echo "llm1" > index.html && python3 -m http.server 80 &')
    llm2.cmd('mkdir -p llm2_www && cd llm2_www && echo "llm2" > index.html && python3 -m http.server 80 &')
    llm3.cmd('mkdir -p llm3_www && cd llm3_www && echo "llm3" > index.html && python3 -m http.server 80 &')


if __name__ == "__main__":
    # Create topology
    topo = MyTopo()

    ctrl = RemoteController("c0", ip="127.0.0.1", port=6633)

    # Create the network
    net = Mininet(topo=topo,
                  switch=OVSSwitch,
                  controller=ctrl,
                  autoSetMacs=True,
                  autoStaticArp=True,
                  build=True,
                  cleanup=True)

    startup_services(net)

    print("*** NAPT switch interface mapping")
    napt = net.get('napt')
    for intf in napt.intfList():
        print(f"Interface: {intf.name}, MAC: {intf.mac}, IP: {intf.ip}")

    # Start the network
    net.start()

    # Start the CLI
    CLI(net)

    # Stop the network
    net.stop()
