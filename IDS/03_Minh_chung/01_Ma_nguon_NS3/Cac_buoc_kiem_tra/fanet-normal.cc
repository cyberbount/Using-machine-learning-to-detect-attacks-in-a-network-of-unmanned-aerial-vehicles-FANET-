#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/wifi-module.h"

#include <iostream>

using namespace ns3;

int
main(int argc, char* argv[])
{
    uint32_t seed = 42;
    uint64_t run = 1;

    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", seed);
    cmd.AddValue("run", "Independent random run number", run);
    cmd.Parse(argc, argv);

    RngSeedManager::SetSeed(seed);
    RngSeedManager::SetRun(run);

    // Five simulated UAV nodes.
    NodeContainer uavs;
    uavs.Create(5);

    // Initial validation setup: fixed positions, altitude 30 metres.
    Ptr<ListPositionAllocator> positions =
        CreateObject<ListPositionAllocator>();

    positions->Add(Vector(0.0, 0.0, 30.0));
    positions->Add(Vector(20.0, 0.0, 30.0));
    positions->Add(Vector(0.0, 20.0, 30.0));
    positions->Add(Vector(20.0, 20.0, 30.0));
    positions->Add(Vector(10.0, 10.0, 30.0));

    MobilityHelper mobility;
    mobility.SetPositionAllocator(positions);
    mobility.SetMobilityModel("ns3::ConstantPositionMobilityModel");
    mobility.Install(uavs);

    // Shared wireless channel.
    YansWifiChannelHelper channel = YansWifiChannelHelper::Default();

    YansWifiPhyHelper phy;
    phy.SetChannel(channel.Create());

    // Simple, explicitly configured Wi-Fi baseline.
    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211a);
    wifi.SetRemoteStationManager(
        "ns3::ConstantRateWifiManager",
        "DataMode", StringValue("OfdmRate6Mbps"),
        "ControlMode", StringValue("OfdmRate6Mbps"));

    WifiMacHelper mac;
    mac.SetType("ns3::AdhocWifiMac");

    NetDeviceContainer devices = wifi.Install(phy, mac, uavs);

    InternetStackHelper internet;
    internet.Install(uavs);

    Ipv4AddressHelper address;
    address.SetBase("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer interfaces = address.Assign(devices);

    // UAV 4 receives traffic and sends UDP echo responses.
    const uint16_t port = 9000;

    UdpEchoServerHelper server(port);
    ApplicationContainer serverApps = server.Install(uavs.Get(4));
    serverApps.Start(Seconds(1.0));
    serverApps.Stop(Seconds(12.0));

    // UAV 0 sends five ordinary UDP packets to UAV 4.
    UdpEchoClientHelper client(interfaces.GetAddress(4), port);
    client.SetAttribute("MaxPackets", UintegerValue(5));
    client.SetAttribute("Interval", TimeValue(Seconds(1.0)));
    client.SetAttribute("PacketSize", UintegerValue(512));

    ApplicationContainer clientApps = client.Install(uavs.Get(0));
    clientApps.Start(Seconds(2.0));
    clientApps.Stop(Seconds(10.0));

    LogComponentEnable("UdpEchoClientApplication", LOG_LEVEL_INFO);
    LogComponentEnable("UdpEchoServerApplication", LOG_LEVEL_INFO);

    std::cout << "=== FANET NORMAL BASELINE ===\n";
    std::cout << "UAV nodes: " << uavs.GetN() << "\n";
    std::cout << "Altitude: 30 m; fixed positions\n";
    std::cout << "Source: UAV 0, " << interfaces.GetAddress(0) << "\n";
    std::cout << "Destination: UAV 4, "
              << interfaces.GetAddress(4) << "\n";
    std::cout << "Traffic: 5 UDP packets, 512 bytes each\n";
    std::cout << "Seed: " << seed << "; run: " << run << "\n";

    Simulator::Stop(Seconds(12.0));
    Simulator::Run();
    Simulator::Destroy();

    std::cout << "Simulation finished.\n";
    return 0;
}
