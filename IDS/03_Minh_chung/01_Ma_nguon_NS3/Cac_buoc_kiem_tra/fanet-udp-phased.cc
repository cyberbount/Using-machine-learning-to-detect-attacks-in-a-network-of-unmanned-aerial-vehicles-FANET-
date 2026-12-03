#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/wifi-module.h"

#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

using namespace ns3;

int
main(int argc, char* argv[])
{
    uint32_t seed = 42;
    bool attack = false;
    uint32_t attacker = 3;
    double floodInterval = 0.001;
    uint64_t run = 1;
    std::string outputPrefix = "../results/mobile-normal";

    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", seed);
    cmd.AddValue("run", "Random run number", run);
    cmd.AddValue("outputPrefix", "Output path without extension",
                 outputPrefix);
    cmd.AddValue("attack", "Enable UDP flooding from UAV 3", attack);
    cmd.AddValue("floodInterval", "Flood packet interval in seconds",
                 floodInterval);
    cmd.AddValue("attacker", "Source UAV index: 0 to 3", attacker);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(attacker >= 4,
                    "attacker must be between 0 and 3");
    NS_ABORT_MSG_IF(floodInterval <= 0.0,
                    "floodInterval must be positive");

    RngSeedManager::SetSeed(seed);
    RngSeedManager::SetRun(run);

    NodeContainer uavs;
    uavs.Create(5);

    Ptr<ListPositionAllocator> positions =
        CreateObject<ListPositionAllocator>();

    positions->Add(Vector(0, 0, 30));
    positions->Add(Vector(20, 0, 30));
    positions->Add(Vector(0, 20, 30));
    positions->Add(Vector(20, 20, 30));
    positions->Add(Vector(10, 10, 30));

    MobilityHelper mobility;
    mobility.SetPositionAllocator(positions);
    mobility.SetMobilityModel("ns3::ConstantVelocityMobilityModel");
    mobility.Install(uavs);

    const Vector velocities[] = {
        Vector(1.0, 0.0, 0.0),
        Vector(0.5, 0.2, 0.0),
        Vector(0.8, -0.2, 0.0),
        Vector(0.6, 0.1, 0.0),
        Vector(0.7, 0.0, 0.0)
    };

    for (uint32_t i = 0; i < uavs.GetN(); ++i)
    {
        uavs.Get(i)->GetObject<ConstantVelocityMobilityModel>()
            ->SetVelocity(velocities[i]);
    }

    YansWifiChannelHelper channel = YansWifiChannelHelper::Default();
    YansWifiPhyHelper phy;
    phy.SetChannel(channel.Create());

    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211a);
    wifi.SetRemoteStationManager(
        "ns3::ConstantRateWifiManager",
        "DataMode", StringValue("OfdmRate6Mbps"),
        "ControlMode", StringValue("OfdmRate6Mbps"));

    WifiMacHelper mac;
    mac.SetType("ns3::AdhocWifiMac");

    NetDeviceContainer devices = wifi.Install(phy, mac, uavs);

    AodvHelper aodv;
    InternetStackHelper internet;
    internet.SetRoutingHelper(aodv);
    internet.Install(uavs);

    Ipv4AddressHelper address;
    address.SetBase("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer interfaces = address.Assign(devices);

    const uint16_t destinationPort = 9000;


    // Separate warm-up traffic, excluded by the main CSV port filter.
    const uint16_t warmupPort = 9001;

    UdpServerHelper warmupServer(warmupPort);
    ApplicationContainer warmupSink =
        warmupServer.Install(uavs.Get(4));
    warmupSink.Start(Seconds(1));
    warmupSink.Stop(Seconds(40));

    for (uint32_t i = 0; i < 4; ++i)
    {
        UdpClientHelper warmupClient(
            interfaces.GetAddress(4), warmupPort);
        warmupClient.SetAttribute("MaxPackets", UintegerValue(4));
        warmupClient.SetAttribute(
            "Interval", TimeValue(Seconds(0.2)));
        warmupClient.SetAttribute("PacketSize", UintegerValue(512));

        ApplicationContainer warmupApps =
            warmupClient.Install(uavs.Get(i));
        warmupApps.Start(Seconds(2.0 + 0.1 * i));
        warmupApps.Stop(Seconds(4));
    }

    // UDP server counts received packets without echo responses.
    UdpServerHelper server(destinationPort);
    ApplicationContainer serverApps = server.Install(uavs.Get(4));
    serverApps.Start(Seconds(1));
    serverApps.Stop(Seconds(40));


    // All nodes have normal traffic before the attack boundary.
    // The selected source uses two applications in BOTH scenarios.
    // Its source port may change; ports must not become ML features.
    for (uint32_t i = 0; i < 4; ++i)
    {
        if (i == attacker)
        {
            UdpClientHelper before(interfaces.GetAddress(4),
                                   destinationPort);
            before.SetAttribute("MaxPackets", UintegerValue(1000000));
            before.SetAttribute("Interval",
                                TimeValue(Seconds(0.2)));
            before.SetAttribute("PacketSize", UintegerValue(512));

            ApplicationContainer pre = before.Install(uavs.Get(i));
            pre.Start(Seconds(5.0 + 0.1 * i));
            pre.Stop(Seconds(10));

            UdpClientHelper after(interfaces.GetAddress(4),
                                  destinationPort);
            after.SetAttribute("MaxPackets", UintegerValue(1000000));
            after.SetAttribute(
                "Interval",
                TimeValue(Seconds(attack ? floodInterval : 0.2)));
            after.SetAttribute("PacketSize", UintegerValue(512));

            ApplicationContainer post = after.Install(uavs.Get(i));
            post.Start(Seconds(10));
            post.Stop(Seconds(25));
        }
        else
        {
            UdpClientHelper client(interfaces.GetAddress(4),
                                   destinationPort);
            client.SetAttribute("MaxPackets", UintegerValue(1000000));
            client.SetAttribute("Interval",
                                TimeValue(Seconds(0.2)));
            client.SetAttribute("PacketSize", UintegerValue(512));

            ApplicationContainer apps = client.Install(uavs.Get(i));
            apps.Start(Seconds(5.0 + 0.1 * i));
            apps.Stop(Seconds(25));
        }
    }

    FlowMonitorHelper flowHelper;
    Ptr<FlowMonitor> monitor = flowHelper.InstallAll();

    std::cout << "=== FANET UDP SCENARIO ===\n"
              << "Attack enabled: " << attack << "\n"
              << "Selected source UAV: " << attacker << "\n"
              << "Nodes: 5; altitude: 30 m; routing: AODV\n"
              << "Seed: " << seed << "; run: " << run << "\n";


    AsciiTraceHelper ascii;
    Ptr<OutputStreamWrapper> traceStream =
        ascii.CreateFileStream(outputPrefix + "-ipv4.tr");
    internet.EnableAsciiIpv4All(traceStream);

    std::cout << "Normal phase: 5 <= t < 10 seconds\n"
              << "Post-boundary phase: 10 <= t < 25 seconds\n"
              << "Attack boundary: 10 seconds; enabled="
              << attack << "\n";

    Simulator::Stop(Seconds(40));
    Simulator::Run();

    monitor->CheckForLostPackets();

    Ptr<Ipv4FlowClassifier> classifier =
        DynamicCast<Ipv4FlowClassifier>(flowHelper.GetClassifier());

    std::ofstream csv(outputPrefix + ".csv");
    NS_ABORT_MSG_IF(!csv.is_open(), "Cannot open output CSV");

    csv << "seed,run,flow_id,src_addr,dst_addr,src_port,dst_port,"
           "tx_packets,rx_packets,unreceived_packets,"
           "monitor_lost_packets,tx_bytes,rx_bytes,"
           "tx_span_s,mean_delay_s,mean_jitter_s,label\n";

    csv << std::fixed << std::setprecision(9);

    uint32_t exportedFlows = 0;
    uint64_t totalTx = 0;
    uint64_t totalRx = 0;

    for (const auto& entry : monitor->GetFlowStats())
    {
        const auto tuple = classifier->FindFlow(entry.first);
        const auto& stats = entry.second;

        // Export application flows only; exclude routing traffic.
        if (tuple.protocol != 17 ||
            tuple.destinationPort != destinationPort ||
            tuple.destinationAddress != interfaces.GetAddress(4))
        {
            continue;
        }

        const uint64_t unreceived =
            stats.txPackets >= stats.rxPackets
                ? stats.txPackets - stats.rxPackets
                : 0;

        const double txSpan =
            stats.txPackets > 1
                ? (stats.timeLastTxPacket -
                   stats.timeFirstTxPacket).GetSeconds()
                : 0.0;

        const double meanDelay =
            stats.rxPackets > 0
                ? stats.delaySum.GetSeconds() / stats.rxPackets
                : 0.0;

        const double meanJitter =
            stats.rxPackets > 1
                ? stats.jitterSum.GetSeconds() /
                  (stats.rxPackets - 1)
                : 0.0;

        csv << seed << ',' << run << ',' << entry.first << ','
            << tuple.sourceAddress << ',' << tuple.destinationAddress
            << ',' << tuple.sourcePort << ',' << tuple.destinationPort
            << ',' << stats.txPackets << ',' << stats.rxPackets
            << ',' << unreceived << ',' << stats.lostPackets
            << ',' << stats.txBytes << ',' << stats.rxBytes
            << ',' << txSpan << ',' << meanDelay << ','
            << meanJitter << ','
            << ((attack &&
                 tuple.sourceAddress == interfaces.GetAddress(attacker) &&
                 stats.timeFirstTxPacket >= Seconds(10))
                    ? "UDP_Flooding" : "Normal")
            << '\n';

        ++exportedFlows;
        totalTx += stats.txPackets;
        totalRx += stats.rxPackets;

        std::cout << tuple.sourceAddress << " -> "
                  << tuple.destinationAddress
                  << " | TX=" << stats.txPackets
                  << " RX=" << stats.rxPackets
                  << " | mean delay=" << meanDelay << " s\n";
    }

    csv.close();
    monitor->SerializeToXmlFile(outputPrefix + ".xml", false, false);

    std::cout << "Exported application flows: " << exportedFlows
              << "\nTotal TX: " << totalTx
              << "\nTotal RX: " << totalRx << "\n";

    for (uint32_t i = 0; i < uavs.GetN(); ++i)
    {
        const Vector p =
            uavs.Get(i)->GetObject<MobilityModel>()->GetPosition();
        std::cout << "Final UAV " << i << ": "
                  << p.x << ", " << p.y << ", " << p.z << "\n";
    }

    Simulator::Destroy();
    std::cout << "Simulation finished.\n";
    return 0;
}
