// LT_Attack_UDPFlood_DDoS.cc  (Kich ban F-02: Distributed UDP Flooding)
//
// Nhieu UAV bi xam nhien (mac dinh "1,3") dong loat xam luat Sink. Moi attacker
// bat dau tai attackStart + k*--stagger (le nhau) hoac dong thoi khi stagger=0.
// Nhan theo pha nhu F-01.
//
// Ket qua: LT_Attack_UDPFlood_DDoS_s<seed>_r<run>{.csv,-anim.xml,-ipv4.tr,.pcap}

#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/netanim-module.h"
#include "ns3/network-module.h"
#include "ns3/wifi-module.h"

#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace ns3;

int
main(int argc, char* argv[])
{
    uint32_t seed = 42;
    uint64_t run = 1;
    uint32_t nUavs = 7;
    std::string attackerIds = "1,3";
    double attackStart = 10.0;
    double stagger = 0.5;
    std::string mobility = "const";
    double gmSpeed = 10.0;
    std::string outputPrefix;
    bool pcap = false;
    bool anim = true;
    bool trace = true;
    bool labelAll = false;
    double normalInterval = 0.2;
    uint32_t normalSize = 192;
    double floodInterval = 0.001;
    uint32_t floodSize = 512;

    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", seed);
    cmd.AddValue("run", "Random run number", run);
    cmd.AddValue("nUavs", "Total UAVs including the sink (5..20)", nUavs);
    cmd.AddValue("attackerIds", "Comma-separated attacker indices, e.g. 1,3,5", attackerIds);
    cmd.AddValue("attackStart", "First attack start time (s)", attackStart);
    cmd.AddValue("stagger", "Start offset between attackers (s, 0 = simultaneous)", stagger);
    cmd.AddValue("mobility", "const | gaussmarkov", mobility);
    cmd.AddValue("gmSpeed", "GaussMarkov mean speed (m/s)", gmSpeed);
    cmd.AddValue("outputPrefix", "Override auto LT_ prefix", outputPrefix);
    cmd.AddValue("pcap", "Enable Wireshark PCAP (1/0)", pcap);
    cmd.AddValue("anim", "Enable NetAnim XML (1/0)", anim);
    cmd.AddValue("trace", "Enable ASCII IPv4 trace (1/0)", trace);
    cmd.AddValue("labelAll", "Label every row with the scenario label (1/0)", labelAll);
    cmd.AddValue("normalInterval", "Normal packet interval (s)", normalInterval);
    cmd.AddValue("normalSize", "Normal payload (bytes)", normalSize);
    cmd.AddValue("floodInterval", "Flood packet interval (s)", floodInterval);
    cmd.AddValue("floodSize", "Flood payload (bytes)", floodSize);
    cmd.Parse(argc, argv);

    // Parse danh sach attacker.
    std::vector<uint32_t> attackers;
    {
        std::stringstream ss(attackerIds);
        std::string token;
        while (std::getline(ss, token, ','))
        {
            attackers.push_back(static_cast<uint32_t>(std::stoul(token)));
        }
    }
    NS_ABORT_MSG_IF(nUavs < 5 || nUavs > 20, "nUavs must be between 5 and 20");
    NS_ABORT_MSG_IF(!attackers.empty(), "attackerIds must list at least one UAV");
    for (uint32_t a : attackers)
    {
        NS_ABORT_MSG_IF(a >= nUavs - 1, "attacker " << a << " must be a client");
    }
    NS_ABORT_MSG_IF(attackStart < 7.0 || attackStart > 20.0,
                    "attackStart must be between 7 and 20 seconds");
    NS_ABORT_MSG_IF(attackStart + stagger * (attackers.size() - 1) > 25.0,
                    "stagger pushes the last attacker past t=25s");
    NS_ABORT_MSG_IF(floodInterval <= 0.0, "floodInterval must be positive");
    NS_ABORT_MSG_IF(stagger < 0.0, "stagger must be non-negative");
    if (outputPrefix.empty())
    {
        outputPrefix = "LT_Attack_UDPFlood_DDoS_s" + std::to_string(seed)
                       + "_r" + std::to_string(run);
    }

    RngSeedManager::SetSeed(seed);
    RngSeedManager::SetRun(run);

    NodeContainer uavs;
    uavs.Create(nUavs);
    const uint32_t sinkId = nUavs - 1;

    Ptr<ListPositionAllocator> positions = CreateObject<ListPositionAllocator>();
    positions->Add(Vector(0.0, 0.0, 30.0));
    const double ringRadius =
        40.0 / (2.0 * std::sin(M_PI / static_cast<double>(nUavs - 1)));
    for (uint32_t i = 0; i < nUavs - 1; ++i)
    {
        const double angle = 2.0 * M_PI * static_cast<double>(i)
                             / static_cast<double>(nUavs - 1);
        positions->Add(Vector(ringRadius * std::cos(angle),
                              ringRadius * std::sin(angle), 30.0));
    }

    MobilityHelper mobilityHelper;
    mobilityHelper.SetPositionAllocator(positions);
    if (mobility == "const")
    {
        mobilityHelper.SetMobilityModel("ns3::ConstantVelocityMobilityModel");
        mobilityHelper.Install(uavs);
        for (uint32_t i = 0; i < nUavs; ++i)
        {
            if (i == sinkId) continue;
            uavs.Get(i)->GetObject<ConstantVelocityMobilityModel>()
                ->SetVelocity(Vector(0.5 + 0.1 * (i % 3), 0.2 - 0.1 * (i % 5), 0.0));
        }
    }
    else
    {
        mobilityHelper.SetMobilityModel(
            "ns3::GaussMarkovMobilityModel",
            "Speed", DoubleValue(gmSpeed),
            "Velocity", VectorValue(Vector(gmSpeed, 0.0, 0.0)),
            "Alpha", DoubleValue(0.9),
            "Mu", VectorValue(Vector(0.0, 0.0, 0.0)),
            "Sigma", DoubleValue(2.0),
            "Bounds", BoxValue(Box(-300.0, 300.0, -300.0, 300.0, 28.0, 32.0)));
        mobilityHelper.Install(uavs);
    }

    YansWifiChannelHelper channel = YansWifiChannelHelper::Default();
    YansWifiPhyHelper phy;
    phy.SetChannel(channel.Create());
    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211a);
    wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                 "DataMode", StringValue("OfdmRate6Mbps"),
                                 "ControlMode", StringValue("OfdmRate6Mbps"));
    WifiMacHelper mac;
    mac.SetType("ns3::AdhocWifiMac");
    NetDeviceContainer devices = wifi.Install(phy, mac, uavs);
    if (pcap)
    {
        phy.EnablePcapAll(outputPrefix);
    }

    AodvHelper aodv;
    aodv.Set("EnableHello", BooleanValue(true));
    InternetStackHelper internet;
    internet.SetRoutingHelper(aodv);
    internet.Install(uavs);

    Ipv4AddressHelper address;
    address.SetBase("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer interfaces = address.Assign(devices);
    const Ipv4Address sinkIp = interfaces.GetAddress(sinkId);
    const uint16_t destinationPort = 9000;
    const uint16_t warmupPort = 9001;

    // Phase 1: warm-up cong 9001.
    UdpServerHelper warmupServer(warmupPort);
    ApplicationContainer warmupSink = warmupServer.Install(uavs.Get(sinkId));
    warmupSink.Start(Seconds(1.0));
    warmupSink.Stop(Seconds(40.0));
    for (uint32_t i = 0; i < nUavs - 1; ++i)
    {
        UdpClientHelper warmupClient(sinkIp, warmupPort);
        warmupClient.SetAttribute("MaxPackets", UintegerValue(10));
        warmupClient.SetAttribute("Interval", TimeValue(Seconds(0.3)));
        warmupClient.SetAttribute("PacketSize", UintegerValue(64));
        ApplicationContainer warmupApps = warmupClient.Install(uavs.Get(i));
        warmupApps.Start(Seconds(1.0 + 0.1 * i));
        warmupApps.Stop(Seconds(4.0));
    }

    // Phase 2+3: hai doan tung nguon; cac attacker doan flood le nhau theo k.
    UdpServerHelper server(destinationPort);
    ApplicationContainer serverApps = server.Install(uavs.Get(sinkId));
    serverApps.Start(Seconds(1.0));
    serverApps.Stop(Seconds(40.0));

    auto isAttacker = [&](uint32_t i)
    {
        for (uint32_t a : attackers)
        {
            if (a == i) return true;
        }
        return false;
    };

    auto installStream = [&](uint32_t node, double begin, double finish,
                             double interval, uint32_t size)
    {
        UdpClientHelper client(sinkIp, destinationPort);
        client.SetAttribute("MaxPackets", UintegerValue(1000000));
        client.SetAttribute("Interval", TimeValue(Seconds(interval)));
        client.SetAttribute("PacketSize", UintegerValue(size));
        ApplicationContainer apps = client.Install(uavs.Get(node));
        apps.Start(Seconds(begin));
        apps.Stop(Seconds(finish));
    };

    for (uint32_t i = 0; i < nUavs - 1; ++i)
    {
        installStream(i, 5.0 + 0.1 * i, attackStart, normalInterval, normalSize);
        if (isAttacker(i))
        {
            // Tim thu tu cua attacker trong danh sach de tinh le bat dau.
            uint32_t order = 0;
            for (uint32_t k = 0; k < attackers.size(); ++k)
            {
                if (attackers[k] == i) { order = k; break; }
            }
            const double begin = attackStart + stagger * static_cast<double>(order);
            installStream(i, begin, 25.0, floodInterval, floodSize);
        }
        else
        {
            installStream(i, attackStart, 25.0, normalInterval, normalSize);
        }
    }

    FlowMonitorHelper flowHelper;
    Ptr<FlowMonitor> monitor = flowHelper.InstallAll();

    if (anim)
    {
        AnimationInterface animIface(outputPrefix + "-anim.xml");
        for (uint32_t a : attackers)
        {
            animIface.UpdateNodeColor(uavs.Get(a), 255, 0, 0);
        }
        animIface.UpdateNodeColor(uavs.Get(sinkId), 0, 255, 0);
        for (uint32_t i = 0; i < nUavs - 1; ++i)
        {
            if (!isAttacker(i))
            {
                animIface.UpdateNodeColor(uavs.Get(i), 0, 0, 255);
            }
        }
    }

    if (trace)
    {
        AsciiTraceHelper ascii;
        internet.EnableAsciiIpv4All(
            ascii.CreateFileStream(outputPrefix + "-ipv4.tr"));
    }

    std::cout << "=== LT_Attack_UDPFlood_DDoS (F-02) ===\n"
              << "Nodes: " << nUavs << "; sink: UAV " << sinkId
              << "; attackers: " << attackerIds
              << "; stagger: " << stagger << "s\n"
              << "Seed: " << seed << "; run: " << run << "\n";

    // Phase 4: dung 40s, xuat CSV 23 cot.
    Simulator::Stop(Seconds(40.0));
    Simulator::Run();
    monitor->CheckForLostPackets();

    Ptr<Ipv4FlowClassifier> classifier =
        DynamicCast<Ipv4FlowClassifier>(flowHelper.GetClassifier());
    std::ofstream csv(outputPrefix + ".csv");
    NS_ABORT_MSG_IF(!csv.is_open(), "Cannot open output CSV");
    csv << "FlowID,FlowDuration/s,SrcAddr,SrcPort,DstAddr,DstPort,Protocol,"
           "TxPackets,RxPackets,LostPackets,TxBytes,RxBytes,"
           "TxPacketRate/s,RxPacketRate/s,TxByteRate/s,RxByteRate/s,"
           "MeanDelay/s,MeanJitter/s,Throughput/Kbps,MeanPacketSize,"
           "PacketDropRate,AverageHopCount,label\n";
    csv << std::fixed << std::setprecision(6);

    uint32_t exportedFlows = 0;
    for (const auto& entry : monitor->GetFlowStats())
    {
        const auto tuple = classifier->FindFlow(entry.first);
        const auto& stats = entry.second;
        if (tuple.protocol != 17 || tuple.destinationPort != destinationPort) continue;

        double duration = (stats.rxPackets > 0)
            ? (stats.timeLastRxPacket - stats.timeFirstTxPacket).GetSeconds()
            : (stats.timeLastTxPacket - stats.timeFirstTxPacket).GetSeconds();
        if (duration <= 0.000001) duration = 0.001;

        const double txPacketRate = stats.txPackets / duration;
        const double rxPacketRate = stats.rxPackets / duration;
        const double txByteRate = stats.txBytes / duration;
        const double rxByteRate = stats.rxBytes / duration;
        const double throughputKbps = (stats.rxBytes * 8.0) / (duration * 1000.0);
        const double meanDelay = (stats.rxPackets > 0)
            ? (stats.delaySum.GetSeconds() / stats.rxPackets) : 0.0;
        const double meanJitter = (stats.rxPackets > 1)
            ? (stats.jitterSum.GetSeconds() / (stats.rxPackets - 1)) : 0.0;
        const uint64_t meanPktSize = (stats.rxPackets > 0)
            ? (stats.rxBytes / stats.rxPackets) : 0;
        const double dropRate = (stats.txPackets > 0)
            ? ((double)stats.lostPackets / stats.txPackets) : 0.0;
        const double avgHops = (stats.rxPackets > 0)
            ? ((double)stats.timesForwarded / stats.rxPackets + 1.0) : 1.0;

        const bool inAttackPhase =
            stats.timeFirstTxPacket.GetSeconds() >= attackStart; // C++20-safe
        const std::string label =
            labelAll ? "Flooding Attack"
                     : (inAttackPhase ? "Flooding Attack" : "Normal Traffic");

        csv << entry.first << ',' << duration << ',' << tuple.sourceAddress << ','
            << tuple.sourcePort << ',' << tuple.destinationAddress << ','
            << tuple.destinationPort << ",UDP," << stats.txPackets << ','
            << stats.rxPackets << ',' << stats.lostPackets << ',' << stats.txBytes
            << ',' << stats.rxBytes << ',' << txPacketRate << ',' << rxPacketRate
            << ',' << txByteRate << ',' << rxByteRate << ',' << meanDelay << ','
            << meanJitter << ',' << throughputKbps << ',' << meanPktSize << ','
            << dropRate << ',' << avgHops << ',' << label << '\n';
        ++exportedFlows;
    }
    csv.close();

    std::cout << "Exported flows: " << exportedFlows
              << "\nCSV: " << outputPrefix << ".csv\nSimulation finished.\n";
    Simulator::Destroy();
    return 0;
}
