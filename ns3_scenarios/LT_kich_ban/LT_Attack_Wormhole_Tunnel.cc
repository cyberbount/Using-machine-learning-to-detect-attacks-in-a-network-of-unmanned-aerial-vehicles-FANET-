// LT_Attack_Wormhole_Tunnel.cc  (Kich ban W-01: Out-of-band Relay Tunnel)
//
// Hai UAV doc hai (w1Id, w2Id, mac dinh hai ben doi diem cua vong ring) lap
// mot duong ham out-of-band that su: mot kenh YansWifi RIENG chi chung giữa
// hai nut nay, chuan 802.11a toc do cao 54 Mbps, mang phu 10.2.2.0/24.
//
// Tai attackStart:
//   1. Client bi doc route /32 sinkIp -> w1Ip (nut "bat goi" dau hàm).
//   2. W1 co route /32 sinkIp -> w2TunIp qua interface tunnel (gateway truc
//      tiep tren kenh riêng, ARP thanh cong) -> goi duoc "bat" va dan qua
//      duong ham toi W2.
//   3. W2 khong co static route -> AODV dan goi den Sink nhu binh thuong.
//   Ket qua: duong di logic qua tunnel nhanh hon/hut moi luong, so hop
//   (AverageHopCount) va delay cua luong bi bat lech so voi topo vat ly.
//
// Nhan theo pha: flow sau attackStart -> "Wormhole Attack".
// Ket qua: LT_Attack_Wormhole_Tunnel_s<seed>_r<run>{.csv,-anim.xml,-ipv4.tr,.pcap}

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
#include <string>

using namespace ns3;

int
main(int argc, char* argv[])
{
    uint32_t seed = 42;
    uint64_t run = 1;
    uint32_t nUavs = 6;
    uint32_t w1Id = 0;
    uint32_t w2Id = 2; // mac dinh doi diem w1 tren vong ring
    double attackStart = 10.0;
    std::string mobility = "const";
    double gmSpeed = 10.0;
    std::string outputPrefix;
    bool pcap = false;
    bool anim = true;
    bool trace = true;
    bool labelAll = false;
    double normalInterval = 0.2;
    uint32_t normalSize = 192;

    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", seed);
    cmd.AddValue("run", "Random run number", run);
    cmd.AddValue("nUavs", "Total UAVs including the sink (5..20)", nUavs);
    cmd.AddValue("w1Id", "Wormhole end 1 (client only)", w1Id);
    cmd.AddValue("w2Id", "Wormhole end 2 (client only, should be far from w1)", w2Id);
    cmd.AddValue("attackStart", "Attack start time (s)", attackStart);
    cmd.AddValue("mobility", "const | gaussmarkov", mobility);
    cmd.AddValue("gmSpeed", "GaussMarkov mean speed (m/s)", gmSpeed);
    cmd.AddValue("outputPrefix", "Override auto LT_ prefix", outputPrefix);
    cmd.AddValue("pcap", "Enable Wireshark PCAP (1/0)", pcap);
    cmd.AddValue("anim", "Enable NetAnim XML (1/0)", anim);
    cmd.AddValue("trace", "Enable ASCII IPv4 trace (1/0)", trace);
    cmd.AddValue("labelAll", "Label every row with the scenario label (1/0)", labelAll);
    cmd.AddValue("normalInterval", "Normal packet interval (s)", normalInterval);
    cmd.AddValue("normalSize", "Normal payload (bytes)", normalSize);
    cmd.Parse(argc, argv);

    NS_ABORT_MSG_IF(nUavs < 5 || nUavs > 20, "nUavs must be between 5 and 20");
    NS_ABORT_MSG_IF(w1Id >= nUavs - 1 || w2Id >= nUavs - 1,
                    "wormhole ends must be client indices (< nUavs-1)");
    NS_ABORT_MSG_IF(w1Id == w2Id, "the two wormhole ends must differ");
    NS_ABORT_MSG_IF(attackStart < 7.0 || attackStart > 20.0,
                    "attackStart must be between 7 and 20 seconds");
    if (outputPrefix.empty())
    {
        outputPrefix = "LT_Attack_Wormhole_Tunnel_s" + std::to_string(seed)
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

    // ---- Mang chinh: 802.11a 6 Mbps tren kenh chung ----
    YansWifiChannelHelper mainChannel = YansWifiChannelHelper::Default();
    YansWifiPhyHelper mainPhy;
    mainPhy.SetChannel(mainChannel.Create());
    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211a);
    wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                 "DataMode", StringValue("OfdmRate6Mbps"),
                                 "ControlMode", StringValue("OfdmRate6Mbps"));
    WifiMacHelper mac;
    mac.SetType("ns3::AdhocWifiMac");
    NetDeviceContainer devices = wifi.Install(mainPhy, mac, uavs);
    if (pcap)
    {
        mainPhy.EnablePcapAll(outputPrefix);
    }

    AodvHelper aodv;
    aodv.Set("EnableHello", BooleanValue(true));

    // QUAN TRONG: phai cai AODV qua Ipv4ListRoutingHelper (static uu tien 0,
    // AODV uu tien 10). Neu goi SetRoutingHelper(aodv) truc tiep, node khong
    // co Ipv4StaticRouting -> GetStaticRouting() tra null -> crash tai
    // attackStart khi doc route (NS_ASSERT: dereference zero pointer).
    Ipv4ListRoutingHelper routingList;
    Ipv4StaticRoutingHelper staticRoutingHelper;
    routingList.Add(staticRoutingHelper, 0);
    routingList.Add(aodv, 10);
    InternetStackHelper internet;
    internet.SetRoutingHelper(routingList);
    internet.Install(uavs);

    Ipv4AddressHelper mainAddress;
    mainAddress.SetBase("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer interfaces = mainAddress.Assign(devices);
    const Ipv4Address sinkIp = interfaces.GetAddress(sinkId);
    const uint16_t destinationPort = 9000;
    const uint16_t warmupPort = 9001;

    // ---- Kenh tunnel out-of-band: chi giua W1 va W2, 54 Mbps, 10.2.2.0/24 ----
    YansWifiChannelHelper tunnelChannel = YansWifiChannelHelper::Default();
    YansWifiPhyHelper tunnelPhy;
    tunnelPhy.SetChannel(tunnelChannel.Create());
    WifiHelper tunnelWifi;
    tunnelWifi.SetStandard(WIFI_STANDARD_80211a);
    tunnelWifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                       "DataMode", StringValue("OfdmRate54Mbps"),
                                       "ControlMode", StringValue("OfdmRate6Mbps"));
    WifiMacHelper tunnelMac;
    tunnelMac.SetType("ns3::AdhocWifiMac");

    NodeContainer tunnelNodes(uavs.Get(w1Id), uavs.Get(w2Id));
    NetDeviceContainer tunnelDevices = tunnelWifi.Install(tunnelPhy, tunnelMac,
                                                          tunnelNodes);
    Ipv4AddressHelper tunnelAddress;
    tunnelAddress.SetBase("10.2.2.0", "255.255.255.0");
    Ipv4InterfaceContainer tunnelInterfaces = tunnelAddress.Assign(tunnelDevices);
    // tunnelInterfaces.GetAddress(0) = IP tunnel cua W1; (1) = cua W2.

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

    // Phase 2+3: luong binh thuong hai doan cho moi nguon.
    UdpServerHelper server(destinationPort);
    ApplicationContainer serverApps = server.Install(uavs.Get(sinkId));
    serverApps.Start(Seconds(1.0));
    serverApps.Stop(Seconds(40.0));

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
        installStream(i, attackStart, 25.0, normalInterval, normalSize);
    }

    // Phase 3: bat duong ham tai attackStart.
    {
        const NodeContainer nodes = uavs;
        const NetDeviceContainer devs = devices;
        const NetDeviceContainer tunDevs = tunnelDevices;
        const uint32_t e1 = w1Id;
        const uint32_t e2 = w2Id;
        const uint32_t srv = sinkId;
        const Ipv4Address w2TunIp = tunnelInterfaces.GetAddress(1);
        Simulator::Schedule(Seconds(attackStart),
                            [nodes, devs, tunDevs, srv, e1, e2, w2TunIp]()
                            {
                                Ipv4StaticRoutingHelper staticHelper;
                                Ptr<Ipv4> w1Ipv4 = nodes.Get(e1)->GetObject<Ipv4>();
                                const Ipv4Address w1MainIp =
                                    w1Ipv4->GetAddress(1, 0).GetLocal();
                                const Ipv4Address sinkIp =
                                    nodes.Get(srv)->GetObject<Ipv4>()
                                        ->GetAddress(1, 0).GetLocal();

                                // 1. Client "bat goi" ve W1.
                                for (uint32_t i = 0; i < nodes.GetN(); ++i)
                                {
                                    if (i == e1 || i == e2 || i == srv) continue;
                                    Ptr<Ipv4> ip = nodes.Get(i)->GetObject<Ipv4>();
                                    const int32_t ifIndex =
                                        ip->GetInterfaceForDevice(devs.Get(i));
                                    staticHelper.GetStaticRouting(ip)
                                        ->AddHostRouteTo(sinkIp, w1MainIp, ifIndex);
                                }

                                // 2. W1 dan goi qua tunnel den W2 (gateway la
                                //    IP tunnel cua W2, truc tiep tren kenh rieng).
                                const int32_t w1TunIf =
                                    w1Ipv4->GetInterfaceForDevice(tunDevs.Get(0));
                                staticHelper.GetStaticRouting(w1Ipv4)
                                    ->AddHostRouteTo(sinkIp, w2TunIp, w1TunIf);

                                // 3. W2 dung AODV de dan tiep den Sink (khong static).
                            });
    }

    FlowMonitorHelper flowHelper;
    Ptr<FlowMonitor> monitor = flowHelper.InstallAll();

    if (anim)
    {
        AnimationInterface animIface(outputPrefix + "-anim.xml");
        animIface.UpdateNodeColor(uavs.Get(w1Id), 255, 0, 0);
        animIface.UpdateNodeColor(uavs.Get(w2Id), 255, 0, 0);
        animIface.UpdateNodeColor(uavs.Get(sinkId), 0, 255, 0);
        for (uint32_t i = 0; i < nUavs - 1; ++i)
        {
            if (i != w1Id && i != w2Id)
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

    std::cout << "=== LT_Attack_Wormhole_Tunnel (W-01) ===\n"
              << "Nodes: " << nUavs << "; sink: UAV " << sinkId
              << "; wormhole ends: UAV " << w1Id << " <-> UAV " << w2Id
              << " (tunnel 54 Mbps, 10.2.2.0/24)\n"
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
            labelAll ? "Wormhole Attack"
                     : (inAttackPhase ? "Wormhole Attack" : "Normal Traffic");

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
