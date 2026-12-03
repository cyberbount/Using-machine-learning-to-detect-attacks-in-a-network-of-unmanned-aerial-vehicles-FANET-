// LT_Attack_Blackhole_Full.cc  (Kich ban B-01: Full Blackhole)
//
// Co che route-poisoning blackhole (khong patch module AODV):
//   Tai attackStart, lenh lap lich chen static route (uu tien 0, thang AODV
//   uu tien 10):
//   1. Moi UAV client nhan route /32 sinkIp -> attackerIp: toan bo luong di
//      qua attacker bi hut vao.
//   2. Attacker nhan route sinkIp -> 10.1.1.254 (gateway khong ton tai):
//      ARP khong bao gio duoc tra loi -> goi qua duoc ha tham lang.
//   Chu ky: TxPackets cao, RxPackets sup, LostPackets/PacketDropRate vat,
//   Throughput giam, AverageHopCount tang (+1 forward vao attacker roi chet).
//
// Nhan theo pha (mac dinh): flow sau attackStart -> "Blackhole Attack".
// Ket qua: LT_Attack_Blackhole_Full_s<seed>_r<run>{.csv,-anim.xml,-ipv4.tr,.pcap}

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
    uint32_t nUavs = 5;
    uint32_t attackerId = 0;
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
    cmd.AddValue("attackerId", "Blackhole UAV index (client only)", attackerId);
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
    NS_ABORT_MSG_IF(attackerId >= nUavs - 1, "attackerId must be a client (index < nUavs-1)");
    NS_ABORT_MSG_IF(attackStart < 7.0 || attackStart > 20.0,
                    "attackStart must be between 7 and 20 seconds");
    if (outputPrefix.empty())
    {
        outputPrefix = "LT_Attack_Blackhole_Full_s" + std::to_string(seed)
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

    // Phase 2+3: luong binh thuong hai doan cho moi nguon (attack khong sinh
    // flow rieng; no chi hut va ha goi chuyen tiep).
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

    // Phase 3: doc hai route tai attackStart.
    {
        const NodeContainer nodes = uavs;
        const NetDeviceContainer devs = devices;
        const uint32_t att = attackerId;
        const uint32_t srv = sinkId;
        Simulator::Schedule(Seconds(attackStart),
                            [nodes, devs, srv, att]()
                            {
                                Ipv4StaticRoutingHelper staticHelper;
                                Ptr<Ipv4> attackerIpv4 =
                                    nodes.Get(att)->GetObject<Ipv4>();
                                const Ipv4Address attackerIp =
                                    attackerIpv4->GetAddress(1, 0).GetLocal();

                                // 1. Hut luong client ve attacker:
                                //    route /32 den sink voi gateway = attackerIp.
                                const Ipv4Address sinkIp =
                                    nodes.Get(srv)->GetObject<Ipv4>()
                                        ->GetAddress(1, 0).GetLocal();
                                for (uint32_t i = 0; i < nodes.GetN(); ++i)
                                {
                                    if (i == att || i == srv) continue;
                                    Ptr<Ipv4> ip = nodes.Get(i)->GetObject<Ipv4>();
                                    const int32_t ifIndex =
                                        ip->GetInterfaceForDevice(devs.Get(i));
                                    staticHelper.GetStaticRouting(ip)
                                        ->AddHostRouteTo(sinkIp, attackerIp, ifIndex);
                                }

                                // 2. Attacker ha moi goi qua den sink.
                                const int32_t attackerIf =
                                    attackerIpv4->GetInterfaceForDevice(devs.Get(att));
                                staticHelper.GetStaticRouting(attackerIpv4)
                                    ->AddHostRouteTo(sinkIp,
                                                     Ipv4Address("10.1.1.254"),
                                                     attackerIf);
                            });
    }

    FlowMonitorHelper flowHelper;
    Ptr<FlowMonitor> monitor = flowHelper.InstallAll();

    if (anim)
    {
        AnimationInterface animIface(outputPrefix + "-anim.xml");
        animIface.UpdateNodeColor(uavs.Get(attackerId), 255, 0, 0);
        animIface.UpdateNodeColor(uavs.Get(sinkId), 0, 255, 0);
        for (uint32_t i = 0; i < nUavs - 1; ++i)
        {
            if (i != attackerId)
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

    std::cout << "=== LT_Attack_Blackhole_Full (B-01) ===\n"
              << "Nodes: " << nUavs << "; sink: UAV " << sinkId
              << "; blackhole: UAV " << attackerId
              << " @ t=" << attackStart << "s\n"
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
            labelAll ? "Blackhole Attack"
                     : (inAttackPhase ? "Blackhole Attack" : "Normal Traffic");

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
