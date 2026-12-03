// LT_Attack_Grayhole_Selective.cc  (Kich ban B-02: Selective Grayhole)
//
// Ket hop hai co che de tao grayhole "khong hoan toan":
//   1. Route-poisoning nhu B-01: client bi hut ve attacker tai attackStart.
//   2. Attacker khong ha 100% ma chi ha --dropRate phan tram goi (mac dinh
//      50%) bang ErrorModel tren device cua attacker, bat tu attackStart:
//        --dropMode=random : RateErrorModel ha ngau nhien theo goi
//        --dropMode=size   : SizeErrorModel chi ha goi lon (>= 400 byte)
//      Che do "size" giu cac goi dieu khien nho cua AODV (654) song sot ->
//      dinh tuyen van hoat dong, chi du lieu bi an: kho phat hien hon B-01.
//
// Nhan: flow sau attackStart -> "Blackhole Attack" (grayhole thuoc ho blackhole
// theo quy uoc 5 nhan cua UAVIDS-2025).
// Ket qua: LT_Attack_Grayhole_Selective_s<seed>_r<run>{.csv,-anim.xml,-ipv4.tr,.pcap}

#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/error-model.h"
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
    std::string dropMode = "random"; // random | size
    double dropRate = 0.5;
    uint32_t sizeThreshold = 400;

    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", seed);
    cmd.AddValue("run", "Random run number", run);
    cmd.AddValue("nUavs", "Total UAVs including the sink (5..20)", nUavs);
    cmd.AddValue("attackerId", "Grayhole UAV index (client only)", attackerId);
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
    cmd.AddValue("dropMode", "random | size", dropMode);
    cmd.AddValue("dropRate", "Random drop probability (0..1)", dropRate);
    cmd.AddValue("sizeThreshold", "Drop packets larger than this (bytes)", sizeThreshold);
    cmd.Parse(argc, argv);

    NS_ABORT_MSG_IF(nUavs < 5 || nUavs > 20, "nUavs must be between 5 and 20");
    NS_ABORT_MSG_IF(attackerId >= nUavs - 1, "attackerId must be a client (index < nUavs-1)");
    NS_ABORT_MSG_IF(attackStart < 7.0 || attackStart > 20.0,
                    "attackStart must be between 7 and 20 seconds");
    NS_ABORT_MSG_IF(dropMode != "random" && dropMode != "size",
                    "dropMode must be 'random' or 'size'");
    NS_ABORT_MSG_IF(dropRate < 0.0 || dropRate > 1.0, "dropRate must be in [0,1]");
    if (outputPrefix.empty())
    {
        outputPrefix = "LT_Attack_Grayhole_Selective_s" + std::to_string(seed)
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

    // ErrorModel tren device cua attacker: tao truoc, tat (Enable=false),
    // se bat tai attackStart. Nhan qua thuoc tinh ReceiveErrorModel cua
    // WifiNetDevice.
    Ptr<ErrorModel> dropModel;
    if (dropMode == "random")
    {
        Ptr<RateErrorModel> em = CreateObject<RateErrorModel>();
        em->SetAttribute("ErrorUnit", EnumValue(RateErrorModel::ERROR_UNIT_PACKET));
        em->SetAttribute("ErrorRate", DoubleValue(dropRate));
        em->SetAttribute("RanVar", RandomVariableValue(UniformRandomVariable()));
        em->SetAttribute("Enable", BooleanValue(false));
        dropModel = em;
    }
    else
    {
        Ptr<SizeErrorModel> em = CreateObject<SizeErrorModel>();
        em->SetAttribute("MinSize", UintegerValue(sizeThreshold));
        em->SetAttribute("MaxSize", UintegerValue(65535));
        em->SetAttribute("Enable", BooleanValue(false));
        dropModel = em;
    }
    DynamicCast<WifiNetDevice>(devices.Get(attackerId))
        ->SetAttribute("ReceiveErrorModel", PointerValue(dropModel));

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

    // Phase 2+3: luong binh thuong hai doan.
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

    // Phase 3: bat ErrorModel + doc hai route tai attackStart.
    {
        const NodeContainer nodes = uavs;
        const NetDeviceContainer devs = devices;
        const uint32_t att = attackerId;
        const uint32_t srv = sinkId;
        Ptr<ErrorModel> model = dropModel;
        Simulator::Schedule(Seconds(attackStart),
                            [nodes, devs, srv, att, model]()
                            {
                                model->SetAttribute("Enable", BooleanValue(true));

                                Ipv4StaticRoutingHelper staticHelper;
                                Ptr<Ipv4> attackerIpv4 =
                                    nodes.Get(att)->GetObject<Ipv4>();
                                const Ipv4Address attackerIp =
                                    attackerIpv4->GetAddress(1, 0).GetLocal();
                                const Ipv4Address sinkIp =
                                    nodes.Get(srv)->GetObject<Ipv4>()
                                        ->GetAddress(1, 0).GetLocal();

                                // Hut luong client ve attacker.
                                for (uint32_t i = 0; i < nodes.GetN(); ++i)
                                {
                                    if (i == att || i == srv) continue;
                                    Ptr<Ipv4> ip = nodes.Get(i)->GetObject<Ipv4>();
                                    const int32_t ifIndex =
                                        ip->GetInterfaceForDevice(devs.Get(i));
                                    staticHelper.GetStaticRouting(ip)
                                        ->AddHostRouteTo(sinkIp, attackerIp, ifIndex);
                                }

                                // Attacker chuyen tiep mot phan: gateway la chinh
                                // no khong hop le voi route /32 den sink qua
                                // attackerIp cua client; goi toi tham attacker
                                // roi duoc ha boi ErrorModel voi xac suat
                                // dropRate (hoac theo kich thuoc).
                                staticHelper.GetStaticRouting(attackerIpv4)
                                    ->AddHostRouteTo(sinkIp,
                                                     Ipv4Address("10.1.1.254"),
                                                     attackerIpv4
                                                         ->GetInterfaceForDevice(
                                                             devs.Get(att)));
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

    std::cout << "=== LT_Attack_Grayhole_Selective (B-02) ===\n"
              << "Nodes: " << nUavs << "; sink: UAV " << sinkId
              << "; grayhole: UAV " << attackerId
              << "; mode: " << dropMode
              << (dropMode == "random" ? ", rate " + std::to_string(dropRate)
                                       : ", size >= " + std::to_string(sizeThreshold) + "B")
              << "\nSeed: " << seed << "; run: " << run << "\n";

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
        const double dropRate_ = (stats.txPackets > 0)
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
            << dropRate_ << ',' << avgHops << ',' << label << '\n';
        ++exportedFlows;
    }
    csv.close();

    std::cout << "Exported flows: " << exportedFlows
              << "\nCSV: " << outputPrefix << ".csv\nSimulation finished.\n";
    Simulator::Destroy();
    return 0;
}
