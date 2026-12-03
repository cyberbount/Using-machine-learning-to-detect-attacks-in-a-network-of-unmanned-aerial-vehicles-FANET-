// LT_Attack_Sybil_SpoofIP.cc  (Kich ban S-01: Multi-identity Sybil)
//
// Mot UAV vat ly gia nhieu danh tinh: tu attackStart no gui UDP tu --sybilCount
// dia chi IP gia (10.1.1.200+, gan qua Ipv4::AddAddress) bang ung dung
// SybilClient dinh nghia trong file. FlowMonitor phan loai moi IP gia thanh
// mot flow rieng -> Sink thay "nhieu UAV" khong ton tai.
//
// Luu y phuong phap: bo du lieu muc flow khong chua dia chi MAC nen viec gia
// MAC khong anh huong 23 truong; gia IP da day du tao chu ky Sybil o muc flow.
//
// Nhan: labelMode=phase (mac dinh) -> flow sau attackStart la "Sybil Attack";
// labelMode=source -> chi flow cua IP that va cac IP gia cua attacker.
// Ket qua: LT_Attack_Sybil_SpoofIP_s<seed>_r<run>{.csv,-anim.xml,-ipv4.tr,.pcap}

#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/netanim-module.h"
#include "ns3/network-module.h"
#include "ns3/wifi-module.h"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

using namespace ns3;

// Ung dung gui UDP tu mot dia chi nguon dinh truoc (IP gia cua Sybil).
class SybilClient : public Application
{
  public:
    SybilClient() = default;
    ~SybilClient() override = default;

    static TypeId
    GetTypeId()
    {
        static TypeId tid =
            TypeId("SybilClient").SetParent<Application>().AddConstructor<SybilClient>();
        return tid;
    }

    void
    Setup(Ipv4Address spoofSrc, Ipv4Address dst, uint16_t port, double interval,
          uint32_t size)
    {
        m_spoofSrc = spoofSrc;
        m_dst = dst;
        m_port = port;
        m_interval = interval;
        m_size = size;
    }

  private:
    void
    StartApplication() override
    {
        m_socket = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        const InetSocketAddress local(m_spoofSrc, 0);
        NS_ABORT_MSG_IF(m_socket->Bind(local) == -1,
                        "Sybil bind failed for " << m_spoofSrc);
        m_socket->Connect(InetSocketAddress(m_dst, m_port));
        ScheduleTx();
    }

    void
    StopApplication() override
    {
        Simulator::Cancel(m_sendEvent);
        if (m_socket)
        {
            m_socket->Close();
            m_socket = nullptr;
        }
    }

    void
    ScheduleTx()
    {
        m_sendEvent = Simulator::Schedule(Seconds(m_interval), &SybilClient::SendTx,
                                          this);
    }

    void
    SendTx()
    {
        Ptr<Packet> packet = Create<Packet>(m_size);
        m_socket->Send(packet);
        ScheduleTx();
    }

    Ptr<Socket> m_socket;
    Ipv4Address m_spoofSrc;
    Ipv4Address m_dst;
    uint16_t m_port = 9000;
    double m_interval = 0.2;
    uint32_t m_size = 512;
    EventId m_sendEvent;
};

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
    std::string labelMode = "phase"; // phase | source
    double normalInterval = 0.2;
    uint32_t normalSize = 192;
    uint32_t sybilCount = 4;
    double sybilInterval = 0.05;
    uint32_t sybilSize = 512;

    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", seed);
    cmd.AddValue("run", "Random run number", run);
    cmd.AddValue("nUavs", "Total UAVs including the sink (5..20)", nUavs);
    cmd.AddValue("attackerId", "Sybil UAV index (client only)", attackerId);
    cmd.AddValue("attackStart", "Attack start time (s)", attackStart);
    cmd.AddValue("mobility", "const | gaussmarkov", mobility);
    cmd.AddValue("gmSpeed", "GaussMarkov mean speed (m/s)", gmSpeed);
    cmd.AddValue("outputPrefix", "Override auto LT_ prefix", outputPrefix);
    cmd.AddValue("pcap", "Enable Wireshark PCAP (1/0)", pcap);
    cmd.AddValue("anim", "Enable NetAnim XML (1/0)", anim);
    cmd.AddValue("trace", "Enable ASCII IPv4 trace (1/0)", trace);
    cmd.AddValue("labelAll", "Label every row with the scenario label (1/0)", labelAll);
    cmd.AddValue("labelMode", "phase | source", labelMode);
    cmd.AddValue("normalInterval", "Normal packet interval (s)", normalInterval);
    cmd.AddValue("normalSize", "Normal payload (bytes)", normalSize);
    cmd.AddValue("sybilCount", "Number of spoofed source IPs", sybilCount);
    cmd.AddValue("sybilInterval", "Per-identity packet interval (s)", sybilInterval);
    cmd.AddValue("sybilSize", "Per-identity payload (bytes)", sybilSize);
    cmd.Parse(argc, argv);

    NS_ABORT_MSG_IF(nUavs < 5 || nUavs > 20, "nUavs must be between 5 and 20");
    NS_ABORT_MSG_IF(attackerId >= nUavs - 1, "attackerId must be a client (index < nUavs-1)");
    NS_ABORT_MSG_IF(attackStart < 7.0 || attackStart > 20.0,
                    "attackStart must be between 7 and 20 seconds");
    NS_ABORT_MSG_IF(sybilCount == 0, "sybilCount must be at least 1");
    NS_ABORT_MSG_IF(sybilInterval <= 0.0, "sybilInterval must be positive");
    NS_ABORT_MSG_IF(labelMode != "phase" && labelMode != "source",
                    "labelMode must be 'phase' or 'source'");
    if (outputPrefix.empty())
    {
        outputPrefix = "LT_Attack_Sybil_SpoofIP_s" + std::to_string(seed)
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
    const Ipv4Address attackerIp = interfaces.GetAddress(attackerId);
    const uint16_t destinationPort = 9000;
    const uint16_t warmupPort = 9001;

    // Gan cac dia chi IP gia vao interface cua attacker (vung 10.1.1.200+,
    // khong xung dot voi dia chi that .1..20).
    std::vector<Ipv4Address> sybilIps;
    {
        Ptr<Ipv4> attackerIpv4 = uavs.Get(attackerId)->GetObject<Ipv4>();
        const int32_t ifIndex =
            attackerIpv4->GetInterfaceForDevice(devices.Get(attackerId));
        const uint32_t aliasBase = Ipv4Address("10.1.1.200").Get();
        for (uint32_t k = 0; k < sybilCount; ++k)
        {
            const Ipv4Address alias(aliasBase + k);
            attackerIpv4->AddAddress(
                ifIndex, Ipv4InterfaceAddress(alias, Ipv4Mask("255.255.255.0")));
            sybilIps.push_back(alias);
        }
    }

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

    // Phase 2+3: hai doan thong thuong; attacker them sybilCount danh tinh.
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

    for (uint32_t k = 0; k < sybilCount; ++k)
    {
        Ptr<SybilClient> app = CreateObject<SybilClient>();
        app->Setup(sybilIps[k], sinkIp, destinationPort, sybilInterval, sybilSize);
        uavs.Get(attackerId)->AddApplication(app);
        app->SetStartTime(Seconds(attackStart + 0.05 * k));
        app->SetStopTime(Seconds(25.0));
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

    std::cout << "=== LT_Attack_Sybil_SpoofIP (S-01) ===\n"
              << "Nodes: " << nUavs << "; sink: UAV " << sinkId
              << "; sybil: UAV " << attackerId << " with " << sybilCount
              << " fake IPs (10.1.1.200+)\n"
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

        // Nhan: phase = moi flow sau attackStart; source = chi IP that va cac
        // IP gia cua attacker.
        const bool inAttackPhase =
            stats.timeFirstTxPacket.GetSeconds() >= attackStart; // C++20-safe
        bool isSybilSource = tuple.sourceAddress == attackerIp;
        if (!isSybilSource)
        {
            isSybilSource = std::find(sybilIps.begin(), sybilIps.end(),
                                      tuple.sourceAddress) != sybilIps.end();
        }
        std::string label = "Normal Traffic";
        if (labelAll || (labelMode == "phase" && inAttackPhase)
            || (labelMode == "source" && isSybilSource && inAttackPhase))
        {
            label = "Sybil Attack";
        }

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
