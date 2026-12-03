// LT_Attack_TCPSYN_BlockInbound.cc  (TCP SYN Flooding — PHUONG AN B-DUYET:
//   raw SYN IP-that + CHAN INBOUND tai attacker tu attackStart)
//
// MANDE 3 LOP (PROJECT_BIBLE): Normal / UDP Flooding / TCP SYN Flooding phai co
// executable, seed/run-space, output file va manifest RIENG. File nay chi sinh
// TCP SYN flooding; KHONG chua UDP flooding; khong dung chung manifest voi bo
// UDP flood. Merge chi sau khi kiem tra toan ven (AGENTS.md).
//
// CO CHE (khac RawRST o mot diem): sau khi smoke 2026-11-07 phat hien bo TCP
//   cua attacker tra RST cho moi SYN-ACK (pha huy socket nua-mo tai sink ngay
//   lap tuc), phuong an nay CHAN TOAN BO goi den attacker bat dau tu
//   attackStart bang ReceiveErrorModel tren device cua attacker
//   (RateErrorModel rate=1.0, Enable=false -> bat bang Schedule tai
//   attackStart — cung ky thuat voi LT_Attack_Grayhole_Selective).
//   Hau qua: SYN-ACK cua sink khong bao gio toi bo TCP attacker -> khong RST
//   -> moi SYN de lai mot socket SYN_RCVD tai sink, sink retransmit SYN-ACK
//   toi gioi han cua no -> TRANG THAI NUA-MO TICH LUY (muc tieu DoS dat duoc).
//   Luong UDP nen (background) khong anh huong vi chan chi tren attacker.
//   IP van LA IP THAT -> SrcAddr trong CSV la attacker, nhan sach.
// HAN CHE: chan inbound cung lam AODV HELLO den attacker bi roi -> route cua
//   cac nut khac toi attacker co the het han trong pha tan cong (SYN van di
//   ra duoc vi khong can route-moi cho dst=sink da co). Ghi nhan khi phan tich.
//
// Co che tan cong (raw-socket SYN flood):
//   Attacker gui goi TCP SYN "tran" (TcpHeader tu build, flag=SYN, khong payload
//   mac dinh -> 40 byte o tang IP) qua Ipv4RawSocket (protocol 6) voi SO CONG
//   NGUON KHAC NHAU theo moi goi.
//   Sink co TCP listener tren cong 9000 (PacketSink/TcpSocketFactory) de SYN co
//   noi de tao trang thai nua mo.
//   LUU Y TRUNG THUC: ns-3 TCP khong co backlog queue gioi han nhu Linux (khong
//   SYN cookie) -> mo phong dung luong SYN, KHONG phai nguong backlog he dieu hanh.
//
// Nhan (mapping DA DUYET 2026-11-07): TCP SYN Flood -> nhan "Flooding Attack"
//   trong schema 5 nhan UAVIDS-2025 (default phase-based; --labelMode=source
//   de chi nhan flow TCP cua attacker).
// Schema: 23 cot UAVIDS-2025; exporter cho phep protocol {6=TCP, 17=UDP} va in
//   chuoi giao thuc dong.
//
// 4 pha: warm-up 9001 (1-4s, loai khoi CSV) -> baseline UDP 9000 (5->attackStart)
//   -> SYN flood (attackStart->25s) -> dung 40s + CheckForLostPackets.
// Routing: Ipv4ListRoutingHelper (static 0 < AODV 10) — ban va AODV 2026-10-31.
//
// Ket qua: LT_Attack_TCPSYN_BlockInbound_s<seed>_r<run>{.csv,-anim.xml,-ipv4.tr,.pcap}

#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/netanim-module.h"
#include "ns3/network-module.h"
#include "ns3/error-model.h"
#include "ns3/tcp-header.h"
#include "ns3/wifi-module.h"

#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

using namespace ns3;

// Ung dung gui TCP SYN tho (raw socket, protocol 6) — lop tan cong rieng cua lop TCP SYN.
class SynFloodSender : public Application
{
  public:
    SynFloodSender() = default;
    ~SynFloodSender() override = default;

    static TypeId
    GetTypeId()
    {
        static TypeId tid = TypeId("SynFloodSender")
                                .SetParent<Application>()
                                .AddConstructor<SynFloodSender>();
        return tid;
    }

    void
    Setup(Ipv4Address dst, uint16_t dport, double interval, uint32_t payload,
          uint32_t maxConnections, uint16_t basePort, uint16_t portSpan)
    {
        m_dst = dst;
        m_dport = dport;
        m_interval = interval;
        m_payload = payload;
        m_maxConnections = maxConnections;
        m_basePort = basePort;
        m_portSpan = portSpan;
    }

  private:
    void
    StartApplication() override
    {
        m_socket = Socket::CreateSocket(GetNode(), Ipv4RawSocketFactory::GetTypeId());
        m_socket->SetAttribute("Protocol", UintegerValue(6)); // TCP
        // Rok SYN-ACK cua sink chi de tieu thu, khong tra loi gi (giu nua mo).
        m_socket->SetRecvCallback(MakeCallback(&SynFloodSender::DiscardRecv, this));
        m_sent = 0;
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
    DiscardRecv(Ptr<Socket>)
    {
        // Tieu thu goi den (SYN-ACK/RST) ma khong phan hoi — ket noi giu nua mo.
    }

    void
    ScheduleTx()
    {
        m_sendEvent = Simulator::Schedule(Seconds(m_interval), &SynFloodSender::SendSyn, this);
    }

    void
    SendSyn()
    {
        if (m_maxConnections > 0 && m_sent >= m_maxConnections)
        {
            return; // du so ket noi yeu cau
        }
        TcpHeader syn;
        syn.SetSourcePort(static_cast<uint16_t>(m_basePort + (m_sent % m_portSpan)));
        syn.SetDestinationPort(m_dport);
        syn.SetFlags(TcpHeader::SYN);
        syn.SetSequenceNumber(SequenceNumber32(1000 + m_sent));
        syn.SetWindowSize(65535);

        Ptr<Packet> packet = Create<Packet>(m_payload);
        packet->AddHeader(syn);
        m_socket->SendTo(packet, 0, InetSocketAddress(m_dst, m_dport));
        ++m_sent;
        ScheduleTx();
    }

    Ptr<Socket> m_socket;
    Ipv4Address m_dst;
    uint16_t m_dport = 9000;
    double m_interval = 0.002;
    uint32_t m_payload = 0;
    uint32_t m_maxConnections = 0;
    uint16_t m_basePort = 30000;
    uint16_t m_portSpan = 20000;
    uint32_t m_sent = 0;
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
    std::string mobility = "const"; // const | gaussmarkov
    double gmSpeed = 10.0;
    std::string outputPrefix;
    bool pcap = false;
    bool anim = true;
    bool trace = true;
    bool labelAll = false;
    std::string labelMode = "phase"; // phase | source
    bool background = true;          // true: giu luong UDP nen truoc va trong pha tan cong
    double normalInterval = 0.2;
    uint32_t normalSize = 192;
    double synRate = 500.0;          // SYN moi giay
    uint32_t synSize = 0;            // payload TCP (0 = SYN tran, 40 B tang IP)
    uint32_t maxConnections = 0;     // 0 = khong gioi han trong cua so tan cong
    uint16_t synBasePort = 30000;
    uint16_t synPortSpan = 20000;

    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", seed);
    cmd.AddValue("run", "Random run number", run);
    cmd.AddValue("nUavs", "Total UAVs including the sink (5..20)", nUavs);
    cmd.AddValue("attackerId", "SYN-flood UAV index (client only)", attackerId);
    cmd.AddValue("attackStart", "Attack start time (s)", attackStart);
    cmd.AddValue("mobility", "const | gaussmarkov", mobility);
    cmd.AddValue("gmSpeed", "GaussMarkov mean speed (m/s)", gmSpeed);
    cmd.AddValue("outputPrefix", "Override auto LT_ prefix", outputPrefix);
    cmd.AddValue("pcap", "Enable Wireshark PCAP (1/0)", pcap);
    cmd.AddValue("anim", "Enable NetAnim XML (1/0)", anim);
    cmd.AddValue("trace", "Enable ASCII IPv4 trace (1/0)", trace);
    cmd.AddValue("labelAll", "Label every row with the scenario label (1/0)", labelAll);
    cmd.AddValue("labelMode", "phase | source", labelMode);
    cmd.AddValue("background", "Keep normal UDP background traffic (1/0)", background);
    cmd.AddValue("normalInterval", "Normal packet interval (s)", normalInterval);
    cmd.AddValue("normalSize", "Normal payload (bytes)", normalSize);
    cmd.AddValue("synRate", "SYN packets per second", synRate);
    cmd.AddValue("synSize", "TCP payload per SYN (bytes)", synSize);
    cmd.AddValue("maxConnections", "Stop after N SYNs (0 = unlimited in window)", maxConnections);
    cmd.AddValue("synBasePort", "First attacker source port", synBasePort);
    cmd.AddValue("synPortSpan", "Source-port span for distinct connections", synPortSpan);
    cmd.Parse(argc, argv);

    // ---------------- validation ----------------
    NS_ABORT_MSG_IF(nUavs < 5 || nUavs > 20, "nUavs must be between 5 and 20");
    NS_ABORT_MSG_IF(attackerId >= nUavs - 1, "attackerId must be a client (index < nUavs-1)");
    NS_ABORT_MSG_IF(attackStart < 7.0 || attackStart > 20.0,
                    "attackStart must be between 7 and 20 seconds");
    NS_ABORT_MSG_IF(synRate <= 0.0 || synRate > 5000.0,
                    "synRate must be in (0, 5000] (memory of half-open sockets on sink)");
    NS_ABORT_MSG_IF(labelMode != "phase" && labelMode != "source",
                    "labelMode must be 'phase' or 'source'");
    if (outputPrefix.empty())
    {
        outputPrefix = "LT_Attack_TCPSYN_BlockInbound_s" + std::to_string(seed)
                       + "_r" + std::to_string(run);
    }

    RngSeedManager::SetSeed(seed);
    RngSeedManager::SetRun(run);

    // ---------------- nodes and mobility ----------------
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

    // ---------------- Wi-Fi, routing (ban va AODV), addressing ----------------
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

    // PHUONG AN B (diem khac biet duy nhat so voi RawRST): chan toan bo goi den
    // attacker tu attackStart — SYN-ACK cua sink khong bao gio toi bo TCP
    // attacker -> khong RST -> socket nua-mo tai sink tich luy (muc tieu DoS).
    // VAN VA 2026-11-07: ns-3-dev KHONG co attribute "Enable" tren
    // RateErrorModel (NS_FATAL da xay) -> thay the bang cach GAN model vao
    // device TAI attackStart (PointerValue runtime — truoc do device khong co
    // model -> khong chan warm-up/AODV).
    Ptr<RateErrorModel> inboundBlock = CreateObject<RateErrorModel>();
    inboundBlock->SetAttribute("ErrorUnit", EnumValue(RateErrorModel::ERROR_UNIT_PACKET));
    inboundBlock->SetAttribute("ErrorRate", DoubleValue(1.0));
    // RanVar mac dinh cua RateErrorModel da la Uniform(0,1) — khong can dat.
    // LUU Y 2026-11-07 (lan 2): WifiNetDevice KHONG co attribute
    // "ReceiveErrorModel" (NS_FATAL da xay) — trong ns-3 hien dai model nam o
    // WifiPhy: "PostReceptionErrorModel" (ro goi SA KHI nhan, truoc khi len
    // stack) -> SYN-ACK khong den TcpL4Protocol -> khong RST.
    Ptr<WifiPhy> attackerPhy =
        DynamicCast<WifiNetDevice>(devices.Get(attackerId))->GetPhy();
    Simulator::Schedule(Seconds(attackStart), [attackerPhy, inboundBlock]()
    {
        attackerPhy->SetAttribute("PostReceptionErrorModel", PointerValue(inboundBlock));
    });

    AodvHelper aodv;
    aodv.Set("EnableHello", BooleanValue(true));
    // QUAN TRONG: Ipv4ListRoutingHelper (static 0 < AODV 10) — SetRoutingHelper(aodv)
    // truc tiep lam GetStaticRouting() tra null (crash da xay ra 2026-10-31).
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
    const Ipv4Address attackerIp = interfaces.GetAddress(attackerId);
    const uint16_t destinationPort = 9000;
    const uint16_t warmupPort = 9001;

    // ---------------- Phase 1: warm-up UDP cong 9001 ----------------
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

    // ---------------- Phase 2+3: dich vu tren cong 9000 ----------------
    // UDP server (luong nen) + TCP listener (noi tich luy nua mo) cung cong 9000.
    UdpServerHelper server(destinationPort);
    ApplicationContainer serverApps = server.Install(uavs.Get(sinkId));
    serverApps.Start(Seconds(1.0));
    serverApps.Stop(Seconds(40.0));

    PacketSinkHelper tcpSinkHelper("ns3::TcpSocketFactory",
                                   InetSocketAddress(Ipv4Address::GetAny(), destinationPort));
    ApplicationContainer tcpSink = tcpSinkHelper.Install(uavs.Get(sinkId));
    tcpSink.Start(Seconds(1.0));
    tcpSink.Stop(Seconds(40.0));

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

    if (background)
    {
        // Hai doan moi nguon (pre/post attackStart) de nhan theo pha du sach le.
        for (uint32_t i = 0; i < nUavs - 1; ++i)
        {
            installStream(i, 5.0 + 0.1 * i, attackStart, normalInterval, normalSize);
            installStream(i, attackStart, 25.0, normalInterval, normalSize);
        }
    }
    else
    {
        // Che do nghiem: khong luong nen -> raw output chi chua TCP SYN (mandate
        // doc lap toi da giua cac lop). Voi UDP nho warm-up van o cong 9001
        // va bi loai khoi CSV.
        installStream(attackerId, 5.0 + 0.1 * attackerId, attackStart,
                      normalInterval, normalSize);
    }

    // Phase 3: SYN flood tu attackStart den 25 s.
    Ptr<SynFloodSender> syn = CreateObject<SynFloodSender>();
    syn->Setup(sinkIp, destinationPort, 1.0 / synRate, synSize,
               maxConnections, synBasePort, synPortSpan);
    uavs.Get(attackerId)->AddApplication(syn);
    syn->SetStartTime(Seconds(attackStart));
    syn->SetStopTime(Seconds(25.0));

    // ---------------- FlowMonitor va NetAnim ----------------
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

    std::cout << "=== LT_Attack_TCPSYN_BlockInbound (phuong an B: chan inbound tu attackStart) ===\n"
              << "Nodes: " << nUavs << "; sink: UAV " << sinkId
              << "; attacker: UAV " << attackerId
              << "; synRate: " << synRate << "/s; synSize: " << synSize
              << "B; maxConn: " << maxConnections << "\n"
              << "Seed: " << seed << "; run: " << run
              << "; phase boundary: " << attackStart << " s\n";

    // ---------------- Phase 4: dung 40s, xuat CSV 23 cot ----------------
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

        // Khac bo LT_ UDP: chap nhan ca TCP (6) va UDP (17); goi SYN-ACK nguoc
        // (dstPort = cong nguon tam thoi cua attacker) tu bi loai vi dstPort != 9000.
        if ((tuple.protocol != 17 && tuple.protocol != 6)
            || tuple.destinationPort != destinationPort)
        {
            continue;
        }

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

        const std::string proto = (tuple.protocol == 6) ? "TCP" : "UDP";

        // Nhan: phase mac dinh (UAVIDS-style); source = chi flow TCP cua attacker.
        const bool inAttackPhase =
            stats.timeFirstTxPacket.GetSeconds() >= attackStart; // C++20-safe
        bool hit = labelAll || inAttackPhase;
        if (labelMode == "source")
        {
            hit = labelAll
                  || (inAttackPhase && tuple.sourceAddress == attackerIp
                      && tuple.protocol == 6);
        }
        const std::string label = hit ? "Flooding Attack" : "Normal Traffic";

        csv << entry.first << ',' << duration << ',' << tuple.sourceAddress << ','
            << tuple.sourcePort << ',' << tuple.destinationAddress << ','
            << tuple.destinationPort << ',' << proto << ',' << stats.txPackets
            << ',' << stats.rxPackets << ',' << stats.lostPackets << ','
            << stats.txBytes << ',' << stats.rxBytes << ',' << txPacketRate << ','
            << rxPacketRate << ',' << txByteRate << ',' << rxByteRate << ','
            << meanDelay << ',' << meanJitter << ',' << throughputKbps << ','
            << meanPktSize << ',' << dropRate << ',' << avgHops << ','
            << label << '\n';
        ++exportedFlows;
    }
    csv.close();

    std::cout << "Exported flows: " << exportedFlows
              << "\nCSV: " << outputPrefix << ".csv\nSimulation finished.\n";
    Simulator::Destroy();
    return 0;
}
