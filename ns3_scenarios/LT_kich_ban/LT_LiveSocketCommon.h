#ifndef LT_LIVE_SOCKET_COMMON_H
#define LT_LIVE_SOCKET_COMMON_H

#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/energy-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/netanim-module.h"
#include "ns3/network-module.h"
#include "ns3/wifi-module.h"
#include "ns3/wifi-radio-energy-model-helper.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

namespace lt_live
{

using namespace ns3;

// Minimal POSIX TCP NDJSON client connecting NS-3 GCS/Sink to Python ML Server.
class TcpJsonClient
{
  public:
    ~TcpJsonClient()
    {
        Close();
    }

    bool Connect(const std::string& host, uint16_t port)
    {
        Close();
        m_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (m_fd < 0)
        {
            return false;
        }

        int flag = 1;
        ::setsockopt(m_fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));

        struct timeval tv{};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        ::setsockopt(m_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(m_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) <= 0)
        {
            Close();
            return false;
        }

        if (::connect(m_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
        {
            Close();
            return false;
        }
        return true;
    }

    bool SendLine(const std::string& line)
    {
        if (m_fd < 0)
        {
            return false;
        }
        std::string payload = line;
        if (payload.empty() || payload.back() != '\n')
        {
            payload.push_back('\n');
        }
        size_t sentTotal = 0;
        while (sentTotal < payload.size())
        {
            const ssize_t n = ::send(m_fd,
                                     payload.data() + sentTotal,
                                     payload.size() - sentTotal,
                                     0);
            if (n <= 0)
            {
                return false;
            }
            sentTotal += static_cast<size_t>(n);
        }
        return true;
    }

    bool RecvLine(std::string& outLine)
    {
        outLine.clear();
        if (m_fd < 0)
        {
            return false;
        }
        while (true)
        {
            const size_t pos = m_recvBuf.find('\n');
            if (pos != std::string::npos)
            {
                outLine = m_recvBuf.substr(0, pos);
                m_recvBuf.erase(0, pos + 1);
                return true;
            }
            char buf[2048];
            const ssize_t n = ::recv(m_fd, buf, sizeof(buf), 0);
            if (n <= 0)
            {
                return false;
            }
            m_recvBuf.append(buf, static_cast<size_t>(n));
        }
    }

    void Close()
    {
        if (m_fd >= 0)
        {
            ::close(m_fd);
            m_fd = -1;
        }
        m_recvBuf.clear();
    }

    bool IsConnected() const
    {
        return m_fd >= 0;
    }

  private:
    int m_fd = -1;
    std::string m_recvBuf;
};

struct MlVerdict
{
    uint32_t uavId = 0;
    double pAttack = 0.0;
    int pred = 0;
    int streak = 0;
    int confirmed = 0;
};

// Simple extractor for flat numeric fields per uav_id in server JSON reply:
// {"type":"prediction","window_end_s":11,"results":[{"uav_id":0,"p_attack":0.92,"pred":1,"streak":1,"confirmed":0},...]}
inline std::vector<MlVerdict>
ParsePredictionReply(const std::string& jsonLine)
{
    std::vector<MlVerdict> out;
    size_t pos = 0;
    while (true)
    {
        const size_t idx = jsonLine.find("\"uav_id\"", pos);
        if (idx == std::string::npos)
        {
            break;
        }
        const size_t objStart = jsonLine.rfind('{', idx);
        const size_t objEnd = jsonLine.find('}', idx);
        if (objStart == std::string::npos || objEnd == std::string::npos)
        {
            break;
        }
        const std::string obj = jsonLine.substr(objStart, objEnd - objStart + 1);
        auto getNum = [&](const std::string& key, double defVal) -> double {
            const size_t k = obj.find("\"" + key + "\"");
            if (k == std::string::npos)
            {
                return defVal;
            }
            const size_t colon = obj.find(':', k);
            if (colon == std::string::npos)
            {
                return defVal;
            }
            try
            {
                return std::stod(obj.substr(colon + 1));
            }
            catch (...)
            {
                return defVal;
            }
        };
        MlVerdict v;
        v.uavId = static_cast<uint32_t>(getNum("uav_id", 0.0));
        v.pAttack = getNum("p_attack", 0.0);
        v.pred = static_cast<int>(getNum("pred", 0.0));
        v.streak = static_cast<int>(getNum("streak", 0.0));
        v.confirmed = static_cast<int>(getNum("confirmed", 0.0));
        out.push_back(v);
        pos = objEnd + 1;
    }
    return out;
}

struct WindowSample
{
    double rxTime = 0.0;
    uint32_t ipBytes = 0;
    double delayMs = 0.0;
};

struct WindowFeatures
{
    uint32_t uavId = 0;
    std::string sourceIp;
    uint32_t rxPackets = 0;
    uint64_t rxIpBytes = 0;
    double meanIpPacketBytes = 0.0;
    double meanIatS = 0.0;
    double stdIatS = 0.0;
    double maxIatS = 0.0;
    int iatAvailable = 0;
    uint32_t txPackets = 0;
    uint32_t macDrops = 0;
    double meanDelayMs = 0.0;
    double energyJ = 100.0;
};

// Tracks Sink Ipv4L3Protocol::Rx packets (port 9000), client Tx, and MAC queue drops.
class FanetWindowMonitor
{
  public:
    FanetWindowMonitor(uint32_t nClients,
                       Ipv4Address sinkIp,
                       uint16_t dstPort,
                       const std::vector<Ipv4Address>& clientIps,
                       const std::vector<Ptr<ns3::energy::EnergySource>>& energySources)
        : m_nClients(nClients),
          m_sinkIp(sinkIp),
          m_dstPort(dstPort),
          m_clientIps(clientIps),
          m_energySources(energySources),
          m_rxSamples(nClients),
          m_txCounts(nClients, 0),
          m_macDrops(nClients, 0)
    {
        for (uint32_t i = 0; i < nClients; ++i)
        {
            m_ipToId[clientIps[i].Get()] = i;
        }
    }

    void AttachTraces(const NodeContainer& uavs,
                      const NetDeviceContainer& devices,
                      uint32_t sinkId)
    {
        // Hook Sink Ipv4L3Protocol::Rx
        Ptr<Ipv4L3Protocol> sinkIpv4 = uavs.Get(sinkId)->GetObject<Ipv4L3Protocol>();
        sinkIpv4->TraceConnectWithoutContext(
            "Rx",
            MakeCallback(&FanetWindowMonitor::OnSinkIpv4Rx, this));

        // Hook Client Tx and WifiMacQueue Drop
        for (uint32_t i = 0; i < m_nClients; ++i)
        {
            Ptr<Ipv4L3Protocol> clientIpv4 = uavs.Get(i)->GetObject<Ipv4L3Protocol>();
            clientIpv4->TraceConnect(
                "Tx",
                std::to_string(i),
                MakeCallback(&FanetWindowMonitor::OnClientIpv4Tx, this));

            Ptr<WifiNetDevice> wifiDev = DynamicCast<WifiNetDevice>(devices.Get(i));
            if (wifiDev && wifiDev->GetMac())
            {
                wifiDev->GetMac()->TraceConnect(
                    "MacTxDrop",
                    std::to_string(i),
                    MakeCallback(&FanetWindowMonitor::OnMacTxDrop, this));
                Ptr<WifiMacQueue> q = wifiDev->GetMac()->GetTxopQueue(AC_BE_NQOS);
                if (q)
                {
                    q->TraceConnect(
                        "Drop",
                        std::to_string(i),
                        MakeCallback(&FanetWindowMonitor::OnClientQueueDrop, this));
                    q->TraceConnect(
                        "Expired",
                        std::to_string(i),
                        MakeCallback(&FanetWindowMonitor::OnClientQueueDrop, this));
                }
            }
            clientIpv4->TraceConnect(
                "Drop",
                std::to_string(i),
                MakeCallback(&FanetWindowMonitor::OnIpv4Drop, this));
        }
    }

    std::vector<WindowFeatures> SnapshotAndReset()
    {
        std::vector<WindowFeatures> out(m_nClients);
        for (uint32_t i = 0; i < m_nClients; ++i)
        {
            WindowFeatures& wf = out[i];
            wf.uavId = i;
            std::ostringstream oss;
            oss << m_clientIps[i];
            wf.sourceIp = oss.str();
            wf.txPackets = m_txCounts[i];
            wf.macDrops = m_macDrops[i];
            if (i < m_energySources.size() && m_energySources[i])
            {
                wf.energyJ = m_energySources[i]->GetRemainingEnergy();
            }

            auto& vec = m_rxSamples[i];
            std::sort(vec.begin(),
                      vec.end(),
                      [](const WindowSample& a, const WindowSample& b) {
                          return a.rxTime < b.rxTime;
                      });
            wf.rxPackets = static_cast<uint32_t>(vec.size());
            uint64_t bytesSum = 0;
            double delaySum = 0.0;
            for (const auto& s : vec)
            {
                bytesSum += s.ipBytes;
                delaySum += s.delayMs;
            }
            wf.rxIpBytes = bytesSum;
            wf.meanIpPacketBytes =
                wf.rxPackets > 0 ? static_cast<double>(bytesSum) / wf.rxPackets : 0.0;
            wf.meanDelayMs =
                wf.rxPackets > 0 ? delaySum / wf.rxPackets : 0.0;

            if (vec.size() >= 2)
            {
                wf.iatAvailable = 1;
                std::vector<double> iats;
                iats.reserve(vec.size() - 1);
                double iatSum = 0.0;
                double maxIat = 0.0;
                for (size_t k = 1; k < vec.size(); ++k)
                {
                    const double dt = vec[k].rxTime - vec[k - 1].rxTime;
                    iats.push_back(dt);
                    iatSum += dt;
                    if (dt > maxIat)
                    {
                        maxIat = dt;
                    }
                }
                const double meanIat = iatSum / static_cast<double>(iats.size());
                double sqDiff = 0.0;
                for (double dt : iats)
                {
                    const double d = dt - meanIat;
                    sqDiff += d * d;
                }
                wf.meanIatS = meanIat;
                wf.stdIatS = std::sqrt(sqDiff / static_cast<double>(iats.size()));
                wf.maxIatS = maxIat;
            }

            vec.clear();
            m_txCounts[i] = 0;
            m_macDrops[i] = 0;
        }
        return out;
    }

    uint32_t GetCurrentRxCount(uint32_t uavId) const
    {
        return uavId < m_rxSamples.size() ? static_cast<uint32_t>(m_rxSamples[uavId].size()) : 0;
    }

    uint32_t GetCurrentTxCount(uint32_t uavId) const
    {
        return uavId < m_txCounts.size() ? m_txCounts[uavId] : 0;
    }

    uint32_t GetCurrentMacDropCount(uint32_t uavId) const
    {
        return uavId < m_macDrops.size() ? m_macDrops[uavId] : 0;
    }

    double GetCurrentEnergyJ(uint32_t uavId) const
    {
        if (uavId < m_energySources.size() && m_energySources[uavId])
        {
            return m_energySources[uavId]->GetRemainingEnergy();
        }
        return 0.0;
    }

  private:
    void OnSinkIpv4Rx(Ptr<const Packet> p, Ptr<Ipv4> /*ipv4*/, uint32_t /*iface*/)
    {
        Ptr<Packet> copy = p->Copy();
        Ipv4Header ipHdr;
        if (copy->GetSize() < ipHdr.GetSerializedSize())
        {
            return;
        }
        copy->RemoveHeader(ipHdr);
        if (ipHdr.GetDestination() != m_sinkIp || ipHdr.GetProtocol() != 17)
        {
            return;
        }
        UdpHeader udpHdr;
        if (copy->GetSize() < udpHdr.GetSerializedSize())
        {
            return;
        }
        copy->RemoveHeader(udpHdr);
        if (udpHdr.GetDestinationPort() != m_dstPort)
        {
            return;
        }

        const uint32_t srcKey = ipHdr.GetSource().Get();
        auto it = m_ipToId.find(srcKey);
        if (it == m_ipToId.end())
        {
            return;
        }

        uint32_t seq = 0;
        int64_t tsNs = 0;
        SeqTsHeader seqTs;
        if (copy->GetSize() >= seqTs.GetSerializedSize())
        {
            copy->PeekHeader(seqTs);
            seq = seqTs.GetSeq();
            tsNs = seqTs.GetTs().GetNanoSeconds();
        }

        const auto dedupKey = std::make_tuple(srcKey, udpHdr.GetSourcePort(), seq, tsNs);
        if (!m_seen.insert(dedupKey).second)
        {
            return;
        }

        const double nowS = Simulator::Now().GetSeconds();
        const double delayMs =
            tsNs > 0 ? (Simulator::Now().GetNanoSeconds() - tsNs) / 1e6 : 0.0;
        m_rxSamples[it->second].push_back({nowS, p->GetSize(), std::max(0.0, delayMs)});
    }

    void OnClientIpv4Tx(std::string context,
                        Ptr<const Packet> p,
                        Ptr<Ipv4> /*ipv4*/,
                        uint32_t /*iface*/)
    {
        const uint32_t id = static_cast<uint32_t>(std::stoul(context));
        if (id >= m_nClients)
        {
            return;
        }
        Ptr<Packet> copy = p->Copy();
        Ipv4Header ipHdr;
        if (copy->GetSize() < ipHdr.GetSerializedSize())
        {
            return;
        }
        copy->RemoveHeader(ipHdr);
        if (ipHdr.GetDestination() != m_sinkIp || ipHdr.GetProtocol() != 17)
        {
            return;
        }
        UdpHeader udpHdr;
        if (copy->GetSize() < udpHdr.GetSerializedSize())
        {
            return;
        }
        copy->RemoveHeader(udpHdr);
        if (udpHdr.GetDestinationPort() == m_dstPort)
        {
            ++m_txCounts[id];
        }
    }

    void OnClientQueueDrop(std::string context, Ptr<const WifiMpdu> /*mpdu*/)
    {
        const uint32_t id = static_cast<uint32_t>(std::stoul(context));
        if (id < m_nClients)
        {
            ++m_macDrops[id];
        }
    }

    void OnMacTxDrop(std::string context, Ptr<const Packet> /*p*/)
    {
        const uint32_t id = static_cast<uint32_t>(std::stoul(context));
        if (id < m_nClients)
        {
            ++m_macDrops[id];
        }
    }

    void OnIpv4Drop(std::string context,
                    const Ipv4Header& hdr,
                    Ptr<const Packet> /*p*/,
                    Ipv4L3Protocol::DropReason /*reason*/,
                    Ptr<Ipv4> /*ipv4*/,
                    uint32_t /*iface*/)
    {
        const uint32_t id = static_cast<uint32_t>(std::stoul(context));
        if (id < m_nClients && hdr.GetProtocol() == 17)
        {
            ++m_macDrops[id];
        }
    }

    uint32_t m_nClients;
    Ipv4Address m_sinkIp;
    uint16_t m_dstPort;
    std::vector<Ipv4Address> m_clientIps;
    std::vector<Ptr<ns3::energy::EnergySource>> m_energySources;
    std::map<uint32_t, uint32_t> m_ipToId;
    std::vector<std::vector<WindowSample>> m_rxSamples;
    std::vector<uint32_t> m_txCounts;
    std::vector<uint32_t> m_macDrops;
    std::set<std::tuple<uint32_t, uint16_t, uint32_t, int64_t>> m_seen;
};

struct ScenarioConfig
{
    uint32_t seed = 42;
    uint64_t run = 1;
    uint32_t nUavs = 5;
    std::string mobility = "gaussmarkov";
    double gmSpeed = 5.0;
    double normalInterval = 0.02; // 50 pps (khop train.csv)
    uint32_t normalSize = 512;
    std::string outputPrefix;
    bool anim = true;
    bool animMeta = true;
    bool openAnim = true;
    bool trace = true;
    bool pcap = false;
    bool realtime = false;
    double simStop = 40.0;
    bool useSocket = true;
    std::string serverIp = "172.31.48.1";
    uint16_t serverPort = 5555;
    std::string liveAnimHost = "127.0.0.1";
    uint16_t liveAnimPort = 0;
};

struct FanetContext
{
    NodeContainer uavs;
    NetDeviceContainer devices;
    Ipv4InterfaceContainer interfaces;
    std::vector<Ptr<ns3::energy::EnergySource>> energySources;
    uint32_t sinkId = 4;
    Ipv4Address sinkIp;
    std::vector<Ipv4Address> clientIps;
};

inline FanetContext
BuildFanetTopology(const ScenarioConfig& cfg)
{
    FanetContext ctx;
    ctx.uavs.Create(cfg.nUavs);
    ctx.sinkId = cfg.nUavs - 1;

    Ptr<ListPositionAllocator> positions = CreateObject<ListPositionAllocator>();
    const double ringRadius =
        40.0 / (2.0 * std::sin(M_PI / static_cast<double>(cfg.nUavs - 1)));
    for (uint32_t i = 0; i < cfg.nUavs - 1; ++i)
    {
        const double angle = 2.0 * M_PI * static_cast<double>(i)
                             / static_cast<double>(cfg.nUavs - 1);
        positions->Add(Vector(ringRadius * std::cos(angle),
                              ringRadius * std::sin(angle),
                              30.0));
    }
    positions->Add(Vector(0.0, 0.0, 30.0)); // Sink / GCS at center

    MobilityHelper mobilityHelper;
    mobilityHelper.SetPositionAllocator(positions);
    if (cfg.mobility == "const")
    {
        mobilityHelper.SetMobilityModel("ns3::ConstantVelocityMobilityModel");
        mobilityHelper.Install(ctx.uavs);
        for (uint32_t i = 0; i < cfg.nUavs; ++i)
        {
            if (i == ctx.sinkId)
            {
                continue;
            }
            ctx.uavs.Get(i)
                ->GetObject<ConstantVelocityMobilityModel>()
                ->SetVelocity(Vector(1.5 * std::cos(i), 1.5 * std::sin(i), 0.0));
        }
    }
    else
    {
        // Client UAVs patrol dynamically with GaussMarkov inside radio range of GCS;
        // Sink/GCS hovers gently near center so missions stay in C2 range.
        NodeContainer clientNodes;
        for (uint32_t i = 0; i < ctx.uavs.GetN() - 1; ++i)
        {
            clientNodes.Add(ctx.uavs.Get(i));
        }
        Ptr<ListPositionAllocator> clientPos = CreateObject<ListPositionAllocator>();
        for (uint32_t i = 0; i < cfg.nUavs - 1; ++i)
        {
            const double angle = 2.0 * M_PI * static_cast<double>(i)
                                 / static_cast<double>(cfg.nUavs - 1);
            clientPos->Add(Vector(ringRadius * std::cos(angle),
                                  ringRadius * std::sin(angle),
                                  30.0));
        }
        std::ostringstream velVar;
        velVar << "ns3::ConstantRandomVariable[Constant=" << cfg.gmSpeed << "]";
        MobilityHelper clientMob;
        clientMob.SetPositionAllocator(clientPos);
        clientMob.SetMobilityModel(
            "ns3::GaussMarkovMobilityModel",
            "TimeStep",
            TimeValue(Seconds(0.5)),
            "Alpha",
            DoubleValue(0.85),
            "MeanVelocity",
            StringValue(velVar.str()),
            "MeanDirection",
            StringValue("ns3::UniformRandomVariable[Min=0.0|Max=6.283185307]"),
            "MeanPitch",
            StringValue("ns3::ConstantRandomVariable[Constant=0.0]"),
            "NormalVelocity",
            StringValue("ns3::NormalRandomVariable[Mean=0.0|Variance=0.8|Bound=2.0]"),
            "NormalDirection",
            StringValue("ns3::NormalRandomVariable[Mean=0.0|Variance=0.4|Bound=1.2]"),
            "Bounds",
            BoxValue(Box(-45.0, 45.0, -45.0, 45.0, 27.0, 33.0)));
        clientMob.Install(clientNodes);

        Ptr<ListPositionAllocator> sinkPos = CreateObject<ListPositionAllocator>();
        sinkPos->Add(Vector(0.0, 0.0, 30.0));
        MobilityHelper sinkMob;
        sinkMob.SetPositionAllocator(sinkPos);
        sinkMob.SetMobilityModel("ns3::ConstantPositionMobilityModel");
        sinkMob.Install(ctx.uavs.Get(ctx.sinkId));
    }

    YansWifiChannelHelper channel = YansWifiChannelHelper::Default();
    YansWifiPhyHelper phy;
    phy.SetChannel(channel.Create());

    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211a);
    wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                 "DataMode",
                                 StringValue("OfdmRate6Mbps"),
                                 "ControlMode",
                                 StringValue("OfdmRate6Mbps"));
    WifiMacHelper mac;
    mac.SetType("ns3::AdhocWifiMac");
    ctx.devices = wifi.Install(phy, mac, ctx.uavs);
    if (cfg.pcap)
    {
        phy.EnablePcapAll(cfg.outputPrefix);
    }

    // Install battery energy source & Wi-Fi radio energy model (visible in NetAnim Stats).
    BasicEnergySourceHelper basicEnergy;
    basicEnergy.Set("BasicEnergySourceInitialEnergyJ", DoubleValue(500.0));
    basicEnergy.Set("BasicEnergySupplyVoltageV", DoubleValue(11.1));
    ns3::energy::EnergySourceContainer energyContainer = basicEnergy.Install(ctx.uavs);

    WifiRadioEnergyModelHelper radioEnergy;
    radioEnergy.Set("TxCurrentA", DoubleValue(0.38));
    radioEnergy.Set("RxCurrentA", DoubleValue(0.313));
    radioEnergy.Set("IdleCurrentA", DoubleValue(0.273));
    radioEnergy.Set("SleepCurrentA", DoubleValue(0.033));
    radioEnergy.Install(ctx.devices, energyContainer);

    ctx.energySources.reserve(energyContainer.GetN());
    for (uint32_t i = 0; i < energyContainer.GetN(); ++i)
    {
        ctx.energySources.push_back(energyContainer.Get(i));
    }

    AodvHelper aodv;
    aodv.Set("EnableHello", BooleanValue(true));
    Ipv4ListRoutingHelper listRouting;
    Ipv4StaticRoutingHelper staticRoutingHelper;
    listRouting.Add(staticRoutingHelper, 20); // Static loopback self-route > AODV (10)
    listRouting.Add(aodv, 10);

    InternetStackHelper internet;
    internet.SetRoutingHelper(listRouting);
    internet.Install(ctx.uavs);

    Ipv4AddressHelper address;
    address.SetBase("10.1.1.0", "255.255.255.0");
    ctx.interfaces = address.Assign(ctx.devices);
    ctx.sinkIp = ctx.interfaces.GetAddress(ctx.sinkId);
    for (uint32_t i = 0; i < ctx.uavs.GetN(); ++i)
    {
        Ptr<Ipv4> ipv4 = ctx.uavs.Get(i)->GetObject<Ipv4>();
        staticRoutingHelper.GetStaticRouting(ipv4)->AddHostRouteTo(
            ctx.interfaces.GetAddress(i),
            0); // Route own IP to loopback (prevents SendIcmpNoRoute infinite loop)
    }
    for (uint32_t i = 0; i < ctx.uavs.GetN() - 1; ++i)
    {
        ctx.clientIps.push_back(ctx.interfaces.GetAddress(i));
    }

    if (cfg.trace)
    {
        AsciiTraceHelper ascii;
        internet.EnableAsciiIpv4All(
            ascii.CreateFileStream(cfg.outputPrefix + "-ipv4.tr"));
    }
    return ctx;
}

inline void
InstallWarmupAndServer(const FanetContext& ctx, uint16_t dstPort, uint16_t warmupPort)
{
    UdpServerHelper warmupServer(warmupPort);
    ApplicationContainer warmupSink = warmupServer.Install(ctx.uavs.Get(ctx.sinkId));
    warmupSink.Start(Seconds(1.0));
    warmupSink.Stop(Seconds(40.0));

    for (uint32_t i = 0; i < ctx.uavs.GetN() - 1; ++i)
    {
        UdpClientHelper warmupClient(ctx.sinkIp, warmupPort);
        warmupClient.SetAttribute("MaxPackets", UintegerValue(10));
        warmupClient.SetAttribute("Interval", TimeValue(Seconds(0.3)));
        warmupClient.SetAttribute("PacketSize", UintegerValue(64));
        ApplicationContainer warmupApps = warmupClient.Install(ctx.uavs.Get(i));
        warmupApps.Start(Seconds(1.0 + 0.1 * i));
        warmupApps.Stop(Seconds(4.0));
    }

    UdpServerHelper server(dstPort);
    ApplicationContainer serverApps = server.Install(ctx.uavs.Get(ctx.sinkId));
    serverApps.Start(Seconds(1.0));
    serverApps.Stop(Seconds(40.0));
}

inline std::string
BuildWindowJson(uint32_t windowStartS,
                uint32_t windowEndS,
                const std::vector<WindowFeatures>& rows)
{
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(6);
    oss << "{\"type\":\"window\",\"window_start_s\":" << windowStartS
        << ",\"window_end_s\":" << windowEndS << ",\"sources\":[";
    for (size_t i = 0; i < rows.size(); ++i)
    {
        const auto& r = rows[i];
        if (i > 0)
        {
            oss << ',';
        }
        oss << "{\"uav_id\":" << r.uavId
            << ",\"source_ip\":\"" << r.sourceIp << "\""
            << ",\"rx_packets\":" << r.rxPackets
            << ",\"rx_ip_bytes\":" << r.rxIpBytes
            << ",\"mean_ip_packet_bytes\":" << r.meanIpPacketBytes
            << ",\"mean_iat_s\":" << r.meanIatS
            << ",\"std_iat_s\":" << r.stdIatS
            << ",\"max_iat_s\":" << r.maxIatS
            << ",\"iat_available\":" << r.iatAvailable
            << ",\"tx_packets\":" << r.txPackets
            << ",\"mac_drops\":" << r.macDrops
            << ",\"mean_delay_ms\":" << r.meanDelayMs
            << ",\"energy_j\":" << r.energyJ << "}";
    }
    oss << "]}";
    return oss.str();
}

inline std::string
JsonEscape(const std::string& input)
{
    std::string out;
    out.reserve(input.size() + 8);
    for (char c : input)
    {
        if (c == '\\')
        {
            out += "\\\\";
        }
        else if (c == '"')
        {
            out += "\\\"";
        }
        else if (c == '\n' || c == '\r')
        {
            out += ' ';
        }
        else
        {
            out += c;
        }
    }
    return out;
}

inline std::string
IpToString(Ipv4Address ip)
{
    std::ostringstream oss;
    oss << ip;
    return oss.str();
}

// Manages AnimationInterface XML output + optional real-time TCP stream to live NetAnim GUI.
class LiveNetAnimController
{
  public:
    ~LiveNetAnimController()
    {
        Finalize(0.0, "");
    }

    void Finalize(double finalTime = 0.0, const std::string& summaryStatus = "")
    {
        if (m_liveTcp.IsConnected())
        {
            std::ostringstream oss;
            oss << std::fixed << std::setprecision(2)
                << "{\"type\":\"live_done\",\"t\":" << finalTime
                << ",\"status\":\""
                << JsonEscape(summaryStatus.empty() ? m_lastStatus : summaryStatus) << "\"}";
            m_liveTcp.SendLine(oss.str());
            m_liveTcp.Close();
        }
        delete m_anim;
        m_anim = nullptr;
    }

    void Initialize(const ScenarioConfig& cfg,
                    const FanetContext& ctx,
                    const std::string& scenarioLabel = "FANET Live")
    {
        m_scenarioLabel = scenarioLabel;
        m_visuals.assign(ctx.uavs.GetN(), NodeVisualState{});
        for (uint32_t i = 0; i < ctx.uavs.GetN(); ++i)
        {
            if (i < ctx.energySources.size() && ctx.energySources[i])
            {
                m_visuals[i].energyJ = ctx.energySources[i]->GetRemainingEnergy();
            }
            if (i == ctx.sinkId)
            {
                m_visuals[i].r = 0;
                m_visuals[i].g = 200;
                m_visuals[i].b = 80;
                m_visuals[i].size = 5.0;
                m_visuals[i].descr = "GCS/Sink [Healthy]";
            }
            else
            {
                m_visuals[i].r = 0;
                m_visuals[i].g = 120;
                m_visuals[i].b = 255;
                m_visuals[i].size = 4.0;
                m_visuals[i].descr = "UAV-" + std::to_string(i) + " [Normal]";
            }
        }
        m_lastStatus = "LIVE [" + m_scenarioLabel + "] t=0.0s | Initializing FANET...";

        if (cfg.anim)
        {
            m_anim = new AnimationInterface(cfg.outputPrefix + "-anim.xml");
            m_anim->SetMaxPktsPerTraceFile(500000);
            m_anim->EnablePacketMetadata(cfg.animMeta);
            m_anim->EnableIpv4L3ProtocolCounters(Seconds(0), Seconds(cfg.simStop), Seconds(1));
            m_anim->EnableQueueCounters(Seconds(0), Seconds(cfg.simStop), Seconds(1));
            m_anim->EnableWifiMacCounters(Seconds(0), Seconds(cfg.simStop), Seconds(1));
            m_anim->EnableWifiPhyCounters(Seconds(0), Seconds(cfg.simStop), Seconds(1));

            m_mlProbCounterId =
                m_anim->AddNodeCounter("ML_Attack_Prob", AnimationInterface::DOUBLE_COUNTER);
            m_rxCounterId =
                m_anim->AddNodeCounter("Rx_Packets_1s", AnimationInterface::UINT32_COUNTER);
            m_dropCounterId =
                m_anim->AddNodeCounter("Drop_Count_1s", AnimationInterface::UINT32_COUNTER);

            for (uint32_t i = 0; i < ctx.uavs.GetN(); ++i)
            {
                m_anim->UpdateNodeColor(ctx.uavs.Get(i),
                                        m_visuals[i].r,
                                        m_visuals[i].g,
                                        m_visuals[i].b);
                m_anim->UpdateNodeSize(ctx.uavs.Get(i), m_visuals[i].size, m_visuals[i].size);
                m_anim->UpdateNodeDescription(ctx.uavs.Get(i), m_visuals[i].descr);
            }
        }

        if (cfg.liveAnimPort > 0)
        {
            if (m_liveTcp.Connect(cfg.liveAnimHost, cfg.liveAnimPort))
            {
                std::ostringstream oss;
                oss << std::fixed << std::setprecision(3);
                oss << "{\"type\":\"live_init\",\"scenario\":\"" << JsonEscape(m_scenarioLabel)
                    << "\",\"max_time\":" << cfg.simStop
                    << ",\"min_x\":-50.0,\"min_y\":-50.0,\"max_x\":50.0,\"max_y\":50.0,\"nodes\":[";
                for (uint32_t i = 0; i < ctx.uavs.GetN(); ++i)
                {
                    if (i > 0)
                    {
                        oss << ',';
                    }
                    const Ptr<MobilityModel> mob = ctx.uavs.Get(i)->GetObject<MobilityModel>();
                    const Vector pos = mob ? mob->GetPosition() : Vector(0.0, 0.0, 30.0);
                    const Ipv4Address ip =
                        (i == ctx.sinkId) ? ctx.sinkIp
                                          : (i < ctx.clientIps.size() ? ctx.clientIps[i]
                                                                      : Ipv4Address("0.0.0.0"));
                    oss << "{\"id\":" << i << ",\"sys_id\":0,\"x\":" << pos.x << ",\"y\":" << pos.y
                        << ",\"r\":" << static_cast<int>(m_visuals[i].r)
                        << ",\"g\":" << static_cast<int>(m_visuals[i].g)
                        << ",\"b\":" << static_cast<int>(m_visuals[i].b)
                        << ",\"size\":" << m_visuals[i].size
                        << ",\"descr\":\"" << JsonEscape(m_visuals[i].descr)
                        << "\",\"ip\":\"" << IpToString(ip) << "\"}";
                }
                oss << "]}";
                m_liveTcp.SendLine(oss.str());
                std::cout << "[LIVE NETANIM] Connected to GUI stream on " << cfg.liveAnimHost
                          << ":" << cfg.liveAnimPort << std::endl;
            }
            else
            {
                std::cout << "[WARN] Live NetAnim GUI unavailable at " << cfg.liveAnimHost << ":"
                          << cfg.liveAnimPort << " (XML still saved)\n";
            }
        }
    }

    void OnAttackPhaseStarted(const FanetContext& ctx, uint32_t attackerId)
    {
        if (attackerId < m_visuals.size())
        {
            m_visuals[attackerId].r = 255;
            m_visuals[attackerId].g = 0;
            m_visuals[attackerId].b = 0;
            m_visuals[attackerId].size = 7.5;
            m_visuals[attackerId].descr =
                "UAV-" + std::to_string(attackerId) + " [DoS FLOODING]";
        }
        if (m_anim)
        {
            m_anim->UpdateNodeColor(ctx.uavs.Get(attackerId), 255, 0, 0);
            m_anim->UpdateNodeSize(ctx.uavs.Get(attackerId), 7.5, 7.5);
            m_anim->UpdateNodeDescription(ctx.uavs.Get(attackerId),
                                          "UAV-" + std::to_string(attackerId) + " [DoS FLOODING]");
        }
        if (m_liveTcp.IsConnected() && attackerId < m_visuals.size())
        {
            const double nowS = Simulator::Now().GetSeconds();
            std::ostringstream oss;
            oss << std::fixed << std::setprecision(2)
                << "{\"type\":\"live_node\",\"t\":" << nowS
                << ",\"status\":\"LIVE [" << JsonEscape(m_scenarioLabel) << "] t=" << nowS
                << "s | ATTACK PHASE STARTED (UAV-" << attackerId << " DoS Flooding)\""
                << ",\"nodes\":[{\"id\":" << attackerId << ",\"r\":255,\"g\":0,\"b\":0"
                << ",\"size\":7.5,\"descr\":\"" << JsonEscape(m_visuals[attackerId].descr)
                << "\"}]}";
            m_liveTcp.SendLine(oss.str());
        }
    }

    void ApplyWindowUpdate(const FanetContext& ctx,
                           const std::vector<WindowFeatures>& rows,
                           const std::vector<MlVerdict>& verdicts,
                           int32_t activeAttackerId,
                           double expectedNormalPps)
    {
        std::map<uint32_t, MlVerdict> vmap;
        for (const auto& v : verdicts)
        {
            vmap[v.uavId] = v;
        }

        int32_t detectedUav = -1;
        bool anyConfirmed = false;
        double topProb = 0.0;

        for (const auto& r : rows)
        {
            const uint32_t uid = r.uavId;
            const auto it = vmap.find(uid);
            const double p = (it != vmap.end()) ? it->second.pAttack : 0.0;
            const int pred = (it != vmap.end()) ? it->second.pred : 0;
            const int conf = (it != vmap.end()) ? it->second.confirmed : 0;

            if (uid < m_visuals.size())
            {
                m_visuals[uid].rxPkts = r.rxPackets;
                m_visuals[uid].macDrops = r.macDrops;
                m_visuals[uid].mlProb = p;
                m_visuals[uid].energyJ = r.energyJ;
            }
            if (m_anim)
            {
                m_anim->UpdateNodeCounter(m_mlProbCounterId, uid, p);
                m_anim->UpdateNodeCounter(m_rxCounterId, uid, r.rxPackets);
                m_anim->UpdateNodeCounter(m_dropCounterId, uid, r.macDrops);
            }

            if (pred == 1 && p >= topProb)
            {
                topProb = p;
                detectedUav = static_cast<int32_t>(uid);
                if (conf == 1)
                {
                    anyConfirmed = true;
                }
            }

            if (static_cast<int32_t>(uid) == activeAttackerId)
            {
                std::ostringstream desc;
                desc << "UAV-" << uid << (conf ? " [DoS | ML CONFIRMED]" : " [DoS FLOODING]");
                if (uid < m_visuals.size())
                {
                    m_visuals[uid].r = 255;
                    m_visuals[uid].g = 0;
                    m_visuals[uid].b = 0;
                    m_visuals[uid].size = 7.5;
                    m_visuals[uid].descr = desc.str();
                }
                if (m_anim)
                {
                    m_anim->UpdateNodeColor(ctx.uavs.Get(uid), 255, 0, 0);
                    m_anim->UpdateNodeSize(ctx.uavs.Get(uid), 7.5, 7.5);
                    m_anim->UpdateNodeDescription(ctx.uavs.Get(uid), desc.str());
                }
                continue;
            }

            // Benign UAV state based on real delivery & congestion in this window
            const uint32_t unreceived =
                r.txPackets > r.rxPackets ? (r.txPackets - r.rxPackets) : 0;
            const double lossRatio =
                r.txPackets > 0 ? static_cast<double>(unreceived) / r.txPackets : 0.0;
            const bool linkLost = (r.txPackets >= 5 && r.rxPackets == 0);
            const bool congested =
                (r.macDrops > 0 || lossRatio >= 0.10 || r.meanDelayMs >= 20.0 ||
                 (expectedNormalPps >= 10.0 && r.rxPackets < expectedNormalPps * 0.85));

            std::ostringstream desc;
            uint8_t nr = 0, ng = 120, nb = 255;
            double nsize = 4.0;
            if (linkLost)
            {
                nr = 128;
                ng = 128;
                nb = 128;
                nsize = 3.5;
                desc << "UAV-" << uid << " [LINK LOST / FAILSAFE]";
            }
            else if (congested)
            {
                nr = 255;
                ng = 165;
                nb = 0;
                nsize = 5.0;
                desc << "UAV-" << uid << " [CONGESTED drop=" << r.macDrops
                     << " loss=" << static_cast<int>(std::round(lossRatio * 100.0))
                     << "% d=" << static_cast<int>(std::round(r.meanDelayMs)) << "ms]";
            }
            else if (pred == 1)
            {
                nr = 255;
                ng = 200;
                nb = 0;
                nsize = 5.0;
                desc << "UAV-" << uid << " [ML SUSPECT p=" << std::fixed << std::setprecision(2)
                     << p << "]";
            }
            else
            {
                desc << "UAV-" << uid << " [Normal " << r.rxPackets << "pps]";
            }
            if (uid < m_visuals.size())
            {
                m_visuals[uid].r = nr;
                m_visuals[uid].g = ng;
                m_visuals[uid].b = nb;
                m_visuals[uid].size = nsize;
                m_visuals[uid].descr = desc.str();
            }
            if (m_anim)
            {
                m_anim->UpdateNodeColor(ctx.uavs.Get(uid), nr, ng, nb);
                m_anim->UpdateNodeSize(ctx.uavs.Get(uid), nsize, nsize);
                m_anim->UpdateNodeDescription(ctx.uavs.Get(uid), desc.str());
            }
        }

        // Update GCS / Sink appearance based on ML Socket feedback
        if (ctx.sinkId < m_visuals.size())
        {
            m_visuals[ctx.sinkId].mlProb = topProb;
            if (ctx.sinkId < ctx.energySources.size() && ctx.energySources[ctx.sinkId])
            {
                m_visuals[ctx.sinkId].energyJ = ctx.energySources[ctx.sinkId]->GetRemainingEnergy();
            }
        }
        if (m_anim)
        {
            m_anim->UpdateNodeCounter(m_mlProbCounterId, ctx.sinkId, topProb);
        }
        if (detectedUav >= 0)
        {
            std::ostringstream sdesc;
            sdesc << "GCS [" << (anyConfirmed ? "CONFIRMED DoS" : "SUSPECT DoS")
                  << ": UAV-" << detectedUav << " p=" << std::fixed << std::setprecision(2)
                  << topProb << "]";
            const uint8_t sr = anyConfirmed ? 180 : 255;
            const uint8_t sg = anyConfirmed ? 0 : 180;
            const uint8_t sb = anyConfirmed ? 255 : 0;
            const double ssize = anyConfirmed ? 6.5 : 6.0;
            if (ctx.sinkId < m_visuals.size())
            {
                m_visuals[ctx.sinkId].r = sr;
                m_visuals[ctx.sinkId].g = sg;
                m_visuals[ctx.sinkId].b = sb;
                m_visuals[ctx.sinkId].size = ssize;
                m_visuals[ctx.sinkId].descr = sdesc.str();
            }
            if (m_anim)
            {
                m_anim->UpdateNodeColor(ctx.uavs.Get(ctx.sinkId), sr, sg, sb);
                m_anim->UpdateNodeSize(ctx.uavs.Get(ctx.sinkId), ssize, ssize);
                m_anim->UpdateNodeDescription(ctx.uavs.Get(ctx.sinkId), sdesc.str());
            }
        }
        else
        {
            if (ctx.sinkId < m_visuals.size())
            {
                m_visuals[ctx.sinkId].r = 0;
                m_visuals[ctx.sinkId].g = 200;
                m_visuals[ctx.sinkId].b = 80;
                m_visuals[ctx.sinkId].size = 5.0;
                m_visuals[ctx.sinkId].descr = "GCS/Sink [Healthy]";
            }
            if (m_anim)
            {
                m_anim->UpdateNodeColor(ctx.uavs.Get(ctx.sinkId), 0, 200, 80);
                m_anim->UpdateNodeSize(ctx.uavs.Get(ctx.sinkId), 5.0, 5.0);
                m_anim->UpdateNodeDescription(ctx.uavs.Get(ctx.sinkId), "GCS/Sink [Healthy]");
            }
        }

        const double nowS = Simulator::Now().GetSeconds();
        std::ostringstream st;
        st << std::fixed << std::setprecision(3) << "LIVE [" << m_scenarioLabel
           << "] t=" << static_cast<int>(std::round(nowS)) << "s | ML max_p=" << topProb
           << (anyConfirmed ? (" | CONFIRMED DoS (UAV-" + std::to_string(detectedUav) + ")")
                            : (detectedUav >= 0
                                   ? (" | SUSPECT (UAV-" + std::to_string(detectedUav) + ")")
                                   : " | Normal"));
        m_lastStatus = st.str();

        if (m_liveTcp.IsConnected())
        {
            std::ostringstream oss;
            oss << std::fixed << std::setprecision(4)
                << "{\"type\":\"live_node\",\"t\":" << nowS
                << ",\"status\":\"" << JsonEscape(m_lastStatus) << "\",\"nodes\":[";
            for (uint32_t i = 0; i < ctx.uavs.GetN(); ++i)
            {
                if (i > 0)
                {
                    oss << ',';
                }
                oss << "{\"id\":" << i
                    << ",\"r\":" << static_cast<int>(m_visuals[i].r)
                    << ",\"g\":" << static_cast<int>(m_visuals[i].g)
                    << ",\"b\":" << static_cast<int>(m_visuals[i].b)
                    << ",\"size\":" << m_visuals[i].size
                    << ",\"descr\":\"" << JsonEscape(m_visuals[i].descr) << "\""
                    << ",\"rx\":" << m_visuals[i].rxPkts
                    << ",\"drop\":" << m_visuals[i].macDrops
                    << ",\"p\":" << m_visuals[i].mlProb
                    << ",\"energy\":" << m_visuals[i].energyJ << "}";
            }
            oss << "]}";
            m_liveTcp.SendLine(oss.str());
        }
    }

    void EmitLiveTick(const FanetContext& ctx,
                      const FanetWindowMonitor& winMon,
                      double t,
                      int32_t activeAttackerId)
    {
        if (!m_liveTcp.IsConnected())
        {
            return;
        }
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(3)
            << "{\"type\":\"live_tick\",\"t\":" << t
            << ",\"status\":\"" << JsonEscape(m_lastStatus) << "\",\"nodes\":[";
        for (uint32_t i = 0; i < ctx.uavs.GetN(); ++i)
        {
            if (i > 0)
            {
                oss << ',';
            }
            const Ptr<MobilityModel> mob = ctx.uavs.Get(i)->GetObject<MobilityModel>();
            const Vector pos = mob ? mob->GetPosition() : Vector(0.0, 0.0, 30.0);
            const double curEnergy =
                (i < ctx.energySources.size() && ctx.energySources[i])
                    ? ctx.energySources[i]->GetRemainingEnergy()
                    : 0.0;
            const uint32_t curRx = (i < ctx.sinkId && t >= 5.0 && t <= 25.0)
                                       ? std::max(m_visuals[i].rxPkts, winMon.GetCurrentRxCount(i))
                                       : m_visuals[i].rxPkts;
            const uint32_t curDrop = (i < ctx.sinkId && t >= 5.0 && t <= 25.0)
                                         ? std::max(m_visuals[i].macDrops, winMon.GetCurrentMacDropCount(i))
                                         : m_visuals[i].macDrops;
            oss << "{\"id\":" << i << ",\"x\":" << pos.x << ",\"y\":" << pos.y
                << ",\"r\":" << static_cast<int>(m_visuals[i].r)
                << ",\"g\":" << static_cast<int>(m_visuals[i].g)
                << ",\"b\":" << static_cast<int>(m_visuals[i].b)
                << ",\"size\":" << m_visuals[i].size
                << ",\"descr\":\"" << JsonEscape(m_visuals[i].descr) << "\""
                << ",\"rx\":" << curRx
                << ",\"drop\":" << curDrop
                << ",\"p\":" << m_visuals[i].mlProb
                << ",\"energy\":" << curEnergy << "}";
        }
        oss << "],\"beams\":[";
        const bool trafficActive = (t >= 1.0 && t <= 4.0) || (t >= 5.0 && t <= 25.05);
        bool firstBeam = true;
        if (trafficActive)
        {
            for (uint32_t i = 0; i < ctx.uavs.GetN() - 1; ++i)
            {
                const bool linkLost = (m_visuals[i].r == 128 && m_visuals[i].g == 128);
                if (linkLost)
                {
                    continue;
                }
                if (!firstBeam)
                {
                    oss << ',';
                }
                firstBeam = false;
                if (static_cast<int32_t>(i) == activeAttackerId)
                {
                    oss << "{\"from\":" << i << ",\"to\":" << ctx.sinkId
                        << ",\"r\":255,\"g\":25,\"b\":25,\"width\":3.2,\"circle_r\":26.0}";
                }
                else if (m_visuals[i].r == 255 && m_visuals[i].g == 165)
                {
                    oss << "{\"from\":" << i << ",\"to\":" << ctx.sinkId
                        << ",\"r\":255,\"g\":165,\"b\":0,\"width\":1.8,\"circle_r\":14.0}";
                }
                else
                {
                    oss << "{\"from\":" << i << ",\"to\":" << ctx.sinkId
                        << ",\"r\":0,\"g\":175,\"b\":110,\"width\":1.4,\"circle_r\":12.0}";
                }
            }
        }
        oss << "]}";
        m_liveTcp.SendLine(oss.str());
    }

  private:
    struct NodeVisualState
    {
        uint8_t r = 0;
        uint8_t g = 120;
        uint8_t b = 255;
        double size = 4.0;
        std::string descr;
        uint32_t rxPkts = 0;
        uint32_t macDrops = 0;
        double mlProb = 0.0;
        double energyJ = 500.0;
    };

    AnimationInterface* m_anim = nullptr;
    TcpJsonClient m_liveTcp;
    std::string m_scenarioLabel;
    std::string m_lastStatus;
    std::vector<NodeVisualState> m_visuals;
    uint32_t m_mlProbCounterId = 0;
    uint32_t m_rxCounterId = 0;
    uint32_t m_dropCounterId = 0;
};

// Launches ~/TL0810/netanim/NetAnim detached in WSLg with the generated XML trace auto-loaded.
inline bool
LaunchNetAnimDetached(const std::string& xmlPath, bool autoPlay = true)
{
    const char* display = std::getenv("DISPLAY");
    const char* home = std::getenv("HOME");
    if (!display || display[0] == '\0' || !home || home[0] == '\0')
    {
        return false;
    }

    const std::string netanimBin = std::string(home) + "/TL0810/netanim/NetAnim";
    if (::access(netanimBin.c_str(), X_OK) != 0 || ::access(xmlPath.c_str(), R_OK) != 0)
    {
        return false;
    }

    const char* user = std::getenv("USER");
    const std::string runtimeDir = std::string("/tmp/rt-") + (user && user[0] ? user : "ns3");
    ::mkdir(runtimeDir.c_str(), 0700);
    ::chmod(runtimeDir.c_str(), 0700);

    const pid_t pid1 = ::fork();
    if (pid1 < 0)
    {
        return false;
    }
    if (pid1 == 0)
    {
        ::setsid();
        const pid_t pid2 = ::fork();
        if (pid2 < 0)
        {
            ::_exit(127);
        }
        if (pid2 > 0)
        {
            ::_exit(0);
        }

        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0)
        {
            ::dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO)
            {
                ::close(devnull);
            }
        }
        const int logfd = ::open("/tmp/netanim-launch.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (logfd >= 0)
        {
            ::dup2(logfd, STDOUT_FILENO);
            ::dup2(logfd, STDERR_FILENO);
            if (logfd > STDERR_FILENO)
            {
                ::close(logfd);
            }
        }

        ::setenv("QT_QPA_PLATFORM", "xcb", 1);
        ::setenv("LIBGL_ALWAYS_SOFTWARE", "1", 1);
        ::setenv("XDG_RUNTIME_DIR", runtimeDir.c_str(), 1);

        if (autoPlay)
        {
            char* const argvExec[] = {
                const_cast<char*>(netanimBin.c_str()),
                const_cast<char*>(xmlPath.c_str()),
                const_cast<char*>("--play"),
                nullptr,
            };
            ::execv(netanimBin.c_str(), argvExec);
        }
        else
        {
            char* const argvExec[] = {
                const_cast<char*>(netanimBin.c_str()),
                const_cast<char*>(xmlPath.c_str()),
                nullptr,
            };
            ::execv(netanimBin.c_str(), argvExec);
        }
        ::_exit(127);
    }

    int status = 0;
    ::waitpid(pid1, &status, 0);
    return true;
}

// Exports 23-column UAVIDS-2025 compatible CSV from FlowMonitor.
inline uint32_t
ExportFlowMonitorCsv(const std::string& csvPath,
                     Ptr<FlowMonitor> monitor,
                     Ptr<Ipv4FlowClassifier> classifier,
                     const Ipv4Address& sinkIp,
                     uint16_t dstPort,
                     const std::string& attackLabel,
                     const Ipv4Address& attackerIp,
                     bool hasAttacker,
                     double attackStart,
                     const std::string& labelMode)
{
    std::ofstream csv(csvPath);
    NS_ABORT_MSG_IF(!csv.is_open(), "Cannot open output CSV: " << csvPath);
    csv << "FlowID,FlowDuration/s,SrcAddr,SrcPort,DstAddr,DstPort,Protocol,"
           "TxPackets,RxPackets,LostPackets,TxBytes,RxBytes,"
           "TxPacketRate/s,RxPacketRate/s,TxByteRate/s,RxByteRate/s,"
           "MeanDelay/s,MeanJitter/s,Throughput/Kbps,MeanPacketSize,"
           "PacketDropRate,AverageHopCount,label\n";
    csv << std::fixed << std::setprecision(6);

    uint32_t exported = 0;
    for (const auto& entry : monitor->GetFlowStats())
    {
        const auto tuple = classifier->FindFlow(entry.first);
        const auto& stats = entry.second;
        if (tuple.protocol != 17 || tuple.destinationPort != dstPort ||
            tuple.destinationAddress != sinkIp)
        {
            continue;
        }

        double duration = (stats.rxPackets > 0)
                              ? (stats.timeLastRxPacket - stats.timeFirstTxPacket).GetSeconds()
                              : (stats.timeLastTxPacket - stats.timeFirstTxPacket).GetSeconds();
        if (duration <= 0.000001)
        {
            duration = 0.001;
        }

        const double txPacketRate = stats.txPackets / duration;
        const double rxPacketRate = stats.rxPackets / duration;
        const double txByteRate = stats.txBytes / duration;
        const double rxByteRate = stats.rxBytes / duration;
        const double throughputKbps = (stats.rxBytes * 8.0) / (duration * 1000.0);
        const double meanDelay =
            (stats.rxPackets > 0) ? (stats.delaySum.GetSeconds() / stats.rxPackets) : 0.0;
        const double meanJitter =
            (stats.rxPackets > 1) ? (stats.jitterSum.GetSeconds() / (stats.rxPackets - 1)) : 0.0;
        const uint64_t meanPktSize =
            (stats.rxPackets > 0) ? (stats.rxBytes / stats.rxPackets) : 0;
        const double dropRate =
            (stats.txPackets > 0) ? (static_cast<double>(stats.lostPackets) / stats.txPackets) : 0.0;
        const double avgHops =
            (stats.rxPackets > 0)
                ? (static_cast<double>(stats.timesForwarded) / stats.rxPackets + 1.0)
                : 1.0;

        std::string label = "Normal Traffic";
        if (hasAttacker)
        {
            const bool inPhase = stats.timeFirstTxPacket.GetSeconds() >= attackStart;
            if (labelMode == "phase")
            {
                label = inPhase ? attackLabel : "Normal Traffic";
            }
            else // source-based labeling (DECISIONS 2026-11-07)
            {
                label = (inPhase && tuple.sourceAddress == attackerIp) ? attackLabel
                                                                       : "Normal Traffic";
            }
        }

        csv << entry.first << ',' << duration << ',' << tuple.sourceAddress << ','
            << tuple.sourcePort << ',' << tuple.destinationAddress << ','
            << tuple.destinationPort << ",UDP," << stats.txPackets << ','
            << stats.rxPackets << ',' << stats.lostPackets << ',' << stats.txBytes << ','
            << stats.rxBytes << ',' << txPacketRate << ',' << rxPacketRate << ','
            << txByteRate << ',' << rxByteRate << ',' << meanDelay << ',' << meanJitter
            << ',' << throughputKbps << ',' << meanPktSize << ',' << dropRate << ','
            << avgHops << ',' << label << '\n';
        ++exported;
    }
    csv.close();
    return exported;
}

} // namespace lt_live

#endif // LT_LIVE_SOCKET_COMMON_H
