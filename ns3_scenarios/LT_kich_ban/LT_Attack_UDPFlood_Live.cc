// LT_Attack_UDPFlood_Live.cc  (Kich ban DoS UDP Flood + ML socket + NetAnim)

#include "LT_LiveCommon.h"

using namespace ns3;
using namespace lt_live;

int
main(int argc, char* argv[])
{
    SimConfig cfg;
    uint32_t attackerId = 0;
    double attackStart = 10.0;
    double floodInterval = 0.0004;
    uint32_t floodSize = 512;
    std::string labelMode = "source";

    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", cfg.seed);
    cmd.AddValue("run", "Random run number", cfg.run);
    cmd.AddValue("nUavs", "Total UAVs including the sink (5..20)", cfg.nUavs);
    cmd.AddValue("attackerId", "Attacking UAV index (0 .. nUavs-2)", attackerId);
    cmd.AddValue("attackStart", "Attack start time (7..20 s)", attackStart);
    cmd.AddValue("mobility", "const | gaussmarkov", cfg.mobility);
    cmd.AddValue("gmSpeed", "GaussMarkov mean speed (m/s)", cfg.gmSpeed);
    cmd.AddValue("normalInterval", "Normal packet interval (s)", cfg.normalInterval);
    cmd.AddValue("normalSize", "Normal UDP payload (bytes)", cfg.normalSize);
    cmd.AddValue("floodInterval", "DoS flood packet interval (s)", floodInterval);
    cmd.AddValue("floodSize", "DoS flood payload (bytes)", floodSize);
    cmd.AddValue("labelMode", "source | phase", labelMode);
    cmd.AddValue("outputPrefix", "Output file prefix", cfg.outputPrefix);
    cmd.AddValue("anim", "Enable NetAnim XML (1/0)", cfg.anim);
    cmd.AddValue("trace", "Enable ASCII IPv4 trace (1/0)", cfg.trace);
    cmd.AddValue("pcap", "Enable PCAP (1/0)", cfg.pcap);
    cmd.AddValue("realtime", "Pace at 1.0x wall-clock (1/0)", cfg.realtime);
    cmd.AddValue("simStop", "Stop time in seconds (0 = auto)", cfg.simStop);
    cmd.AddValue("server", "ML server endpoint host:port (empty = off)", cfg.server);
    cmd.AddValue("animPort", "Live NetAnim TCP port (0 = off)", cfg.animPort);
    cmd.Parse(argc, argv);

    const double stopTime = ResolveStopTime(cfg);
    NS_ABORT_MSG_IF(cfg.nUavs < 5 || cfg.nUavs > 20, "nUavs must be between 5 and 20");
    NS_ABORT_MSG_IF(attackerId >= cfg.nUavs - 1, "attackerId must be < nUavs-1");
    NS_ABORT_MSG_IF(attackStart < 7.0 || attackStart > 20.0, "attackStart must be in [7, 20]");
    NS_ABORT_MSG_IF(cfg.normalInterval <= 0.0 || floodInterval <= 0.0, "Intervals must be positive");
    NS_ABORT_MSG_IF(stopTime <= 25.0, "simStop must be > 25.0");
    if (cfg.outputPrefix.empty())
    {
        cfg.outputPrefix =
            "LT_Attack_UDPFlood_Live_s" + std::to_string(cfg.seed) + "_r" + std::to_string(cfg.run);
    }

    if (cfg.realtime)
    {
        GlobalValue::Bind("SimulatorImplementationType",
                          StringValue("ns3::RealtimeSimulatorImpl"));
        Config::SetDefault("ns3::RealtimeSimulatorImpl::SynchronizationMode",
                           StringValue("BestEffort"));
    }

    RngSeedManager::SetSeed(cfg.seed);
    RngSeedManager::SetRun(cfg.run);

    {
        FanetContext ctx = BuildTopology(cfg);
        const uint16_t dstPort = 9000;
        const uint16_t warmupPort = 9001;
        InstallTrafficInfra(ctx, dstPort, warmupPort, stopTime);

        auto installStream = [&](uint32_t node,
                                 double begin,
                                 double finish,
                                 double interval,
                                 uint32_t size) {
            UdpClientHelper client(ctx.sinkIp, dstPort);
            client.SetAttribute("MaxPackets", UintegerValue(1000000));
            client.SetAttribute("Interval", TimeValue(Seconds(interval)));
            client.SetAttribute("PacketSize", UintegerValue(size));
            ApplicationContainer apps = client.Install(ctx.uavs.Get(node));
            apps.Start(Seconds(begin));
            apps.Stop(Seconds(finish));
        };

        for (uint32_t i = 0; i < cfg.nUavs - 1; ++i)
        {
            installStream(i, 5.0 + 0.05 * i, attackStart, cfg.normalInterval, cfg.normalSize);
            if (i == attackerId)
            {
                installStream(i, attackStart, 25.0, floodInterval, floodSize);
            }
            else
            {
                installStream(i, attackStart, 25.0, cfg.normalInterval, cfg.normalSize);
            }
        }

        FlowMonitorHelper flowHelper;
        Ptr<FlowMonitor> monitor = flowHelper.InstallAll();

        WindowCollector collector(
            cfg.nUavs - 1, ctx.sinkIp, dstPort, ctx.clientIps, ctx.energySources);
        collector.AttachTraces(ctx.uavs, ctx.devices, ctx.sinkId);

        AnimController animCtrl;
        animCtrl.Initialize(cfg, ctx, "DoS Flooding");

        TcpClient tcp;
        std::string srvHost;
        uint16_t srvPort = 0;
        if (ParseEndpoint(cfg.server, srvHost, srvPort))
        {
            NS_ABORT_MSG_IF(!tcp.Connect(srvHost, srvPort),
                            "Failed to connect to ML server at " << cfg.server);
            std::ostringstream hello;
            hello << "{\"type\":\"hello\",\"scenario\":\"LT_Attack_UDPFlood_Live\",\"class_label\":\"Flooding Attack\""
                  << ",\"seed\":" << cfg.seed << ",\"run\":" << cfg.run
                  << ",\"n_uavs\":" << cfg.nUavs << ",\"attack_start_s\":" << attackStart
                  << ",\"attacker_id\":" << attackerId << "}";
            NS_ABORT_MSG_IF(!tcp.SendLine(hello.str()), "Failed to send hello");
            std::string ack;
            NS_ABORT_MSG_IF(!tcp.RecvLine(ack), "Failed to receive hello_ack");
        }

        Simulator::Schedule(Seconds(5.0), [&collector]() { collector.SnapshotAndReset(); });
        Simulator::Schedule(Seconds(attackStart + 0.01),
                            [&]() { animCtrl.OnAttackStart(ctx, attackerId); });

        const double expectedNormalPps = 1.0 / cfg.normalInterval;
        for (uint32_t second = 6; second <= 25; ++second)
        {
            Simulator::Schedule(Seconds(second), [&, second]() {
                const auto rows = collector.SnapshotAndReset();
                std::vector<MlVerdict> verdicts;
                if (tcp.IsConnected())
                {
                    NS_ABORT_MSG_IF(!tcp.SendLine(BuildWindowJson(second - 1, second, rows)),
                                    "Socket send failed at t=" << second);
                    std::string reply;
                    NS_ABORT_MSG_IF(!tcp.RecvLine(reply), "Socket recv failed at t=" << second);
                    verdicts = ParseVerdicts(reply);
                    double maxP = 0.0;
                    int anyConf = 0;
                    for (const auto& v : verdicts)
                    {
                        maxP = std::max(maxP, v.pAttack);
                        anyConf = std::max(anyConf, v.confirmed);
                    }
                    const char* status = anyConf ? "CONFIRMED" : (maxP >= 0.3 ? "SUSPECT" : "Normal");
                    std::cout << "[ns3] t=" << std::setw(2) << second << "s uavs=" << rows.size()
                              << " max_p=" << std::fixed << std::setprecision(4) << maxP
                              << " status=" << status << std::endl;
                }
                const int32_t activeAtt =
                    (static_cast<double>(second) > attackStart) ? static_cast<int32_t>(attackerId) : -1;
                animCtrl.ApplyWindowUpdate(ctx, rows, verdicts, activeAtt, expectedNormalPps);
            });
        }

        if (cfg.animPort > 0)
        {
            for (double t = 0.2; t <= stopTime - 0.15; t += 0.2)
            {
                Simulator::Schedule(Seconds(t), [&, t]() {
                    const int32_t tickAtt =
                        (t >= attackStart && t <= 25.05) ? static_cast<int32_t>(attackerId) : -1;
                    animCtrl.EmitTick(ctx, collector, t, tickAtt);
                });
            }
        }

        std::cout << "[ns3] scenario=LT_Attack_UDPFlood_Live uavs=" << cfg.nUavs
                  << " attacker=UAV-" << attackerId << " attack_start=" << attackStart
                  << "s normal_pps=" << expectedNormalPps << " flood_pps=" << (1.0 / floodInterval)
                  << " realtime=" << cfg.realtime << " server=" << (cfg.server.empty() ? "off" : cfg.server)
                  << "\n";

        Simulator::Stop(Seconds(stopTime));
        Simulator::Run();
        monitor->CheckForLostPackets();
        animCtrl.Finalize(stopTime, "[DoS Flooding] done");

        if (tcp.IsConnected())
        {
            tcp.SendLine("{\"type\":\"bye\"}");
            tcp.Close();
        }

        Ptr<Ipv4FlowClassifier> classifier =
            DynamicCast<Ipv4FlowClassifier>(flowHelper.GetClassifier());
        const uint32_t exported = ExportFlowMonitorCsv(
            cfg.outputPrefix + ".csv",
            monitor,
            classifier,
            ctx.sinkIp,
            dstPort,
            "Flooding Attack",
            ctx.clientIps[attackerId],
            true,
            attackStart,
            labelMode);

        std::cout << "[ns3] done flows=" << exported << " csv=" << cfg.outputPrefix << ".csv\n";
    }
    Simulator::Destroy();
    return 0;
}
