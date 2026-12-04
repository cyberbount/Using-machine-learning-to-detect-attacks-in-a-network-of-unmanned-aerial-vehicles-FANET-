// LT_Normal_Live.cc  (Kich ban Normal + ML socket + NetAnim)

#include "LT_LiveCommon.h"

using namespace ns3;
using namespace lt_live;

int
main(int argc, char* argv[])
{
    SimConfig cfg;
    CommandLine cmd(__FILE__);
    cmd.AddValue("seed", "Random seed", cfg.seed);
    cmd.AddValue("run", "Random run number", cfg.run);
    cmd.AddValue("nUavs", "Total UAVs including the sink (5..20)", cfg.nUavs);
    cmd.AddValue("mobility", "const | gaussmarkov", cfg.mobility);
    cmd.AddValue("gmSpeed", "GaussMarkov mean speed (m/s)", cfg.gmSpeed);
    cmd.AddValue("normalInterval", "Normal packet interval (s)", cfg.normalInterval);
    cmd.AddValue("normalSize", "Normal UDP payload (bytes)", cfg.normalSize);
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
    NS_ABORT_MSG_IF(cfg.normalInterval <= 0.0, "normalInterval must be positive");
    NS_ABORT_MSG_IF(stopTime <= 25.0, "simStop must be > 25.0");
    if (cfg.outputPrefix.empty())
    {
        cfg.outputPrefix =
            "LT_Normal_Live_s" + std::to_string(cfg.seed) + "_r" + std::to_string(cfg.run);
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

        for (uint32_t i = 0; i < cfg.nUavs - 1; ++i)
        {
            UdpClientHelper client(ctx.sinkIp, dstPort);
            client.SetAttribute("MaxPackets", UintegerValue(1000000));
            client.SetAttribute("Interval", TimeValue(Seconds(cfg.normalInterval)));
            client.SetAttribute("PacketSize", UintegerValue(cfg.normalSize));
            ApplicationContainer apps = client.Install(ctx.uavs.Get(i));
            apps.Start(Seconds(5.0 + 0.05 * i));
            apps.Stop(Seconds(25.0));
        }

        FlowMonitorHelper flowHelper;
        Ptr<FlowMonitor> monitor = flowHelper.InstallAll();

        WindowCollector collector(
            cfg.nUavs - 1, ctx.sinkIp, dstPort, ctx.clientIps, ctx.energySources);
        collector.AttachTraces(ctx.uavs, ctx.devices, ctx.sinkId);

        AnimController animCtrl;
        animCtrl.Initialize(cfg, ctx, "Normal");

        TcpClient tcp;
        std::string srvHost;
        uint16_t srvPort = 0;
        if (ParseEndpoint(cfg.server, srvHost, srvPort))
        {
            NS_ABORT_MSG_IF(!tcp.Connect(srvHost, srvPort),
                            "Failed to connect to ML server at " << cfg.server);
            std::ostringstream hello;
            hello << "{\"type\":\"hello\",\"scenario\":\"LT_Normal_Live\",\"class_label\":\"Normal Traffic\""
                  << ",\"seed\":" << cfg.seed << ",\"run\":" << cfg.run
                  << ",\"n_uavs\":" << cfg.nUavs << ",\"attack_start_s\":999.0"
                  << ",\"attacker_id\":-1}";
            NS_ABORT_MSG_IF(!tcp.SendLine(hello.str()), "Failed to send hello");
            std::string ack;
            NS_ABORT_MSG_IF(!tcp.RecvLine(ack), "Failed to receive hello_ack");
        }

        Simulator::Schedule(Seconds(5.0), [&collector]() { collector.SnapshotAndReset(); });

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
                    for (const auto& v : verdicts)
                    {
                        maxP = std::max(maxP, v.pAttack);
                    }
                    std::cout << "[ns3] t=" << std::setw(2) << second << "s uavs=" << rows.size()
                              << " max_p=" << std::fixed << std::setprecision(4) << maxP
                              << std::endl;
                }
                animCtrl.ApplyWindowUpdate(ctx, rows, verdicts, -1, expectedNormalPps);
            });
        }

        if (cfg.animPort > 0)
        {
            for (double t = 0.2; t <= stopTime - 0.15; t += 0.2)
            {
                Simulator::Schedule(Seconds(t), [&, t]() {
                    animCtrl.EmitTick(ctx, collector, t, -1);
                });
            }
        }

        std::cout << "[ns3] scenario=LT_Normal_Live uavs=" << cfg.nUavs
                  << " mobility=" << cfg.mobility << " rate_pps=" << expectedNormalPps
                  << " realtime=" << cfg.realtime << " server=" << (cfg.server.empty() ? "off" : cfg.server)
                  << "\n";

        Simulator::Stop(Seconds(stopTime));
        Simulator::Run();
        monitor->CheckForLostPackets();
        animCtrl.Finalize(stopTime, "[Normal] done");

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
            "Normal Traffic",
            Ipv4Address("0.0.0.0"),
            false,
            999.0,
            "source");

        std::cout << "[ns3] done flows=" << exported << " csv=" << cfg.outputPrefix << ".csv\n";
    }
    Simulator::Destroy();
    return 0;
}
