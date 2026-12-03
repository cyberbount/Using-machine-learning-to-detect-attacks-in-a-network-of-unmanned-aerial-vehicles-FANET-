// LT_Normal_LiveSocket.cc  (Kich ban Normal tach biet + TCP Socket + NetAnim dong)
//
// Tuan thu quy tac cach ly lop (fanet-experiment-integrity): chi chua luu luong
// binh thuong, KHONG co logic tan cong. Moi cua so 1s gui vector 7 dac trung
// qua TCP Socket toi may chu ML (Python) va cap nhat trang thai len NetAnim.

#include "LT_LiveSocketCommon.h"

using namespace ns3;
using namespace lt_live;

int
main(int argc, char* argv[])
{
    ScenarioConfig cfg;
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
    cmd.AddValue("animMeta", "Include per-packet NetAnim metadata in XML (1/0)", cfg.animMeta);
    cmd.AddValue("openAnim", "Auto-launch NetAnim GUI when finished (1/0)", cfg.openAnim);
    cmd.AddValue("trace", "Enable ASCII IPv4 trace (1/0)", cfg.trace);
    cmd.AddValue("pcap", "Enable PCAP (1/0)", cfg.pcap);
    cmd.AddValue("realtime", "Pace simulation at 1.0x wall-clock (1/0)", cfg.realtime);
    cmd.AddValue("simStop", "Simulation stop time (s)", cfg.simStop);
    cmd.AddValue("socket", "Connect to Python ML TCP Server (1/0)", cfg.useSocket);
    cmd.AddValue("serverIp", "ML TCP Server IP", cfg.serverIp);
    cmd.AddValue("serverPort", "ML TCP Server Port", cfg.serverPort);
    cmd.AddValue("liveAnimHost", "Live NetAnim GUI host", cfg.liveAnimHost);
    cmd.AddValue("liveAnimPort", "Live NetAnim GUI TCP port (0 = disabled)", cfg.liveAnimPort);
    cmd.Parse(argc, argv);

    NS_ABORT_MSG_IF(cfg.nUavs < 5 || cfg.nUavs > 20, "nUavs must be between 5 and 20");
    NS_ABORT_MSG_IF(cfg.normalInterval <= 0.0, "normalInterval must be positive");
    NS_ABORT_MSG_IF(cfg.simStop <= 25.0, "simStop must be > 25.0");
    if (cfg.outputPrefix.empty())
    {
        cfg.outputPrefix = "LT_Normal_LiveSocket_s" + std::to_string(cfg.seed) + "_r" +
                           std::to_string(cfg.run);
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
        FanetContext ctx = BuildFanetTopology(cfg);
        const uint16_t dstPort = 9000;
        const uint16_t warmupPort = 9001;
        InstallWarmupAndServer(ctx, dstPort, warmupPort);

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

        FanetWindowMonitor winMon(cfg.nUavs - 1, ctx.sinkIp, dstPort, ctx.clientIps, ctx.energySources);
        winMon.AttachTraces(ctx.uavs, ctx.devices, ctx.sinkId);

        LiveNetAnimController animCtrl;
        animCtrl.Initialize(cfg, ctx, "Normal Only");

        TcpJsonClient tcp;
        if (cfg.useSocket)
        {
            const bool ok = tcp.Connect(cfg.serverIp, cfg.serverPort);
            NS_ABORT_MSG_IF(!ok, "Failed to connect to ML TCP Server at " << cfg.serverIp << ":" << cfg.serverPort);
            std::ostringstream hello;
            hello << "{\"type\":\"hello\",\"scenario\":\"LT_Normal_LiveSocket\",\"class_label\":\"Normal Traffic\""
                  << ",\"seed\":" << cfg.seed << ",\"run\":" << cfg.run
                  << ",\"n_uavs\":" << cfg.nUavs << ",\"attack_start_s\":999.0"
                  << ",\"attacker_id\":-1}";
            NS_ABORT_MSG_IF(!tcp.SendLine(hello.str()), "Failed to send hello");
            std::string ack;
            NS_ABORT_MSG_IF(!tcp.RecvLine(ack), "Failed to receive hello_ack");
        }

        // Clear warm-up artifacts at t=5.0s before measurement windows [5..25)
        Simulator::Schedule(Seconds(5.0), [&winMon]() { winMon.SnapshotAndReset(); });

        const double expectedNormalPps = 1.0 / cfg.normalInterval;
        for (uint32_t second = 6; second <= 25; ++second)
        {
            Simulator::Schedule(Seconds(second), [&, second]() {
                const auto rows = winMon.SnapshotAndReset();
                std::vector<MlVerdict> verdicts;
                if (tcp.IsConnected())
                {
                    const std::string msg = BuildWindowJson(second - 1, second, rows);
                    NS_ABORT_MSG_IF(!tcp.SendLine(msg), "Socket send failed at t=" << second);
                    std::string reply;
                    NS_ABORT_MSG_IF(!tcp.RecvLine(reply), "Socket recv failed at t=" << second);
                    verdicts = ParsePredictionReply(reply);
                    double maxP = 0.0;
                    for (const auto& v : verdicts)
                    {
                        maxP = std::max(maxP, v.pAttack);
                    }
                    std::cout << "[NS-3 t=" << std::setw(2) << second
                              << "s] Thu thap Sink/MAC/Energy (" << rows.size()
                              << " UAV) -> Gui Socket " << cfg.serverIp << ":" << cfg.serverPort
                              << " | ML tra ve max_p=" << std::fixed << std::setprecision(4) << maxP
                              << std::endl;
                }
                animCtrl.ApplyWindowUpdate(ctx, rows, verdicts, -1, expectedNormalPps);
            });
        }

        if (cfg.liveAnimPort > 0)
        {
            for (double t = 0.2; t <= cfg.simStop - 0.15; t += 0.2)
            {
                Simulator::Schedule(Seconds(t), [&, t]() {
                    animCtrl.EmitLiveTick(ctx, winMon, t, -1);
                });
            }
        }

        std::cout << "=== LT_Normal_LiveSocket (Normal Only) ===\n"
                  << "Nodes: " << cfg.nUavs << " | Mobility: " << cfg.mobility
                  << " | Rate: " << expectedNormalPps << " pps/UAV | Realtime: "
                  << (cfg.realtime ? "1x" : "batch") << "\n"
                  << "Socket: " << (cfg.useSocket ? (cfg.serverIp + ":" + std::to_string(cfg.serverPort)) : "disabled")
                  << "\n";

        Simulator::Stop(Seconds(cfg.simStop));
        Simulator::Run();
        monitor->CheckForLostPackets();
        animCtrl.Finalize(cfg.simStop, "LIVE COMPLETE [Normal Only]");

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

        std::cout << "Exported flows: " << exported << "\nCSV: " << cfg.outputPrefix << ".csv\n";
        if (cfg.anim)
        {
            std::cout << "NetAnim XML: " << cfg.outputPrefix << "-anim.xml\n";
        }
    }
    Simulator::Destroy();
    if (cfg.anim && cfg.openAnim && cfg.liveAnimPort == 0)
    {
        const std::string xmlPath = cfg.outputPrefix + "-anim.xml";
        const bool launched = LaunchNetAnimDetached(xmlPath, true);
        std::cout << (launched ? ("NetAnim GUI: opened automatically (" + xmlPath + ")\n")
                               : "NetAnim GUI: skipped (no DISPLAY or binary not found)\n");
    }
    return 0;
}
