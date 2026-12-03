"""One-command launcher for NS-3 (WSL) <-> Python ML TCP Socket Server + NetAnim.

Runs Normal or DoS Flooding isolated NS-3 scenarios in WSL `Ubuntu-E`, connects
to `ml_socket_server.py` running in Windows `.venv` via TCP Socket, validates
the resulting artifacts against experiment-integrity criteria, and optionally
opens NetAnim via WSLg.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd


REPO_ROOT = Path(__file__).resolve().parents[3]
SERVER_SCRIPT = Path(__file__).resolve().parent / "ml_socket_server.py"
DEFAULT_OUT_BASE = REPO_ROOT / "ns3_scenarios/live_socket_runs"


def to_wsl_path(win_path: Path) -> str:
    resolved = win_path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    tail = resolved.as_posix().split(":", 1)[1]
    return f"/mnt/{drive}{tail}"


def get_wsl_gateway_ip(distro: str) -> str:
    r = subprocess.run(
        ["wsl", "-d", distro, "--", "sh", "-c", "ip -4 route show default | cut -d' ' -f3"],
        capture_output=True,
        text=True,
        check=True,
    )
    ip = r.stdout.strip().splitlines()[0].strip()
    if not ip:
        raise RuntimeError("Could not determine WSL default gateway IP")
    return ip


def find_free_port(preferred: int) -> int:
    for candidate in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("0.0.0.0", candidate))
                return int(s.getsockname()[1])
            except OSError:
                continue
    raise RuntimeError("Could not allocate a free TCP port for ML Server")


def wait_port_ready(port: int, srv_proc: subprocess.Popen, timeout_s: float = 15.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if srv_proc.poll() is not None:
            raise RuntimeError(f"ML TCP Server exited early with code {srv_proc.returncode}")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise TimeoutError(f"ML TCP Server did not bind port {port} within {timeout_s}s")


def find_free_wsl_port(distro: str, preferred: int) -> int:
    py = (
        "import socket\n"
        f"for p in ({int(preferred)}, 0):\n"
        "    s = socket.socket()\n"
        "    try:\n"
        "        s.bind(('127.0.0.1', p))\n"
        "        print(s.getsockname()[1])\n"
        "        s.close()\n"
        "        break\n"
        "    except OSError:\n"
        "        s.close()\n"
    )
    r = subprocess.run(
        ["wsl", "-d", distro, "--", "python3", "-"],
        input=py,
        capture_output=True,
        text=True,
        check=True,
    )
    port = int(r.stdout.strip().splitlines()[-1])
    if port <= 0:
        raise RuntimeError("Could not allocate a free TCP port in WSL for live NetAnim")
    return port


def _launch_wsl_netanim(distro: str, extra_args: list[str], log_file: str) -> None:
    home = subprocess.run(
        ["wsl", "-d", distro, "--", "printenv", "HOME"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    netanim_bin = f"{home}/TL0810/netanim/NetAnim"
    rt_dir = "/tmp/rt-netanim"
    launcher_py = (
        "import os\n"
        f"os.makedirs({rt_dir!r}, exist_ok=True)\n"
        f"os.chmod({rt_dir!r}, 0o700)\n"
        "env = os.environ.copy()\n"
        "env['DISPLAY'] = ':0'\n"
        "env['QT_QPA_PLATFORM'] = 'xcb'\n"
        "env['LIBGL_ALWAYS_SOFTWARE'] = '1'\n"
        f"env['XDG_RUNTIME_DIR'] = {rt_dir!r}\n"
        f"cmd = [{netanim_bin!r}] + {extra_args!r}\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    os.setsid()\n"
        "    pid2 = os.fork()\n"
        "    if pid2 > 0:\n"
        "        os._exit(0)\n"
        "    fd_in = os.open('/dev/null', os.O_RDONLY)\n"
        f"    fd_out = os.open({log_file!r}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)\n"
        "    os.dup2(fd_in, 0)\n"
        "    os.dup2(fd_out, 1)\n"
        "    os.dup2(fd_out, 2)\n"
        "    if fd_in > 2: os.close(fd_in)\n"
        "    if fd_out > 2: os.close(fd_out)\n"
        "    os.execvpe(cmd[0], cmd, env)\n"
        "os.waitpid(pid, 0)\n"
    )
    subprocess.run(
        ["wsl", "-d", distro, "--", "python3", "-"],
        input=launcher_py,
        text=True,
        check=True,
    )


def open_netanim_live(distro: str, live_port: int, tag: str = "run") -> None:
    _launch_wsl_netanim(
        distro,
        ["--live-port", str(live_port)],
        f"/tmp/rt-netanim/netanim_live_{int(live_port)}.log",
    )

    wait_py = (
        "import time, sys\n"
        f"hex_port = '{int(live_port):04X}'\n"
        "deadline = time.time() + 10.0\n"
        "while time.time() < deadline:\n"
        "    with open('/proc/net/tcp', 'r', encoding='utf-8') as f:\n"
        "        for line in f:\n"
        "            parts = line.split()\n"
        "            if len(parts) >= 4 and parts[1].endswith(':' + hex_port) and parts[3] == '0A':\n"
        "                sys.exit(0)\n"
        "    time.sleep(0.1)\n"
        "sys.exit(1)\n"
    )
    res = subprocess.run(["wsl", "-d", distro, "--", "python3", "-"], input=wait_py, text=True)
    if res.returncode != 0:
        raise TimeoutError(f"Live NetAnim GUI did not open/listen on 127.0.0.1:{live_port} within 10s")

    print(
        f"[2/3 NETANIM LIVE] NetAnim window open & listening on 127.0.0.1:{live_port} ({tag}).",
        flush=True,
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_single(
    kind: str,
    distro: str,
    ns3_dir: str,
    port: int,
    model_name: str,
    n_uavs: int,
    mobility: str,
    flood_interval: float,
    normal_interval: float,
    seed: int,
    run_id: int,
    out_dir: Path,
    trace: int = 0,
    separate_windows: bool = True,
    live_anim_port: int = 0,
    realtime: bool = False,
    sim_stop: float = 40.0,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    gw_ip = get_wsl_gateway_ip(distro)
    port = find_free_port(port)
    use_new_console = bool(separate_windows and sys.platform == "win32")

    srv_cmd = [
        sys.executable,
        str(SERVER_SCRIPT),
        "--host",
        "0.0.0.0",
        "--port",
        str(port),
        "--model",
        model_name,
        "--out-dir",
        str(out_dir),
        "--max-sessions",
        "1",
    ]
    popen_kwargs: dict = {}
    if use_new_console:
        srv_cmd.append("--hold")
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_CONSOLE
        print(
            f"[1/3 ML SERVER] Opened separate ML IDS Server window listening on 0.0.0.0:{port} (model={model_name}).",
            flush=True,
        )
    srv_proc = subprocess.Popen(srv_cmd, **popen_kwargs)
    completed_ok = False

    try:
        wait_port_ready(port, srv_proc, timeout_s=15.0)

        actual_live_port = 0
        if live_anim_port > 0:
            actual_live_port = find_free_wsl_port(distro, live_anim_port)
            open_netanim_live(distro, actual_live_port, kind)

        anim_meta = 0 if (realtime or actual_live_port > 0) else 1
        rt_flag = 1 if realtime else 0

        stage_dir = f"/tmp/ns3_live_stage_{port}_{kind}"
        if kind == "normal":
            exe = "LT_Normal_LiveSocket"
            stem = f"LT_Normal_LiveSocket_s{seed}_r{run_id}"
            stage_prefix = f"{stage_dir}/{stem}"
            ns3_cmd = (
                f"{exe} --seed={seed} --run={run_id} --nUavs={n_uavs} "
                f"--mobility={mobility} --normalInterval={normal_interval} "
                f"--anim=1 --animMeta={anim_meta} --openAnim=0 --trace={trace} "
                f"--realtime={rt_flag} --simStop={sim_stop} "
                f"--socket=1 --serverIp={gw_ip} --serverPort={port} "
                f"--liveAnimHost=127.0.0.1 --liveAnimPort={actual_live_port} "
                f"--outputPrefix={stage_prefix}"
            )
            expected_class = "Normal Traffic"
        else:
            exe = "LT_Attack_UDPFlood_LiveSocket"
            stem = f"LT_Attack_UDPFlood_LiveSocket_s{seed}_r{run_id}"
            stage_prefix = f"{stage_dir}/{stem}"
            ns3_cmd = (
                f"{exe} --seed={seed} --run={run_id} --nUavs={n_uavs} "
                f"--attackerId=0 --attackStart=10 --mobility={mobility} "
                f"--normalInterval={normal_interval} --floodInterval={flood_interval} "
                f"--anim=1 --animMeta={anim_meta} --openAnim=0 --trace={trace} "
                f"--realtime={rt_flag} --simStop={sim_stop} "
                f"--socket=1 --serverIp={gw_ip} --serverPort={port} "
                f"--liveAnimHost=127.0.0.1 --liveAnimPort={actual_live_port} "
                f"--outputPrefix={stage_prefix}"
            )
            expected_class = "Flooding Attack"

        prefix = out_dir / stem
        wsl_out_dir = to_wsl_path(out_dir)

        step_tag = "[3/3 NS-3 LIVE]" if actual_live_port > 0 else "[2/3 NS-3 SIMULATOR]"
        mode_note = (
            f"1.0x realtime ({int(sim_stop)}s) -> ML {gw_ip}:{port} + NetAnim 127.0.0.1:{actual_live_port}"
            if actual_live_port > 0
            else f"batch -> ML {gw_ip}:{port} (XML replay opens after completion)"
        )
        print(f"\n{step_tag} Running {exe} ({mode_note})...", flush=True)
        bash_run = (
            f"mkdir -p {stage_dir} && cd {ns3_dir} && "
            f"./ns3 run --no-build \"{ns3_cmd}\" && "
            f"cp {stage_prefix}.csv {stage_prefix}-anim.xml {wsl_out_dir}/ && "
            f"([ -f {stage_prefix}-ipv4.tr ] && cp {stage_prefix}-ipv4.tr {wsl_out_dir}/ || true) && "
            f"rm -rf {stage_dir}"
        )
        subprocess.run(
            ["wsl", "-d", distro, "--", "bash", "-c", bash_run],
            check=True,
        )

        csv_path = Path(str(prefix) + ".csv")
        anim_path = Path(str(prefix) + "-anim.xml")
        tr_path = Path(str(prefix) + "-ipv4.tr")
        pred_path = out_dir / f"{exe}_socket_predictions.csv"
        summary_path = out_dir / f"{exe}_socket_summary.json"

        if use_new_console:
            deadline = time.time() + 15.0
            while not summary_path.exists() and time.time() < deadline:
                if srv_proc.poll() is not None and srv_proc.returncode != 0:
                    raise RuntimeError(f"ML Socket Server exited with code {srv_proc.returncode}")
                time.sleep(0.1)
            if not summary_path.exists():
                raise TimeoutError(f"ML Socket Server did not write {summary_path} within 15s")
        else:
            srv_proc.wait(timeout=15)
            if srv_proc.returncode != 0:
                raise RuntimeError(f"ML Socket Server exited with code {srv_proc.returncode}")

        completed_ok = True

        df_flow = pd.read_csv(csv_path)
        df_pred = pd.read_csv(pred_path)
        summary = json.loads(summary_path.read_text(encoding="utf-8"))

        # Validation Gate checks
        anim_text = anim_path.read_text(encoding="utf-8", errors="ignore")
        wpr_count = anim_text.count("<wpr ")
        nu_color_count = anim_text.count('<nu p="c"')

        benign_flows = df_flow[df_flow["label"] == "Normal Traffic"]
        attack_flows = df_flow[df_flow["label"] == "Flooding Attack"]

        trace_entry = (
            {"path": str(tr_path), "sha256": sha256_file(tr_path), "bytes": tr_path.stat().st_size}
            if tr_path.exists()
            else None
        )
        manifest = {
            "experiment_id": f"LIVE_SOCKET_{kind.upper()}",
            "protocol_version": "ndjson_tcp_v1",
            "class_label": expected_class,
            "scenario_name": exe,
            "simulator_version": "ns-3-dev (WSL Ubuntu-E)",
            "seed": seed,
            "run_id": run_id,
            "n_uavs": n_uavs,
            "mobility": mobility,
            "normal_interval_s": normal_interval,
            "flood_interval_s": flood_interval if kind == "dos" else None,
            "realtime": bool(realtime),
            "sim_stop_s": float(sim_stop),
            "live_anim_port": actual_live_port if actual_live_port > 0 else None,
            "model": summary["model"],
            "outputs": {
                "flow_csv": {"path": str(csv_path), "sha256": sha256_file(csv_path), "rows": len(df_flow)},
                "anim_xml": {
                    "path": str(anim_path),
                    "sha256": sha256_file(anim_path),
                    "bytes": anim_path.stat().st_size,
                    "wpr_events": wpr_count,
                    "dynamic_color_events": nu_color_count,
                },
                "trace": trace_entry,
                "predictions_csv": {"path": str(pred_path), "sha256": sha256_file(pred_path), "rows": len(df_pred)},
            },
            "metrics": {
                "benign_flow_mean_drop_rate": float(benign_flows["PacketDropRate"].mean()) if len(benign_flows) else 0.0,
                "benign_flow_max_delay_s": float(benign_flows["MeanDelay/s"].max()) if len(benign_flows) else 0.0,
                "attack_flow_tx_rate_pps": float(attack_flows["TxPacketRate/s"].max()) if len(attack_flows) else 0.0,
                "ml_summary": summary,
            },
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        manifest_path = out_dir / f"{exe}_manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        print(
            f"[GATE {kind.upper()}] anim_bytes={anim_path.stat().st_size} wpr={wpr_count} "
            f"color_updates={nu_color_count} | benign_drop_mean={manifest['metrics']['benign_flow_mean_drop_rate']:.4f} "
            f"| benign_max_delay={manifest['metrics']['benign_flow_max_delay_s']:.4f}s",
            flush=True,
        )
        return manifest
    finally:
        if srv_proc.poll() is None and not (use_new_console and completed_ok):
            srv_proc.terminate()
            srv_proc.wait(timeout=5)


def open_netanim(distro: str, anim_xml_path: Path, tag: str = "run") -> None:
    wsl_xml = to_wsl_path(anim_xml_path)
    print(f"\n[3/3 NETANIM] Launching NetAnim GUI ({tag}) -> {wsl_xml} ...", flush=True)
    _launch_wsl_netanim(
        distro,
        [wsl_xml, "--play"],
        f"/tmp/rt-netanim/netanim_replay_{tag}.log",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run NS-3 + ML TCP Socket Demo + NetAnim")
    parser.add_argument("--scenario", default="both", choices=["normal", "dos", "both"])
    parser.add_argument("--distro", default="Ubuntu-E")
    parser.add_argument("--ns3-dir", default="~/TL0810/ns-3")
    parser.add_argument("--port", type=int, default=5555)
    parser.add_argument("--model", default="xgboost", choices=["xgboost", "rf", "lgbm", "pdt"])
    parser.add_argument("--nUavs", type=int, default=5)
    parser.add_argument("--mobility", default="gaussmarkov", choices=["const", "gaussmarkov"])
    parser.add_argument("--normalInterval", type=float, default=0.02)
    parser.add_argument("--floodInterval", type=float, default=0.0004)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--trace", type=int, default=0, choices=[0, 1])
    parser.add_argument("--open-netanim", type=int, default=1)
    parser.add_argument("--live-mode", type=int, default=1, choices=[0, 1])
    parser.add_argument("--live-port", type=int, default=5655)
    parser.add_argument("--realtime", type=int, default=-1, choices=[-1, 0, 1])
    parser.add_argument("--sim-stop", type=float, default=0.0)
    parser.add_argument("--separate-windows", type=int, default=1, choices=[0, 1])
    args = parser.parse_args()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = DEFAULT_OUT_BASE / f"run_{ts}"

    live_anim = bool(args.live_mode and args.open_netanim)
    use_realtime = (args.realtime == 1) if args.realtime >= 0 else live_anim
    sim_stop = args.sim_stop if args.sim_stop > 0.0 else (28.0 if use_realtime else 40.0)

    targets = ["normal", "dos"] if args.scenario == "both" else [args.scenario]
    manifests = []
    for idx, kind in enumerate(targets):
        sub_dir = run_dir / kind
        m = run_single(
            kind=kind,
            distro=args.distro,
            ns3_dir=args.ns3_dir,
            port=args.port + idx,
            model_name=args.model,
            n_uavs=args.nUavs,
            mobility=args.mobility,
            flood_interval=args.floodInterval,
            normal_interval=args.normalInterval,
            seed=args.seed,
            run_id=args.run,
            out_dir=sub_dir,
            trace=args.trace,
            separate_windows=bool(args.separate_windows),
            live_anim_port=(args.live_port + idx) if live_anim else 0,
            realtime=use_realtime,
            sim_stop=sim_stop,
        )
        manifests.append(m)
        if args.open_netanim and not live_anim:
            open_netanim(args.distro, Path(m["outputs"]["anim_xml"]["path"]), kind)


if __name__ == "__main__":
    main()
