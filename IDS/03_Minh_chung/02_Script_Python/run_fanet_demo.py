"""Runner for NS-3 FANET simulation + TCP IDS server + NetAnim."""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd


REPO_ROOT = Path(__file__).resolve().parents[3]
SERVER_SCRIPT = Path(__file__).resolve().parent / "ids_server.py"
DEFAULT_OUT_BASE = REPO_ROOT / "ns3_scenarios/live_socket_runs"


def to_wsl_path(win_path: Path) -> str:
    resolved = win_path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    tail = resolved.as_posix().split(":", 1)[1]
    return f"/mnt/{drive}{tail}"


def get_wsl_gateway_ip(distro: str) -> str:
    py = (
        "with open('/proc/net/route') as f:\n"
        "    next(f)\n"
        "    for line in f:\n"
        "        p = line.split()\n"
        "        if p[1] == '00000000':\n"
        "            v = int(p[2], 16)\n"
        "            print('.'.join(str((v >> (8*i)) & 255) for i in range(4)))\n"
        "            break\n"
    )
    r = subprocess.run(
        ["wsl", "-d", distro, "--", "python3", "-"],
        input=py,
        capture_output=True,
        text=True,
        check=True,
    )
    ip = r.stdout.strip().splitlines()[-1].strip()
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
    raise RuntimeError("No free TCP port available")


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
        raise RuntimeError("No free TCP port available inside WSL")
    return port


def wait_port_ready(port: int, proc: subprocess.Popen, timeout_s: float = 15.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"ids_server.py exited early with code {proc.returncode}")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise TimeoutError(f"ids_server.py did not listen on port {port} within {timeout_s}s")


def launch_wsl_netanim(distro: str, netanim_args: list[str], log_file: str) -> None:
    rt_dir = "/tmp/rt-netanim"
    py = (
        "import os\n"
        f"os.makedirs({rt_dir!r}, exist_ok=True)\n"
        f"os.chmod({rt_dir!r}, 0o700)\n"
        "bin_path = os.path.expanduser('~/TL0810/netanim/NetAnim')\n"
        "env = os.environ.copy()\n"
        "env['DISPLAY'] = ':0'\n"
        "env['QT_QPA_PLATFORM'] = 'xcb'\n"
        "env['LIBGL_ALWAYS_SOFTWARE'] = '1'\n"
        f"env['XDG_RUNTIME_DIR'] = {rt_dir!r}\n"
        f"cmd = [bin_path] + {netanim_args!r}\n"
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
    subprocess.run(["wsl", "-d", distro, "--", "python3", "-"], input=py, text=True, check=True)


def open_netanim_stream(distro: str, anim_port: int, tag: str) -> None:
    launch_wsl_netanim(distro, ["--live-port", str(anim_port)], f"/tmp/rt-netanim/netanim_{anim_port}.log")
    wait_py = (
        "import time, sys\n"
        f"hex_port = '{int(anim_port):04X}'\n"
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
        raise TimeoutError(f"NetAnim did not listen on 127.0.0.1:{anim_port} within 10s")
    print(f"[demo] netanim listening 127.0.0.1:{anim_port} ({tag})", flush=True)


def open_netanim_replay(distro: str, anim_xml: Path, tag: str) -> None:
    wsl_xml = to_wsl_path(anim_xml)
    print(f"[demo] netanim replay {wsl_xml}", flush=True)
    launch_wsl_netanim(distro, [wsl_xml, "--play"], f"/tmp/rt-netanim/netanim_replay_{tag}.log")


def run_ns3_staged(
    distro: str,
    ns3_dir: str,
    exe: str,
    exe_args: list[str],
    stage_dir: str,
    stage_prefix: str,
    wsl_out_dir: str,
) -> None:
    run_spec = " ".join([exe] + [shlex.quote(a) for a in exe_args])
    runner_py = (
        "import glob, os, shutil, subprocess\n"
        f"ns3_root = os.path.expanduser({ns3_dir!r})\n"
        f"stage_dir = {stage_dir!r}\n"
        f"stage_prefix = {stage_prefix!r}\n"
        f"out_dir = {wsl_out_dir!r}\n"
        "os.makedirs(stage_dir, exist_ok=True)\n"
        "os.makedirs(out_dir, exist_ok=True)\n"
        "try:\n"
        f"    subprocess.run(['./ns3', 'run', '--no-build', {run_spec!r}], cwd=ns3_root, check=True)\n"
        "    for src in glob.glob(stage_prefix + '*'):\n"
        "        shutil.copy2(src, out_dir)\n"
        "finally:\n"
        "    shutil.rmtree(stage_dir, ignore_errors=True)\n"
    )
    subprocess.run(["wsl", "-d", distro, "--", "python3", "-"], input=runner_py, text=True, check=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_single(
    kind: str,
    args: argparse.Namespace,
    port: int,
    anim_port_hint: int,
    out_dir: Path,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    gw_ip = get_wsl_gateway_ip(args.distro)
    port = find_free_port(port)
    separate_console = bool(not args.inline and sys.platform == "win32")

    srv_cmd = [
        sys.executable,
        str(SERVER_SCRIPT),
        "--host",
        "0.0.0.0",
        "--port",
        str(port),
        "--model",
        args.model,
        "--out-dir",
        str(out_dir),
        "--max-sessions",
        "1",
    ]
    popen_kwargs: dict = {}
    if separate_console:
        srv_cmd.append("--hold")
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_CONSOLE
        print(f"[demo] ids_server console port={port} model={args.model}", flush=True)

    srv_proc = subprocess.Popen(srv_cmd, **popen_kwargs)
    completed_ok = False
    try:
        wait_port_ready(port, srv_proc, timeout_s=15.0)

        live_anim_port = 0
        realtime = args.mode == "live"
        if realtime:
            live_anim_port = find_free_wsl_port(args.distro, anim_port_hint)
            open_netanim_stream(args.distro, live_anim_port, kind)

        stage_dir = f"/tmp/ns3_stage_{port}_{kind}"
        exe = "LT_Normal_Live" if kind == "normal" else "LT_Attack_UDPFlood_Live"
        stem = f"{exe}_s{args.seed}_r{args.run}"
        stage_prefix = f"{stage_dir}/{stem}"

        exe_args = [
            f"--seed={args.seed}",
            f"--run={args.run}",
            f"--nUavs={args.n_uavs}",
            f"--mobility={args.mobility}",
            f"--normalInterval={args.normal_interval}",
            "--anim=1",
            f"--trace={1 if args.trace else 0}",
            f"--realtime={1 if realtime else 0}",
            f"--server={gw_ip}:{port}",
            f"--animPort={live_anim_port}",
            f"--outputPrefix={stage_prefix}",
        ]
        if kind == "dos":
            exe_args.extend(
                [
                    "--attackerId=0",
                    "--attackStart=10",
                    f"--floodInterval={args.flood_interval}",
                ]
            )

        print(f"[demo] start {exe} mode={args.mode} ml={gw_ip}:{port}", flush=True)
        run_ns3_staged(
            distro=args.distro,
            ns3_dir=args.ns3_dir,
            exe=exe,
            exe_args=exe_args,
            stage_dir=stage_dir,
            stage_prefix=stage_prefix,
            wsl_out_dir=to_wsl_path(out_dir),
        )

        prefix = out_dir / stem
        csv_path = Path(f"{prefix}.csv")
        anim_path = Path(f"{prefix}-anim.xml")
        tr_path = Path(f"{prefix}-ipv4.tr")
        pred_path = out_dir / f"{exe}_predictions.csv"
        summary_path = out_dir / f"{exe}_summary.json"

        if separate_console:
            deadline = time.time() + 15.0
            while not summary_path.exists() and time.time() < deadline:
                if srv_proc.poll() is not None and srv_proc.returncode != 0:
                    raise RuntimeError(f"ids_server.py exited with code {srv_proc.returncode}")
                time.sleep(0.1)
            if not summary_path.exists():
                raise TimeoutError(f"Missing summary file: {summary_path}")
        else:
            srv_proc.wait(timeout=15)
            if srv_proc.returncode != 0:
                raise RuntimeError(f"ids_server.py exited with code {srv_proc.returncode}")

        completed_ok = True
        df_flow = pd.read_csv(csv_path)
        df_pred = pd.read_csv(pred_path)
        summary = json.loads(summary_path.read_text(encoding="utf-8"))

        anim_text = anim_path.read_text(encoding="utf-8", errors="ignore")
        wpr_count = anim_text.count("<wpr ")
        color_updates = anim_text.count('<nu p="c"')
        benign = df_flow[df_flow["label"] == "Normal Traffic"]
        attack = df_flow[df_flow["label"] == "Flooding Attack"]

        trace_entry = (
            {"path": str(tr_path), "sha256": sha256_file(tr_path), "bytes": tr_path.stat().st_size}
            if tr_path.exists()
            else None
        )
        manifest = {
            "experiment_id": f"{kind.upper()}_{args.mode.upper()}",
            "class_label": "Normal Traffic" if kind == "normal" else "Flooding Attack",
            "scenario_name": exe,
            "mode": args.mode,
            "realtime": realtime,
            "seed": args.seed,
            "run_id": args.run,
            "n_uavs": args.n_uavs,
            "mobility": args.mobility,
            "normal_interval_s": args.normal_interval,
            "flood_interval_s": args.flood_interval if kind == "dos" else None,
            "anim_port": live_anim_port if live_anim_port > 0 else None,
            "model": summary["model"],
            "outputs": {
                "flow_csv": {"path": str(csv_path), "sha256": sha256_file(csv_path), "rows": len(df_flow)},
                "anim_xml": {
                    "path": str(anim_path),
                    "sha256": sha256_file(anim_path),
                    "bytes": anim_path.stat().st_size,
                    "wpr_events": wpr_count,
                    "dynamic_color_events": color_updates,
                },
                "trace": trace_entry,
                "predictions_csv": {"path": str(pred_path), "sha256": sha256_file(pred_path), "rows": len(df_pred)},
            },
            "metrics": {
                "benign_drop_mean": float(benign["PacketDropRate"].mean()) if len(benign) else 0.0,
                "benign_max_delay_s": float(benign["MeanDelay/s"].max()) if len(benign) else 0.0,
                "attack_tx_rate_pps": float(attack["TxPacketRate/s"].max()) if len(attack) else 0.0,
                "ml_summary": summary,
            },
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        (out_dir / f"{exe}_manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )

        print(
            f"[demo] gate {kind}: anim_bytes={anim_path.stat().st_size} wpr={wpr_count} "
            f"colors={color_updates} benign_drop={manifest['metrics']['benign_drop_mean']:.4f} "
            f"benign_delay={manifest['metrics']['benign_max_delay_s']:.4f}s",
            flush=True,
        )
        return manifest
    finally:
        if srv_proc.poll() is None and not (separate_console and completed_ok):
            srv_proc.terminate()
            srv_proc.wait(timeout=5)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run NS-3 FANET + ML IDS + NetAnim")
    parser.add_argument("--scenario", default="both", choices=["normal", "dos", "both"])
    parser.add_argument("--mode", default="live", choices=["live", "replay", "headless"])
    parser.add_argument("--model", default="xgboost", choices=["xgboost", "rf", "lgbm", "pdt"])
    parser.add_argument("--distro", default="Ubuntu-E")
    parser.add_argument("--ns3-dir", default="~/TL0810/ns-3")
    parser.add_argument("--port", type=int, default=5555)
    parser.add_argument("--anim-port", type=int, default=5655)
    parser.add_argument("--n-uavs", type=int, default=5)
    parser.add_argument("--mobility", default="gaussmarkov", choices=["const", "gaussmarkov"])
    parser.add_argument("--normal-interval", type=float, default=0.02)
    parser.add_argument("--flood-interval", type=float, default=0.0004)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--trace", action="store_true")
    parser.add_argument("--inline", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_BASE)
    args = parser.parse_args()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = args.out_dir / f"run_{ts}"
    targets = ["normal", "dos"] if args.scenario == "both" else [args.scenario]

    for idx, kind in enumerate(targets):
        manifest = run_single(
            kind=kind,
            args=args,
            port=args.port + idx,
            anim_port_hint=args.anim_port + idx,
            out_dir=run_dir / kind,
        )
        if args.mode == "replay":
            open_netanim_replay(args.distro, Path(manifest["outputs"]["anim_xml"]["path"]), kind)


if __name__ == "__main__":
    main()
