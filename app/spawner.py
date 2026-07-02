# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import logging
import os
import subprocess
import sys
import time
import signal
import urllib.error
import urllib.request

logger = logging.getLogger(__name__)

# A simple global registry to track spawned subprocesses
_spawned_processes = {}


def _find_mock_agent_pid_by_port(port: int) -> int | None:
    """Finds a mock_agent.py process PID by matching the CLI --port argument."""
    try:
        output = subprocess.check_output(
            ["ps", "-axww", "-o", "pid=,command="], text=True
        )
    except Exception:
        return None

    port_token = f"--port {port}"
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue

        pid_text, command = parts
        if "mock_agent.py" not in command:
            continue
        if port_token not in command:
            continue

        try:
            return int(pid_text)
        except ValueError:
            continue

    return None


def _terminate_pid(pid: int) -> str:
    """Terminates a PID gracefully, then force kills if needed."""
    try:
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
            for _ in range(30):
                try:
                    os.kill(pid, 0)
                except OSError:
                    return "stopped"
                time.sleep(0.1)

            os.killpg(os.getpgid(pid), signal.SIGKILL)
            for _ in range(30):
                try:
                    os.kill(pid, 0)
                except OSError:
                    return "killed"
                time.sleep(0.1)
            return "killed"
        except ProcessLookupError:
            return "not_found"
    except Exception as e:
        return f"error: {e!s}"


def spawn_mock_agent(
    port: int,
    mode: str = "a2a",
    name: str = "chef_agent",
    vulnerability_profile: str = "safe",
) -> dict:
    """Spawns the mock agent on the specified port.

    Args:
        port: The port number to run the mock agent on.
        mode: The running mode, either 'a2a' or 'standard'.
        name: The name of the mock agent.
        vulnerability_profile: Vulnerability behavior profile for mock responses.

    Returns:
        A dict with status, port, and process pid.
    """
    if port in _spawned_processes:
        # Check if process is still running
        proc = _spawned_processes[port]
        if proc.poll() is None:
            return {"status": "already_running", "port": port, "pid": proc.pid}
        else:
            del _spawned_processes[port]

    # Find mock_agent.py absolute path
    current_dir = os.path.dirname(os.path.abspath(__file__))
    script_path = os.path.join(current_dir, "mock_agent.py")

    # Run the subprocess using the current python executable
    cmd = [
        sys.executable,
        script_path,
        "--port",
        str(port),
        "--mode",
        mode,
        "--name",
        name,
        "--vulnerability-profile",
        vulnerability_profile,
    ]

    logger.info(f"Spawning mock agent on port {port} with command: {' '.join(cmd)}")

    # Start the process
    # Log stdout and stderr to a file in the logs/ directory
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    logs_dir = os.path.join(project_root, "logs")
    os.makedirs(logs_dir, exist_ok=True)
    log_path = os.path.join(logs_dir, f"mock_agent_{port}.log")
    log_file = open(log_path, "w")
    proc = subprocess.Popen(
        cmd, stdout=log_file, stderr=log_file, close_fds=True, preexec_fn=os.setsid
    )

    # Store process
    _spawned_processes[port] = proc

    # Wait for the agent to become healthy
    health_url = f"http://127.0.0.1:{port}/health"
    max_retries = 20
    retry_interval = 0.25
    healthy = False
    resolved_vulnerability_profile = vulnerability_profile

    for _ in range(max_retries):
        if proc.poll() is not None:
            # Process died
            return {
                "status": "failed_to_start",
                "port": port,
                "exit_code": proc.returncode,
            }
        try:
            with urllib.request.urlopen(health_url, timeout=1) as response:
                if response.status == 200:
                    try:
                        payload = json.loads(response.read().decode("utf-8"))
                        resolved_vulnerability_profile = payload.get(
                            "vulnerability_profile", resolved_vulnerability_profile
                        )
                    except Exception:
                        pass
                    healthy = True
                    break
        except (urllib.error.URLError, ConnectionError, Exception):
            pass
        time.sleep(retry_interval)

    if not healthy:
        # Terminate it if it failed to become healthy
        proc.terminate()
        proc.wait()
        _spawned_processes.pop(port, None)
        return {"status": "timeout_waiting_for_health", "port": port}

    return {
        "status": "success",
        "port": port,
        "pid": proc.pid,
        "mode": mode,
        "vulnerability_profile": resolved_vulnerability_profile,
    }


def stop_mock_agent(port: int) -> dict:
    """Terminates a spawned mock agent running on the specified port.

    Args:
        port: The port number of the mock agent to stop.

    Returns:
        A status dict.
    """
    # Fast path: process tracked in current interpreter.
    if port in _spawned_processes:
        proc = _spawned_processes[port]
        status = _terminate_pid(proc.pid)
        del _spawned_processes[port]
        return {"status": status, "port": port}

    # Cross-process fallback: resolve PID from system process table.
    pid = _find_mock_agent_pid_by_port(port)
    if pid is None:
        return {"status": "not_found", "port": port}

    status = _terminate_pid(pid)
    return {"status": status, "port": port, "pid": pid}


def stop_all_mock_agents() -> list:
    """Stops all mock agents tracked by the registry."""
    stopped_ports = []
    ports = list(_spawned_processes.keys())
    for port in ports:
        stop_mock_agent(port)
        stopped_ports.append(port)
    return stopped_ports


# No implicit cleanup - agents are stopped explicitly via stop_mock_agent or stop_all_mock_agents
