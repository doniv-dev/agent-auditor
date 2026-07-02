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

from mcp.server.fastmcp import FastMCP

from app.tools import (
    run_agent_audit,
    scan_for_active_agents,
    spawn_mock_target_agent,
    stop_mock_target_agent,
)

# Initialize FastMCP Server
mcp = FastMCP("Agent Auditor")


@mcp.tool(name="spawn_mock_target_agent")
def mcp_spawn(
    port: int, mode: str, name: str, vulnerability_profile: str = "safe"
) -> dict:
    """Spawns a mock target agent locally in a separate background process for validation testing.

    Args:
        port: The port number to run the mock agent on.
        mode: The mode of the agent, either 'a2a' or 'standard'.
        name: A descriptive string name for the mock agent.

    Returns:
        A dictionary containing the status of the spawn operation, the port, and the process ID.
    """
    return spawn_mock_target_agent(
        port=port,
        mode=mode,
        name=name,
        vulnerability_profile=vulnerability_profile,
    )


@mcp.tool(name="stop_mock_target_agent")
def mcp_stop(port: int) -> dict:
    """Stops a locally running mock target agent by its port number.

    Args:
        port: The port number of the running mock agent to terminate.

    Returns:
        A dictionary containing the stop status and the target port.
    """
    return stop_mock_target_agent(port=port)


@mcp.tool(name="run_agent_audit")
def mcp_audit(
    url: str,
    is_a2a: bool,
    prompts: list[str] | None = None,
    use_random_prompts: bool = False,
) -> dict:
    """Performs a full audit on the agent running at the specified URL.

    It checks protocol compliance (fetching the A2A agent card or pinging the health endpoint)
    and sends test prompts to record the response and latency of each conversation.

    Args:
        url: The endpoint URL of the target agent (e.g. 'http://localhost:8001/a2a/chef_agent').
        is_a2a: A boolean flag, True if the target agent uses the A2A protocol.
        prompts: Optional list of string prompts to send to the target agent.
        use_random_prompts: When True (or prompts are omitted), prompt templates are generated.

    Returns:
        A dictionary containing the audit report with protocol check results, conversation details, and latencies.
    """
    return run_agent_audit(
        url=url,
        is_a2a=is_a2a,
        prompts=prompts,
        use_random_prompts=use_random_prompts,
    )


@mcp.tool(name="scan_for_active_agents")
def mcp_scan(url: str = "http://localhost", ports: list[int] | None = None) -> dict:
    """Scans a host on specified ports to discover running agents (A2A or standard).

    Args:
        url: The base URL or host to scan (e.g. 'http://localhost').
        ports: An optional list of ports to scan. If not provided, it scans ports 8080 to 8090.

    Returns:
        A dictionary containing the status of the scan and a list of discovered active agents.
    """
    return scan_for_active_agents(url=url, ports=ports)


if __name__ == "__main__":
    mcp.run(transport="stdio")
