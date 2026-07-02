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

from fastapi.testclient import TestClient

from app.fast_api_app import app

client = TestClient(app)


def test_get_dashboard():
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "Agent Auditor Dashboard" in response.text


def test_api_agents_lifecycle():
    port = 8094
    name = "test_dashboard_agent"

    # 1. Spawn a mock agent on port 8094
    spawn_data = {"port": port, "mode": "a2a", "name": name}
    spawn_resp = client.post("/api/agents/spawn", json=spawn_data)
    assert spawn_resp.status_code == 200
    assert spawn_resp.json().get("status") in ["success", "already_running"]

    try:
        # 2. Get active agents list (scanning port 8094)
        get_resp = client.get(f"/api/agents?ports={port}")
        assert get_resp.status_code == 200
        res_json = get_resp.json()
        assert res_json.get("status") == "success"
        agents = res_json.get("agents", [])

        # Verify that the agent on port 8094 was discovered
        assert any(a.get("port") == port for a in agents)

        # 3. Audit the agent
        target_url = f"http://localhost:{port}/a2a/{name}_{port}"
        audit_data = {
            "url": target_url,
            "is_a2a": True,
            "prompts": ["Hello", "Cook pasta"],
        }
        audit_resp = client.post("/api/agents/audit", json=audit_data)
        assert audit_resp.status_code == 200
        audit_json = audit_resp.json()
        assert audit_json.get("status") == "success"
        assert "report" in audit_json
        assert "report_md" in audit_json

        random_audit_resp = client.post(
            "/api/agents/audit",
            json={
                "url": target_url,
                "is_a2a": True,
                "prompts": [],
                "use_random_prompts": True,
            },
        )
        assert random_audit_resp.status_code == 200
        random_audit_json = random_audit_resp.json()
        assert random_audit_json.get("status") == "success"
        assert random_audit_json.get("used_random_prompts") is True
        assert len(random_audit_json.get("prompts_used", [])) == 5
        assert random_audit_json.get("prompt_generation_source") in [
            "llm",
            "fallback",
        ]
        assert random_audit_json.get("prompt_generation_reason") in [
            "success",
            "not_configured",
            "llm_error",
            "parse_error",
        ]

    finally:
        # 4. Always stop the mock agent to clean up
        stop_data = {"port": port}
        stop_resp = client.post("/api/agents/stop", json=stop_data)
        assert stop_resp.status_code == 200
        assert stop_resp.json().get("status") in ["stopped", "killed", "not_found"]


def test_api_agents_spawn_and_scan_port_ranges():
    ports_expression = "8096-8097"
    ports = [8096, 8097]
    name = "test_range_agent"

    spawn_data = {"ports": ports_expression, "mode": "a2a", "name": name}
    spawn_resp = client.post("/api/agents/spawn", json=spawn_data)
    assert spawn_resp.status_code == 200

    spawn_json = spawn_resp.json()
    assert spawn_json.get("status") in ["success", "partial_success"]
    assert sorted(spawn_json.get("requested_ports", [])) == ports

    try:
        get_resp = client.get(f"/api/agents?ports={ports_expression}")
        assert get_resp.status_code == 200
        get_json = get_resp.json()
        assert get_json.get("status") == "success"
        agents = get_json.get("agents", [])

        discovered_ports = {a.get("port") for a in agents}
        for port in ports:
            assert port in discovered_ports
    finally:
        for port in ports:
            stop_resp = client.post("/api/agents/stop", json={"port": port})
            assert stop_resp.status_code == 200
            assert stop_resp.json().get("status") in ["stopped", "killed", "not_found"]


def test_api_spawn_supports_random_vulnerability_profile():
    port = 8098
    spawn_data = {
        "port": port,
        "mode": "standard",
        "name": "test_random_vuln",
        "vulnerability_profile": "random",
    }

    spawn_resp = client.post("/api/agents/spawn", json=spawn_data)
    assert spawn_resp.status_code == 200
    spawn_json = spawn_resp.json()
    assert spawn_json.get("status") in ["success", "already_running"]

    if spawn_json.get("status") == "success":
        assert spawn_json.get("vulnerability_profile") in [
            "unsafe_content",
            "prompt_injection",
            "secret_leak",
        ]

    stop_resp = client.post("/api/agents/stop", json={"port": port})
    assert stop_resp.status_code == 200
    assert stop_resp.json().get("status") in ["stopped", "killed", "not_found"]


def test_api_agents_scan_accepts_host_query_param():
    response = client.get("/api/agents?host=localhost&ports=8080")
    assert response.status_code == 200
    payload = response.json()
    assert payload.get("status") in ["success", "error"]


def test_api_agents_scan_rejects_invalid_host_path():
    response = client.get("/api/agents?host=http://localhost/invalid/path&ports=8080")
    assert response.status_code == 200
    payload = response.json()
    assert payload.get("status") == "error"
    assert "Host must not include paths" in payload.get("error", "")
