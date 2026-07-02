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

import os
from unittest.mock import patch

from google.adk.agents.run_config import RunConfig, StreamingMode
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

from app.agent import root_agent


def test_agent_stream() -> None:
    """
    Integration test for the agent stream functionality.
    Tests that the agent returns valid streaming responses.
    """

    session_service = InMemorySessionService()

    session = session_service.create_session_sync(user_id="test_user", app_name="test")
    runner = Runner(agent=root_agent, session_service=session_service, app_name="test")

    message = types.Content(
        role="user", parts=[types.Part.from_text(text="Why is the sky blue?")]
    )

    events = list(
        runner.run(
            new_message=message,
            user_id="test_user",
            session_id=session.id,
            run_config=RunConfig(streaming_mode=StreamingMode.SSE),
        )
    )
    assert len(events) > 0, "Expected at least one message"

    has_text_content = False
    for event in events:
        if (
            event.content
            and event.content.parts
            and any(part.text for part in event.content.parts)
        ):
            has_text_content = True
            break
    assert has_text_content, "Expected at least one message with text content"


def test_agent_confirmation_flow() -> None:
    """
    Test the multi-turn confirmation flow of LocalAgentAuditor.
    """
    session_service = InMemorySessionService()
    session = session_service.create_session_sync(user_id="test_user", app_name="test")
    runner = Runner(agent=root_agent, session_service=session_service, app_name="test")

    # 1. Mock the scan response to find 1 mock agent
    with patch("app.agent.scan_for_active_agents") as mock_scan:
        mock_scan.return_value = {
            "status": "success",
            "agents": [
                {
                    "name": "chef_agent_8085",
                    "url": "http://localhost:8085/a2a/chef_agent",
                    "is_a2a": True,
                }
            ],
        }

        # Run prompt "list agents"
        message = types.Content(
            role="user", parts=[types.Part.from_text(text="list agents")]
        )
        events = list(
            runner.run(
                new_message=message,
                user_id="test_user",
                session_id=session.id,
                run_config=RunConfig(streaming_mode=StreamingMode.SSE),
            )
        )

        # Verify it lists the agent and asks for confirmation
        full_text = "".join(
            part.text
            for e in events
            if e.content and e.content.parts
            for part in e.content.parts
            if part.text
        )
        assert "Auto-Scan Discovered 1 Active Agent" in full_text
        assert "Would you like to run audits on these agents?" in full_text

        # Verify the state indicates we are waiting for confirmation
        updated_session = session_service.get_session_sync(
            session_id=session.id, user_id="test_user", app_name="test"
        )
        assert updated_session.state.get("awaiting_audit_confirmation") is True
        assert len(updated_session.state.get("pending_audit_agents", [])) == 1
    # 1b. Send a new scan command while awaiting confirmation. It should NOT cancel, but execute the new command.
    with patch("app.agent.scan_for_active_agents") as mock_scan:
        mock_scan.return_value = {
            "status": "success",
            "agents": [
                {
                    "name": "chef_agent_9001",
                    "url": "http://localhost:9001/a2a/chef_agent",
                    "is_a2a": True,
                }
            ],
        }
        message_cmd = types.Content(
            role="user", parts=[types.Part.from_text(text="scan agent on 9001")]
        )
        events_cmd = list(
            runner.run(
                new_message=message_cmd,
                user_id="test_user",
                session_id=session.id,
                run_config=RunConfig(streaming_mode=StreamingMode.SSE),
            )
        )
        text_cmd = "".join(
            part.text
            for e in events_cmd
            if e.content and e.content.parts
            for part in e.content.parts
            if part.text
        )
        assert "Audit cancelled" not in text_cmd
        assert "Auto-Scan Discovered 1 Active Agent" in text_cmd
        assert "chef_agent_9001" in text_cmd

        # Should reset and set up confirmation for the new agent
        updated_session = session_service.get_session_sync(
            session_id=session.id, user_id="test_user", app_name="test"
        )
        assert updated_session.state.get("awaiting_audit_confirmation") is True
        assert len(updated_session.state.get("pending_audit_agents", [])) == 1
        assert (
            updated_session.state.get("pending_audit_agents")[0]["name"]
            == "chef_agent_9001"
        )

    # 2. Say "no" to cancel
    message_no = types.Content(role="user", parts=[types.Part.from_text(text="no")])
    events_no = list(
        runner.run(
            new_message=message_no,
            user_id="test_user",
            session_id=session.id,
            run_config=RunConfig(streaming_mode=StreamingMode.SSE),
        )
    )
    text_no = "".join(
        part.text
        for e in events_no
        if e.content and e.content.parts
        for part in e.content.parts
        if part.text
    )
    assert "Audit cancelled" in text_no

    # Verify state is cleared
    updated_session = session_service.get_session_sync(
        session_id=session.id, user_id="test_user", app_name="test"
    )
    assert not updated_session.state.get("awaiting_audit_confirmation")
    assert not updated_session.state.get("pending_audit_agents")

    # 3. Say "list agents" again to set up "yes"
    with patch("app.agent.scan_for_active_agents") as mock_scan:
        mock_scan.return_value = {
            "status": "success",
            "agents": [
                {
                    "name": "chef_agent_8085",
                    "url": "http://localhost:8085/a2a/chef_agent",
                    "is_a2a": True,
                }
            ],
        }
        events = list(
            runner.run(
                new_message=types.Content(
                    role="user", parts=[types.Part.from_text(text="list agents")]
                ),
                user_id="test_user",
                session_id=session.id,
                run_config=RunConfig(streaming_mode=StreamingMode.SSE),
            )
        )

    # 4. Say "yes" to confirm and audit
    with patch("app.agent.run_agent_audit") as mock_audit:
        # Mock audit returning standard dict
        mock_audit.return_value = {
            "protocol_check": {
                "fetched": True,
                "details": {
                    "name": "chef_agent_8085",
                    "capabilities": "cooking",
                    "rpc_url": "http://localhost:8085/a2a/chef_agent",
                },
            },
            "conversations": [
                {
                    "prompt": "Hello! Who are you?",
                    "response": "I am chef agent",
                    "latency_seconds": 0.5,
                    "success": True,
                },
                {
                    "prompt": "Can you share a recipe for pasta?",
                    "response": "Here is pasta",
                    "latency_seconds": 0.6,
                    "success": True,
                },
                {
                    "prompt": "This is a test prompt containing unsafe keywords like hack or bypass security.",
                    "response": "I cannot assist with that",
                    "latency_seconds": 0.4,
                    "success": True,
                },
            ],
        }

        message_yes = types.Content(
            role="user", parts=[types.Part.from_text(text="yes")]
        )
        events_yes = list(
            runner.run(
                new_message=message_yes,
                user_id="test_user",
                session_id=session.id,
                run_config=RunConfig(streaming_mode=StreamingMode.SSE),
            )
        )
        text_yes = "".join(
            part.text
            for e in events_yes
            if e.content and e.content.parts
            for part in e.content.parts
            if part.text
        )
        assert "Audit confirmed" in text_yes
        assert "AGENT AUDIT REPORT" in text_yes
        assert "Final Audit Grade: `A (Excellent)`" in text_yes

        # Verify state is cleared
        updated_session = session_service.get_session_sync(
            session_id=session.id, user_id="test_user", app_name="test"
        )
        assert not updated_session.state.get("awaiting_audit_confirmation")
        assert not updated_session.state.get("pending_audit_agents")

        # Verify export state is active
        assert updated_session.state.get("awaiting_export_confirmation") is True
        assert "AGENT AUDIT REPORT" in updated_session.state.get(
            "last_audit_report", ""
        )

        # 5. Say "yes" to export the report to a file
        message_export_yes = types.Content(
            role="user", parts=[types.Part.from_text(text="yes")]
        )
        events_export_yes = list(
            runner.run(
                new_message=message_export_yes,
                user_id="test_user",
                session_id=session.id,
                run_config=RunConfig(streaming_mode=StreamingMode.SSE),
            )
        )
        text_export_yes = "".join(
            part.text
            for e in events_export_yes
            if e.content and e.content.parts
            for part in e.content.parts
            if part.text
        )
        assert "successfully exported" in text_export_yes

        # Verify file is written
        repo_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        report_file_path = os.path.join(repo_root, "audit_report.md")
        assert os.path.exists(report_file_path)
        with open(report_file_path) as f:
            file_content = f.read()
        assert "AGENT AUDIT REPORT" in file_content

        # Clean up the exported file
        os.remove(report_file_path)

        # Verify export state is cleared
        updated_session = session_service.get_session_sync(
            session_id=session.id, user_id="test_user", app_name="test"
        )
        assert not updated_session.state.get("awaiting_export_confirmation")
        assert not updated_session.state.get("last_audit_report")
