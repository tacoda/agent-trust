from __future__ import annotations

import sys

import pytest

from agent_trust.evidence import (
    CommandCheckpointAnchor,
    EvidenceError,
    FileCheckpointAnchor,
)


def test_file_anchor_appends_and_returns_latest(tmp_path):
    anchor = FileCheckpointAnchor(tmp_path / "checkpoints.jsonl")
    first = {"seq": 1, "hash": "sha256:" + "11" * 32}
    second = {"seq": 2, "hash": "sha256:" + "22" * 32}
    anchor.publish(first)
    anchor.publish(second)
    assert anchor.latest() == second
    assert len((tmp_path / "checkpoints.jsonl").read_text().splitlines()) == 2


def test_file_anchor_rejects_invalid_json(tmp_path):
    path = tmp_path / "checkpoints.jsonl"
    path.write_text("not json\n", encoding="utf-8")
    with pytest.raises(EvidenceError):
        FileCheckpointAnchor(path).latest()


def test_command_anchor_publishes():
    command = [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"]
    CommandCheckpointAnchor(command).publish({"seq": 0, "hash": None})


def test_command_anchor_rejects_failure():
    command = [sys.executable, "-c", "import sys; sys.exit(3)"]
    with pytest.raises(EvidenceError):
        CommandCheckpointAnchor(command).publish({"seq": 0, "hash": None})
