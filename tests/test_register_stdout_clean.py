"""The register command's standard output is one JSON line, whatever else runs while it works (developer2, 2026-12-31;
auditor MAIN 19:16:00Z point 3). torch wrote "Microsoft Visual C++ Redistributable is not installed" to standard output
before the JSON on a fresh Windows 11, and the installer could not read the answer. Tests first: red on master, where
meshembed_node.stdout_guard does not exist."""
from __future__ import annotations

import json
import os

import pytest

from meshembed_node.stdout_guard import emit_json_line, json_stdout_guard

pytestmark = pytest.mark.unit


def test_noise_written_to_file_descriptor_one_goes_to_standard_error(capfd):
    with json_stdout_guard():
        os.write(1, b"Microsoft Visual C++ Redistributable is not installed\n")
        print("print noise too")
    out, err = capfd.readouterr()
    assert out == ""
    assert "Microsoft Visual C++ Redistributable is not installed" in err


def test_the_json_line_is_the_only_thing_on_standard_output(capfd):
    with json_stdout_guard():
        os.write(1, b"noise before\n")
        emit_json_line({"node_id": "n1", "node_number": 1, "api_key": "k"})
    out, _err = capfd.readouterr()
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0])["node_id"] == "n1"


def test_standard_output_is_restored_after_the_guard(capfd):
    with json_stdout_guard():
        pass
    os.write(1, b"after\n")
    out, _ = capfd.readouterr()
    assert out == "after\n"
