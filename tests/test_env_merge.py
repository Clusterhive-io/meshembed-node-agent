"""REGISTER-DROPS-SETTINGS (auditor MAIN 2026-12-27T05:53:26Z): a registration replaces its own three lines and keeps the rest
(the machine's signing key among them)."""
import pytest

from meshembed_node.env_merge import merge_env

pytestmark = pytest.mark.unit

NEW = {"MESHEMBED_BACKEND": "https://b.example", "MESHEMBED_NODE_API_KEY": "k-new", "MESHEMBED_NODE_ID": "77"}


def test_the_signing_key_and_the_other_lines_survive_a_registration():
    old = ("MESHEMBED_BACKEND=https://old.example\n"
           "MESHEMBED_NODE_API_KEY=k-old\n"
           "MESHEMBED_NODE_ID=12\n"
           "MESHEMBED_NODE_PRIVKEY=abcdef\n"
           "MESHEMBED_SENSITIVITY=confidential\n")
    out = merge_env(old, NEW)
    assert "MESHEMBED_NODE_PRIVKEY=abcdef\n" in out
    assert "MESHEMBED_SENSITIVITY=confidential\n" in out
    assert "MESHEMBED_NODE_API_KEY=k-new\n" in out and "k-old" not in out
    assert "MESHEMBED_NODE_ID=77\n" in out and "MESHEMBED_NODE_ID=12" not in out


def test_the_three_lines_keep_their_place_and_the_comments_stay():
    old = "# my node\nMESHEMBED_NODE_PRIVKEY=abcdef\nMESHEMBED_BACKEND=https://old.example\n"
    lines = merge_env(old, NEW).splitlines()
    assert lines[0] == "# my node"
    assert lines[1] == "MESHEMBED_NODE_PRIVKEY=abcdef"
    assert lines[2] == "MESHEMBED_BACKEND=https://b.example"


def test_a_key_twice_is_written_once():
    old = "MESHEMBED_NODE_ID=1\nMESHEMBED_NODE_ID=2\nMESHEMBED_NODE_PRIVKEY=x\n"
    out = merge_env(old, NEW)
    assert out.count("MESHEMBED_NODE_ID=") == 1


def test_an_empty_file_gets_the_three_lines():
    out = merge_env("", NEW)
    assert out.splitlines() == ["MESHEMBED_BACKEND=https://b.example", "MESHEMBED_NODE_API_KEY=k-new", "MESHEMBED_NODE_ID=77"]


def test_a_comment_that_names_a_key_is_not_taken_for_it():
    old = "# MESHEMBED_NODE_ID=old, kept for the record\nMESHEMBED_NODE_PRIVKEY=x\n"
    out = merge_env(old, NEW)
    assert "# MESHEMBED_NODE_ID=old, kept for the record" in out
    assert out.count("MESHEMBED_NODE_ID=77") == 1
