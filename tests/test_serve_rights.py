"""The real grant and revoke of the container's entry (win_serve_rights.py): the icacls calls and the read-back, on an in-memory
access list. Only our SID's entry with our rights is removed; the owner's, SYSTEM's and the administrators' are never passed to
icacls. Real Windows runs come with piece b's trial."""
import re

import pytest

from meshembed_node import win_launch_rights as R
from meshembed_node import win_serve_grants as G
from meshembed_node import win_serve_rights as SR

pytestmark = pytest.mark.unit

ICACLS = r"C:\Windows\System32\icacls.exe"
SID = "S-1-15-2-1-2-3-4-5-6-7"
OWNER = "S-1-5-21-9-9-9-1001"
BASE = "O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;0x1f01ff;;;" + OWNER + ")"


class Disk:
    """An access list per path, edited by the fake icacls calls the way icacls edits it: /grant:r replaces, /remove drops the SID."""

    def __init__(self, path):
        self.sddl = {path: BASE}
        self.calls = []

    def read(self, path):
        return self.sddl.get(path)

    def run(self, args):
        self.calls.append(list(args))
        path, op, spec = args[1], args[2], args[3]      # [icacls, path, op, spec]
        text = self.sddl[path]
        if op == "/grant:r":
            sid = spec[1:].split(":")[0]
            text = re.sub(r"\(A;;[^()]*;;;" + re.escape(sid) + r"\)", "", text)
            text += f"(A;;0x120089;;;{sid})"
        elif op == "/remove":
            sid = spec[1:]
            text = re.sub(r"\(A;;[^()]*;;;" + re.escape(sid) + r"\)", "", text)
        self.sddl[path] = text


@pytest.fixture
def model(tmp_path):
    p = tmp_path / "model.gguf"
    p.write_bytes(b"model")
    return str(p)


def test_grant_gives_the_container_r_on_the_file_and_reads_it_back(model):
    d = Disk(model)
    grant = SR.make_grant(ICACLS, d.run, d.read)
    grant(model, SID)
    assert [c for c in d.calls] == [[ICACLS, model, "/grant:r", f"*{SID}:R"]]
    assert f"(A;;0x120089;;;{SID})" in d.sddl[model]


def test_grant_that_does_not_read_back_raises(model):
    d = Disk(model)
    grant = SR.make_grant(ICACLS, lambda args: None, d.read)      # the call does nothing
    with pytest.raises(R.RightsRefused):
        grant(model, SID)


def test_revoke_removes_only_our_entry_and_the_owners_and_system_stay(model):
    d = Disk(model)
    SR.make_grant(ICACLS, d.run, d.read)(model, SID)
    revoke = SR.make_revoke(ICACLS, d.run, d.read)
    assert revoke(model, SID) == G.REMOVED
    removes = [c for c in d.calls if c[2] == "/remove"]
    assert removes == [[ICACLS, model, "/remove", f"*{SID}"]]           # one call, our SID only
    text = d.sddl[model]
    assert SID not in text
    assert "(A;;FA;;;SY)" in text and "(A;;FA;;;BA)" in text and f"(A;;0x1f01ff;;;{OWNER})" in text


def test_revoke_without_our_entry_is_absent_and_makes_no_call(model):
    d = Disk(model)
    assert SR.make_revoke(ICACLS, d.run, d.read)(model, SID) == G.ABSENT
    assert d.calls == []


def test_our_sid_with_other_rights_is_other_and_nothing_is_removed(model):
    d = Disk(model)
    d.sddl[model] = BASE + f"(A;;0x1200a9;;;{SID})"                      # someone gave ours other rights (RX)
    assert SR.make_revoke(ICACLS, d.run, d.read)(model, SID) == G.OTHER
    assert d.calls == []
    assert f"(A;;0x1200a9;;;{SID})" in d.sddl[model]


def test_an_unreadable_access_list_raises_so_the_sweep_keeps_the_line(model):
    revoke = SR.make_revoke(ICACLS, lambda a: None, lambda p: None)
    with pytest.raises(R.RightsRefused):
        revoke(model, SID)


def test_a_removal_that_is_not_read_back_raises(model):
    d = Disk(model)
    SR.make_grant(ICACLS, d.run, d.read)(model, SID)
    revoke = SR.make_revoke(ICACLS, lambda args: None, d.read)          # icacls does nothing
    with pytest.raises(R.RightsRefused):
        revoke(model, SID)


def test_held_with_the_real_grant_and_revoke_leaves_the_owners_entry_and_nothing_of_ours(model, tmp_path):
    d = Disk(model)
    led = G.Ledger(tmp_path / "serve", say=lambda s: None)
    (tmp_path / "serve").mkdir()
    grant = SR.make_grant(ICACLS, d.run, d.read)
    revoke = SR.make_revoke(ICACLS, d.run, d.read)
    with G.held(led, [model], SID, grant, revoke):
        assert SID in d.sddl[model]
    assert SID not in d.sddl[model]
    assert f"(A;;0x1f01ff;;;{OWNER})" in d.sddl[model]
    assert led.read() == []


def test_ours_explicit_with_the_same_from_the_folder_is_removed_and_the_folder_entry_stays(model):
    # MAIN 19:49:11Z, 1: ours goes; the inherited one stays (icacls cannot take it off) and does not count as "still there"
    d = Disk(model)
    d.sddl[model] = BASE + f"(A;;0x120089;;;{SID})(A;ID;0x120089;;;{SID})"
    assert SR.make_revoke(ICACLS, d.run, d.read)(model, SID) == G.REMOVED
    assert f"(A;ID;0x120089;;;{SID})" in d.sddl[model]
    assert f"(A;;0x120089;;;{SID})" not in d.sddl[model]


def test_only_one_from_the_folder_is_absent_with_no_call_and_named_once(model):
    d = Disk(model)
    d.sddl[model] = BASE + f"(A;ID;0x120089;;;{SID})"
    said = []
    revoke = SR.make_revoke(ICACLS, d.run, d.read, say=said.append)
    assert revoke(model, SID) == G.ABSENT
    assert revoke(model, SID) == G.ABSENT
    assert d.calls == []
    assert len([m for m in said if "from the folder" in m]) == 1


def test_ours_explicit_with_a_wider_one_from_the_folder_is_removed(model):
    d = Disk(model)
    d.sddl[model] = BASE + f"(A;;0x120089;;;{SID})(A;ID;0x1f01ff;;;{SID})"
    assert SR.make_revoke(ICACLS, d.run, d.read)(model, SID) == G.REMOVED
    assert f"(A;ID;0x1f01ff;;;{SID})" in d.sddl[model]


def test_our_explicit_entry_still_there_after_the_removal_raises(model):
    d = Disk(model)
    SR.make_grant(ICACLS, d.run, d.read)(model, SID)
    revoke = SR.make_revoke(ICACLS, lambda args: None, d.read)
    with pytest.raises(R.RightsRefused):
        revoke(model, SID)
