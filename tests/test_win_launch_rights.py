"""The Windows launcher's third piece (rev 5): rights as SDDL, the allowed SIDs, the link checks, the clearing (pure; any machine)."""
import pytest

from meshembed_node import win_launch_rights as R

pytestmark = pytest.mark.unit

BASE = "C:\\Users\\owner\\AppData\\Local\\MeshEmbed\\srv"
RUN, MODEL, SOCK = BASE + "\\bin", BASE + "\\model", BASE + "\\sock"
PROG, MFILE = RUN + "\\llama-server.exe", MODEL + "\\model.gguf"
SID = "S-1-15-2-1000-2000-3000-4000-5000-6000-7000"
OWNER = "S-1-5-21-1111-2222-3333-1001"
ICACLS = "C:\\Windows\\System32\\icacls.exe"
PKG_ROOT = "C:\\Users\\owner\\AppData\\Local\\Packages"
MONIKER = "meshembed.srv.1"


def _sddl(*entries):
    return "O:BAG:SYD:" + "".join(entries)


def _good_container(sid=SID):
    return _sddl(f"(A;OICI;0x1200a9;;;{sid})", "(A;OICI;FA;;;SY)", "(A;OICI;FA;;;BA)", f"(A;OICI;FA;;;{OWNER})")


def _plan():
    return R.grant_plan(BASE, RUN, MODEL, SOCK, PROG, MFILE)


# ---- A1: a reading that is not there is a refusal in every check
def test_a_removed_check_with_no_descriptor_is_a_refusal_never_gone():
    with pytest.raises(R.RightsRefused) as ex:
        R.check_removed({RUN: None, MODEL: _sddl(), SOCK: _sddl()}, [RUN, MODEL, SOCK], SID)
    assert ex.value.word == "rights_not_removed"
    with pytest.raises(R.RightsRefused):
        R.check_removed({RUN: "", MODEL: _sddl(), SOCK: _sddl()}, [RUN, MODEL, SOCK], SID)


def test_an_unreadable_granted_descriptor_is_not_good():
    sd = {p: (_good_container() if p == RUN else None) for p, _, _ in _plan()}
    with pytest.raises(R.RightsRefused) as ex:
        R.check_granted(sd, _plan(), SID)
    assert ex.value.word == "rights_not_set"


# ---- A2: the access list read as SDDL; exactly one explicit allow entry for the container
def test_a_deny_entry_for_the_container_does_not_count():
    assert R.read_back(_sddl(f"(D;OICI;0x1200a9;;;{SID})"), SID, R.MASK["RX"], "OICI") is False


def test_a_second_explicit_entry_with_more_rights_does_not_leave_the_first_good():
    assert R.read_back(_sddl(f"(A;OICI;0x1200a9;;;{SID})", f"(A;OICI;0x1f01ff;;;{SID})"), SID, R.MASK["RX"], "OICI") is False


def test_exactly_the_asked_entry_is_good_and_an_inherited_copy_is_fine():
    assert R.read_back(_sddl(f"(A;OICI;0x1200a9;;;{SID})"), SID, R.MASK["RX"], "OICI") is True
    assert R.read_back(_sddl(f"(A;;0x1200a9;;;{SID})", f"(A;ID;0x1200a9;;;{SID})"), SID, R.MASK["RX"], "") is True


def test_the_two_letter_file_rights_read_as_their_masks():
    assert R.read_back(_sddl(f"(A;;FR;;;{SID})"), SID, R.MASK["R"], "") is True


# ---- A3 (rev 5): the closed list of who may hold entries; the letters are numbers
def test_users_and_all_application_packages_written_as_letters_are_foreign():
    sddl = _sddl(f"(A;OICI;0x1200a9;;;{SID})", "(A;OICI;FA;;;BU)", "(A;OICI;0x1200a9;;;AC)", "(A;OICI;FA;;;WD)")
    assert R.foreign_sids(sddl, R.allowed_sids(SID, OWNER)) == sorted(["S-1-1-0", "S-1-15-2-1", "S-1-5-32-545"])


def test_the_system_administrators_and_the_owner_are_not_foreign():
    assert R.foreign_sids(_good_container(), R.allowed_sids(SID, OWNER)) == []


def test_a_numbered_wide_group_is_foreign_too():
    sddl = _sddl(f"(A;OICI;0x1200a9;;;{SID})", "(A;OICI;0x1200a9;;;S-1-5-32-545)")
    assert R.foreign_sids(sddl, R.allowed_sids(SID, OWNER)) == ["S-1-5-32-545"]


# ---- A4 (rev 5): open to all, no D: part, no entries are refusals in every check
@pytest.mark.parametrize("sddl", ["O:BAG:SYDNO_ACCESS_CONTROL", "O:BAG:SY", "", None, "O:BAG:SYD:"])
def test_an_open_or_unreadable_or_empty_access_list_is_refused_everywhere(sddl):
    with pytest.raises(R.RightsRefused):
        R.check_removed({RUN: sddl, MODEL: _sddl(), SOCK: _sddl()}, [RUN, MODEL, SOCK], SID)
    with pytest.raises(R.RightsRefused):
        R.foreign_sids(sddl, R.allowed_sids(SID, OWNER))
    assert R.read_back(sddl, SID, R.MASK["RX"], "OICI") is False


# ---- A5: the full container SID, nothing after it, no line end
@pytest.mark.parametrize("sid", ["S-1-15-2-12", "S-1-15-2-1", f"{SID}:(F) x", f"{SID}-1", f"{SID}\n", "S-1-15-2-", ""])
def test_a_sid_that_is_not_the_full_container_form_is_refused(sid):
    assert R.container_sid_ok(sid) is False


def test_the_full_container_sid_is_accepted():
    assert R.container_sid_ok(SID) is True


# ---- B6 (rev 5): owner and system entries, granted by number; the container's grant replaces (/grant:r)
def test_the_owner_system_and_admin_get_full_rights_by_number():
    calls = R.sid_grant_args(ICACLS, OWNER, [(RUN, "folder", "F")])
    assert calls == [[ICACLS, RUN, "/grant:r", f"*{OWNER}:(OI)(CI)F"]]
    assert [R.owner_plan([RUN])] == [[(RUN, "folder", "F")]]


MODEL_FILE_OF_PLAN = MFILE


def test_the_grants_are_replace_and_the_program_is_read_execute():
    calls = R.grant_args(ICACLS, SID, _plan())
    assert [ICACLS, PROG, "/grant:r", f"*{SID}:RX"] in calls
    assert all("/grant:r" in c for c in calls)


def test_the_model_file_is_not_in_the_plan_it_is_put_once_by_the_entry_holder():
    # MAIN 19:51:06Z, auditor-3 19:49:26Z: the model file's entry is put by the rights step through ModelEntry, and dropped at the end
    calls = R.grant_args(ICACLS, SID, _plan())
    assert all(MODEL_FILE_OF_PLAN not in c for c in calls)
    assert all(path != MFILE for path, _kind, _rights in _plan())


def test_the_model_folder_gets_no_entry_for_the_container():
    plan = _plan()
    assert all(path != MODEL for path, _kind, _rights in plan)              # the folder is not granted: the file is opened by path


# ---- B7: nesting refused both ways; outside the base refused
def test_a_folder_inside_another_is_refused_both_ways():
    with pytest.raises(R.RightsRefused):
        R.grant_plan(BASE, RUN, MODEL, RUN + "\\sock", PROG, MFILE)
    with pytest.raises(R.RightsRefused):
        R.grant_plan(BASE, RUN, MODEL, BASE, PROG, MFILE)


def test_a_folder_outside_the_base_is_refused():
    with pytest.raises(R.RightsRefused):
        R.grant_plan(BASE, RUN, MODEL, "C:\\Users\\owner\\Documents", PROG, MFILE)


# ---- B8 (rev 5): the way from the base to each folder is asked, step by step, by the function itself
def test_the_chain_runs_from_the_base_to_the_folder():
    assert R.chain_to(BASE, RUN) == [BASE, RUN]
    assert R.chain_to(BASE, BASE + "\\a\\b") == [BASE, BASE + "\\a", BASE + "\\a\\b"]


def test_a_link_anywhere_on_the_way_refuses_and_the_function_asks_every_step():
    asked = []
    R.assert_no_links(BASE, [RUN, MODEL, SOCK], lambda p: asked.append(p) or False)
    assert BASE in asked and RUN in asked and MODEL in asked and SOCK in asked
    with pytest.raises(R.RightsRefused):
        R.assert_no_links(BASE, [RUN], lambda p: p == BASE)
    with pytest.raises(R.RightsRefused):
        R.assert_no_links(BASE, [RUN], lambda p: p == RUN)


# ---- C9/C10 (rev 5): the clearing's folders; a link removed as a link, never entered; no recursion
def test_the_clearing_never_follows_a_link_and_removes_it_as_a_link():
    tree = {"C:\\root": ["j", "file.txt"], "C:\\root\\j": ["secret.txt"], "C:\\target": ["secret.txt"]}
    gone = {"links": [], "files": [], "dirs": []}
    links = {"C:\\root\\j"}
    removed, failed = R.clear_tree("C:\\root", listdir=lambda p: tree.get(p, []), is_link=lambda p: p in links,
                                   is_dir=lambda p: p == "C:\\root\\j",
                                   remove_link=lambda p: gone["links"].append(p),
                                   remove_file=lambda p: gone["files"].append(p),
                                   remove_dir=lambda p: gone["dirs"].append(p))
    assert gone["links"] == ["C:\\root\\j"] and gone["files"] == ["C:\\root\\file.txt"]
    assert "C:\\root\\j\\secret.txt" not in gone["files"]
    assert failed == 0


def test_a_start_folder_that_is_a_link_is_removed_as_a_link_and_not_entered():
    removed, failed = R.clear_tree("C:\\root", listdir=lambda p: ["x"], is_link=lambda p: p == "C:\\root",
                                   is_dir=lambda p: False, remove_link=lambda p: None,
                                   remove_file=lambda p: pytest.fail("entered the link"), remove_dir=lambda p: None)
    assert (removed, failed) == (1, 0)


def test_a_deep_nest_is_cleared_without_recursion():
    depth = 5000
    names = {}
    path = "C:\\root"
    for i in range(depth):
        names[path] = [f"d{i}"]
        path = path + f"\\d{i}"
    names[path] = ["file"]
    removed, failed = R.clear_tree("C:\\root", listdir=lambda p: names.get(p, []), is_link=lambda p: False,
                                   is_dir=lambda p: p in names, remove_link=lambda p: None,
                                   remove_file=lambda p: None, remove_dir=lambda p: None)
    assert failed == 0 and removed == depth + 1, "every folder below the root and the file, the root kept"


def test_a_file_that_will_not_go_is_counted_and_the_clearing_says_rights_not_removed():
    def bad(p):
        raise OSError("no")
    removed, failed = R.clear_tree("C:\\root", listdir=lambda p: ["a", "b"] if p == "C:\\root" else [],
                                   is_link=lambda p: False, is_dir=lambda p: False, remove_link=lambda p: None,
                                   remove_file=lambda p: bad(p) if p.endswith("a") else None, remove_dir=lambda p: None)
    assert failed == 1 and removed == 1, "b goes; a does not; the root stays"
    with pytest.raises(R.RightsRefused) as ex:
        R.clearing_result((removed, failed), server_gone=True)
    assert ex.value.word == "rights_not_removed" and "1 entries" in str(ex.value)


def test_nothing_is_cleared_before_the_server_is_seen_gone():
    with pytest.raises(R.RightsRefused) as ex:
        R.clearing_result((3, 0), server_gone=False)
    assert ex.value.word == "rights_not_removed"
    assert R.clearing_result((3, 0), server_gone=True) == 3


def test_the_clearing_folders_are_the_socket_folder_and_the_named_container_folder():
    cont = PKG_ROOT + "\\" + MONIKER + "\\AC\\Temp"
    assert R.clear_plan(BASE, RUN, MODEL, SOCK, cont, PKG_ROOT, MONIKER, True) == [SOCK, cont]


def test_the_socket_folder_gets_the_same_rule_as_the_server_folder():
    server = BASE + "\\server"
    with pytest.raises(R.RightsRefused):
        R.clear_plan(BASE, RUN, MODEL, "C:\\Users\\owner\\Documents", None, PKG_ROOT, MONIKER, False)


def test_the_base_and_anything_above_it_is_never_a_folder_to_clear():
    with pytest.raises(R.RightsRefused):
        R.clear_plan(BASE, RUN, MODEL, BASE, None, PKG_ROOT, MONIKER, False)
    with pytest.raises(R.RightsRefused):
        R.clear_plan(BASE, RUN, MODEL, "C:\\", None, PKG_ROOT, MONIKER, False)


def test_a_socket_folder_outside_the_base_is_refused_even_when_it_nests_with_nothing():
    with pytest.raises(R.RightsRefused):
        R.clear_plan(BASE, RUN, MODEL, "C:\\Users\\owner\\Documents", None, PKG_ROOT, MONIKER, False)


def test_an_existing_container_with_no_known_folder_is_refused():
    with pytest.raises(R.RightsRefused) as ex:
        R.clear_plan(BASE, RUN, MODEL, SOCK, None, PKG_ROOT, MONIKER, True)
    assert ex.value.word == "rights_not_removed"


def test_a_container_folder_not_under_its_packages_folder_is_refused():
    with pytest.raises(R.RightsRefused):
        R.clear_plan(BASE, RUN, MODEL, SOCK, "C:\\Users\\owner\\Documents", PKG_ROOT, MONIKER, True)


# ---- D (rev 5): the full icacls path from the folder Windows names; the sentences of the words
def test_icacls_is_called_by_its_full_path_in_system32():
    assert R.icacls_path("C:\\Windows") == "C:\\Windows\\System32\\icacls.exe"
    with pytest.raises(R.RightsRefused):
        R.icacls_path("Windows")


def test_the_word_sentences_are_the_agreed_ones():
    assert R.SENTENCE_REMOVED == "Some files of the chat server could not be cleaned up."
    assert R.SENTENCE_SET == "The chat server's files could not be given their rights."


def test_the_inheritance_cut_is_a_plain_icacls_call_on_each_folder():
    assert R.inheritance_args(ICACLS, [RUN]) == [[ICACLS, RUN, "/inheritance:r"]]


def test_a_long_path_gets_the_long_form_prefix_once():
    assert R.long_path("C:\\a") == "\\\\?\\C:\\a"
    assert R.long_path("\\\\?\\C:\\a") == "\\\\?\\C:\\a"


def test_the_built_in_administrator_written_as_la_is_the_owner_when_the_owner_is_500():
    admin_owner = "S-1-5-21-1111-2222-3333-500"
    sddl = _sddl("(A;OICI;FA;;;LA)", f"(A;OICI;0x1200a9;;;{SID})")
    assert R.foreign_sids(sddl, R.allowed_sids(SID, admin_owner), admin_owner) == []
    assert R.foreign_sids(sddl, R.allowed_sids(SID, OWNER), OWNER) != []


# ---- the clearing (rev 6, auditor MAIN 21:19:54Z): the question first, the root kept, every name asked inside its own try
def test_the_root_folder_is_kept_when_its_contents_are_cleared():
    removed_dirs = []
    R.clear_tree("C:\\root", listdir=lambda p: ["sub"] if p == "C:\\root" else [], is_link=lambda p: False,
                 is_dir=lambda p: p == "C:\\root\\sub", remove_link=lambda p: None, remove_file=lambda p: None,
                 remove_dir=lambda p: removed_dirs.append(p))
    assert removed_dirs == ["C:\\root\\sub"]


def test_a_name_that_cannot_be_asked_is_counted_and_the_rest_is_cleared():
    def boom(p):
        if p.endswith("bad"):
            raise OSError("cannot ask")
        return False
    gone = []
    removed, failed = R.clear_tree("C:\\root", listdir=lambda p: ["bad", "good"] if p == "C:\\root" else [],
                                   is_link=boom, is_dir=lambda p: False, remove_link=lambda p: None,
                                   remove_file=lambda p: gone.append(p), remove_dir=lambda p: None)
    assert failed == 1 and gone == ["C:\\root\\good"]











# ---- the gated clearing (rev 7, auditor MAIN 21:41:30Z): clear_plan decides, the question first, a missing folder is nothing
GATE = dict(base=BASE, runtime_dir=RUN, model_dir=MODEL, socket_dir=SOCK,
            packages_root=PKG_ROOT, moniker=MONIKER, container_exists=False)


def _adapt(c):
    """A clear_one with the budget (f, keep, until, clock) is handed it; an older one (f) or (f, keep) is called as before."""
    import inspect
    try:
        n = len(inspect.signature(c).parameters)
    except (TypeError, ValueError):
        n = 1
    if n >= 4:
        return lambda f, keep=(), until=None, clock=None: c(f, keep, until, clock)
    return lambda f, keep=(), until=None, clock=None: c(f)


def _gated(server_gone=True, is_link=lambda p: False, clear_one=lambda f: (1, 0), container=None, until=None,
           clock=None, **over):
    kw = dict(GATE, **over)
    return R.clear_gated(server_gone, kw["base"], kw["runtime_dir"], kw["model_dir"], kw["socket_dir"],
                         container, kw["packages_root"], kw["moniker"], kw["container_exists"], is_link,
                         _adapt(clear_one), until=until, clock=clock)


def test_the_question_comes_first_nothing_is_called_when_the_server_is_not_seen_gone():
    called = []
    with pytest.raises(R.RightsRefused) as ex:
        _gated(server_gone=False, clear_one=lambda f: called.append(f) or (0, 0))
    assert ex.value.word == "rights_not_removed" and called == []


def test_a_link_on_the_way_to_a_folder_is_answered_as_link_before_any_deletion():
    called = []
    ans = _gated(is_link=lambda p: p == BASE, clear_one=lambda f: called.append(f) or (0, 0))
    assert ans == {"link": True, "left": 0, "removed": 0} and called == []


def test_a_link_on_the_packages_way_refuses_the_container_part_before_any_deletion():
    cont = PKG_ROOT + "\\" + MONIKER + "\\AC\\Temp"
    called = []
    ans = _gated(container=cont, is_link=lambda p: p == PKG_ROOT + "\\" + MONIKER,
                 clear_one=lambda f: called.append(f) or (0, 0))
    assert ans["link"] is True and called == []


def test_a_folder_that_is_not_there_is_nothing_to_clear_and_counts_nothing():
    def link(p):
        if p == SOCK:
            raise FileNotFoundError(p)
        return False
    called = []
    ans = _gated(is_link=link, clear_one=lambda f: called.append(f) or (1, 0))
    assert SOCK not in called and ans["removed"] == len(called)


def test_another_error_asking_about_a_link_is_answered_as_link_and_says_no_path():
    def link(p):
        raise PermissionError(p)
    ans = _gated(is_link=link)
    assert ans["link"] is True and ans["removed"] == 0


def test_a_folder_clear_plan_refuses_is_never_handed_in():
    called = []
    with pytest.raises(R.RightsRefused):
        _gated(socket_dir=RUN, clear_one=lambda f: called.append(f) or (0, 0))
    assert called == []


def test_the_gated_clearing_clears_and_counts_and_a_failed_entry_ends_with_rights_not_removed():
    assert _gated(clear_one=lambda f: (2, 0))["removed"] == 2     # one folder (the socket folder) without a container
    ans = _gated(clear_one=lambda f: (1, 1))
    assert ans["link"] is False and ans["left"] >= 1 and ans["removed"] >= 1


def test_entries_that_will_not_go_are_answered_in_left_not_raised():
    called = []
    ans = _gated(clear_one=lambda f: called.append(f) or (1, 2))
    assert ans["link"] is False and ans["left"] == 2 * len(called) and ans["removed"] == len(called)


def test_the_time_over_leaves_the_rest_at_least_one_and_clears_nothing_more():
    now = [0.0]
    called = []

    def clock():
        return now[0]

    def clear_one(f, keep=(), until=None, clock=None):
        called.append(f)
        now[0] += 100.0
        return (1, 0)

    cont = PKG_ROOT + "\\" + MONIKER + "\\AC\\Temp"
    ans = _gated(container=cont, clear_one=clear_one, until=50.0, clock=clock)
    assert len(called) == 1 and ans["left"] >= 1 and ans["removed"] == 1


def test_a_kept_folder_is_emptied_but_not_removed():
    removed_dirs = []
    tree = {"C:\\root": ["Temp"], "C:\\root\\Temp": ["probe.tmp", "old"], "C:\\root\\Temp\\old": ["x"]}
    R.clear_tree("C:\\root", listdir=lambda p: tree.get(p, []), is_link=lambda p: False,
                 is_dir=lambda p: p in tree and p != "C:\\root", remove_link=lambda p: None, remove_file=lambda p: None,
                 remove_dir=lambda p: removed_dirs.append(p), keep=["C:\\root\\Temp"])
    assert removed_dirs == ["C:\\root\\Temp\\old"], "old goes; Temp stays"


# ---- auditor MAIN 18:56Z (orchestrator 18:56:39Z): clear_tree's clock; the nest of 100,000 stops at the budget
def test_clear_tree_stops_at_the_budget_on_a_nest_of_100000_entries():
    now = [0.0]
    entries = {f"R\\d{i}": [] for i in range(100_000)}
    entries["R"] = list(entries.keys())
    names = {p: (p[2:] if p.startswith("R\\") else p) for p in entries}
    removed_log = []

    def listdir(p):
        return [q.split("\\")[-1] for q in entries.get(p, [])]

    def is_link(q):
        return False

    def is_dir(q):
        return False

    def remove_file(q):
        now[0] += 0.001                          # each removal takes a millisecond on the fake clock
        removed_log.append(q)

    def remove_dir(q):
        now[0] += 0.001

    def remove_link(q):
        now[0] += 0.001

    removed, failed = R.clear_tree("R", listdir, is_link, is_dir, remove_link, remove_file, remove_dir,
                                   until=30.0, clock=lambda: now[0])
    assert now[0] <= 30.0 + 0.01 and failed >= 1 and removed == len(removed_log)
    assert 0 < removed < 100_000, "the budget ends the clearing: the rest is left, not cleared in minutes"


# ---- auditor MAIN 19:27:25Z, 1: the clock reaches clear_tree through clear_gated (one big folder, the real clear_tree)
def test_clear_gated_hands_the_budget_to_clear_tree_on_one_folder_of_100000_entries():
    now = [0.0]
    entries = [f"{SOCK}\\e{i}" for i in range(100_000)]
    removed_log = []

    def listdir(p):
        return [q.split("\\")[-1] for q in entries] if p == SOCK else []

    def is_link(q):
        return False

    def is_dir(q):
        return False

    def remove_file(q):
        now[0] += 0.001
        removed_log.append(q)

    def remove_link(q):
        now[0] += 0.001

    def remove_dir(q):
        now[0] += 0.001

    def clear_one(f, keep=(), until=None, clock=None):
        return R.clear_tree(f, listdir, is_link, is_dir, remove_link, remove_file, remove_dir, keep=keep,
                            until=until, clock=clock)

    ans = _gated(clear_one=clear_one, until=30.0, clock=lambda: now[0])
    assert ans["link"] is False and ans["left"] >= 1, "the rest is left, at least one"
    assert 0 < ans["removed"] < 100_000 and ans["removed"] == len(removed_log)
    assert now[0] <= 30.0 + 0.01, "the budget holds inside one folder"
