"""The first breath's look: the table of auditor MAIN 23:05:27Z, row by row. Pure."""
import pytest

from meshembed_node import win_first_breath as B

pytestmark = pytest.mark.unit
NAME = "llama-server.exe"


def F(name=NAME, pr=True, pours=True, cr=True, cours=True, gone=False, handle=None):
    return B.Facts(name=name, path_readable=pr, path_is_ours=pours, container_readable=cr, container_is_ours=cours,
                   gone=gone, handle=handle)


def test_a_process_with_another_name_is_not_looked_at():
    assert B.classify(F(name="firefox.exe"), NAME) == B.NOT_LOOKED_AT


def test_same_name_another_folder_without_our_container_is_not_ours_and_does_not_stop_the_start():
    v = B.classify(F(pours=False, cours=False), NAME)                     # l02: none (auditor MAIN 04:03:07Z, auditor-3 04:03:47Z)
    assert v == B.NOT_OURS
    assert B.breath([F(pours=False, cours=False)], NAME) == B.Breath("none", None, ())


def test_our_path_and_our_container_is_ours_and_it_is_ended():
    assert B.classify(F(), NAME) == B.OURS
    b = B.breath([F()], NAME)
    assert b.outcome == "ours" and len(b.ours) == 1


def test_our_path_not_our_container_is_foreign_no_start_with_the_word():
    b = B.breath([F(cours=False)], NAME)
    assert b.outcome == "foreign" and b.word == B.FOREIGN_WORD and b.ours == ()


def test_our_path_container_not_readable_is_foreign():
    assert B.classify(F(cr=False, cours=False), NAME) == B.FOREIGN


def test_same_name_path_not_readable_is_foreign():
    assert B.classify(F(pr=False, pours=False), NAME) == B.FOREIGN


def test_a_foreign_one_next_to_ours_still_refuses_and_ours_is_listed_to_end():
    b = B.breath([F(), F(cours=False)], NAME)
    assert b.outcome == "foreign" and len(b.ours) == 1


def test_no_process_of_ours_is_none():
    assert B.breath([], NAME) == B.Breath("none", None, ())


def test_the_name_is_compared_without_case():
    assert B.classify(F(name="LLAMA-SERVER.EXE"), NAME) == B.OURS


def test_a_process_gone_in_between_is_left_out_not_foreign():
    assert B.classify(F(gone=True, pr=False), NAME) == B.NOT_LOOKED_AT


def test_every_handle_that_is_not_ours_is_closed_by_the_look_and_ours_is_handed_back_with_its_handle():
    h_foreign, h_other, h_ours = object(), object(), object()
    b = B.breath([F(cours=False, handle=h_foreign), F(name="other.exe", handle=h_other), F(handle=h_ours)], NAME)
    assert b.outcome == "foreign" and b.ours[0].handle is h_ours
    assert set(map(id, b.to_close)) == {id(h_foreign), id(h_other)}


def test_the_foreign_word_is_the_one_in_the_word_list():
    from meshembed_node import win_launch_words as WD
    assert B.FOREIGN_WORD in WD.REFUSAL_WORDS


def test_our_container_under_another_path_is_foreign_never_not_ours():
    v = B.classify(F(pours=False, cours=True), NAME)
    assert v == B.FOREIGN
    assert B.breath([F(pours=False, cours=True)], NAME) == B.Breath("foreign", B.FOREIGN_WORD, (), ())

