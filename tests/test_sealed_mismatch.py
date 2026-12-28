"""SEALED-MISMATCH, the machine's half (developer, 2026-12-26; auditor MAIN 13:46:38Z, point 2): the four cases of the
sealed flag against the reply address, and the two words are in the node's closed codes (so they are reported, not reduced
to their type). Pure: the decision and the codes; the server's half is a separate batch."""
import pytest

from meshembed_node import worker
from meshembed_node.sealed_flag import WORD_REPLY_ON_UNSEALED, WORD_REPLY_TO_MISSING, sealed_mismatch_word

pytestmark = pytest.mark.unit
KEY = "ab" * 32


def test_a_missing_field_is_as_today():
    assert sealed_mismatch_word(None, None) is None
    assert sealed_mismatch_word(None, KEY) is None


def test_a_sealed_piece_with_a_reply_address_is_as_today():
    assert sealed_mismatch_word(True, KEY) is None


def test_a_sealed_piece_without_a_reply_address_fails_reply_to_missing():
    assert sealed_mismatch_word(True, None) == WORD_REPLY_TO_MISSING
    assert sealed_mismatch_word(True, "") == WORD_REPLY_TO_MISSING


def test_an_unsealed_piece_with_a_reply_address_fails_and_never_goes_in_clear():
    assert sealed_mismatch_word(False, KEY) == WORD_REPLY_ON_UNSEALED


def test_an_unsealed_piece_without_a_reply_address_is_as_today():
    assert sealed_mismatch_word(False, None) is None
    assert sealed_mismatch_word(False, "") is None


def test_the_two_words_are_in_the_nodes_closed_codes():
    assert WORD_REPLY_TO_MISSING in worker._OUR_CODES
    assert WORD_REPLY_ON_UNSEALED in worker._OUR_CODES
