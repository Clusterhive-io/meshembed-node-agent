"""SEALED-MISMATCH, the machine's half (developer, 2026-12-26; auditor MAIN 13:46:38Z, point 2): an embedding piece says
whether its job is sealed (sealed_results from the assignment: a newer server sends it; an older one does not).

- field missing (an older server): exactly as today;
- true: as today; a sealed piece without a reply address fails with reply_to_missing;
- false and a reply address in the envelope: the piece fails with reply_to_on_unsealed_job. The vectors are NEVER sent in
  clear instead: whoever put a reply address in wanted them sealed;
- false and no reply address: as today (the vectors in clear).
Pure. The word is returned, the caller fails the piece with it and does not encode."""
from __future__ import annotations

from typing import Any, Optional

WORD_REPLY_TO_MISSING = "reply_to_missing"
WORD_REPLY_ON_UNSEALED = "reply_to_on_unsealed_job"


def sealed_mismatch_word(sealed_results: Any, reply_to: Optional[str]) -> Optional[str]:
    if sealed_results is None:                 # an older server: as today
        return None
    if sealed_results is True and not reply_to:
        return WORD_REPLY_TO_MISSING
    if sealed_results is False and reply_to:
        return WORD_REPLY_ON_UNSEALED
    return None
