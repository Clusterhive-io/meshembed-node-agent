"""One reported field per computer: can this computer do ML-DSA, and with which cryptography library.

By one key generation (auditor MAIN 13:04:17Z): cryptography 48 ships the module `mldsa` with the MLDSA65 keys.
Never raises: a computer that cannot answer reports "no" and the version it has (or "none").
"""
from __future__ import annotations

import functools


@functools.lru_cache(maxsize=1)
def ml_dsa_capability() -> dict:
    # reckoned once per start and remembered (auditor MAIN 13:11:43Z): the poll reads it every time
    try:
        import cryptography as _c
        version = str(getattr(_c, "__version__", "unknown"))
    except Exception:
        return {"can_ml_dsa": False, "cryptography": "none"}
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
        _mldsa.MLDSA65PrivateKey.generate()      # the work itself, not the name: one key must be made
        can = True
    except Exception:
        can = False
    return {"can_ml_dsa": bool(can), "cryptography": version}
