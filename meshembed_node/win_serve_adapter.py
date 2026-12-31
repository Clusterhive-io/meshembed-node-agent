"""The Windows chat's adapter object (piece b1; auditor-3 19:49:15Z, b1; developer2, 2026-12-29).

What the worker and the duty ask of it (serve_duty.start_plan, windows_gate, worker._start_serve_duty):
  owner_yes()  -> the owner's yes; only True is a yes (the Inference switch, read by the worker's poll).
  present()    -> the program set is laid and whole (win_serve_stage.set_present).
  serve_kit()  -> {"platform": WinServePlatform, "stage": callable(sha) -> bool}.
  stage(sha)   -> the model under its sum into the launcher's folder m (stage_model: link first, else the paced copy); a new model
                  prunes the other models of m by their names (prune_other_models). The model's file is the catalogue's file in the
                  agent's cache folder; the catalogue is injected.

Not here (later heads): the container's entry around the server (held, b2), the number store and the start rate (b3), the duty's
own lay of the set at the owner's yes (b4), and the switch that makes _windows_adapter() return this object (b5). Until b5,
worker._windows_adapter() still returns None, so nothing here runs on a real machine."""
from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from . import win_serve_stage as WSS
from .win_serve_platform import WinServePlatform

_log = logging.getLogger("meshembed.win_serve_adapter")
LAY_RETRY_S = 600          # b4: one try of the laying at most every ten minutes (auditor-3 19:49:15Z)


def cache_file_light(spec: Any) -> Optional[Path]:
    """The cache file of a catalogue spec, by its NAME only: present or not. Never read, never hashed, never waited on. The duty asks
    the adapter's staged() at every intake; the full check (digest, blocks, the quiet disk) belongs to ensure() on the stage's own
    thread (auditor-3 20:13:18Z, 2). The b5 wiring must use this, not llm._verified_path."""
    from . import llm
    try:
        path = llm._artifact_path(spec)
        return path if path.is_file() else None
    except OSError:
        return None


class WindowsServeAdapter:
    def __init__(self, *, launcher: Any, node_id: str, owner_yes: Callable[[], Any],
                 rt: Path, names: Tuple[str, ...], manifest_name: str, expected_set_sum: str,
                 model_dir: Path, spec_for_sha: Callable[[str], Any], ensure: Callable[[Any], Optional[Path]],
                 cached: Callable[[Any], Optional[Path]], nonces: Any,
                 packed: Optional[Callable[[], Optional[Path]]] = None, grant: Optional[Callable[[Path], None]] = None,
                 has_server: Optional[Callable[[], bool]] = None, clock: Callable[[], float] = time.monotonic,
                 health_probe: Optional[Callable[[float], bool]] = None, connector: Optional[Callable[[float], Any]] = None,
                 is_link: Callable[[str], bool]):
        # the link test of every way (stage, laying): REQUIRED, no default (auditor-3 23:18:28Z, 3). Production gives api0.is_link,
        # which reads the reparse mark and so sees a junction; os.path.islink does not, and nobody builds without this
        self._is_link = is_link
        # the platform's health probe and connector (auditor-3 21:17:35Z, 2): built from the same socket factory; the kit refuses without
        self._health_probe, self._connector = health_probe, connector
        self._launcher = launcher
        self._nonces = nonces                    # the pre-check's read-only view of THE one number store (b3); required
        # b4: the set's laying: the packed set (the release's archive), the rights before the rename, and the server's word; all three
        # are needed for the laying to be offered in the kit (a laying without them would not be safe)
        self._packed, self._grant, self._has_server, self._clock = packed, grant, has_server, clock
        self._lay_lock = threading.Lock()
        self._laying = False
        self._next_try: Optional[float] = None
        self._node_id = node_id
        self._owner_yes = owner_yes
        self._rt, self._names, self._manifest, self._expected = rt, tuple(names), manifest_name, expected_set_sum
        self._model_dir = model_dir
        self._spec_for_sha = spec_for_sha        # the catalogue's entry for this sum (None when it is not there)
        self._ensure = ensure                    # llm.ensure_model: loads, verifies the digest, gives the path or None
        self._cached = cached                    # the verified cache file of a spec, for the duty's "done" check (no download)

    def owner_yes(self) -> bool:
        """A yes is True and nothing else (the same rule as worker.owner_inference_yes)."""
        return self._owner_yes() is True

    def present(self) -> bool:
        """The set is laid and whole: the names and the MANIFEST beside rt, by their sum (a half state is not present)."""
        return WSS.set_present(self._rt, self._names, self._manifest, self._expected) is True

    def stage(self, sha: str) -> bool:
        """Puts the model under this sum into m, loading it first when it is not in the cache (ensure_model fetches and verifies).
        True when it is there. Not in the catalogue, not loaded, or any error: False, with the error's kind in the log; a refused
        stage is recorded by stage_model itself. The other models in m go by name after a new one is in."""
        try:
            spec = self._spec_for_sha(sha)
            if spec is None:
                return False
            src = self._ensure(spec)
            if src is None or not Path(src).is_file():
                return False
            if not self._way_to_m_is_clear():               # before anything is made, linked or pruned: a link on the way, or a way that
                _log.warning("model not staged: a folder on the way to m is a link, or cannot be asked")   # cannot be asked, stops it
                return False
            if not self._model_dir.is_dir():                 # m is made at the first stage, after the owner's yes (auditor-3 21:17:35Z, 3)
                self._model_dir.mkdir(parents=True, exist_ok=True)
                if not self._way_to_m_is_clear():            # asked again once m is made (MAIN 21:38:44Z)
                    _log.warning("model not staged: the folder m that was made is not a clear way")
                    return False
                if self._grant is not None:
                    try:
                        self._grant(self._model_dir)        # the same rights as the new set's folder, read back
                    except Exception:
                        try:
                            self._model_dir.rmdir()         # an empty folder without its rights goes: the next try is a whole one (MAIN 21:29:41Z)
                        except OSError:
                            pass
                        raise
            WSS.stage_model(Path(src), self._model_dir, sha, self._is_link)
            WSS.prune_other_models(self._model_dir, keep=f"{sha}.gguf", link=self._is_link)
            return True
        except Exception as ex:                                  # any error: the kind in the log, never a thread left "staging"
            _log.warning("model not staged: %s", type(ex).__name__)
            return False

    def _way_to_m_is_clear(self) -> bool:
        """The serve folder and m are not links (a junction to a person's own models would be pruned otherwise). Only the steps that
        exist are asked (m is not there at the first stage); an error in the question is 'not clear': nothing is then made or deleted."""
        try:
            return not WSS.link_on_the_way((self._model_dir.parent, self._model_dir), self._is_link)
        except Exception as ex:                       # the kind only: the question could not be asked
            _log.warning("the way to m could not be asked: %s", type(ex).__name__)
            return False

    def staged(self, sha: str) -> bool:
        """The duty's answer at each intake on Windows (auditor-3 19:59:51Z): the name is in m, a regular file, the size of the
        verified cache file. A name a prune or a wrong sum took out is not there: the duty stages it anew."""
        try:
            spec = self._spec_for_sha(sha)
            if spec is None:
                return False
            cache = self._cached(spec)
            name = self._model_dir / f"{sha}.gguf"
            if cache is None or not name.is_file() or name.is_symlink():
                return False
            return name.stat().st_size == Path(cache).stat().st_size
        except Exception:                                        # an error in the look: not staged (the duty stages it again)
            return False

    def lay_if_due(self) -> None:
        """The laying, asked by the duty on its own thread at the owner's yes when the set is not laid (b4). At most one try at a time,
        and one try every LAY_RETRY_S. Never while a server runs (lay_set answers NotNow then). A failure is logged by its kind; the
        duty's word (serve_not_installed) stays, and the next try comes after the ten minutes."""
        now = self._clock()
        with self._lay_lock:
            if self._laying or (self._next_try is not None and now < self._next_try):
                return
            self._laying = True
            self._next_try = now + LAY_RETRY_S
        try:
            self._lay_once()
        finally:
            with self._lay_lock:
                self._laying = False

    def _lay_once(self) -> None:
        try:
            packed = self._packed()
            if packed is None or not Path(packed).is_file():
                _log.warning("set not laid: the packed set is not here")
                return
            WSS.lay_set(Path(packed), self._rt, self._expected, self._names, self._manifest,
                        server_running=self._has_server, grant=self._grant, log=_log.info, is_link=self._is_link)
        except WSS.SetRefused as ex:             # a closed list of words: the word itself, so a full disk and a broken archive differ
            _log.warning("set not laid: %s", str(ex))
        except Exception as ex:                  # the kind only (a NotNow's text can carry a path); the duty's word stays
            _log.warning("set not laid: %s", type(ex).__name__)

    def serve_kit(self) -> Dict[str, Any]:
        """The kit the worker takes once at the start: its platform (the launcher's), its stage, and, when the laying is wired (all
        three of its parts), the laying."""
        if self._health_probe is None or self._connector is None:
            raise RuntimeError("the windows adapter has no health probe or connector")     # loud: a kit without them says nothing
        kit: Dict[str, Any] = {"platform": WinServePlatform(self._launcher, self._node_id, nonces_view=self._nonces,
                                                            health_probe=self._health_probe, connector=self._connector),
                               "stage": self.stage, "staged": self.staged}
        if self._packed is not None and self._grant is not None and self._has_server is not None:
            kit["lay"] = self.lay_if_due
        return kit
