"""OWNER-MEM wiring (auditor-3 20:45:06Z): the four wires that connect the owner's duty to what it acts on are set by one
function, and run() calls it after the serve duty exists. A forgotten wire would leave the other tests green, so this checks
the wiring itself: the bindings (encoder, batch runner, serve duty) and both room gates (encoder and llm)."""
import inspect

import pytest

from meshembed_node import encoder as encmod
from meshembed_node import llm as llmmod
from meshembed_node import owner_memory_duty as omd
from meshembed_node import worker

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _reset():
    def clear():
        with omd._lock:
            omd._state.update({"acting": False, "plan_hold": False})
        omd._bound.update({"encoder": None, "duty": None, "llm": None})
        encmod.set_owner_room_gate(None)
        llmmod.set_owner_room_gate(None)
    clear()
    yield
    clear()


class _Encoder:
    pass


def test_the_wiring_binds_the_duty_to_the_encoder_the_runner_and_the_serve_duty():
    enc, duty, runner = _Encoder(), object(), object()
    getter = lambda: runner
    worker._wire_owner_memory(enc, duty, getter)
    assert omd._bound["encoder"] is enc
    assert omd._bound["duty"] is duty
    assert omd._bound["llm"] is getter
    assert omd._bound["llm"]() is runner


def test_the_wiring_sets_both_room_gates_to_the_owner_room_answer():
    worker._wire_owner_memory(_Encoder(), None, lambda: None)
    assert encmod._OWNER_ROOM_GATE(None) is True, "no act: the encoder's room question is open"
    assert encmod._OWNER_ROOM_GATE("some-embedding-model") is True
    assert llmmod._OWNER_ROOM() is True, "no act: the batch fit question is open"
    with omd._lock:
        omd._state["acting"] = True                  # the act lasts
    assert encmod._OWNER_ROOM_GATE(None) is False, "during the act no embedding model is offered"
    assert encmod._OWNER_ROOM_GATE("some-embedding-model") is False
    assert llmmod._OWNER_ROOM() is False, "during the act no batch model that is not resident is loaded"


def test_run_calls_the_wiring_after_the_serve_duty_exists():
    src = inspect.getsource(worker.run)
    call = "_wire_owner_memory(encoder, _SERVE_DUTY, lambda: _LLM_RUNNER)"
    assert src.count(call) == 1, "run() must wire the owner's duty exactly once"
    assert src.index("_start_serve_duty(cfg)") < src.index(call), "the serve duty must exist before it is bound"


def test_the_owner_memory_loop_is_started_by_run_without_a_switch():
    """The switch MESHEMBED_OWNER_MEMORY is removed (0.3.95): run() starts the owner's reader always, and no environment
    variable decides it. A forgotten start would leave the act unable to happen on any machine."""
    src = inspect.getsource(worker.run)
    assert "_omd.loop" in src, "run() starts the owner's reader"
    assert "MESHEMBED_OWNER_MEMORY" not in inspect.getsource(worker), "no switch left in the worker"
    assert "if os.environ.get(\"MESHEMBED_OWNER_MEMORY\"" not in src
