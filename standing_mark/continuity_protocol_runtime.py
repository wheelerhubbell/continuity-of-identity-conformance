"""Import shim. standing_mark_engine.py imports continuity_protocol_runtime from its own
folder, but the runtime lives in runtime/. This re-exports it unchanged so
`python3 standing_mark/standing_mark_engine.py --demo` runs from the repo layout."""
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "runtime"))
_sys.modules.pop(__name__, None)
from continuity_protocol_runtime import *  # noqa: F401,F403,E402
from continuity_protocol_runtime import (  # noqa: F401,E402
    ContinuityProtocolRuntime, GateDecision, GateOutcome, build_signed_source,
    generate_ed25519_keypair, sign_ed25519, verify_ed25519)
