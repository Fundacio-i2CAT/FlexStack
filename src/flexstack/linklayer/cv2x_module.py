"""
Load the ``cv2xlinklayer`` extension module built for the unit's firmware.

FlexStack ships one build of ``cv2xlinklayer.so`` (CV2XLinkLayerLibrary) per Telux API of the
Cohda MK6 family, in ``prebuilt/<board>/``:

========== ============================================== ===============================================
Board      Units                                          Telux symbol the module imports
========== ============================================== ===============================================
mk6-fw20   MK6 ag550, firmware 20                         ``Cv2xFactoryImpl::getCv2xRadioManager(cb)``
mk6-fw19   MK6 ag550, firmware 19 and Snaptel SDK 1.42.7  ``Cv2xFactory::getCv2xRadioManager(cb)``
mk6c       MK6C and MK6 ag15                              ``Cv2xFactory::getCv2xRadioManager()``
========== ============================================== ===============================================

Each firmware's ``libtelux_cv2x.so`` exports exactly one of these three symbols, and Python
resolves an extension module's symbols when it imports it (``RTLD_NOW``). So the build for another
firmware fails to import ("undefined symbol") instead of loading: the first build that imports is
the unit's. Set ``FLEXSTACK_CV2X_BOARD`` to one of the boards to use only that build.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import logging
import os
import sys
from pathlib import Path
from types import ModuleType

logger = logging.getLogger(__name__)

#: Builds in the order they are tried: newest firmware first.
BOARDS = ("mk6-fw20", "mk6-fw19", "mk6c")

#: Environment variable that selects one build.
BOARD_ENV = "FLEXSTACK_CV2X_BOARD"

PREBUILT_DIR = Path(__file__).resolve().parent / "prebuilt"
MODULE_NAME = "cv2xlinklayer"

# The build imported: {"board": ..., "module": ...}, empty before.
_LOADED: dict = {}


def module_path(board: str) -> Path:
    """Path of the build for ``board``."""
    return PREBUILT_DIR / board / f"{MODULE_NAME}.so"


def _qualified_name() -> str:
    """``flexstack.linklayer.cv2xlinklayer``: the name the module is registered under."""
    return f"{__package__}.{MODULE_NAME}" if __package__ else MODULE_NAME


def _import_extension(path: Path) -> ModuleType:
    """Import the extension module at ``path`` as ``flexstack.linklayer.cv2xlinklayer``."""
    name = _qualified_name()
    loader = importlib.machinery.ExtensionFileLoader(name, str(path))
    spec = importlib.util.spec_from_file_location(name, str(path), loader=loader)
    if spec is None:
        raise ImportError(f"cannot create a module spec for {path}")
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def load_cv2xlinklayer() -> ModuleType:
    """
    Import the ``cv2xlinklayer`` build that runs on this unit (cached after the first call).

    A module already registered as ``flexstack.linklayer.cv2xlinklayer`` in ``sys.modules`` is
    returned as it is (a build imported before, or a stand-in, e.g. in tests).

    Returns
    -------
    ModuleType
        The extension module (``CV2XLinkLayer`` class).

    Raises
    ------
    ImportError
        No build imports: not an MK6, no Telux libraries, a Python other than the one the builds
        target (3.8), or an unknown ``FLEXSTACK_CV2X_BOARD``. The message gives each build's error.
    """
    registered = sys.modules.get(_qualified_name())
    if registered is not None:
        return registered
    if _LOADED:
        return _LOADED["module"]
    forced = os.environ.get(BOARD_ENV, "").strip()
    if forced and forced not in BOARDS:
        raise ImportError(f"{BOARD_ENV}={forced!r}: unknown board (one of {', '.join(BOARDS)})")
    errors = []
    for board in (forced,) if forced else BOARDS:
        path = module_path(board)
        if not path.is_file():
            errors.append(f"{board}: {path} missing")
            continue
        try:
            module = _import_extension(path)
        except ImportError as error:
            errors.append(f"{board}: {error}")
            continue
        _LOADED.update(board=board, module=module)
        sys.modules[module.__name__] = module
        logger.info("cv2xlinklayer: using the %s build (%s)", board, path)
        return module
    hint = ""
    if all("libtelux_cv2x.so" in e and "cannot open" in e for e in errors):
        hint = " The Telux C-V2X library is not installed: not a Cohda MK6 unit?"
    raise ImportError("no cv2xlinklayer build loads on this system." + hint + "\n  " + "\n  ".join(errors))


def loaded_board() -> str | None:
    """Board of the build :func:`load_cv2xlinklayer` imported, or ``None`` before it did."""
    return _LOADED.get("board")
