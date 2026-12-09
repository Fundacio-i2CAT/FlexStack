"""
Choice of the cv2xlinklayer build (flexstack.linklayer.cv2x_module) and the builds shipped in
flexstack/linklayer/prebuilt/.
"""

import os
import struct
import sys
import types
import unittest
from unittest.mock import patch

from flexstack.linklayer import cv2x_module
from flexstack.linklayer.cv2x_module import (
    BOARD_ENV,
    BOARDS,
    load_cv2xlinklayer,
    loaded_board,
    module_path,
)

MODULE = "flexstack.linklayer.cv2xlinklayer"

# The Telux symbol each build imports; each firmware's libtelux_cv2x.so exports exactly one.
FACTORY_SYMBOL = {
    "mk6-fw20": "_ZN5telux4cv2x15Cv2xFactoryImpl19getCv2xRadioManagerESt8functionIFvNS_6common13ServiceStatusEEE",
    "mk6-fw19": "_ZN5telux4cv2x11Cv2xFactory19getCv2xRadioManagerESt8functionIFvNS_6common13ServiceStatusEEE",
    "mk6c": "_ZN5telux4cv2x11Cv2xFactory19getCv2xRadioManagerEv",
}


def elf_dynamic(path):  # pylint: disable=too-many-locals
    """
    Dynamic symbols and DT_NEEDED entries of an ELF64 little-endian file.

    Returns ``(defined, undefined, needed)``: sets of symbol names and the list of needed
    libraries.
    """
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{path}: not an ELF64 little-endian file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    sections = [
        struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)
    ]

    def string(table, offset):
        start = sections[table][4] + offset
        return data[start:data.index(b"\0", start)].decode()

    defined, undefined, needed = set(), set(), []
    for _, sh_type, _, _, offset, size, link, _, _, entsize in sections:
        if sh_type == 11:  # SHT_DYNSYM
            for i in range(1, size // entsize):
                name, _, _, shndx, _, _ = struct.unpack_from("<IBBHQQ", data, offset + i * entsize)
                (undefined if shndx == 0 else defined).add(string(link, name))
        elif sh_type == 6:  # SHT_DYNAMIC
            for i in range(size // entsize):
                tag, value = struct.unpack_from("<qQ", data, offset + i * entsize)
                if tag == 1:  # DT_NEEDED
                    needed.append(string(link, value))
    return defined, undefined, needed


class TestShippedBuilds(unittest.TestCase):
    """The builds in prebuilt/: one per Telux API, each importing only its own factory symbol."""

    def test_every_board_has_a_build(self):
        """A build for every board the loader tries."""
        self.assertEqual(set(BOARDS), set(FACTORY_SYMBOL))
        for board in BOARDS:
            self.assertTrue(module_path(board).is_file(), module_path(board))

    def test_each_build_imports_its_own_factory_symbol(self):
        """Exactly one getCv2xRadioManager variant per build, a different one per board."""
        for board in BOARDS:
            with self.subTest(board=board):
                defined, undefined, needed = elf_dynamic(module_path(board))
                self.assertIn("PyInit_cv2xlinklayer", defined)
                self.assertIn("libtelux_cv2x.so", needed)
                factories = {s for s in undefined if "getCv2xRadioManager" in s}
                self.assertEqual(factories, {FACTORY_SYMBOL[board]})
        self.assertEqual(len(set(FACTORY_SYMBOL.values())), len(BOARDS))


class TestLoader(unittest.TestCase):
    """load_cv2xlinklayer: the first build that imports, FLEXSTACK_CV2X_BOARD, errors."""

    def setUp(self):
        patcher = patch.dict(sys.modules)
        patcher.start()
        self.addCleanup(patcher.stop)
        sys.modules.pop(MODULE, None)
        cv2x_module._LOADED.clear()  # pylint: disable=protected-access
        self.addCleanup(cv2x_module._LOADED.clear)  # pylint: disable=protected-access
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(BOARD_ENV, None)
        self.tried = []

    def fake_import(self, loads):
        """An _import_extension under which only the builds of boards in ``loads`` import."""

        def load(path):
            board = path.parent.name
            self.tried.append(board)
            if board not in loads:
                raise ImportError(f"{path}: undefined symbol: {FACTORY_SYMBOL[board]}")
            module = types.ModuleType(MODULE)
            module.board = board
            return module

        return patch.object(cv2x_module, "_import_extension", side_effect=load)

    def test_first_build_that_imports(self):
        """Builds are tried in order; the unit's is used and registered."""
        for unit, tried in (
            ("mk6-fw20", ["mk6-fw20"]),
            ("mk6-fw19", ["mk6-fw20", "mk6-fw19"]),
            ("mk6c", ["mk6-fw20", "mk6-fw19", "mk6c"]),
        ):
            with self.subTest(unit=unit):
                self.setUp()
                with self.fake_import({unit}):
                    module = load_cv2xlinklayer()
                self.assertEqual(module.board, unit)
                self.assertEqual(self.tried, tried)
                self.assertEqual(loaded_board(), unit)
                self.assertIs(sys.modules[MODULE], module)

    def test_cached(self):
        """The second call imports nothing."""
        with self.fake_import({"mk6-fw19"}):
            first = load_cv2xlinklayer()
            self.tried.clear()
            self.assertIs(load_cv2xlinklayer(), first)
        self.assertEqual(self.tried, [])

    def test_registered_module_is_used(self):
        """A module already in sys.modules (an earlier import, a stand-in) is returned as is."""
        stand_in = types.ModuleType(MODULE)
        sys.modules[MODULE] = stand_in
        with self.fake_import(set(BOARDS)):
            self.assertIs(load_cv2xlinklayer(), stand_in)
        self.assertEqual(self.tried, [])

    def test_forced_board(self):
        """FLEXSTACK_CV2X_BOARD: only that build is tried."""
        os.environ[BOARD_ENV] = "mk6c"
        with self.fake_import(set(BOARDS)):
            self.assertEqual(load_cv2xlinklayer().board, "mk6c")
        self.assertEqual(self.tried, ["mk6c"])

    def test_forced_board_that_does_not_load(self):
        """A forced build that does not import is an error, not a fallback."""
        os.environ[BOARD_ENV] = "mk6c"
        with self.fake_import({"mk6-fw20"}), self.assertRaises(ImportError) as ctx:
            load_cv2xlinklayer()
        self.assertEqual(self.tried, ["mk6c"])
        self.assertIn("mk6c:", str(ctx.exception))

    def test_unknown_board(self):
        """An unknown FLEXSTACK_CV2X_BOARD names the valid ones."""
        os.environ[BOARD_ENV] = "mk5"
        with self.fake_import(set(BOARDS)), self.assertRaises(ImportError) as ctx:
            load_cv2xlinklayer()
        self.assertIn("mk6-fw20", str(ctx.exception))
        self.assertEqual(self.tried, [])

    def test_nothing_loads(self):
        """Every build's error is reported; no Telux library gets a hint."""
        with patch.object(
            cv2x_module,
            "_import_extension",
            side_effect=ImportError("libtelux_cv2x.so: cannot open shared object file"),
        ), self.assertRaises(ImportError) as ctx:
            load_cv2xlinklayer()
        message = str(ctx.exception)
        for board in BOARDS:
            self.assertIn(f"{board}:", message)
        self.assertIn("not a Cohda MK6 unit", message)
        self.assertIsNone(loaded_board())

    def test_real_import_off_target(self):
        """On this (non-MK6) machine the real builds do not import: a clear ImportError."""
        with self.assertRaises(ImportError) as ctx:
            load_cv2xlinklayer()
        self.assertIn("no cv2xlinklayer build loads", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
