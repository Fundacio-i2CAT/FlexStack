"""
examples/generate_certificate_chain.py: new chains with N ATs, extension of an
existing chain, and the DENM SSP the ATs need to sign DENMs (ETSI TS 103 831
V2.3.1 Table 10). Mirrors the tests of RustFlexstack's
examples/generate_certificate_chain.rs.
"""

import contextlib
import importlib.util
import io
import os
import pathlib
import tempfile
import unittest

from flexstack.security.certificate import Certificate, OwnCertificate
from flexstack.security.certificate_library import CertificateLibrary
from flexstack.security.ecdsa_backend import PythonECDSABackend
from flexstack.security.sign_service import SignService, SigningError
from flexstack.security.sn_sap import SNSIGNRequest

_EXAMPLE = pathlib.Path(__file__).resolve().parents[3] / "examples" / "generate_certificate_chain.py"


def _example():
    spec = importlib.util.spec_from_file_location("generate_certificate_chain", _EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = _example()


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _sign_service(certs_dir: str, index: int) -> SignService:
    """Sign service of AT ``index``, loaded like the secured examples do."""
    backend = PythonECDSABackend()
    root = Certificate().decode(_read(os.path.join(certs_dir, "root_ca.cert")), issuer=None)
    aa = Certificate().decode(_read(os.path.join(certs_dir, "aa.cert")), issuer=root)
    key_id = backend.import_signing_key(_read(os.path.join(certs_dir, f"at{index}.pem")))
    base = Certificate().decode(_read(os.path.join(certs_dir, f"at{index}.cert")), issuer=aa)
    at = OwnCertificate(certificate=base.certificate, issuer=aa, key_id=key_id)
    library = CertificateLibrary(backend, [root], [aa], [at])
    library.add_own_certificate(at)
    return SignService(backend, library)


def _denm_request() -> SNSIGNRequest:
    """DENM with cause code dangerousSituation (99): octet 3, bit 0x01 of Table 10."""
    return SNSIGNRequest(
        tbs_message_length=3, tbs_message=b"\x01\x02\x03", its_aid=GEN.PSID_DENM,
        permissions_length=4, permissions=bytes([0, 0, 0, 0x01]),
        generation_location={"latitude": 413851000, "longitude": 21734000, "elevation": 0xF000})


class TestGenerateCertificateChain(unittest.TestCase):
    """Chain generation and extension."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="flexstack_certchain_")
        self.addCleanup(self._remove_chain)

    def _remove_chain(self):
        """Remove only the files the generator writes, then the directory."""
        names = [f"{n}.{e}" for n in ("root_ca", "aa") for e in ("cert", "pem")]
        names += [f"at{k}.{e}" for k in GEN.existing_at_indices(self.dir) for e in ("cert", "pem")]
        for name in names:
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(self.dir, name))
        os.rmdir(self.dir)

    def run_quietly(self, function, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            return function(*args)

    def test_parses_options(self):
        args = GEN.parse_args([])
        self.assertEqual((args.ats, args.extend, args.denm_ssp), (2, False, GEN.DENM_SSP_ALL_CAUSE_CODES))
        args = GEN.parse_args("--certs-dir x --ats 7 --extend --denm-ssp 0280".split())
        self.assertEqual((args.certs_dir, args.ats, args.extend, args.denm_ssp), ("x", 7, True, b"\x02\x80"))
        self.assertIsNone(GEN.parse_args(["--no-denm-ssp"]).denm_ssp)
        for bad in (["--ats", "0"], ["--denm-ssp", "0F0"], ["--denm-ssp", "zz"], ["--bogus"],
                    ["--denm-ssp", "02", "--no-denm-ssp"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                GEN.parse_args(bad)

    def test_denm_ssp_only_on_denm_permission(self):
        for entry in GEN.at_app_permissions(GEN.DENM_SSP_ALL_CAUSE_CODES):
            if entry["psid"] == GEN.PSID_DENM:
                self.assertEqual(entry["ssp"], ("bitmapSsp", GEN.DENM_SSP_ALL_CAUSE_CODES))
            else:
                self.assertNotIn("ssp", entry)
        self.assertTrue(all("ssp" not in e for e in GEN.at_app_permissions(None)))

    def test_new_chain_ats_sign_denms(self):
        """A new chain holds AT1..ATn, and every AT may sign a DENM."""
        self.assertEqual(self.run_quietly(GEN.generate_chain, self.dir, 3), [1, 2, 3])
        self.assertEqual(GEN.existing_at_indices(self.dir), [1, 2, 3])
        for k in (1, 2, 3):
            self.assertIsNotNone(_sign_service(self.dir, k).sign_request(_denm_request()))

    def test_ats_without_denm_ssp_cannot_sign_denms(self):
        """Without DENM SSP an AT cannot sign a DENM with a cause code, but still CAMs."""
        self.run_quietly(GEN.generate_chain, self.dir, 1, None)
        service = _sign_service(self.dir, 1)
        with self.assertRaises(SigningError):
            service.sign_request(_denm_request())
        self.assertIsNotNone(service.get_present_at_for_signging(GEN.PSID_CAM))

    def test_extend_adds_ats_to_existing_chain(self):
        """--extend keeps the chain and its ATs and adds new ones after the highest index."""
        self.run_quietly(GEN.generate_chain, self.dir, 2)
        kept = ("root_ca.cert", "aa.cert", "at1.cert", "at2.cert")
        before = {f: _read(os.path.join(self.dir, f)) for f in kept}

        self.assertEqual(self.run_quietly(GEN.extend_chain, self.dir, 3), [3, 4, 5])
        self.assertEqual(GEN.existing_at_indices(self.dir), [1, 2, 3, 4, 5])
        for f in kept:
            self.assertEqual(_read(os.path.join(self.dir, f)), before[f], f"{f} changed")
        backend = PythonECDSABackend()
        root = Certificate().decode(before["root_ca.cert"], issuer=None)
        aa = Certificate().decode(before["aa.cert"], issuer=root)
        for k in (3, 4, 5):
            at = Certificate().decode(_read(os.path.join(self.dir, f"at{k}.cert")), issuer=aa)
            self.assertTrue(at.verify(backend), f"AT{k} does not verify against the AA")
            self.assertIsNotNone(_sign_service(self.dir, k).sign_request(_denm_request()))

    def test_extend_without_chain_fails(self):
        with self.assertRaises(FileNotFoundError):
            self.run_quietly(GEN.extend_chain, self.dir, 1)


if __name__ == "__main__":
    unittest.main()
