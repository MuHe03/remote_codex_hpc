"""Trust one temporary UI CA only in a fresh lab home for headless Chromium."""
import ctypes as ct
import os
import json
import subprocess
from pathlib import Path
import ssl
import sys


class Item(ct.Structure):
    _fields_ = [("kind", ct.c_uint), ("data", ct.c_char_p), ("length", ct.c_uint)]


def main():
    interfaces = json.loads(subprocess.check_output(["ip", "-j", "link"]))
    if os.getuid() == 0 or [r["ifname"] for r in interfaces] != ["lo"]:
        sys.exit("isolated test required")
    root = Path(sys.argv[1]).resolve()
    if root.parent != Path("/tmp") or not root.name.startswith("catalog-v1-"):
        sys.exit("private fixture required")
    home = root/"browser-home"
    home.mkdir(mode=0o700)
    db = home/".pki"/"nssdb"
    db.mkdir(parents=True)
    alt = home/".local"/"share"/"pki"
    alt.mkdir(parents=True)
    (alt/"nssdb").symlink_to(db, target_is_directory=True)
    der = ssl.PEM_cert_to_DER_cert((root/"ui-ca.crt").read_text())
    item = Item(0, der, len(der))
    lib = ct.CDLL("libnss3.so")
    ptr = ct.c_void_p

    def call(name, *args, pointer=False):
        fn = getattr(lib, name)
        fn.restype = ptr if pointer else ct.c_int
        result = fn(*args)
        if pointer and result:
            return ptr(result)
        if pointer or result != 0:
            sys.exit("temporary trust failed for " + name)

    call("NSS_InitReadWrite", ("sql:"+str(db)).encode())
    handle = call("CERT_GetDefaultCertDB", pointer=True)
    cert = call("CERT_NewTempCertificate", handle, ct.byref(item), None, 0, 1, pointer=True)
    slot = call("PK11_GetInternalKeySlot", pointer=True)
    if lib.PK11_NeedUserInit(slot):
        call("PK11_InitPin", slot, None, b"")
    call("PK11_ImportCert", slot, cert, ct.c_ulong(0), b"Lab UI only", 0)
    cert = call("CERT_FindCertByNickname", handle, b"Lab UI only", pointer=True)
    flags = (ct.c_uint * 3)()
    call("CERT_DecodeTrustString", flags, b"C,,")
    call("CERT_ChangeCertTrust", handle, cert, flags)
    # The short-lived child exits here. The harness removes the whole fixture.


if __name__ == "__main__":
    main()
