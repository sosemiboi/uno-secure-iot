"""CoAP client for the Uno (uses aiocoap, a standard CoAP library).

    python host/client.py get /info                     plain CoAP
    python host/client.py get /temp                     -> 4.01: protected resource
    python host/client.py --oscore get /temp            OSCORE, pre-shared keys
    python host/client.py --edhoc get /temp             EDHOC key exchange, then OSCORE
    python host/client.py --oscore put /led 1           turn the LED on
    python host/client.py --edhoc get /vcc --repeat 3   one EDHOC run, three requests

Options: --host 127.0.0.1 (where gateway.py listens), --timeout seconds.
"""
import argparse
import asyncio
import json
import os
import shutil
import sys
import time

import aiocoap
from aiocoap import Message, Code
from aiocoap import edhoc as aedhoc
from aiocoap.oscore import FilesystemSecurityContext
import cbor2

HERE = os.path.dirname(os.path.abspath(__file__))
CRED = os.path.join(HERE, "credentials")


def psk_context():
    """aiocoap keeps the OSCORE sequence number in the context folder.
    The repo copy stays read-only; a working copy lives in LOCALAPPDATA."""
    work = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "uno-iot", "oscore-client")
    src = os.path.join(CRED, "oscore_psk", "settings.json")
    dst = os.path.join(work, "settings.json")
    if not os.path.exists(dst) or open(dst).read() != open(src).read():
        shutil.rmtree(work, ignore_errors=True)    # new keys: start a fresh sequence
        os.makedirs(work)
        shutil.copy(src, dst)
    return FilesystemSecurityContext(work)


# aiocoap 0.4.17 bug: transports/oscore.py tests secctx._established_context
# but stores the result on the transport, so every request runs a whole new
# EDHOC handshake. Cache the established OSCORE context on the credentials.
_orig_establish = aedhoc.EdhocCredentials.establish_context


async def _cached_establish(self, **kw):
    if getattr(self, "_uno_ctx", None) is None:
        self._uno_ctx = await _orig_establish(self, **kw)
    return self._uno_ctx

aedhoc.EdhocCredentials.establish_context = _cached_establish


def edhoc_credentials():
    c = json.load(open(os.path.join(CRED, "edhoc.json")))
    own = {14: cbor2.loads(bytes.fromhex(c["client_cred_hex"]))}
    peer = {14: cbor2.loads(bytes.fromhex(c["server_cred_hex"]))}
    key = {1: 2, -1: 1, -4: bytes.fromhex(c["client_private_key_hex"])}   # COSE_Key: EC2, P-256, d
    return aedhoc.EdhocCredentials(suite=2, method=3, own_cred_style="by-key-id",
                                   own_cred=own, peer_cred=peer, private_key=key)


async def run(a):
    if (a.oscore or a.edhoc) and not os.path.isdir(CRED):
        sys.exit("no credentials in host/credentials: run  python host/provision.py  once, "
                 "then rebuild and flash the firmware")
    ctx = await aiocoap.Context.create_client_context()
    uri_base = "coap://%s" % a.host
    if a.oscore:
        ctx.client_credentials[uri_base + "/*"] = psk_context()
    elif a.edhoc:
        ctx.client_credentials[uri_base + "/*"] = edhoc_credentials()
    code = {"get": Code.GET, "put": Code.PUT, "post": Code.POST}[a.method]
    rc = 0
    for i in range(a.repeat):
        req = Message(code=code, uri=uri_base + a.path, payload=(a.payload or "").encode())
        t0 = time.time()
        try:
            resp = await asyncio.wait_for(ctx.request(req).response, a.timeout)
        except Exception as e:  # noqa: BLE001
            print("request failed: %s: %s" % (type(e).__name__, e))
            rc = 1
            break
        dt = time.time() - t0
        prot = " (OSCORE)" if resp.opt.oscore is not None or (a.oscore or a.edhoc) else ""
        print("%s %s -> %s%s  %.2f s  %r" % (a.method.upper(), a.path, resp.code, prot, dt,
                                             resp.payload.decode(errors="replace")))
        if not resp.code.is_successful():
            rc = 2
    await ctx.shutdown()
    return rc


def _quiet_unraisable(u):
    # aiocoap's FilesystemSecurityContext tries to delete its lock file a
    # second time at interpreter exit on Windows; that is harmless.
    if isinstance(u.exc_value, FileNotFoundError) and "lock" in str(u.exc_value):
        return
    sys.__unraisablehook__(u)


def main():
    sys.unraisablehook = _quiet_unraisable
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("method", choices=["get", "put", "post"])
    ap.add_argument("path")
    ap.add_argument("payload", nargs="?")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--oscore", action="store_true", help="use the pre-shared OSCORE context")
    g.add_argument("--edhoc", action="store_true", help="run EDHOC first, then use OSCORE")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=180)
    a = ap.parse_args()
    if not a.path.startswith("/"):
        a.path = "/" + a.path
    sys.exit(asyncio.run(run(a)))


if __name__ == "__main__":
    main()
