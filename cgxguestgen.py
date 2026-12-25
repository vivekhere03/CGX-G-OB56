"""
cgxguestgen.py — Standalone Garena Guest + Free Fire MajorRegister Generator
Supports --count, --threads, --delay, --retry-429, --backoff, --region, --out
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import random
import string
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

APP_ID = 100067
API_HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
GARENA_HMAC_KEY = API_HEX_KEY.encode("utf-8")
GARENA_HOST = "https://100067.connect.garena.com"
MAJOR_BASE = "https://loginbp.ppmainecoonghj.com"
RELEASE_VERSION = "OB56"
UNITY_VERSION = "2022.3.47f1"
CLIENT_VERSION = "2.136.8"

KEY_PRIMARY = b"4>!?DMF*4U+:T$.4"
IV_PRIMARY = b"tru1*eN!tIC.b}j~"
XOR_KEYSTREAM = b"00020170000020170000020170000020"

NICK_PREFIX = "CGXVIVEK"
SUPERSCRIPT_DIGITS = "⁰¹²³⁴⁵⁶⁷⁸⁹"
NAME_LIMIT = 12

REGION_LANG = {
    "BD": "bn", "IND": "hi", "PK": "ur", "SG": "en", "ID": "id",
    "ME": "ar", "CIS": "ru", "TH": "th", "EU": "en", "US": "en",
    "SAC": "es", "LK": "en", "VN": "vi", "BR": "pt", "NA": "en",
    "MY": "ms", "PH": "en", "TW": "zh",
}

GGRE_LOGIN_HEX = (
    "4747524501010100940200005f17e71ac1e9434eb38deaaec2f5661f02ba619eaa621888eec55fdc22e868ed4eead3"
    "b54671309d7993c2c88bf9322384f87c65c0eab207e4cae4060f1eaad15136598ef7a1c76af286ff7edac2078693c4"
    "c22bd29dd924b1166590ea3e282eea7ea88bce6a373dcd4bcb9cb95b67a9ab537cb7001122d56f8005b44a59b81e212"
    "c5354f98743468fff010a892d38da5aee86df3b580ad3abc6967498becda069fe179be358a951ede8d34fd73ea8909"
    "e72fdae0dbbcb839778b5fd3ceadb8bf4d17db9c2927dc8884bc6c472484cde2eb8dd11c376f98cc305c9f49a85d306"
    "9458f9756d0a64eca2c5e639d4c377f427859b85b68c9909f795dba741246236ee0f9a981d89d877cb24866b9e8deb65"
    "b42f17b188f6498030e1aad214fc9ee4c7475518aef8690ccf5a7437e3c3637522f7bbbfe47383823b84d24d6c924d2"
    "6bd7f83ebfcea2dd09ec29f47ed791ede595c83761d097b3250001e0ca15a9f439b60cf025242fece77240777262051"
    "c07f8657966e883041efe2fdc2f4f4f1d233dce1579a208b7e0cb54e5006ec32d068a71ecdade36e4f969e9746e9e78"
    "5938d832dff416bd50c3375ea8290ec2cc1352faddf37b79953f37a173d1755a629a0450ed61245b994254e19d484731"
    "b50c745467be4fcd0954cd53b1a0f7844dd85dee8b8632c768ddfc1125a99762df5068c378a49f71e2ba6386745e69cf"
    "39ce9cdf694cdc553d47cf51e26c181920ede4f8f0c037198d42634ff146602272e66bda186f89e3157e6a50826d6d8b"
    "6178121e3174d11c1dc63f46c2d4544a0880e9abdb21d924a6f2d277e1df7c71a5fb7eb968dfbbad91cb96b711aa0c09"
    "c53fd97c368397bff2a669a7b94ae72f3d658a380aacf2648bd53663713daa52a0509e39ed0607b4f2e157be77f0eeae"
    "1184a98251442028f21b54137cc3167e629287281d8f381472eb9b9b1eae20c7351d04bfbfef67deaf57fe7d627"
)


def make_bot_nickname(prefix: str | None = None) -> str:
    pfx = (prefix if prefix is not None else NICK_PREFIX)[:NAME_LIMIT]
    tail = NAME_LIMIT - len(pfx)
    if tail <= 0:
        return pfx[:NAME_LIMIT]
    first = random.choice(SUPERSCRIPT_DIGITS[1:])
    rest = "".join(random.choices(SUPERSCRIPT_DIGITS, k=max(0, tail - 1)))
    return (pfx + first + rest)[:NAME_LIMIT]


def pb_varint(v: int) -> bytes:
    out = bytearray()
    v &= (1 << 64) - 1
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def pb_field_varint(fn: int, v: int) -> bytes:
    return pb_varint((fn << 3) | 0) + pb_varint(v)


def pb_field_bytes(fn: int, data: bytes) -> bytes:
    return pb_varint((fn << 3) | 2) + pb_varint(len(data)) + data


def pb_field_str(fn: int, s: str) -> bytes:
    return pb_field_bytes(fn, s.encode("utf-8"))


def pb_decode(data: bytes) -> dict[int, list]:
    res: dict[int, list] = {}
    i, n = 0, len(data)
    while i < n:
        tag = 0
        shift = 0
        while i < n:
            b = data[i]; i += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            v = 0; s = 0
            while i < n:
                b = data[i]; i += 1
                v |= (b & 0x7F) << s
                if not (b & 0x80):
                    break
                s += 7
            res.setdefault(fn, []).append(v)
        elif wt == 2:
            ln = 0; s = 0
            while i < n:
                b = data[i]; i += 1
                ln |= (b & 0x7F) << s
                if not (b & 0x80):
                    break
                s += 7
            res.setdefault(fn, []).append(data[i:i + ln])
            i += ln
        elif wt == 5:
            res.setdefault(fn, []).append(data[i:i + 4]); i += 4
        elif wt == 1:
            res.setdefault(fn, []).append(data[i:i + 8]); i += 8
        else:
            break
    return res


def aes_enc(data: bytes) -> bytes:
    return AES.new(KEY_PRIMARY, AES.MODE_CBC, IV_PRIMARY).encrypt(pad(data, 16))


def garena_sig(body: bytes) -> str:
    return hmac.new(GARENA_HMAC_KEY, body, hashlib.sha256).hexdigest()


def ff_headers(host: str) -> dict[str, str]:
    return {
        "Host": host,
        "User-Agent": f"Dalvik/2.1.0 (Linux; U; Android 13; SM-S918B Build/TP1A.220624.014)",
        "X-Unity-Version": UNITY_VERSION,
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip",
    }


def garena_token_only(sess: requests.Session, uid: str, pw: str, dev_id: str | None = None) -> dict:
    dev_id = dev_id or str(uuid.uuid4())
    tok_body = json.dumps(
        {
            "client_id": APP_ID,
            "client_secret": API_HEX_KEY,
            "client_type": 2,
            "device_id": dev_id,
            "password": pw,
            "response_type": "token",
            "uid": int(uid),
        },
        separators=(",", ":"),
    ).encode("utf-8")
    r2 = sess.post(
        f"{GARENA_HOST}/api/v2/oauth/guest/token:grant",
        data=tok_body,
        headers={
            "Host": "100067.connect.garena.com",
            "User-Agent": "okhttp/4.12.0",
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Signature {garena_sig(tok_body)}",
        },
        timeout=15,
    )
    j2 = r2.json()
    d2 = j2.get("data") if isinstance(j2.get("data"), dict) else j2
    if r2.status_code != 200 or "open_id" not in d2:
        raise RuntimeError(f"token:grant HTTP {r2.status_code}: {r2.text[:200]}")
    return {
        "uid": uid,
        "password": pw,
        "device_id": dev_id,
        "open_id": d2["open_id"],
        "access_token": d2["access_token"],
    }


def garena_register_and_token(sess: requests.Session) -> dict:
    pw = "CODEX_PASS_" + "".join(random.choices(string.ascii_uppercase + string.digits, k=10))
    dev_id = str(uuid.uuid4())
    reg_body = json.dumps(
        {"app_id": APP_ID, "client_type": 2, "password": pw, "source": 2},
        separators=(",", ":"),
    ).encode("utf-8")
    r1 = sess.post(
        f"{GARENA_HOST}/api/v2/oauth/guest:register",
        data=reg_body,
        headers={
            "Host": "100067.connect.garena.com",
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "Authorization": f"Signature {garena_sig(reg_body)}",
            "User-Agent": "okhttp/4.12.0",
        },
        timeout=15,
    )
    j1 = r1.json()
    d1 = j1.get("data") if isinstance(j1.get("data"), dict) else j1
    if r1.status_code != 200 or "uid" not in d1:
        raise RuntimeError(f"guest:register HTTP {r1.status_code}: {r1.text[:200]}")
    return garena_token_only(sess, str(d1["uid"]), pw, dev_id)


def major_register(sess: requests.Session, g: dict, nickname: str, region: str = "IND") -> tuple[str, int]:
    f14 = bytes(b ^ XOR_KEYSTREAM[i % 32] for i, b in enumerate(g["open_id"].encode("utf-8")))
    lang = REGION_LANG.get(region.upper(), "en")
    r = None
    for attempt in range(5):
        cand_nick = nickname if attempt == 0 else make_bot_nickname()
        pb = (
            pb_field_str(1, cand_nick)
            + pb_field_str(2, g["access_token"])
            + pb_field_str(3, g["open_id"])
            + pb_field_varint(5, 102000007)
            + pb_field_varint(6, 4)
            + pb_field_varint(7, 1)
            + pb_field_varint(13, 1)
            + pb_field_bytes(14, f14)
            + pb_field_str(15, lang)
            + pb_field_varint(16, 3)
            + pb_field_str(20, CLIENT_VERSION)
            + pb_field_varint(21, 1)
            + pb_field_bytes(22, bytes.fromhex(GGRE_LOGIN_HEX))
        )
        r = sess.post(f"{MAJOR_BASE}/MajorRegister", data=aes_enc(pb), headers=ff_headers(host="loginbp.ppmainecoonghj.com"), timeout=15)
        if r.status_code != 200:
            raise RuntimeError(f"MajorRegister HTTP {r.status_code}: {r.text[:200]}")
        dec = pb_decode(r.content)
        if dec.get(1) == [1] and 3 in dec:
            return cand_nick, int(dec[3][0])
    raise RuntimeError(f"MajorRegister failed after retries: {r.content.hex() if r else ''}")


def choose_newbie(sess: requests.Session, reg_acc_id: int) -> None:
    pb = pb_field_varint(1, reg_acc_id) + pb_field_varint(2, 3) + pb_field_varint(3, 3)
    sess.post(f"{MAJOR_BASE}/ChooseNewbieChoice", data=aes_enc(pb), headers=ff_headers(host="loginbp.ppmainecoonghj.com"), timeout=15)


def worker(idx: int, delay: float, retry_429: bool, max_retries: int, backoff: float, region: str, prefix: str) -> dict:
    if delay > 0:
        time.sleep(idx * delay)
    sess = requests.Session()
    nick = make_bot_nickname(prefix)
    res = {"idx": idx, "nick": nick, "region": region.upper(), "stage": "init", "ok": False, "error": ""}
    try:
        res["stage"] = "guest:register"
        g = None
        for attempt in range(max_retries + 1):
            try:
                g = garena_register_and_token(sess)
                break
            except Exception as e:
                err_s = str(e)
                transient = any(k in err_s for k in ("429", "RemoteDisconnected", "Connection", "Expecting value", "timed out"))
                if retry_429 and transient and attempt < max_retries:
                    time.sleep(backoff * (attempt + 1))
                    continue
                raise
        res["uid"] = g["uid"]

        res["stage"] = "MajorRegister"
        final_nick, acc_id = major_register(sess, g, nick, region)
        choose_newbie(sess, acc_id)
        res["nick"] = final_nick
        res["account_id"] = acc_id
        res["ok"] = True
        res["stage"] = "done"
        res["account"] = {
            **g,
            "nickname": final_nick,
            "region": region.upper(),
            "registered": True,
            "account_id": acc_id,
        }
        return res
    except Exception as e:
        res["error"] = str(e)
        return res


def main() -> int:
    ap = argparse.ArgumentParser(description="Standalone Garena + MajorRegister Guest Generator")
    ap.add_argument("--count", type=int, default=8, help="Total accounts to attempt")
    ap.add_argument("--threads", type=int, default=8, help="Concurrent worker threads per batch")
    ap.add_argument("--batch-size", type=int, default=8, help="Accounts per burst batch (0 = all at once)")
    ap.add_argument("--batch-cooldown", type=float, default=35.0, help="Seconds to wait between batches")
    ap.add_argument("--delay", type=float, default=0.0, help="Stagger delay (seconds * idx within batch)")
    ap.add_argument("--retry-429", action="store_true", help="Retry HTTP 429 / transient errors with backoff")
    ap.add_argument("--max-retries", type=int, default=2, help="Max retries per account")
    ap.add_argument("--backoff", type=float, default=5.0, help="Base backoff seconds")
    ap.add_argument("--region", default="IND", help="Region (IND, BD, SG, etc.)")
    ap.add_argument("--prefix", default=NICK_PREFIX, help="Nickname prefix")
    ap.add_argument("--out", default="accounts_out.json", help="Save created accounts JSON")
    args = ap.parse_args()

    print(
        f"Starting cgxguestgen: count={args.count}, batch={args.batch_size}, "
        f"cooldown={args.batch_cooldown}s, region={args.region.upper()}\n"
    )
    t0 = time.time()
    results = []
    lock = threading.Lock()
    bsize = args.batch_size if args.batch_size > 0 else args.count

    for start in range(0, args.count, bsize):
        end = min(args.count, start + bsize)
        if start > 0 and args.batch_cooldown > 0:
            print(f"[BATCH] Cooling down {args.batch_cooldown:.1f}s before #{start}..#{end - 1}...")
            time.sleep(args.batch_cooldown)
        with ThreadPoolExecutor(max_workers=max(1, min(args.threads, end - start))) as ex:
            futs = [
                ex.submit(worker, i, args.delay, args.retry_429, args.max_retries, args.backoff, args.region, args.prefix)
                for i in range(start, end)
            ]
            for fut in as_completed(futs):
                r = fut.result()
                with lock:
                    results.append(r)
                    if r["ok"]:
                        print(f"[OK] #{r['idx']} uid={r.get('uid')} acc={r.get('account_id')} nick={r['nick']}")
                    else:
                        print(f"[FAIL] #{r['idx']} stage={r['stage']} err={r['error'][:160]}")

    elapsed = time.time() - t0
    ok_list = [r["account"] for r in results if r["ok"]]
    fail_by_stage = {}
    for r in results:
        if not r["ok"]:
            k = r["stage"]
            fail_by_stage[k] = fail_by_stage.get(k, 0) + 1

    if ok_list:
        out_path = Path(args.out)
        out_path.write_text(json.dumps(ok_list, indent=2), encoding="utf-8")
        print(f"\nSaved {len(ok_list)} accounts -> {out_path.resolve()}")

    print(f"\n=== SUMMARY ({elapsed:.2f}s) ===")
    print(f"Succeeded: {len(ok_list)} / {args.count}")
    if fail_by_stage:
        print(f"Failures by stage: {fail_by_stage}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
