#!/usr/bin/env python3
"""Pure protocol client.

Flow:
  1. Locally generate a random 12-character hexadecimal dynamic key;
  2. Encrypt `key + "-1"` with the RSA public key embedded in the APK and register it via /resource/common/refreshKey;
  3. Use that key to encrypt/sign requests to /action/carrctapi/order/hitchList/v1;
  4. Use that key to decrypt response content, paginate, merge, deduplicate, and output JSON/CSV/meta.

Dependencies: Python 3.8+ and cryptography.
Identity parameters cid / uid / deviceId are obtained from one legitimate packet capture and can be passed via CLI, environment variables
(SZZC_CID / SZZC_UID / SZZC_DEVICE_ID), or an --identity-file JSON file.
Note: Registering a custom key overwrites the current session key; the original App must be restarted or refreshed to recover.
"""
from __future__ import annotations

import argparse
import base64
import csv
import gzip
import hashlib
import json
import os
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BASE_URL = "https://apiproxy.zuche.com"
REFRESH_ACTION = "/resource/common/refreshKey"
HITCHLIST_ACTION = "/action/carrctapi/order/hitchList/v1"

# RSA public key embedded in the APK (Base64 of X.509 SubjectPublicKeyInfo DER)
PUBLIC_KEY_B64 = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDQUi8ycUr+p1rlRucHmuDaa6QcCY/gENqHxHt3QcqRWoMHj63ZjVEpXcIR"
    "G9Nu5fdknIsoxzAG1gQQsNZh0sfCBxn1VfAtYiU6OLXHWNR/485jzinfOWADEcVNk8W+U17SFyKcoWyO38Ry0PkTvHiU0h"
    "A3sbIwbn5C1BRwrX/7JwIDAQAB"
)

CSV_COLUMNS = [
    "seq", "hitchId", "pickupCityName", "returnCityName",
    "beginDate", "beginTime", "endDate", "endTime", "limitTenancyDay",
    "modelId", "modelName", "realTotalPrice", "modelPic",
]


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def aes_key_bytes(key_str: str) -> bytes:
    return key_str.encode("utf-8")[:16].ljust(16, b"\x00")


def aes_ecb_encrypt(plain: bytes, key_str: str) -> bytes:
    key = aes_key_bytes(key_str)
    pad = 16 - (len(plain) % 16)
    padded = plain + bytes([pad]) * pad
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(padded) + enc.finalize()


def aes_ecb_decrypt(ciphertext: bytes, key_str: str) -> bytes:
    key = aes_key_bytes(key_str)
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext length is not a multiple of 16")
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    pad = padded[-1]
    if pad < 1 or pad > 16 or padded[-pad:] != bytes([pad]) * pad:
        raise ValueError("AES PKCS7 unpadding failed; the key may not match")
    return padded[:-pad]


def sign_fields(fields: dict[str, str], key_str: str) -> str:
    """Corresponds to BaseApiHttpRequest.sign -> paramMapToStr + key -> MD5 four-part absolute values."""
    payload = ";".join(
        f"{k}={v}" for k, v in sorted(fields.items()) if k != "sign" and v
    )
    digest = hashlib.md5((payload + key_str).encode("utf-8")).digest()
    return "".join(
        str(abs(int.from_bytes(digest[i:i + 4], "big", signed=True)))
        for i in (0, 4, 8, 12)
    )


def rsa_encrypt_secret(key_str: str, flag: int = 1) -> str:
    pub = serialization.load_der_public_key(base64.b64decode(PUBLIC_KEY_B64))
    ciphertext = pub.encrypt(f"{key_str}-{flag}".encode("utf-8"), padding.PKCS1v15())
    return b64url_encode(ciphertext)


def http_post_form(action: str, fields: list[tuple[str, str]], timeout: float) -> dict:
    url = BASE_URL + action
    body = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept-Encoding": "identity",
            "User-Agent": "okhttp/3.9.1",
        },
    )
    context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            raw = resp.read()
            if resp.headers.get("Content-Encoding", "").lower() == "gzip":
                raw = gzip.decompress(raw)
            charset = resp.headers.get_content_charset() or "utf-8"
            text = raw.decode(charset, errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"HTTP {exc.code} {action}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Request failed {action}: {exc.reason}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Response is not JSON {action}: {text[:300]}") from exc


def decrypt_api_content(outer: dict, key_str: str) -> bytes:
    if outer.get("code") != 1 or outer.get("status") != "SUCCESS":
        raise RuntimeError(
            f"Business failure code={outer.get('code')} status={outer.get('status')} msg={outer.get('msg')}"
        )
    content = outer.get("content")
    if not isinstance(content, str) or not content:
        raise RuntimeError("Response is missing content")
    return aes_ecb_decrypt(b64url_decode(content), key_str)


class EventIds:
    def __init__(self) -> None:
        # The server currently does not verify that event_id is strictly increasing; still use a monotonically increasing value to simulate the client.
        self._value = secrets.randbelow(800000) + 100000

    def next(self) -> str:
        self._value = self._value + 1 if self._value < 9_999_999 else 100000
        return str(self._value)


def load_identity(args: argparse.Namespace) -> tuple[str, str, str]:
    data: dict = {}
    path = Path(args.identity_file).expanduser() if args.identity_file else (
        Path.home() / ".config" / "szzc_hitchlist" / "identity.json"
    )
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise SystemExit(f"Failed to read identity file {path}: {exc}")
    cid = args.cid or os.environ.get("SZZC_CID") or data.get("cid")
    uid = args.uid or os.environ.get("SZZC_UID") or data.get("uid")
    device_id = (
        args.device_id
        or os.environ.get("SZZC_DEVICE_ID")
        or data.get("deviceId")
        or data.get("device_id")
    )
    if not (cid and uid and device_id):
        raise SystemExit(
            "Missing identity parameters: cid, uid, and deviceId are required.\n"
            "They can be provided via --cid/--uid/--device-id, environment variables SZZC_CID/SZZC_UID/SZZC_DEVICE_ID,\n"
            f"or an --identity-file JSON file (keys cid/uid/deviceId); default path: {path}"
        )
    return str(cid), str(uid), str(device_id)


def register_key(cid: str, uid: str, device_id: str, key_str: str,
                 event_ids: EventIds, timeout: float) -> None:
    event_id = event_ids.next()
    secret_key = rsa_encrypt_secret(key_str, flag=1)
    unsigned = {
        "cid": cid,
        "deviceId": device_id,
        "event_id": event_id,
        "secretKey": secret_key,
        "uid": uid,
    }
    fields = dict(unsigned)
    fields["sign"] = sign_fields(unsigned, key_str)
    outer = http_post_form(
        REFRESH_ACTION,
        [(k, fields[k]) for k in ("cid", "deviceId", "event_id", "secretKey", "sign", "uid")],
        timeout,
    )
    plain = decrypt_api_content(outer, key_str)
    if plain.strip().lower() != b"true":
        raise RuntimeError(f"refreshKey returned something other than true: {plain[:80]!r}")


def request_hitchlist_page(cid: str, uid: str, key_str: str, page_no: int,
                           page_size: int, event_ids: EventIds,
                           timeout: float) -> dict:
    plain_obj = {
        "pageNo": page_no,
        "pageSize": page_size,
        "pickupCityId": "",
        "returnCityId": "",
        "useCarTime": "",
    }
    plain = json.dumps(plain_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    q = b64url_encode(aes_ecb_encrypt(plain, key_str))
    event_id = event_ids.next()
    unsigned = {"cid": cid, "event_id": event_id, "q": q, "uid": uid}
    fields = dict(unsigned)
    fields["sign"] = sign_fields(unsigned, key_str)
    outer = http_post_form(
        HITCHLIST_ACTION,
        [(k, fields[k]) for k in ("cid", "event_id", "q", "sign", "uid")],
        timeout,
    )
    decrypted = decrypt_api_content(outer, key_str)
    try:
        return json.loads(decrypted.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(f"Decrypted content is not JSON: {exc}") from exc


def write_outputs(out_dir: Path, merged: dict, pages_meta: list[dict],
                  meta: dict) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    items = merged["hitchList"]
    (out_dir / "hitchlist.json").write_text(
        json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    with (out_dir / "hitchlist.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for seq, item in enumerate(items, 1):
            row = {k: item.get(k, "") for k in CSV_COLUMNS if k != "seq"}
            row["seq"] = seq
            writer.writerow(row)
    meta = dict(meta)
    meta["pages_meta"] = pages_meta
    (out_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CAR Inc. hitch ride full list (pure protocol, no App dependency)"
    )
    parser.add_argument("--cid", help="Channel/client ID")
    parser.add_argument("--uid", help="User/device uid (obtained from packet capture)")
    parser.add_argument("--device-id", help="deviceId (obtained from refreshKey packet capture)")
    parser.add_argument("--identity-file", help="Identity JSON file (cid/uid/deviceId)")
    parser.add_argument("--out-dir", default="./szzc_hitchlist_out",
                        help="Output directory (default: ./szzc_hitchlist_out)")
    parser.add_argument("--page-size", type=int, default=1000,
                        help="Number of items requested per page (default: 1000; currently accepted by the server)")
    parser.add_argument("--max-pages", type=int, default=200,
                        help="Maximum number of pages to fetch (default: 200)")
    parser.add_argument("--timeout", type=float, default=30.0,
                        help="HTTP timeout in seconds per request (default: 30)")
    args = parser.parse_args(argv)

    if args.page_size <= 0 or args.max_pages <= 0:
        raise SystemExit("--page-size and --max-pages must be positive")

    cid, uid, device_id = load_identity(args)
    event_ids = EventIds()
    key_str = secrets.token_hex(6)  # 12-character hexadecimal, equivalent to the dynamic key randomly generated by the client

    print("[*] 1/2 Registering the locally generated dynamic key ...", flush=True)
    try:
        register_key(cid, uid, device_id, key_str, event_ids, args.timeout)
    except Exception as exc:
        print(f"[!] refreshKey failed: {exc}", file=sys.stderr)
        return 1
    print("[+] refreshKey succeeded; the server has registered the custom key", flush=True)

    print(f"[*] 2/2 Fetching hitch ride list (pageSize={args.page_size}) ...", flush=True)
    all_items: OrderedDict[str, dict] = OrderedDict()
    pages_meta: list[dict] = []
    api_count = None
    pic_url = None
    threshold = None
    fetch_started = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    try:
        for page_no in range(1, args.max_pages + 1):
            data = request_hitchlist_page(
                cid, uid, key_str, page_no, args.page_size, event_ids, args.timeout
            )
            items = data.get("hitchList")
            items = items if isinstance(items, list) else []
            if api_count is None:
                count_val = data.get("count")
                api_count = count_val if isinstance(count_val, int) else None
            if pic_url is None:
                pic_url = data.get("picUrl")
            if threshold is None:
                threshold = data.get("threshold")

            new_count = 0
            for item in items:
                if not isinstance(item, dict):
                    continue
                hid = str(item.get("hitchId", ""))
                if hid and hid not in all_items:
                    all_items[hid] = item
                    new_count += 1
            pages_meta.append({
                "pageNo": page_no,
                "requestedPageSize": args.page_size,
                "returnedItems": len(items),
                "newUniqueItems": new_count,
                "apiCount": data.get("count"),
            })
            print(
                f"    page {page_no}: returned={len(items)} new={new_count} "
                f"unique_total={len(all_items)} api_count={data.get('count')}",
                flush=True,
            )
            if not items or new_count == 0:
                break
            if api_count is not None and len(all_items) >= api_count:
                break
    except Exception as exc:
        print(f"[!] Failed to fetch list: {exc}", file=sys.stderr)
        return 1

    if not all_items:
        print("[!] No hitchList data was obtained", file=sys.stderr)
        return 1

    final_count = api_count if isinstance(api_count, int) else len(all_items)
    merged = {
        "count": final_count,
        "hitchList": list(all_items.values()),
        "picUrl": pic_url,
        "threshold": threshold,
    }
    finished = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    meta = {
        "fetchedAtStart": fetch_started,
        "fetchedAtEnd": finished,
        "endpoint": BASE_URL + HITCHLIST_ACTION,
        "query": {
            "pageSize": args.page_size,
            "pickupCityId": "",
            "returnCityId": "",
            "useCarTime": "",
        },
        "pagesFetched": len(pages_meta),
        "apiCount": final_count,
        "returnedItems": len(merged["hitchList"]),
        "uniqueHitchIds": len(all_items),
        "duplicatesSkipped": sum(p["returnedItems"] for p in pages_meta) - len(all_items),
        "firstHitchId": next(iter(all_items)),
        "lastHitchId": next(reversed(all_items)),
        "keyRegistered": True,
        "note": "The list is dynamic data; count and contents may change with query time. This script deduplicates and merges by hitchId.",
    }
    out_dir = Path(args.out_dir).expanduser().resolve()
    write_outputs(out_dir, merged, pages_meta, meta)
    print(f"[+] Saved to {out_dir}", flush=True)
    print(f"    items={len(merged['hitchList'])} api_count={final_count} pages={len(pages_meta)}", flush=True)
    print(
        "[!] Note: A custom key has been registered, which overwrites the current App session key; restart the App so it refreshes again.",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
