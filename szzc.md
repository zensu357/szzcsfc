# Complete List of CAR Inc. Hitch Rides: Pure-Protocol Technical Analysis and Implementation

**Without relying on the App client process**, obtain the complete CAR Inc. 7.7.8 hitch ride (`hitchList`) list solely over HTTP.

## 1. Conclusion and Final Artifacts

Conclusion: The hitch ride list flow can be completed entirely without the App, using only a standalone HTTP client.

- The dynamic key is a 12-character hexadecimal random string generated locally by the client; it is not issued by the server. The client reports and registers it via `resource/common/refreshKey`, and the server returns only a boolean confirmation.
- The server accepts a client-defined key. After registration succeeds, subsequent business request `q` encryption, `sign` signing, and response `content` decryption all use that key.
- The list endpoint supports `pageNo/pageSize` pagination, and testing showed that `pageSize=787` can return the entire current list in one request.
- The final script obtained `count=737`, 737 records, and no duplicate `hitchId` in a single execution (1 `refreshKey` + 1 `hitchList`).

Final artifacts:

| Artifact | Path |
| --- | --- |
| Pure-protocol client script | szzc_hitchlist_pure.py |
| Technical analysis document | This file |
| Final full list (JSON) | / |
| Final full list (CSV) | / |
| Run metadata for this execution | / |

## 2. Protocol Overview

API host: `https://apiproxy.zuche.com`. Only POST forms are used (`application/x-www-form-urlencoded`). Request headers per packet capture are `User-Agent: okhttp/3.9.1` and `Content-Type: application/x-www-form-urlencoded`.

The entire flow requires only two endpoints:

| Step | Method | Path | Purpose |
| --- | --- | --- | --- |
| 1 | POST | `/resource/common/refreshKey` | Register the locally generated 12-character dynamic key |
| 2 | POST | `/action/carrctapi/order/hitchList/v1` | Request and decrypt the hitch ride list using that key |

A pure-protocol client needs to obtain three identity fields from one legitimate packet capture:

- `cid`: client/channel identifier (a fixed value in the 7.7.8 capture)
- `uid`: user/device identifier (a fixed value in the capture)
- `deviceId`: 36-character UUID-form device identifier in the `refreshKey` form

These three values can be placed in a local `identity.json`, environment variables, or command-line arguments, and must not be written into documentation or output files. `hitchList/v1` does not require any additional login Cookie or Authorization header.

## 3. Cryptography and Signature Rules

### 3.1 Dynamic Key and AES

- Key format: a 12-character hexadecimal string generated locally by the client (the script uses `secrets.token_hex(6)`).
- AES key: UTF-8 encode the key string, then truncate/pad with zeros to 16 bytes. For a 12-character hex key, this is `utf8(key) + 0x00*4`.
- Algorithm: `AES-128-ECB/PKCS7Padding`.
- Encoding: Both the encrypted result and response `content` use URL-safe Base64 (`+` → `-`, `/` → `_`, retaining `=` padding).
- Request `q` and response `content` use the same key.

### 3.2 `secretKey` of `refreshKey`

Use the RSA public key embedded in the APK (X.509 SubjectPublicKeyInfo DER, 1024-bit) to encrypt `key + "-" + flag` with RSA/PKCS#1 v1.5, then convert to URL-safe Base64. In the dynamic key scenario, `flag=1`.

Public key embedded in the script:

```text
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDQUi8ycUr+p1rlRucHmuDaa6QcCY/gENqHxHt3QcqRWoMHj63ZjVEpXcIRG9Nu5fdknIsoxzAG1gQQsNZh0sfCBxn1VfAtYiU6OLXHWNR/485jzinfOWADEcVNk8W+U17SFyKcoWyO38Ry0PkTvHiU0hA3sbIwbn5C1BRwrX/7JwIDAQAB
```

### 3.3 Signature `sign`

This corresponds to `BaseApiHttpRequest.sign()` → `paramMapToStr(sortedMap) + DynamicKeyHelper.b()` → `SignUtils`:

1. Sort all fields to be signed by key name in ascending order (TreeMap).
2. Exclude `sign` itself and fields with empty values.
3. Concatenate as `key=value;key=value;...`.
4. Append the complete dynamic key string (12 characters) directly at the end.
5. Compute MD5 over the concatenated result to obtain a 16-byte digest.
6. Group the digest into 4-byte chunks (big-endian signed 32-bit int), take the absolute value, convert to decimal strings, and concatenate directly (no zero padding).

Example pseudocode:

```python
payload = ";".join(
    f"{k}={v}" for k, v in sorted(fields.items())
    if k != "sign" and v
)
digest = md5((payload + key).encode()).digest()
sign = "".join(
    str(abs(int.from_bytes(digest[i:i+4], "big", signed=True)))
    for i in (0, 4, 8, 12)
)
```

This algorithm has been verified offline by recomputing the captured original `refreshKey` request; the computed result exactly matches the captured `sign`.

## 4. `refreshKey` Registration Protocol

Request:

```text
POST /resource/common/refreshKey
Content-Type: application/x-www-form-urlencoded

cid=<cid>&deviceId=<deviceId>&event_id=<eventId>&secretKey=<RSA密文>&sign=<sign>&uid=<uid>
```

Here, `secretKey` is the 172-character URL-safe Base64 of `RSA(key + "-1")`; `sign` is computed over `cid/deviceId/event_id/secretKey/uid` using the algorithm above (append the complete key at the end).

Outer response:

```json
{
  "busiCode": "BASE000",
  "code": 1,
  "status": "SUCCESS",
  "msg": "Success",
  "content": "<short ciphertext encrypted with the registered key>"
}
```

- Decrypt `content` with the newly registered key using AES-128-ECB to obtain `true`.
- Frida dynamic verification confirms: `DynamicKeyHelper.c()` first clears the static field `b`, and `DynamicKeyHelper.d()` triggers a refresh; before the request is sent, `DynamicKeyHelper.a(String)` has already written the new local key into the static field `b`, and `RefreshKeyRequest.getRefreshDynamicKey()` returns the same key; the callback type is `DynamicKeyHttpResponse<Boolean>`, and the server only confirms with a boolean value and does not issue a key.
- The server accepts any client-defined key; registration overwrites the current session key. The original App's local key becomes invalid as a result, and the App must be restarted or its own refresh must be triggered to restore it.

## 5. Hitch Ride List Protocol

### 5.1 Request

Business plaintext object (field order matches Gson serialization):

```json
{"pageNo":1,"pageSize":1000,"pickupCityId":"","returnCityId":"","useCarTime":""}
```

- `pageNo`: page number starting from 1.
- `pageSize`: number of items per page. Testing showed no server-side upper limit was encountered; the final script requests 1000 by default and determines whether pagination is needed based on `count`.
- `pickupCityId`, `returnCityId`, `useCarTime`: set to empty strings when there is no filter.

UTF-8 encode the above JSON, encrypt it with the dynamic key using AES-128-ECB/PKCS7, and output URL-safe Base64 to obtain `q`. Then construct the form:

```text
POST /action/carrctapi/order/hitchList/v1
Content-Type: application/x-www-form-urlencoded

cid=<cid>&event_id=<eventId>&q=<q>&sign=<sign>&uid=<uid>
```

`sign` is computed over `cid/event_id/q/uid` (append the complete key at the end).

### 5.2 Response

The outer JSON contains fields such as `busiCode/code/status/msg/content/uid/version/zeusId`; on business success, `code=1`, `status=SUCCESS`, and `busiCode=BASE000`.

`content` is URL-safe Base64 ciphertext encrypted with the same dynamic key; after decryption, it is JSON with the following structure:

```json
{
  "count": 737,
  "hitchList": [
    {
      "hitchId": "...",
      "pickupCityName": "...",
      "returnCityName": "...",
      "beginDate": "...",
      "beginTime": "...",
      "endDate": "...",
      "endTime": "...",
      "limitTenancyDay": 1,
      "modelId": 1234,
      "modelName": "...",
      "modelPic": "https://...",
      "realTotalPrice": "100"
    }
  ],
  "picUrl": "https://...",
  "threshold": 6
}
```

Each list item contains 12 fields: `hitchId`, `pickupCityName`, `returnCityName`, `beginDate`, `beginTime`, `endDate`, `endTime`, `limitTenancyDay`, `modelId`, `modelName`, `modelPic`, and `realTotalPrice`.

### 5.3 Pagination Behavior and Collection Strategy

Test results:

- `pageNo=1,pageSize=10` → returns 10 items;
- `pageNo=2,pageSize=10` → returns the next 10 items (with 1 boundary duplicate at the last item of the first page);
- `pageSize=20/50/787` are all accepted and return the corresponding number of items (`pageSize=787` returned all 784 items at that time in one request);
- `count` and list contents change over time (745–787 were observed on the same day).

The final script's full-list retrieval strategy:

1. Request the first page with `pageSize=1000`;
2. Deduplicate and merge by `hitchId`;
3. Stop if the number of unique `hitchId` values collected reaches the response `count`, or if the current page has no new items, or if the page is empty;
4. Otherwise increment `pageNo` and continue, up to `--max-pages` pages (default 200).

Because the list is dynamic data, cross-page results are not guaranteed to be a strictly consistent snapshot; deduplication eliminates boundary duplicates.

## 6. Pure-Protocol Client Usage

Script: `szzc_hitchlist_pure.py`. Dependencies: Python 3.8+ and `cryptography` (only for AES/RSA).

Identity parameters come from one legitimate packet capture, for example saved as a local file (permissions recommended: 600):

```json
{
  "cid": "<cid>",
  "uid": "<uid>",
  "deviceId": "<deviceId>"
}
```

Run:

```bash
python3 tools/szzc_hitchlist_pure.py \
  --identity-file ~/.config/szzc_hitchlist/identity.json \
  --out-dir outputs/szzc-hitchlist-$(date +%Y%m%d)
```

Environment variables `SZZC_CID`, `SZZC_UID`, and `SZZC_DEVICE_ID`, or `--cid/--uid/--device-id` arguments, are also supported (priority: command line > environment variables > identity file).

Outputs:

- `hitchlist.json`: `{count, hitchList, picUrl, threshold}`, where `hitchList` is the complete list deduplicated and merged by `hitchId`;
- `hitchlist.csv`: 13 columns (`seq` + 12 list item fields), UTF-8, for verification;
- `meta.json`: capture time, pagination statistics, `apiCount`, returned count, unique `hitchId` count, duplicate skip count, etc. (does not include `uid`, `deviceId`, key, or sign).

Notes:

- Running the script calls `refreshKey` and overwrites the current App session key; after running, restart the App (or let the App trigger a refresh) to restore normal use.
- Only read-only list queries are performed; no orders are placed and no business data is modified.
- Control request frequency to avoid triggering server risk control; `event_id` uses a monotonically increasing value to simulate a normal client.
