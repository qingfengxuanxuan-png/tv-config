# coding: utf-8
# 联通云 · TVBox / FongMi Python 站源
# 分享列表匿名可读；播放直链按账号签发，需要 ext 里提供 token（不要把 token 提交到公开仓库）。
import base64
import hashlib
import json
import random
import time
import urllib.parse
import urllib.request

try:
    from base.spider import Spider as BaseSpider
except Exception:
    class BaseSpider(object):
        pass

def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_sbox():
    inv = [0] * 256
    for i in range(1, 256):
        r, base, e = 1, i, 254
        while e:
            if e & 1:
                r = _gmul(r, base)
            base = _gmul(base, base)
            e >>= 1
        inv[i] = r

    def rotl(x, n):
        return ((x << n) | (x >> (8 - n))) & 0xFF

    return [inv[i] ^ rotl(inv[i], 1) ^ rotl(inv[i], 2) ^ rotl(inv[i], 3) ^ rotl(inv[i], 4) ^ 0x63
            for i in range(256)]


SBOX = _build_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


class _AES(object):
    def __init__(self, key):
        if len(key) not in (16, 24, 32):
            raise ValueError("bad key")
        self.nk = len(key) // 4
        self.nr = self.nk + 6
        self.rk = self._expand(key)

    def _expand(self, key):
        w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        for i in range(self.nk, 4 * (self.nr + 1)):
            t = list(w[i - 1])
            if i % self.nk == 0:
                t = t[1:] + t[:1]
                t = [SBOX[b] for b in t]
                t[0] ^= RCON[i // self.nk - 1]
            elif self.nk > 6 and i % self.nk == 4:
                t = [SBOX[b] for b in t]
            w.append([w[i - self.nk][j] ^ t[j] for j in range(4)])
        return w

    def _add(self, s, rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= self.rk[rnd * 4 + c][r]

    def enc(self, block):
        s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
        self._add(s, 0)
        for rnd in range(1, self.nr + 1):
            for r in range(4):
                for c in range(4):
                    s[r][c] = SBOX[s[r][c]]
            for r in range(1, 4):
                s[r] = s[r][r:] + s[r][:r]
            if rnd != self.nr:
                for c in range(4):
                    a0, a1, a2, a3 = s[0][c], s[1][c], s[2][c], s[3][c]
                    s[0][c] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
                    s[1][c] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
                    s[2][c] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
                    s[3][c] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
            self._add(s, rnd)
        return bytes(s[r][c] for c in range(4) for r in range(4))

    def dec(self, block):
        s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
        self._add(s, self.nr)
        for rnd in range(self.nr - 1, -1, -1):
            for r in range(1, 4):
                s[r] = s[r][-r:] + s[r][:-r]
            for r in range(4):
                for c in range(4):
                    s[r][c] = INV_SBOX[s[r][c]]
            self._add(s, rnd)
            if rnd != 0:
                for c in range(4):
                    a0, a1, a2, a3 = s[0][c], s[1][c], s[2][c], s[3][c]
                    s[0][c] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                    s[1][c] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                    s[2][c] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                    s[3][c] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
        return bytes(s[r][c] for c in range(4) for r in range(4))


def _aes_cbc_enc(data, key, iv):
    aes = _AES(key)
    n = 16 - len(data) % 16
    data = data + bytes([n]) * n
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        blk = bytes(data[i + j] ^ prev[j] for j in range(16))
        enc = aes.enc(blk)
        out += enc
        prev = enc
    return bytes(out)


def _aes_cbc_dec(data, key, iv):
    aes = _AES(key)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = aes.dec(blk)
        out += bytes(dec[j] ^ prev[j] for j in range(16))
        prev = blk
    n = out[-1]
    return bytes(out[:-n])

# ---------------------------------------------------------------- 工具



BASE_API = "https://panservice.mail.wo.cn"
AES_IV = b"wNSOYIB1k1DjY5lA"
CLIENT_SECRET = "XFmi9GS2hzk98jGX"
SECRET_MAC = "32QXmaEWaI5H56l5"
CLIENT_ID = "1001000210"
UA = "okhttp/4.12.0"

DEFAULT_SHARES = [
    {"name": "仙逆 4K", "url": "https://pan.wo.cn/s/1l0A7W16261", "code": ""},
    {"name": "黑太阳73", "url": "https://pan.wo.cn/s/1o0j6C98455", "code": ""},
    {"name": "斗罗大陆2 第14集 4K", "url": "https://pan.wo.cn/s/1r0j7K41185", "code": ""},
]

def _enc(plain, secret):
    key = secret.encode()[:16]
    return base64.b64encode(_aes_cbc_enc(plain.encode(), key, AES_IV)).decode()

def _dec(cipher_b64, secret):
    key = secret.encode()[:16]
    return _aes_cbc_dec(base64.b64decode(cipher_b64), key, AES_IV).decode("utf-8", "ignore")

class Spider(BaseSpider):
    def getName(self):
        return "联通云"

    def getDependence(self):
        return []

    def setExtendInfo(self, extend):
        pass

    def init(self, extend=""):
        self.shares = list(DEFAULT_SHARES)
        self.token = ""
        try:
            if isinstance(extend, str) and extend.strip().startswith("{"):
                cfg = json.loads(extend)
                if cfg.get("shares"):
                    self.shares = cfg["shares"]
                self.token = str(cfg.get("token") or "")
                if not self.token and cfg.get("token_enc"):
                    self.token = _dec(cfg["token_enc"], "feiyu-wopan-2026")
        except Exception:
            pass
        self._cache = {}

    def _dispatch(self, key, params, anonymous=False):
        channel = "wohome"
        res_time = int(time.time() * 1000)
        req_seq = random.randint(100000, 189999)
        sign = hashlib.md5(("%s%s%s%s" % (key, res_time, req_seq, channel)).encode()).hexdigest()
        header = {"key": key, "resTime": res_time, "reqSeq": req_seq,
                  "channel": channel, "sign": sign, "version": ""}
        if anonymous:
            enc_key = CLIENT_SECRET
            body = {"param": _enc(json.dumps(dict(params, clientId=CLIENT_ID)), enc_key),
                    "secret": True, "secretType": "clientSecret", "clientId": CLIENT_ID}
        else:
            enc_key = self.token
            header["accessToken"] = self.token
            body = {"param": _enc(json.dumps(dict(params, clientId=CLIENT_ID)), enc_key),
                    "secret": True}
        payload = json.dumps({"header": header, "body": body}).encode()
        h = {"Content-Type": "application/json", "User-Agent": UA,
             "pc-version": "2.8.13", "pc-os": "mac", "Sys-Version": "Android/10",
             "platform": "4", "Client-Id": CLIENT_ID}
        if self.token:
            h["accesstoken"] = self.token
            h["Access-Token"] = self.token
            h["X-YP-Access-Token"] = self.token
        req = urllib.request.Request(BASE_API + "/wohome/dispatcher", data=payload, headers=h)
        with urllib.request.urlopen(req, timeout=25) as r:
            data = json.loads(r.read().decode("utf-8", "ignore"))
        rsp = data.get("RSP") or {}
        if isinstance(rsp.get("DATA"), str) and rsp["DATA"]:
            for k in (enc_key, SECRET_MAC, self.token):
                if not k:
                    continue
                try:
                    rsp["DATA"] = json.loads(_dec(rsp["DATA"], k))
                    break
                except Exception:
                    pass
        return rsp

    def _resolve(self, share):
        url = share.get("url", "")
        code = share.get("code", "")
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code_, msg, headers, newurl):
                return None
        opener = urllib.request.build_opener(NoRedirect)
        try:
            opener.open(req, timeout=20)
            loc = ""
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location", "")
        q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        return (q.get("shareId", [""])[0], code or q.get("shareCode", [""])[0])

    def _files(self, idx):
        if idx in self._cache:
            return self._cache[idx]
        share = self.shares[idx]
        share_id, share_code = self._resolve(share)
        rsp = self._dispatch("ShareFileDetail",
                             {"shareId": share_id, "shareCode": share_code},
                             anonymous=True)
        data = rsp.get("DATA") or {}
        items = data if isinstance(data, list) else (data.get("list") or [])
        files = []
        for f in items:
            if str(f.get("type")) == "0" or str(f.get("fileType")) == "0":
                continue
            files.append({"fid": f.get("fid", ""), "name": f.get("fileName", ""),
                          "size": int(f.get("fileSize") or 0),
                          "pic": f.get("thumbUrl", "")})
        self._cache[idx] = files
        return files

    def homeContent(self, filter):
        return {"class": [{"type_id": "share", "type_name": "联通云分享"}], "filters": {}}

    def homeVideoContent(self):
        return {"list": self._vod_list()}

    def _vod_list(self):
        out = []
        for i, s in enumerate(self.shares):
            out.append({"vod_id": str(i), "vod_name": s.get("name", "联通云"),
                        "vod_pic": "", "vod_remarks": "联通云盘"})
        return out

    def categoryContent(self, tid, pg, filter, extend):
        lst = self._vod_list()
        return {"page": 1, "pagecount": 1, "limit": 18, "total": len(lst), "list": lst}

    def detailContent(self, ids):
        idx = int(ids[0])
        share = self.shares[idx]
        files = self._files(idx)
        eps = []
        for f in files:
            name = f["name"].replace("$", " ").replace("#", " ")
            eps.append("%s$%s" % (name, urllib.parse.quote(f["fid"], safe="")))
        return {"list": [{
            "vod_id": str(idx), "vod_name": share.get("name", "联通云"),
            "vod_pic": files[0]["pic"] if files else "",
            "vod_play_from": "联通云",
            "vod_play_url": "#".join(eps),
        }]}

    def searchContent(self, key, quick, pg="1"):
        lst = [v for v in self._vod_list() if key in v["vod_name"]]
        return {"list": lst}

    def playerContent(self, flag, id, vipFlags):
        if not self.token:
            return {"parse": 1, "playUrl": "", "url": "",
                    "header": "", "msg": "需要在 ext 里配置联通云盘 token 才能取播放直链"}
        fid = urllib.parse.unquote(str(id or ""))
        rsp = self._dispatch("GetDownloadUrlV2", {"type": "1", "fidList": [fid]})
        data = rsp.get("DATA") or {}
        lst = data.get("list") or []
        url = lst[0].get("downloadUrl", "") if lst else ""
        return {"parse": 0, "playUrl": "", "url": url, "header": ""}
