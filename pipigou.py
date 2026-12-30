# -*- coding: utf-8 -*-
"""皮皮狗影视 TVBox Python 源（纯标准库）

接口为神马 tvlauncher 私有协议：POST //api.php/smtv/*，
Authorization 从 gitee 配置 smapi.json 解出（Base64+ROT13 两层），
key=RC4(time,time) hex，sign=内置常量 ROT13+Base64，data 服务器不验。
播放地址为腾讯/优酷等平台页，playerContent 返回 parse=1/jx=1 走壳解析。
直播走后台 LiveApi.php 下发加密 txt 源，运行时解密拉表，不落静态 token。
"""
import base64
import codecs
import json
import time
import urllib.parse
import urllib.request

try:
    from base.spider import Spider as BaseSpider
except Exception:
    class BaseSpider(object):
        pass

HOST = "http://43.226.60.240:1688"
SMAPI = "https://raw.giteeusercontent.com/longxibi/tvbox/raw/master/smapi.json"
S_CONST = "G25zqaNtpQW1rJ96ZKIPLHSvGHb1M0kRCG0=e2he2peI"
UA = ("Dalvik/2.1.0 (Linux; U; Android 9; M481Q "
      "Build/PQ3B.190801.03251327)")
LIVE_API = "http://134.175.20.168:7700/LiveApi.php"
LIVE_SEED = "shenma_tv_live_2024"


def _rc4hex(data, key):
    box = list(range(256))
    j = 0
    kb = key.encode()
    for i in range(256):
        j = (j + box[i] + kb[i % len(kb)]) & 255
        box[i], box[j] = box[j], box[i]
    i = j = 0
    out = bytearray()
    for b in data.encode():
        i = (i + 1) & 255
        j = (j + box[i]) & 255
        box[i], box[j] = box[j], box[i]
        out.append(b ^ box[(box[i] + box[j]) & 255])
    return out.hex()


# --- 纯标准库 AES-128-CBC 解密（直播源地址解密用） ---
def _gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return r


def _aes_tables():
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x = _gf_mul(x, 3)
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for i in range(256):
        inv = 0 if i == 0 else exp[255 - log[i]]
        s = inv ^ ((inv << 1) | (inv >> 7)) & 0xFF
        s ^= ((inv << 2) | (inv >> 6)) & 0xFF
        s ^= ((inv << 3) | (inv >> 5)) & 0xFF
        s ^= ((inv << 4) | (inv >> 4)) & 0xFF
        s = (s ^ 0x63) & 0xFF
        sbox[i] = s
        inv_sbox[s] = i
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _aes_tables()
_RCON = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54]


def _aes_decrypt_block(block, key):
    w = list(key)
    for i in range(4, 44):
        temp = w[(i - 1) * 4:i * 4]
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4 - 1], _SBOX[temp[2]],
                    _SBOX[temp[3]], _SBOX[temp[0]]]
        w += [w[(i - 4) * 4 + j] ^ temp[j] for j in range(4)]
    state = [block[i] ^ w[40 * 4 + i] for i in range(16)]
    for rnd in range(9, 0, -1):
        state = [_INV_SBOX[b] for b in state]
        state = [state[(i % 4) + 4 * ((i // 4 - i % 4) % 4)]
                 for i in range(16)]
        state = [state[i] ^ w[rnd * 4 * 4 + i] for i in range(16)]
        for c in range(4):
            col = state[c * 4:c * 4 + 4]
            state[c * 4:c * 4 + 4] = [
                _gf_mul(col[0], 14) ^ _gf_mul(col[1], 11) ^
                _gf_mul(col[2], 13) ^ _gf_mul(col[3], 9),
                _gf_mul(col[0], 9) ^ _gf_mul(col[1], 14) ^
                _gf_mul(col[2], 11) ^ _gf_mul(col[3], 13),
                _gf_mul(col[0], 13) ^ _gf_mul(col[1], 9) ^
                _gf_mul(col[2], 14) ^ _gf_mul(col[3], 11),
                _gf_mul(col[0], 11) ^ _gf_mul(col[1], 13) ^
                _gf_mul(col[2], 9) ^ _gf_mul(col[3], 14),
            ]
    state = [_INV_SBOX[b] for b in state]
    state = [state[(i % 4) + 4 * ((i // 4 - i % 4) % 4)] for i in range(16)]
    return bytes(state[i] ^ w[i] for i in range(16))


def _aes_cbc_decrypt(data_b64, key_str):
    raw = base64.b64decode(data_b64)
    iv, ct = raw[:16], raw[16:]
    key = key_str.encode()[:16].ljust(16, b"\0")
    out = b""
    prev = iv
    for i in range(0, len(ct), 16):
        blk = ct[i:i + 16]
        dec = _aes_decrypt_block(blk, key)
        out += bytes(dec[j] ^ prev[j] for j in range(16))
        prev = blk
    pad = out[-1]
    return out[:-pad].decode("utf-8", "replace")


def _rc4_bytes(data, key):
    box = list(range(256))
    j = 0
    kb = key.encode()
    for i in range(256):
        j = (j + box[i] + kb[i % len(kb)]) & 255
        box[i], box[j] = box[j], box[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 255
        j = (j + box[i]) & 255
        box[i], box[j] = box[j], box[i]
        out.append(b ^ box[(box[i] + box[j]) & 255])
    return bytes(out)


def _clean(s):
    s = "" if s is None else str(s)
    for ch in ("$", "#", "|"):
        s = s.replace(ch, " ")
    return s.strip()


class Spider(BaseSpider):
    def getName(self):
        return "皮皮狗影视"

    def init(self, extend=""):
        self._auth = None
        self._live = None
        self._live_ts = 0
        self._logo_api = ""
        self._sign = base64.b64encode(
            codecs.decode(S_CONST, "rot_13").encode()).decode()

    def _get_auth(self):
        if self._auth:
            return self._auth
        req = urllib.request.Request(SMAPI, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        raw = base64.b64decode(codecs.decode(d["type"], "rot_13"))
        self._auth = codecs.decode(raw.decode(), "rot_13")
        return self._auth

    def _post(self, path):
        ts = str(int(time.time()))
        body = urllib.parse.urlencode({
            "data": "x", "os": "28", "sign": self._sign,
            "time": ts, "key": _rc4hex(ts, ts),
        }).encode()
        req = urllib.request.Request(HOST + path, data=body, headers={
            "Authorization": self._get_auth(),
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "User-Agent": UA,
        })
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode("utf-8", "replace"))

    @staticmethod
    def _vod(item):
        return {
            "vod_id": str(item.get("id", "")),
            "vod_name": item.get("title", ""),
            "vod_pic": item.get("pic", ""),
            "vod_remarks": item.get("state", ""),
        }

    def homeContent(self, filter=False):
        try:
            obj = self._post("//api.php/smtv/Category")
            classes = []
            for it in obj.get("list") or []:
                en = str(it.get("type_en", ""))
                if not en:
                    continue
                classes.append({"type_id": en.lower(),
                                "type_name": it.get("type_name", en)})
            return {"class": classes}
        except Exception:
            return {"class": []}

    def homeVideoContent(self):
        try:
            obj = self._post("//api.php/smtv/top")
            videos = []
            for it in obj.get("data") or []:
                videos.append({
                    "vod_id": str(it.get("id", "")),
                    "vod_name": it.get("tjinfo", ""),
                    "vod_pic": it.get("tjpicur", ""),
                    "vod_remarks": it.get("state", ""),
                })
            return {"list": videos}
        except Exception:
            return {"list": []}


    def _fetch_live(self):
        if self._live and time.time() - self._live_ts < 1800:
            return self._live
        body = urllib.parse.urlencode(
            {"app": "2", "account": "", "password": ""}).encode()
        req = urllib.request.Request(LIVE_API, data=body, headers={
            "User-Agent": "ShenmaTV/1.0",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        })
        with urllib.request.urlopen(req, timeout=20) as r:
            obj = json.loads(r.read().decode("utf-8", "replace"))
        self._logo_api = obj.get("logo_api") or ""
        key = obj.get("key") or ""
        dkey = _rc4_bytes(
            base64.b64decode(key + "=" * (-len(key) % 4)),
            LIVE_SEED).decode("utf-8", "replace") if key else ""
        channels = []
        for src in (obj.get("data") or {}).get("sources") or []:
            url = str(src.get("url") or "")
            if not url:
                continue
            if not url.startswith("http"):
                url = _aes_cbc_decrypt(url, dkey)
            if not url.startswith("http"):
                continue
            req2 = urllib.request.Request(
                urllib.parse.quote(url, safe=":/?&=%"),
                headers={"User-Agent": "ShenmaTV/1.0"})
            with urllib.request.urlopen(req2, timeout=30) as r:
                text = r.read().decode("utf-8", "replace")
            genre = ""
            merged = {}
            order = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                if line.endswith(",#genre#"):
                    genre = line[:-8]
                    continue
                if "," not in line:
                    continue
                name, play = line.split(",", 1)
                name, play = name.strip(), play.strip()
                if not name or not play.startswith("http"):
                    continue
                k = (genre, name)
                if k not in merged:
                    merged[k] = {"genre": genre, "name": name, "urls": []}
                    order.append(k)
                if play not in merged[k]["urls"]:
                    merged[k]["urls"].append(play)
            channels = [merged[k] for k in order]
            if channels:
                break
        self._live = channels
        self._live_ts = time.time()
        return channels

    @staticmethod
    def _live_id(ch):
        raw = (ch["genre"] + "|" + ch["name"]).encode()
        return "live:" + base64.urlsafe_b64encode(raw).decode()

    def categoryContent(self, tid, pg, filter=False, extend=None):
        pg = max(1, int(pg or 1))
        try:
            if str(tid).lower() == "live":
                chans = self._fetch_live()
                size = 300
                page = chans[(pg - 1) * size:pg * size]
                return {
                    "list": [{
                        "vod_id": self._live_id(ch),
                        "vod_name": ch["name"],
                        "vod_pic": self._logo_api.replace(
                            "{name}", urllib.parse.quote(ch["name"])),
                        "vod_remarks": ch["genre"],
                    } for ch in page],
                    "page": pg,
                    "pagecount": (len(chans) + size - 1) // size,
                    "limit": size,
                    "total": len(chans),
                }
            path = "//api.php/smtv/vod/?ac=list&class=%s&page=%d" % (
                urllib.parse.quote(str(tid)), pg)
            obj = self._post(path)
            return {
                "list": [self._vod(x) for x in obj.get("data") or []],
                "page": pg,
                "pagecount": int(obj.get("totalpage") or 1),
                "limit": 300,
                "total": int(obj.get("videonum") or 0),
            }
        except Exception:
            return {"list": [], "page": pg, "pagecount": 0,
                    "limit": 300, "total": 0}

    def detailContent(self, ids):
        try:
            vid = str(ids[0]) if isinstance(ids, (list, tuple)) else str(ids)
            if vid.startswith("live:"):
                raw = base64.urlsafe_b64decode(
                    vid[5:].encode()).decode("utf-8", "replace")
                genre, _, name = raw.partition("|")
                for ch in self._fetch_live():
                    if ch["genre"] == genre and ch["name"] == name:
                        eps = ["线路%d$%s" % (i + 1, u)
                               for i, u in enumerate(ch["urls"])]
                        return {"list": [{
                            "vod_id": vid,
                            "vod_name": name,
                            "vod_pic": self._logo_api.replace(
                                "{name}", urllib.parse.quote(name)),
                            "vod_remarks": genre,
                            "vod_content": genre,
                            "vod_play_from": "直播",
                            "vod_play_url": "#".join(eps),
                        }]}
                return {"list": []}
            obj = self._post("//api.php/smtv/vod/?ac=detail&ids=" +
                             urllib.parse.quote(vid))
            play_from, play_url = [], []
            for src in obj.get("video_list") or []:
                eps = []
                for ep in src.get("list") or []:
                    url = str(ep.get("url", "")).strip()
                    if url:
                        eps.append(_clean(ep.get("title") or "播放") + "$" + url)
                if eps:
                    play_from.append(_clean(src.get("name") or
                                            src.get("type") or "线路"))
                    play_url.append("#".join(eps))
            vod = {
                "vod_id": vid,
                "vod_name": obj.get("title", ""),
                "vod_pic": obj.get("img_url", ""),
                "vod_actor": ",".join(obj.get("actor") or []),
                "vod_director": ",".join(obj.get("director") or []),
                "vod_area": ",".join(obj.get("area") or []),
                "vod_year": str(obj.get("pubtime", "")),
                "vod_remarks": obj.get("remarks", ""),
                "vod_content": obj.get("intro", ""),
                "vod_play_from": "$$$".join(play_from),
                "vod_play_url": "$$$".join(play_url),
            }
            return {"list": [vod]}
        except Exception:
            return {"list": []}

    def searchContent(self, key, quick=False, pg="1"):
        try:
            path = "//api.php/smtv/vod/?ac=list&zm=" + \
                urllib.parse.quote(str(key))
            obj = self._post(path)
            return {"list": [self._vod(x) for x in obj.get("data") or []]}
        except Exception:
            return {"list": []}

    def playerContent(self, flag, id, vipFlags=None):
        url = str(id)
        if "zhibojm.php" in url:
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "ShenmaTV/1.0"})
                with urllib.request.urlopen(req, timeout=20) as r:
                    final = r.geturl()
                    r.read(512)
                return {"parse": 0, "jx": 0, "url": final, "header": {}}
            except Exception:
                return {"parse": 0, "jx": 0, "url": url, "header": {}}
        if any(url.split("?")[0].lower().endswith(ext)
               for ext in (".m3u8", ".mp4", ".flv", ".mkv")):
            return {"parse": 0, "jx": 0, "url": url, "header": {}}
        return {"parse": 1, "jx": 1, "url": url, "header": {}}

    def localProxy(self, param):
        return [404, "text/plain", "", None]

    def destroy(self):
        pass
