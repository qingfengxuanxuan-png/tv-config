# -*- coding: utf-8 -*-
"""皮皮狗影视 TVBox Python 源（纯标准库）

接口为神马 tvlauncher 私有协议：POST //api.php/smtv/*，
Authorization 从 gitee 配置 smapi.json 解出（Base64+ROT13 两层），
key=RC4(time,time) hex，sign=内置常量 ROT13+Base64，data 服务器不验。
播放地址为腾讯/优酷等平台页，playerContent 返回 parse=1/jx=1 走壳解析。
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
                if not en or en == "LIVE":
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

    def categoryContent(self, tid, pg, filter=False, extend=None):
        pg = max(1, int(pg or 1))
        try:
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
        if any(url.split("?")[0].lower().endswith(ext)
               for ext in (".m3u8", ".mp4", ".flv", ".mkv")):
            return {"parse": 0, "jx": 0, "url": url, "header": {}}
        return {"parse": 1, "jx": 1, "url": url, "header": {}}

    def localProxy(self, param):
        return [404, "text/plain", "", None]

    def destroy(self):
        pass
