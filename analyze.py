"""매일 새벽 2시(한국시간)에 실행됩니다.
전날 하루(00:00 ~ 24:00, 한국시간)에 올라온 영상을 시간 순서대로 Gemini로 분석하고,
결과를 비밀번호로 암호화해 docs/archive.enc.json 에 누적 저장합니다.
(영상 하나를 분석할 때마다 바로 저장하며, 실패한 영상은 다음 실행 때 다시 시도합니다.)"""
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ===================== 설정 =====================
CHANNEL_ID = "UChlv4GSd7OQl3js-jkLOnFA"  # 삼프로TV 3PROTV 채널 ID
# 앞 모델이 안 되면 다음 모델 (맨 뒤 lite 계열은 품질이 낮을 수 있는 최후의 수단)
MODELS = [
    "gemini-3.8-flash",
    "gemini-3.7-flash",
    "gemini-3.6-flash",
    "gemini-flash-latest",
    "gemini-3.5-flash-lite",
]
FPS = 0.05  # 20초에 화면 1장만 확인 (사실상 음성 위주, 계산량 절약)
BUDGET_SEC = 8 * 3600  # 무료 한도: 하루 영상 8시간 (넘기 전에 멈춤)
BUSY_COOLDOWN = 120  # 서버 혼잡(503)이 난 모델은 이 시간(초) 동안 쉬게 하고, 그 사이에 다른 모델을 씁니다
QUOTA_COOLDOWN = 70  # 분당 한도(429)가 난 모델의 기본 휴식 시간(초). 서버가 알려준 대기 시간이 있으면 그것을 따릅니다
QUOTA_HITS_LIMIT = 3  # 한 영상에서 같은 모델이 분당 한도로 이만큼 실패하면, 그 영상에는 그 모델을 더 쓰지 않음
VIDEO_MAX_WAIT = 20 * 60  # 영상 하나에 쓰는 최대 대기 시간(초). 넘으면 그 영상은 포기하고 다음 실행으로 미룹니다
BUSY_STREAK_LIMIT = 3  # 서버 혼잡으로 연속 이 개수만큼 실패하면 이번 실행은 중단 (다음 실행에서 재시도)
ARCHIVE_PATH = "docs/archive.enc.json"
KDF_ITER = 600_000
KEEP_DAYS = 7  # 최근 이 일수만 보관하고, 더 오래된 날짜는 삭제합니다
# ================================================

KST = ZoneInfo("Asia/Seoul")

PROMPT = (
    "이 유튜브 영상의 내용을 한국어로 매우 자세하게 정리해 주세요.\n"
    "가장 중요한 목표는 출연자의 발언 의도가 독자에게 잘 전달되는 것입니다.\n"
    "분량 제한은 없습니다. 영상이 길수록 더 길게 쓰고, 중요한 발언을 생략하지 마세요.\n\n"
    "형식:\n"
    "1) 영상 개요: 주제, 출연자(알 수 있으면 이름·직함·역할), 전체 분위기\n"
    "2) 시간 흐름에 따른 주제별 상세 정리. 주제마다 소제목을 달고 아래 세 가지를 씁니다.\n"
    "   - 무엇을 말했는가: 누가 어떤 주장을 했는지, 구체적인 수치·종목·사례 포함\n"
    "   - 왜 그렇게 말했는가: 근거와 논리의 흐름\n"
    "   - 발언의 의도와 뉘앙스: 경고, 낙관, 반박, 조언, 우려, 농담 등\n"
    "3) 출연자 간 의견 차이, 주고받은 질문과 답변\n"
    "4) 영상 전체의 결론과, 출연자가 시청자에게 전하고 싶은 핵심 메시지\n"
    "5) 언급된 종목·지표·수치 정리 (표)\n\n"
    "규칙:\n"
    "- 출연자가 직접 말한 내용과 당신의 해석을 구분하세요. 의도에 대한 해석은 '~로 보입니다'처럼 표시하세요.\n"
    "- 영상에 없는 내용을 추가하거나 추측하지 마세요.\n"
    "- 당신 자신의 투자 의견은 덧붙이지 마세요."
)


def log(*a):
    print(*a, flush=True)


# ====================== 암호화 (웹페이지와 같은 방식) ======================
def b64e(b):
    return base64.b64encode(b).decode("ascii")


def derive_key(password, salt, iterations):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def encrypt_archive(archive, password):
    salt, iv = os.urandom(16), os.urandom(12)
    key = derive_key(password, salt, KDF_ITER)
    data = json.dumps(archive, ensure_ascii=False).encode("utf-8")
    ct = AESGCM(key).encrypt(iv, data, None)  # 암호문 뒤에 인증 태그가 붙음 (웹 브라우저와 호환)
    return {"v": 1, "iter": KDF_ITER, "salt": b64e(salt), "iv": b64e(iv), "data": b64e(ct)}


def decrypt_archive(blob, password):
    key = derive_key(password, base64.b64decode(blob["salt"]), blob["iter"])
    plain = AESGCM(key).decrypt(base64.b64decode(blob["iv"]), base64.b64decode(blob["data"]), None)
    return json.loads(plain.decode("utf-8"))


def load_archive(password):
    if not os.path.exists(ARCHIVE_PATH):
        return {"days": {}}
    with open(ARCHIVE_PATH, "r", encoding="utf-8") as f:
        blob = json.load(f)
    try:
        return decrypt_archive(blob, password)
    except Exception:
        log("오류: 기존 저장 파일을 지금 비밀번호로 열 수 없습니다.")
        log("비밀번호(SITE_PASSWORD)를 바꾸셨다면, docs/archive.enc.json 을 삭제하고 다시 실행하세요.")
        sys.exit(1)


def prune_archive(archive):
    """KEEP_DAYS 보다 오래된 날짜를 삭제합니다. (오늘 기준 어제부터 7일치 보관)"""
    today = datetime.now(KST).replace(hour=0, minute=0, second=0, microsecond=0)
    oldest = (today - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    old = [k for k in archive["days"] if k < oldest]
    for k in old:
        del archive["days"][k]
    if old:
        log(f"{KEEP_DAYS}일이 지난 기록 삭제: {', '.join(sorted(old))}")


def save_archive(archive, password):
    for day in archive["days"].values():
        day["videos"].sort(key=lambda v: v["published"])
    os.makedirs(os.path.dirname(ARCHIVE_PATH), exist_ok=True)
    with open(ARCHIVE_PATH, "w", encoding="utf-8") as f:
        json.dump(encrypt_archive(archive, password), f)


# ====================== 기간 / 영상 목록 ======================
def get_windows():
    """[(시작, 끝), ...] 최신순. 첫 번째가 '어제 하루'(한국시간 00:00~24:00)이고,
    그 앞 날짜들도 LOOKBACK_DAYS 만큼 다시 확인해 빠진 영상을 채웁니다.
    테스트용으로 WINDOW_END(예: 2026-12-01 00:00)를 주면 그 시각을 기준으로 합니다."""
    override = os.environ.get("WINDOW_END", "").strip()
    if override:
        end = datetime.strptime(override, "%Y-%m-%d %H:%M").replace(tzinfo=KST)
    else:
        end = datetime.now(KST).replace(hour=0, minute=0, second=0, microsecond=0)
    try:
        n = max(1, int(os.environ.get("LOOKBACK_DAYS", "4") or 4))
    except ValueError:
        n = 4
    return [(end - timedelta(days=i + 1), end - timedelta(days=i)) for i in range(n)]


def fetch_api(api_key, earliest):
    """YouTube Data API로 업로드 목록을 가져옵니다 (15개 제한 없음). earliest 보다 오래된 영상까지 내려가면 멈춥니다."""
    uploads = "UU" + CHANNEL_ID[2:]  # 채널의 '업로드' 재생목록
    videos, token = [], None
    for _ in range(10):  # 최대 500개
        params = {"part": "snippet,contentDetails", "playlistId": uploads, "maxResults": 50, "key": api_key}
        if token:
            params["pageToken"] = token
        url = "https://www.googleapis.com/youtube/v3/playlistItems?" + urllib.parse.urlencode(params)
        with urllib.request.urlopen(url, timeout=20) as r:
            data = json.load(r)
        for it in data.get("items", []):
            pub = it.get("contentDetails", {}).get("videoPublishedAt")
            if not pub:  # 비공개/삭제된 영상
                continue
            vid = it["contentDetails"]["videoId"]
            videos.append(
                {
                    "id": vid,
                    "title": it["snippet"].get("title") or "(제목 없음)",
                    "published": datetime.fromisoformat(pub).astimezone(KST),
                    "link": f"https://www.youtube.com/watch?v={vid}",
                }
            )
        token = data.get("nextPageToken")
        if not token or (videos and min(v["published"] for v in videos) < earliest):
            break
    return videos


def fetch_feed():
    url = f"https://www.youtube.com/feeds/videos.xml?channel_id={CHANNEL_ID}"
    last = None
    for _ in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=20) as r:
                root = ET.fromstring(r.read())
            break
        except Exception as e:
            last = e
            time.sleep(5)
    else:
        raise RuntimeError(f"유튜브 영상 목록을 가져오지 못했습니다: {last}")
    ns = {"a": "http://www.w3.org/2005/Atom", "yt": "http://www.youtube.com/xml/schemas/2015"}
    videos = []
    for e in root.findall("a:entry", ns):
        link = e.find("a:link", ns)
        videos.append(
            {
                "id": e.find("yt:videoId", ns).text,
                "title": e.find("a:title", ns).text or "(제목 없음)",
                "published": datetime.fromisoformat(e.find("a:published", ns).text).astimezone(KST),
                "link": link.get("href") if link is not None else "",
            }
        )
    return videos


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def is_short(v):
    """쇼츠 여부. 판별이 안 되면 일반 영상으로 취급합니다."""
    if "/shorts/" in v["link"] or "#shorts" in v["title"].lower():
        return True
    try:
        req = urllib.request.Request(
            f"https://www.youtube.com/shorts/{v['id']}",
            method="HEAD",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=15) as r:
            return r.status == 200  # 쇼츠는 200, 일반 영상은 다른 주소로 이동(리다이렉트)
    except Exception:
        return False


# ====================== Gemini 분석 ======================
def read_usage(response):
    out = {"total": 0, "audio_sec": 0.0}
    u = getattr(response, "usage_metadata", None)
    if not u:
        return out
    out["total"] = u.total_token_count or 0
    for d in getattr(u, "prompt_tokens_details", None) or []:
        if "AUDIO" in str(d.modality).upper():
            out["audio_sec"] += (d.token_count or 0) / 25  # 소리는 초당 25토큰
    return out


def call_model(client, model, video_id, use_fps):
    from google.genai import types

    meta = types.VideoMetadata(fps=FPS) if use_fps else None
    part = types.Part(
        file_data=types.FileData(file_uri=f"https://www.youtube.com/watch?v={video_id}"),
        video_metadata=meta,
    )
    resp = client.models.generate_content(
        model=model, contents=types.Content(parts=[part, types.Part(text=PROMPT)])
    )
    return resp.text, read_usage(resp)


def is_quota(e):
    m = str(e)
    return "429" in m or "RESOURCE_EXHAUSTED" in m


def is_busy(e):
    m = str(e)
    return "503" in m or "UNAVAILABLE" in m


# 한 번의 실행 동안 모델 상태를 기억해, 안 되는 모델에 시간을 낭비하지 않습니다.
DEAD_MODELS = set()  # 오늘 할당량이 끝난 모델 (이번 실행에서는 더 쓰지 않음)
MODEL_COOL = {}  # 모델 -> 이 시각(time.time())까지 쉬게 하는 모델
LAST_OK = [None]  # 마지막으로 성공한 모델 (다음 영상에서 가장 먼저 시도)


def is_daily_quota(e):
    m = str(e)
    return "PerDay" in m or "per day" in m.lower()


def retry_seconds(e):
    """429 오류 메시지에 서버가 알려준 대기 시간이 있으면 초 단위로 돌려줍니다."""
    m = re.search(r"retry in ([0-9.]+)s", str(e)) or re.search(r"retryDelay['\"]?\s*:\s*['\"]?([0-9.]+)s", str(e))
    return float(m.group(1)) if m else None


def model_order():
    first = LAST_OK[0]
    return ([first] if first in MODELS else []) + [m for m in MODELS if m != first]


def analyze(client, video_id):
    """영상 하나를 분석합니다. 모델이 바쁘거나 한도에 걸리면 기다리지 않고 바로 다른 모델로 넘어가고,
    모든 모델이 쉬는 중일 때만 가장 빨리 돌아오는 모델까지 기다립니다."""
    deadline = time.time() + VIDEO_MAX_WAIT
    skip = set()  # 이 영상에서만 쓰지 않을 모델
    quota_hits = {}
    last = None
    while True:
        usable = [m for m in model_order() if m not in DEAD_MODELS and m not in skip]
        if not usable or time.time() > deadline:
            break
        now = time.time()
        ready = [m for m in usable if MODEL_COOL.get(m, 0) <= now]
        if not ready:
            wake = min(MODEL_COOL[m] for m in usable)
            if wake > deadline:
                break
            wait = max(1.0, wake - now)
            log(f"  모든 모델이 잠시 쉬는 중, {wait:.0f}초 후 다시 시도")
            time.sleep(wait)
            continue
        for model in ready:
            for use_fps in (True, False):  # 화면 줄이기 설정이 거부되면 기본 설정으로
                try:
                    result = call_model(client, model, video_id, use_fps)
                    LAST_OK[0] = model
                    return result
                except Exception as e:
                    last = e
                    if is_quota(e):
                        if is_daily_quota(e):
                            DEAD_MODELS.add(model)
                            log(f"  일일 한도 소진: {model} 은(는) 이번 실행에서 제외")
                        else:
                            wait = min(max(retry_seconds(e) or QUOTA_COOLDOWN, 10) + 2, 180)
                            MODEL_COOL[model] = time.time() + wait
                            quota_hits[model] = quota_hits.get(model, 0) + 1
                            if quota_hits[model] >= QUOTA_HITS_LIMIT:
                                skip.add(model)
                            log(f"  분당 한도: {model} 을(를) {wait:.0f}초 쉬게 하고 다음 모델 시도")
                        break
                    if is_busy(e):
                        MODEL_COOL[model] = time.time() + BUSY_COOLDOWN
                        log(f"  서버 혼잡: {model} 을(를) {BUSY_COOLDOWN}초 쉬게 하고 다음 모델 시도")
                        break
                    if use_fps:
                        continue  # 기본 설정으로 한 번 더
                    skip.add(model)
                    log(f"  {model} 오류: {str(e)[:120]}")
    raise last or RuntimeError("분석에 사용할 수 있는 모델이 없습니다")


# ====================== 메인 ======================
def main():
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    password = os.environ.get("SITE_PASSWORD", "").strip()
    yt_key = os.environ.get("YOUTUBE_API_KEY", "").strip()
    if not api_key or not password:
        log("오류: GEMINI_API_KEY 와 SITE_PASSWORD 가 GitHub Secrets에 등록되어 있어야 합니다.")
        sys.exit(1)

    windows = get_windows()  # 최신(어제) -> 과거 순
    archive = load_archive(password)
    prune_archive(archive)

    # 영상 목록: API 키가 있으면 API(전체), 없거나 실패하면 RSS(최신 15개)
    feed, full_list = None, False
    if yt_key:
        try:
            feed = fetch_api(yt_key, windows[-1][0])
            full_list = True
            log(f"YouTube API로 영상 {len(feed)}개 목록 확인")
        except Exception as e:
            log(f"YouTube API 실패, RSS로 대체합니다: {str(e)[:150]}")
    if feed is None:
        feed = fetch_feed()
        log(f"RSS로 영상 {len(feed)}개 목록 확인 (최신 약 15개까지만 제공)")
    feed_oldest = min((v["published"] for v in feed), default=None)

    from google import genai

    client = genai.Client(api_key=api_key)

    analyzed_ids = {x["id"] for d in archive["days"].values() for x in d["videos"] if x["status"] == "ok"}
    used_sec = 0.0
    quota_stop = False
    busy_stop = False
    busy_streak = 0

    for idx, (start, end) in enumerate(windows):
        day_key = start.strftime("%Y-%m-%d")
        label = f"{start:%m/%d %H:%M} ~ {end:%m/%d %H:%M}"
        # 이 날 전체가 목록에 들어있는지 (RSS는 오래된 날짜를 덮지 못할 수 있음)
        covered = full_list or len(feed) < 15 or (feed_oldest is not None and feed_oldest <= start)
        if not covered and idx > 0:
            log(f"{label}: 목록이 이 날짜까지 닿지 않아 건너뜀 (기존 기록 유지)")
            continue
        log(f"분석 기간(한국시간): {label}")

        day = archive["days"].setdefault(day_key, {"window": label, "notes": [], "videos": []})
        day["window"] = label
        day["notes"] = []
        if not covered:
            day["notes"].append("유튜브 목록은 최신 약 15개까지만 제공되어, 이 기간 초반 영상이 빠졌을 수 있습니다.")

        in_window = [v for v in feed if start <= v["published"] < end]
        candidates = []
        shorts = 0
        for v in sorted(in_window, key=lambda x: x["published"]):
            if v["id"] in analyzed_ids:
                continue  # 이미 분석됨 (쇼츠 판별 요청도 아낌)
            if is_short(v):
                shorts += 1
            else:
                candidates.append(v)
        if shorts:
            log(f"  쇼츠 {shorts}개 제외")
        if not candidates and not day["videos"]:
            day["notes"].append("이 기간에 분석할 새 영상이 없습니다.")

        for v in candidates:
            entry = {
                "id": v["id"],
                "title": v["title"],
                "published": v["published"].isoformat(timespec="minutes"),
                "url": f"https://www.youtube.com/watch?v={v['id']}",
                "status": "ok",
                "analysis": "",
                "error": "",
                "video_sec": 0,
            }
            if busy_stop:
                entry["status"] = "limit"
                entry["error"] = "Google 서버가 계속 혼잡해 분석하지 못했습니다. 다음 실행 때 자동으로 다시 시도합니다."
            elif quota_stop or used_sec >= BUDGET_SEC:
                entry["status"] = "limit"
                entry["error"] = "무료 한도(하루 영상 8시간)를 넘을 수 있어 분석하지 않았습니다."
            else:
                log(f"분석 중: {v['title']}")
                try:
                    text, usage = analyze(client, v["id"])
                    entry["analysis"] = text
                    entry["video_sec"] = round(usage["audio_sec"])
                    used_sec += usage["audio_sec"]
                    busy_streak = 0
                    analyzed_ids.add(v["id"])
                    log(f"  완료 (토큰 {usage['total']:,}, 영상 약 {usage['audio_sec'] / 60:.0f}분)")
                except Exception as e:
                    if is_quota(e):
                        quota_stop = True
                        entry["status"] = "limit"
                        entry["error"] = "무료 사용 한도에 도달해 분석하지 못했습니다."
                    else:
                        entry["status"] = "failed"
                        entry["error"] = str(e)[:300]
                        if is_busy(e):
                            busy_streak += 1
                            if busy_streak >= BUSY_STREAK_LIMIT:
                                busy_stop = True
                                log(f"  서버 혼잡이 {busy_streak}번 연속이라 남은 영상은 다음 실행으로 미룹니다.")
                        else:
                            busy_streak = 0
                    log(f"  실패: {entry['error']}")
            day["videos"] = [x for x in day["videos"] if x["id"] != v["id"]] + [entry]
            save_archive(archive, password)  # 영상 하나 끝날 때마다 바로 저장

        ok = sum(1 for x in day["videos"] if x["status"] == "ok")
        log(f"  {day_key}: 분석 성공 {ok}개 / 전체 {len(day['videos'])}개")

    prune_archive(archive)
    save_archive(archive, password)
    log("저장 완료")


if __name__ == "__main__":
    main()
