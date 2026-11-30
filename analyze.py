"""매일 새벽 2시(한국시간)에 실행됩니다.
전날 하루(00:00 ~ 24:00, 한국시간)에 올라온 영상을 시간 순서대로 Gemini로 분석하고,
결과를 비밀번호로 암호화해 docs/archive.enc.json 에 누적 저장합니다.
(영상 하나를 분석할 때마다 바로 저장하며, 실패한 영상은 다음 실행 때 다시 시도합니다.)"""
import base64
import json
import os
import sys
import time
import urllib.error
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
BUSY_WAITS = [30, 60, 120]  # 서버 혼잡(503) 시 재시도 전 대기 시간(초)
BUSY_STREAK_LIMIT = 3  # 서버 혼잡으로 연속 이 개수만큼 실패하면 이번 실행은 중단 (다음 실행에서 재시도)
ARCHIVE_PATH = "docs/archive.enc.json"
KDF_ITER = 600_000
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


def save_archive(archive, password):
    for day in archive["days"].values():
        day["videos"].sort(key=lambda v: v["published"])
    os.makedirs(os.path.dirname(ARCHIVE_PATH), exist_ok=True)
    with open(ARCHIVE_PATH, "w", encoding="utf-8") as f:
        json.dump(encrypt_archive(archive, password), f)


# ====================== 기간 / 영상 목록 ======================
def get_window():
    """(시작, 끝) = 전날 00:00 ~ 당일 00:00 (한국시간). 즉 '어제 하루'.
    새벽 2시에 실행하든 낮에 수동 실행하든 항상 어제 하루를 분석합니다.
    테스트용으로 WINDOW_END(예: 2026-12-01 00:00)를 주면 그 시각까지의 하루를 분석합니다."""
    override = os.environ.get("WINDOW_END", "").strip()
    if override:
        end = datetime.strptime(override, "%Y-%m-%d %H:%M").replace(tzinfo=KST)
    else:
        end = datetime.now(KST).replace(hour=0, minute=0, second=0, microsecond=0)
    return end - timedelta(days=1), end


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


def analyze(client, video_id):
    last = None
    for model in MODELS:
        for use_fps in (True, False):  # 화면 줄이기 설정이 거부되면 기본 설정으로
            kind = None
            for attempt in range(len(BUSY_WAITS) + 1):
                try:
                    return call_model(client, model, video_id, use_fps)
                except Exception as e:
                    last = e
                    if is_quota(e):
                        kind = "quota"
                        if attempt < 2:
                            log(f"  한도 오류, 65초 후 재시도 ({model})")
                            time.sleep(65)
                            continue
                    elif is_busy(e):
                        kind = "busy"
                        if attempt < len(BUSY_WAITS):
                            wait = BUSY_WAITS[attempt]
                            log(f"  서버 혼잡, {wait}초 후 재시도 ({model})")
                            time.sleep(wait)
                            continue
                    else:
                        kind = "other"
                    break
            if kind in ("quota", "busy"):
                break  # 같은 모델을 더 두드리지 않고 다음 모델로
    raise last


# ====================== 메인 ======================
def main():
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    password = os.environ.get("SITE_PASSWORD", "").strip()
    if not api_key or not password:
        log("오류: GEMINI_API_KEY 와 SITE_PASSWORD 가 GitHub Secrets에 등록되어 있어야 합니다.")
        sys.exit(1)

    start, end = get_window()
    day_key = start.strftime("%Y-%m-%d")  # 분석 대상 날짜(어제)로 저장
    label = f"{start:%m/%d %H:%M} ~ {end:%m/%d %H:%M}"
    log(f"분석 기간(한국시간): {label}")

    archive = load_archive(password)
    day = archive["days"].setdefault(day_key, {"window": label, "notes": [], "videos": []})
    day["window"] = label
    day["notes"] = []

    feed = fetch_feed()
    in_window = [v for v in feed if start <= v["published"] < end]
    if len(feed) >= 15 and min(v["published"] for v in feed) >= start:
        day["notes"].append("유튜브 목록은 최신 약 15개까지만 제공되어, 이 기간 초반 영상이 빠졌을 수 있습니다.")

    candidates = []
    shorts = 0
    for v in sorted(in_window, key=lambda x: x["published"]):
        if is_short(v):
            shorts += 1
        else:
            candidates.append(v)
    if shorts:
        log(f"쇼츠 {shorts}개 제외")
    if not candidates:
        day["notes"].append("이 기간에 분석할 새 영상이 없습니다.")

    done = {x["id"]: x for x in day["videos"] if x["status"] == "ok"}
    # 다른 날짜 항목에서 이미 분석된 영상도 중복 분석하지 않도록 모아 둡니다.
    analyzed_ids = {x["id"] for d in archive["days"].values() for x in d["videos"] if x["status"] == "ok"}
    used_sec = sum(x.get("video_sec", 0) for x in done.values())
    quota_stop = False
    busy_stop = False
    busy_streak = 0

    from google import genai

    client = genai.Client(api_key=api_key)

    for v in candidates:
        if v["id"] in analyzed_ids:
            log(f"이미 분석됨, 건너뜀: {v['title']}")
            continue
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
        save_archive(archive, password)  # 영상 하나 끝날 때마다 바로 저장 (중간에 멈춰도 결과 보존)

    save_archive(archive, password)
    ok = sum(1 for x in day["videos"] if x["status"] == "ok")
    log(f"저장 완료: {day_key} 분석 성공 {ok}개 / 전체 {len(day['videos'])}개")


if __name__ == "__main__":
    main()
