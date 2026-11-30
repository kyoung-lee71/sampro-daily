"""매일 오후 5시(한국시간)에 실행됩니다.
전날 17:00 ~ 당일 17:00 사이에 올라온 영상을 시간 순서대로 Gemini로 분석하고,
결과를 비밀번호로 암호화해 docs/archive.enc.json 에 누적 저장합니다."""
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
MODELS = ["gemini-3.8-flash", "gemini-3.7-flash", "gemini-3.6-flash"]  # 앞 모델이 안 되면 다음 모델
FPS = 0.05  # 20초에 화면 1장만 확인 (사실상 음성 위주, 계산량 절약)
BUDGET_SEC = 8 * 3600  # 무료 한도: 하루 영상 8시간 (넘기 전에 멈춤)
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
    """(시작, 끝) = 전날 17:00 ~ 당일 17:00 (한국시간)."""
    override = os.environ.get("WINDOW_END", "").strip()
    if override:
        end = datetime.strptime(override, "%Y-%m-%d %H:%M").replace(tzinfo=KST)
    else:
        now = datetime.now(KST)
        end = now.replace(hour=17, minute=0, second=0, microsecond=0)
        if now < end:  # 17시 전에 수동 실행하면 가장 최근에 끝난 기간을 분석
            end -= timedelta(days=1)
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


def analyze(client, video_id):
    last = None
    for model in MODELS:
        for use_fps in (True, False):  # 화면 줄이기 설정이 거부되면 기본 설정으로
            kind = None
            for attempt in range(3):
                try:
                    return call_model(client, model, video_id, use_fps)
                except Exception as e:
                    last = e
                    if is_quota(e):
                        kind = "quota"
                        if attempt < 2:
                            log("  한도 오류, 65초 후 재시도")
                            time.sleep(65)
                            continue
                    elif "503" in str(e) or "UNAVAILABLE" in str(e):
                        kind = "busy"
                        if attempt < 2:
                            log("  서버 혼잡, 15초 후 재시도")
                            time.sleep(15)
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
    day_key = end.strftime("%Y-%m-%d")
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
    used_sec = sum(x.get("video_sec", 0) for x in done.values())
    quota_stop = False

    from google import genai

    client = genai.Client(api_key=api_key)

    for v in candidates:
        if v["id"] in done:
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
        if quota_stop or used_sec >= BUDGET_SEC:
            entry["status"] = "limit"
            entry["error"] = "무료 한도(하루 영상 8시간)를 넘을 수 있어 분석하지 않았습니다."
        else:
            log(f"분석 중: {v['title']}")
            try:
                text, usage = analyze(client, v["id"])
                entry["analysis"] = text
                entry["video_sec"] = round(usage["audio_sec"])
                used_sec += usage["audio_sec"]
                log(f"  완료 (토큰 {usage['total']:,}, 영상 약 {usage['audio_sec'] / 60:.0f}분)")
            except Exception as e:
                if is_quota(e):
                    quota_stop = True
                    entry["status"] = "limit"
                    entry["error"] = "무료 사용 한도에 도달해 분석하지 못했습니다."
                else:
                    entry["status"] = "failed"
                    entry["error"] = str(e)[:300]
                log(f"  실패: {entry['error']}")
        day["videos"] = [x for x in day["videos"] if x["id"] != v["id"]] + [entry]

    save_archive(archive, password)
    ok = sum(1 for x in day["videos"] if x["status"] == "ok")
    log(f"저장 완료: {day_key} 분석 성공 {ok}개 / 전체 {len(day['videos'])}개")


if __name__ == "__main__":
    main()
