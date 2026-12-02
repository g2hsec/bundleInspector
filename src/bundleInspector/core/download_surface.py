"""Download-surface classification for discovered endpoints (presentation layer, non-destructive).

A *file*-download endpoint (serve/stream a file to the client) is a high-value attack surface:
  - path traversal / arbitrary file read   (`?fileName=../../../etc/passwd`)
  - broken access control / file IDOR       (`?atchFileId=FILE_000000000123&fileSn=0`)
  - SSRF via server-side fetch               (`?url=http://169.254.169.254/...`)
  - forced browsing to sensitive exports     (`/export/members.xlsx` reachable unauthenticated)

The endpoint detector already extracts these URLs, but only GENERICALLY (api_path/api_endpoint) --
it does not know a URL is a *file* download nor which parameter is the dangerous one. This module
adds that knowledge as metadata on the endpoint findings, AFTER detection, so it can never change
the detection set or perturb the detection-invariance gate (which runs RuleEngine.analyze directly,
never this path). It sets `metadata['download_surface']` and never mutates anything else.

DESIGN -- graded by how a file is *served*, not by the endpoint's name (comprehensive + lenient):
  The question is "does it serve a FILE", never "is it a coupon". A coupon/report/gift "download"
  commonly serves a barcode PDF/image -- a real arbitrary-file-download / traversal / IDOR surface --
  so it must NOT be blanket-excluded; one that returns JSON is not a file. Two tiers:

  STRONG SIGNAL (static evidence suggesting a file download; runtime unverified):
    (1) a file-download KEYWORD in the path   (fileDown/getFile/atchFileDown/excelDown/download.php),
    (2) a STRONG file PARAMETER               (atchFileId/fileSn/fileNm/streFileNm/fileStreCours/...),
    (3) an office/archive/export EXTENSION    (pdf/xlsx/hwp/zip/csv/...),
    (4) a file-RESPONSE MECHANISM near the call (responseType blob/arraybuffer, createObjectURL,
        `download` attribute, saveAs/FileSaver, content-disposition, application/pdf|octet-stream) --
        this catches a coupon endpoint that streams a PDF regardless of its name/params.
  POSSIBLE (it MIGHT serve a file -- verify): a download/export keyword with no strong signal, surfaced
    at LOW confidence with a "verify the response is a file" note. Data/action endpoints (count/agree/
    check/...) opt out. This is the lenient path for coupon/report downloads whose response type is
    not visible in the bundle.

  Precision guards: keyword matching is word-boundary anchored (uploadFile/profileView not misread),
  upload endpoints are excluded, and a HIGH-severity claim needs a strong keyword AND a strong param --
  a bare `name`/`path`/`url` never yields a high-confidence finding on its own.

KOREAN ENTERPRISE CONVENTIONS (deep): eGovFrame (전자정부 표준프레임워크) and Nexacro/SI code use
romanized-Hangul parameter names. Recognized here (not just surface):
  - `Nm`  = 명(name)   -> fileNm, orgnlFileNm(원본파일명), streFileNm(저장파일명), saveFileNm
  - `Sn`  = 순번(seq)  -> fileSn(파일순번), atchFileSn
  - `Cours`/`Crs` = 경로(path) -> fileStreCours(파일저장경로), streFileCours
  - `Id/No/Seq`        -> atchFileId(첨부파일ID), fileMngId(파일관리ID), nttId(게시물ID)+fileSn
  - HWP/HWPX/EGG/ALZ   = Korean document/archive formats.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from bundleInspector.core.finding_semantics import is_replayable_http_finding
from bundleInspector.storage.models import Finding, Report

if TYPE_CHECKING:
    from bundleInspector.reporter.journal_command import JournalCommandReport


def _norm(name: str) -> str:
    """Normalize a parameter/token for lexicon lookup: lowercase, drop separators."""
    return re.sub(r"[\s_\-.]", "", (name or "").lower())


# ---------------------------------------------------------------------------------------------
# Parameter lexicons (normalized). Roles: file_id (IDOR), file_name / file_path / directory
# (traversal), url (SSRF). STRONG params are unambiguous and trigger classification on their own;
# CONTEXT params are ambiguous and only assign a risk once a download context is established.
# ---------------------------------------------------------------------------------------------
_FILE_ID_PARAMS = frozenset(_norm(x) for x in (
    # eGovFrame / Korean enterprise
    "atchFileId", "atchmnflId", "atchmnflGroupId", "atchmnflGrpId", "atchFileSn", "atchFileNo",
    "fileMngId", "fileMngNo", "fileGroupId", "fileGrpId", "nttFileId", "bbsFileId", "boardFileId",
    "bsnsFileSn",                                   # 업무파일순번 (SI attachment id)
    "file_srl", "fileSrl",                          # XpressEngine / Rhymix attachment id
    # generic
    "fileId", "fileNo", "fileSn", "fileSeq", "fileKey", "fileIdx", "fileNum",
    "attachId", "attachNo", "attachmentId", "attachSeq",
    # DQ-H05: docId/documentId/docNo/docSeq are NOT strong file params -- `/document/update?docId`
    # is a mutation, not a download. They still resolve to file_id INSIDE a real download context
    # (via _looks_like_id / _CTX_ID_PARAMS), just not unconditionally.
    "imgId", "imageId", "imgSn", "imageSeq", "photoId", "photoNo",
    "realFileId", "sysFileId", "physicalFileId", "storeFileId",
    "objectKey", "s3Key", "storageKey",            # cloud storage (S3 presigned / object)
))
_FILE_NAME_PARAMS = frozenset(_norm(x) for x in (
    # eGovFrame (romanized Hangul: Nm = 명/name)
    "fileNm", "orgnlFileNm", "orignlFileNm", "streFileNm", "saveFileNm", "realFileNm",
    "physicalFileNm", "uploadFileNm", "downFileNm", "attachFileNm", "orgFileNm", "orgnFileNm",
    # generic
    "fileName", "orgFileName", "orgnlFileName", "originalFileName", "realFileName",
    "saveFileName", "storeFileName", "downloadFileName", "attachFileName", "downFileName",
    "physicalName", "saveName", "storedName", "outputFileName",
))
_FILE_PATH_PARAMS = frozenset(_norm(x) for x in (
    # eGovFrame (Cours/Crs = 경로/path)
    "fileStreCours", "fileStreCrs", "streFileCours", "streFilePath", "streFilePth", "fileCours",
    # generic
    "filePath", "filePth", "fullPath", "realPath", "absolutePath", "physicalPath", "savePath",
    "storePath", "uploadPath", "downloadPath", "fileFullPath", "fileFullName", "targetPath",
    "srcPath", "sourcePath", "localPath", "serverPath",
))
_DIRECTORY_PARAMS = frozenset(_norm(x) for x in (
    "folderPath", "dirPath", "directory", "updDir", "uploadDir", "baseDir", "rootDir", "fileDir",
    "streCours", "streDir",
))
# URL params that imply a SERVER-side fetch (SSRF) on their own. `downloadUrl` (client redirect),
# `callbackUrl` (OAuth), and `imageUrl`/`imgUrl`/`targetUrl` (usually a stored image URL on an
# ordinary save form) are NOT here -- they only get an SSRF role inside a fetch/download context.
_URL_PARAMS_STRONG = frozenset(_norm(x) for x in (
    "fileUrl", "remoteUrl", "resourceUrl", "fetchUrl", "proxyUrl",
))

# Ambiguous, only meaningful inside an established download context.
_CTX_NAME_PARAMS = frozenset(_norm(x) for x in ("name", "file", "filename", "doc", "document",
                                                "attach", "attachment", "img", "image", "photo",
                                                "media", "content", "resource", "asset"))
_CTX_PATH_PARAMS = frozenset(_norm(x) for x in ("path", "pth", "dir", "folder", "location", "loc"))
_CTX_URL_PARAMS = frozenset(_norm(x) for x in ("url", "src", "link", "href", "uri", "target",
                                               "imageUrl", "imgUrl", "targetUrl", "downloadUrl"))
_CTX_ID_PARAMS = frozenset(_norm(x) for x in ("id", "seq", "sn", "no", "num", "idx", "key"))
# A compound id parameter is a file selector in a download context. Camel/separator-aware so this
# generalizes to EVERY domain (couponId, certId, claimId, orderNo, boardId, ...) without the earlier
# curated e-commerce whitelist -- and single common words (grid/valid/android/payload) don't match.
_ID_SUFFIX = frozenset(("id", "no", "seq", "sn", "idx", "key", "num", "cd", "srl"))


def _looks_like_id(name: str) -> bool:
    toks = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", name or "")
    return len(toks) >= 2 and toks[-1].lower() in _ID_SUFFIX


def _seg_tokens(seg: str) -> list:
    """DQ-H05: lowercased camelCase/PascalCase tokens of one path segment (extension stripped). Used
    so a nonfile/action word is matched as a real sub-token, not a raw character substring ('log' in
    'catalog') or a noun buried after a download head verb ('register' in 'downloadRegisterForm')."""
    seg = re.sub(r"\.[a-z0-9]+$", "", seg or "", flags=re.IGNORECASE)
    return [t.lower() for t in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", seg)]

# ---------------------------------------------------------------------------------------------
# Path keyword lexicons. STRONG = compound, file-specific (trigger on their own). WEAK = ambiguous
# (need corroboration). Matched against the normalized path.
# ---------------------------------------------------------------------------------------------
_STRONG_KEYWORDS = tuple(_norm(x) for x in (
    "filedown", "downloadfile", "filedownload", "getfile", "viewfile", "readfile", "showfile",
    "streamfile", "servefile", "sendfile", "fetchfile", "retrievefile", "loadfile", "openfile",
    "atchfiledown", "attachdown", "attachmentdown", "downloadattach", "getattach", "attachfiledown",
    "exceldown", "downloadexcel", "exceldownload", "exportexcel", "pdfdown", "downloadpdf",
    "exportpdf", "csvdown", "exportcsv", "downloadcsv", "reportdown", "downloadreport",
    "imagedown", "imgdown", "downloadimage", "getimage", "viewimage", "imgview", "imageview",
    "photoview", "photodown", "getphoto", "filview", "fileview", "docview", "docdown", "getdoc",
    "downloaddoc", "hwpdown", "zipdown", "downloadzip", "blobdown", "mediadownload",
    "cfmsfiledown", "cfmsfiledownload", "egovfiledown", "commfiledown", "comfiledown",
    "cmmfiledown", "filemngdown", "filemanagedown", "downloadfilemng", "nexacrofiledown",
    "getdownload", "processdownload", "procfiledownload", "dofiledown",
    # CMS attachment-download scripts: gnuboard / Zeroboard `download.php`, JSP/ASP equivalents.
    # (`download.php` tokenizes to the run `downloadphp`, so this is boundary-anchored, not a bare
    #  `download` -- the coupon `couponDownload.do` never produces a `downloadphp`/... run.)
    "downloadphp", "downloadjsp", "downloadasp", "downloadaspx", "downloadcgi",
))
# Weak (POSSIBLE-tier) keywords: download-INTENT words only. Deliberately NOT `down`/`media`/`stream`
# (they word-match dropDown/countDown/socialMedia/liveStream and are not download intent); abbreviated
# `...DownL` coupon endpoints that return JSON simply don't surface -- judged by file signals, not name.
_WEAK_KEYWORDS = tuple(_norm(x) for x in (
    "download", "dwnld", "dnload", "export", "getbinary",
))
# Bare file-collection nouns that appear as a WHOLE path segment (`/files/{id}`, `/attachments/123`,
# `/documents/{id}`) -- the idiomatic REST download/IDOR surface the eGov-.do lexicon otherwise
# misses. Whole-segment match (so `fileList.do` / `documentView` do not trip it).
_FILE_COLLECTION = frozenset((
    "file", "files", "attachment", "attachments", "attach", "document", "documents", "doc", "docs",
    "download", "downloads", "media", "asset", "assets", "photo", "photos", "image", "images", "img",
))
# Server-side-fetch / image-proxy semantics -> a `url`/`src` param here is an SSRF surface (the
# cloud-metadata SSRF the module targets). Boundary-anchored via _path_runs.
_FETCH_KEYWORDS = frozenset((
    "proxy", "imageproxy", "imgproxy", "urlproxy", "fetchurl", "fetchimage", "imagefetch", "resize",
    "thumbnail", "thumb", "remotefetch", "loadremote", "urlfetch", "getremote",
))
# An upload endpoint is not a download surface -- suppress it unless a strong DOWNLOAD keyword is
# also present (a combined up/down controller). Matched as whole path-word runs.
_UPLOAD_WORDS = frozenset((
    "upload", "fileupload", "uploadfile", "imageupload", "uploadimage", "imgupload", "uploadimg",
    "photoupload", "uploader", "uploadify", "multiupload",
))

# Extension tiers:
#  STRONG    -> office/archive/export/backup formats. Almost never a normal API response, so a path
#               ending in one is a download on its own.
#  SENSITIVE -> data/config/secret formats that ARE also common as REST responses/assets (.json,
#               .xml, .txt, .env, ...). These must NOT trigger a download alone (`/api/users.json`
#               is a REST call), but they corroborate a download keyword and are worth flagging then.
#  MEDIA     -> images/video: only in a download context and never under a static-asset path.
_STRONG_EXT = frozenset((
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "hwp", "hwpx", "rtf", "odt", "ods",
    "csv", "tsv", "zip", "rar", "7z", "tar", "gz", "tgz", "egg", "alz", "bak", "dump",
))
_SENSITIVE_EXT = frozenset((
    "txt", "json", "xml", "sql", "log", "dat", "conf", "ini", "properties", "yml", "yaml",
    "env", "pem", "key", "p12", "keystore", "jks", "war", "jar", "class",
))
_MEDIA_IMAGE_EXT = frozenset((
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "ico", "tiff", "mp4", "mp3", "avi", "mov",
    "wmv", "flv", "wav", "mkv",
))

# Static-asset path prefixes -- never a download *API* (served by a web server, not app code).
_ASSET_PATH_RE = re.compile(
    r"/(?:static|assets?|dist|build|public|resources?|img|images?|css|js|scripts?|styles?|"
    r"fonts?|media|webjars|node_modules|vendor)/", re.IGNORECASE)

# Risk ordering (most severe first) + human-readable meaning.
_RISK_ORDER = ("path_traversal", "ssrf", "file_idor", "forced_browsing", "authz_review",
               "file_download_review")
_RISK_SEV = {"path_traversal": "high", "ssrf": "high", "file_idor": "medium",
             "forced_browsing": "medium", "authz_review": "low", "file_download_review": "low"}

# File-download RESPONSE mechanism -- the JS reveals that the endpoint returns a FILE (a blob/octet
# stream / forced-download attribute), regardless of the endpoint's name or params. This is what
# distinguishes a coupon endpoint that SERVES a barcode PDF/image (a real file-download surface)
# from one that returns JSON. Matched on the call-site snippet.
_MECHANISM_RE = re.compile(r"""(?ix)
      responseType \s* [:=] \s* ['"]? (?: blob | arraybuffer )
    | \b createObjectURL \b
    | \.  (?: blob | arrayBuffer ) \s* \( \s* \)
    | \b saveAs \s* \(  | \b FileSaver \b
    # a FILENAME assignment to the download attribute -- NOT `this.download = false` / `x.download === y`
    # (the whitespace lives INSIDE the lookahead so it cannot backtrack past the boolean/number RHS)
    | \. download \s* = (?![=]) (?! \s* (?: true | false | null | undefined | \d ) \b )
    | (?: setAttribute | attr ) \( \s* ['"] download ['"]
    | <a\b [^>]{0,80} \b download \b
    | content -? disposition
    | application/ (?: pdf | octet-stream | zip | x-hwp | haansofthwp | vnd\.ms-excel
                      | vnd\.openxmlformats )
""")

# Words that mark a DATA/action endpoint (not a file): a "download" here is a count/agree/check, etc.
_NONFILE_WORDS = frozenset((
    "count", "cnt", "agree", "yn", "check", "chk", "stat", "statistics",
    "search", "validate", "valid", "exists", "duplicate", "isvalid", "verify",
))
# DQ-H05: target nouns that opt an endpoint OUT of the download tier only when FUSED into a larger
# path segment (a listing endpoint like /downloadHistory), NOT when they stand alone as the download
# target (/download/log -- downloading the log file). Keeping them in _NONFILE_WORDS false-negatived
# the standalone-target case; dropping them outright would false-positive the fused listing case.
_NONFILE_FUSED_WORDS = frozenset(("log", "history", "hist"))
# DQ-H05: write/action verbs mark a MUTATION endpoint, not a download. An endpoint carrying only
# weak/context signals plus an action verb (/document/update?docId, /document/delete?docId) opts out
# of the lenient POSSIBLE tier (a strong download keyword/param still confirms a combined controller).
_ACTION_WORDS = frozenset((
    "update", "delete", "save", "insert", "modify", "edit", "create", "remove", "regist", "register",
))
# DQ-H05: download-intent head verbs. When one of these is the segment HEAD, a trailing action word
# is part of the object noun (downloadRegisterForm), not a governing mutation, so the endpoint is
# NOT opted out as a mutation.
_DOWNLOAD_HEAD_WORDS = frozenset((
    # download-intent VERBS only -- NOT file nouns (file/attach/image), so <noun><verb> mutations
    # like fileUpdate / attachDelete are still opted out by their tail verb.
    "download", "export", "get", "view", "read", "stream", "serve", "send", "fetch", "retrieve",
    "load", "open", "show", "print", "dwnld", "down", "excel", "pdf", "csv", "generate",
))

def _download_mechanism(finding: Finding) -> str:
    """The file-download response mechanism found near the call (blob/createObjectURL/download
    attr/content-disposition/file MIME), or '' if none. Snippet-based (best-effort)."""
    ev = getattr(finding, "evidence", None)
    snip = (getattr(ev, "snippet", "") if ev else "") or ""
    m = _MECHANISM_RE.search(snip)
    return (m.group(0).strip()[:32]) if m else ""


def _path_and_query(url: str) -> tuple[str, str]:
    """Split a discovered endpoint value into (path, query), stripping a `${...}` base-url prefix."""
    u = (url or "").strip()
    u = re.sub(r"^\$\{[^}]*\}", "", u)            # drop `${base}` template prefix
    u = re.sub(r"^[a-zA-Z][\w+.-]*://[^/]+", "", u)  # drop scheme://host
    path, _, query = u.partition("?")
    return path, query


def _file_ext(path: str) -> str:
    m = re.search(r"\.([A-Za-z0-9]{1,6})(?:$|[/?#])", path or "")
    return m.group(1).lower() if m else ""


def _path_runs(path: str) -> frozenset:
    """Boundary-anchored keyword-match tokens: every contiguous run of the path's words, split on
    separators AND camelCase humps. `profileView.do` -> {profile, view, do, profileview, viewdo,
    profileviewdo}, so keyword `fileview` does NOT match (only 'profile'/'view'/'profileview' exist)
    -- unlike a raw substring test where 'fileview' matches 'proFILEVIEW'. `download.php` -> includes
    'downloadphp'; `FileDown.do` -> includes 'filedown'."""
    words = [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", path or "")]
    runs: set = set()
    for i in range(len(words)):
        acc = ""
        for j in range(i, min(i + 6, len(words))):
            acc += words[j]
            runs.add(acc)
    return frozenset(runs)


def _collect_params(finding: Finding) -> set[str]:
    """Parameter names PRECISELY attributed to this endpoint by the detector: the URL query string,
    request_contract query params + body shape, and named path params.

    Deliberately does NOT scan the code snippet: the snippet is a shared context window that can
    contain a NEIGHBOURING endpoint's parameters (e.g. a coupon call sitting next to a file-download
    call), which would mis-attribute file params and false-positive. request_contract already carries
    exactly this endpoint's params."""
    names: set = set()
    md = finding.metadata if isinstance(finding.metadata, dict) else {}

    _, query = _path_and_query(getattr(finding, "extracted_value", "") or "")
    for pair in query.split("&"):
        k = pair.split("=", 1)[0].strip()
        if k:
            names.add(k)

    rc = md.get("request_contract")
    if isinstance(rc, dict):
        qp = rc.get("query_params")
        if isinstance(qp, dict):
            names.update(qp.keys())
        body = rc.get("body")
        if isinstance(body, dict) and isinstance(body.get("shape"), dict):
            names.update(body["shape"].keys())

    idor = md.get("idor_params")
    if isinstance(idor, list):
        for p in idor:
            if isinstance(p, dict) and p.get("type") == "named" and p.get("segment"):
                names.add(str(p["segment"]).strip("{}:"))
    return names


def _role_of(name: str, *, in_context: bool) -> str | None:
    """Classify a parameter into a role. Strong lexicons resolve unconditionally; ambiguous
    parameters resolve only when a download context is already established."""
    n = _norm(name)
    if n in _FILE_ID_PARAMS:
        return "file_id"
    if n in _FILE_NAME_PARAMS:
        return "file_name"
    if n in _FILE_PATH_PARAMS:
        return "file_path"
    if n in _DIRECTORY_PARAMS:
        return "directory"
    if n in _URL_PARAMS_STRONG:
        return "url"
    if in_context:
        if n in _CTX_NAME_PARAMS:
            return "file_name"
        if n in _CTX_PATH_PARAMS:
            return "file_path"
        if n in _CTX_URL_PARAMS:
            return "url"
        if n in _CTX_ID_PARAMS or _looks_like_id(name):
            return "file_id"
    return None


def classify_download_surface(finding: Finding) -> dict[str, Any] | None:
    """Return a download-surface descriptor for an endpoint finding, or None if it is not a
    file-download surface. Pure and defensive."""
    try:
        if not is_replayable_http_finding(finding):
            return None
        raw = getattr(finding, "extracted_value", "") or ""
        path, _ = _path_and_query(raw)
        ext = _file_ext(path)
        runs = _path_runs(path)                       # boundary-anchored keyword tokens

        params = sorted(_collect_params(finding))     # sorted -> deterministic output ordering
        strong_roles = {p: _role_of(p, in_context=False) for p in params}
        strong_roles = {p: r for p, r in strong_roles.items() if r}

        # Boundary-anchored runs, incl. depluralized forms so `/downloads/`, `/attachments/`,
        # `/exports/` match the singular download/attach/export keywords (singular/plural cliff fix).
        runs_kw = runs | {r[:-1] for r in runs if len(r) > 3 and r.endswith("s")}
        segments = [re.sub(r"\.[a-z0-9]+$", "", s.lower()) for s in path.split("/") if s]

        strong_kw = next((k for k in _STRONG_KEYWORDS if k in runs_kw), "")
        weak_kw = next((k for k in _WEAK_KEYWORDS if k in runs_kw), "")
        strong_ext = ext in _STRONG_EXT               # standalone download signal
        any_file_ext = ext in _STRONG_EXT or ext in _SENSITIVE_EXT or ext in _MEDIA_IMAGE_EXT
        # A bare file-collection noun as a WHOLE path segment (/files/{id}, /documents/123) is a
        # download/IDOR surface -- a weak-tier signal like a download keyword.
        file_collection = any(s in _FILE_COLLECTION for s in segments)
        fetch_kw = any(k in runs_kw for k in _FETCH_KEYWORDS)

        # An upload endpoint is the opposite of a download -- never classify it (unless a strong
        # DOWNLOAD keyword is also present, i.e. a combined up/down controller).
        if any(w in runs for w in _UPLOAD_WORDS) and not strong_kw:
            return None

        # A static-asset PATH is only excluded when it carries NO download/fetch signal and NO
        # dynamic params -- `/img/thumb?src=` (proxy) and `/resources/download.do?fileId=` are not
        # static assets.
        is_asset = (bool(_ASSET_PATH_RE.search(path)) and not strong_kw and not strong_roles
                    and not weak_kw and not fetch_kw and not params)
        mechanism = _download_mechanism(finding)

        # Precise param roles (strong lexicons + ambiguous-in-context: name/path/url + selector ids).
        by_role: dict[str, list[str]] = {}
        for p in params:                              # params already sorted -> deterministic
            r = _role_of(p, in_context=True)
            if r:
                by_role.setdefault(r, []).append(p)
        roles = {p: r for r, ps in by_role.items() for p in ps}
        has_url_param = any(r == "url" for r in roles.values())
        weak_signal = bool(weak_kw) or file_collection

        raw_segs = [s for s in path.split("/") if s]
        seg_toks = [_seg_tokens(s) for s in raw_segs]
        # DQ-H05: opt out on a target noun (log/history/hist) only when it is a real sub-token of a
        # MULTI-token segment (a listing endpoint like downloadHistory), NOT a bare substring ('log'
        # in 'catalog') and NOT a standalone segment (/download/log stays a download target).
        nonfile = any(w in runs for w in _NONFILE_WORDS) or any(
            len(toks) > 1 and any(w in toks for w in _NONFILE_FUSED_WORDS) for toks in seg_toks)
        # DQ-H05: a mutation verb governs when it is the HEAD token (deleteDocument) OR the TAIL token
        # (documentDelete -- <noun><verb> RPC naming, pervasive in eGov code), but NOT when the head
        # is a download-intent verb (downloadRegisterForm keeps 'download' as head -> stays a
        # download). A strong download keyword still confirms regardless.
        action = any(
            toks and (toks[0] in _ACTION_WORDS
                      or (len(toks) > 1 and toks[-1] in _ACTION_WORDS and toks[0] not in _DOWNLOAD_HEAD_WORDS))
            for toks in seg_toks
        )

        # Strong static signals suggest a file download / server fetch: a keyword, a strong file
        # param, an office/archive extension, a file-RESPONSE mechanism, or a fetch/proxy keyword +
        # url param (image-proxy SSRF). The mechanism is snippet-based and can bleed from a
        # neighboring call in a minified single-line bundle, so it does NOT count on a mutation-named
        # (action) endpoint -- a strong keyword/param still confirms a combined controller (DQ-H05).
        confirmed = bool(strong_kw or strong_roles or strong_ext
                         or (mechanism and weak_signal and not action)
                         or (fetch_kw and has_url_param))

        # POSSIBLE (it MIGHT serve a file -- lenient): a download/export keyword or a file-collection
        # segment with no strong signal; or a file-response mechanism / url param on a selector-id
        # endpoint. The NAME-based nonfile/action opt-outs suppress the name/keyword weak_signal
        # branch, and (per above) the bleed-prone mechanism branch on an action endpoint; a real
        # fetch/proxy + url param still surfaces.
        possible = (not confirmed) and (
            (weak_signal and not nonfile and not action)
            or (mechanism and bool(by_role) and not action)
            or (fetch_kw and has_url_param))

        if is_asset or not (confirmed or possible):
            return None
        certainty = "strong_signal" if confirmed else "possible"

        risks: list[str] = []
        if any(r in ("file_name", "file_path", "directory") for r in roles.values()):
            risks.append("path_traversal")
        if any(r == "url" for r in roles.values()):
            risks.append("ssrf")
        if any(r == "file_id" for r in roles.values()):
            risks.append("file_idor")
        if not risks:
            risks.append("forced_browsing" if (confirmed and any_file_ext)
                         else "authz_review" if confirmed else "file_download_review")
        risks.sort(key=lambda r: _RISK_ORDER.index(r) if r in _RISK_ORDER else 99)

        confidence = ("high" if (strong_kw and strong_roles) else "medium" if confirmed else "low")

        signals: dict[str, str] = {}
        if strong_kw or weak_kw:
            signals["keyword"] = strong_kw or weak_kw
        if any_file_ext:
            signals["extension"] = ext
        if mechanism:
            signals["mechanism"] = mechanism

        return {
            "is_download": True,  # Legacy classification flag, not a runtime observation.
            "certainty": certainty,
            "proof_scope": "static_download_signals",
            "execution": "unverified",
            "security_impact": "unverified",
            "confidence": confidence,
            "risks": risks,
            "primary_risk": risks[0],
            "risk_severity": _RISK_SEV.get(risks[0], "low"),
            "params": by_role,
            "signals": signals,
            "note": _note(risks[0], by_role, ext, certainty, mechanism)
                    + " Runtime file delivery and security impact are unverified.",
        }
    except Exception:
        return None


def _note(primary: str, by_role: dict[str, list[str]], ext: str,
          certainty: str = "strong_signal", mechanism: str = "") -> str:
    def _p(*roles: str) -> str:
        out: list[str] = []
        for r in roles:
            out.extend(by_role.get(r, []))
        return ", ".join(f"`{x}`" for x in out)

    mech = f" (static response-mechanism clue: {mechanism})" if mechanism else ""
    # A "possible" surface is unverified -- lead with the verify-it-serves-a-file caveat, since a
    # coupon/report/gift "download" may return JSON (not a file) OR a barcode PDF/image (a real
    # arbitrary-file-download / traversal / IDOR surface).
    if certainty == "possible":
        params = ", ".join(f"`{p}`" for ps in by_role.values() for p in ps) or "its parameters"
        risk = {"path_traversal": "path traversal", "file_idor": "IDOR / enumeration",
                "ssrf": "SSRF"}.get(primary, "path traversal / IDOR")
        return (f"POSSIBLE file download{mech} -- coupon/report/gift 'download' endpoints often serve "
                f"a barcode PDF/image. Verify the response is a FILE; if so, test {risk} on {params}.")

    if primary == "path_traversal":
        return (f"File name/path parameter ({_p('file_name', 'file_path', 'directory')}) -> test "
                f"path traversal / arbitrary file read (../../, ..%2f, absolute path, NUL byte).{mech}")
    if primary == "ssrf":
        return (f"URL parameter ({_p('url')}) -> test SSRF: the server may fetch it "
                f"(internal hosts, 169.254.169.254 cloud metadata).{mech}")
    if primary == "file_idor":
        return (f"File-ID parameter ({_p('file_id')}) -> test IDOR / enumeration: increment or "
                f"replace the id to read other users' files.{mech}")
    if primary == "forced_browsing":
        return (f"Static {ext or 'file'} download -> verify server-side authorization; it may be "
                f"reachable without login (forced browsing).{mech}")
    return ("Download surface -> confirm server-side authorization, file-type restriction, and "
            f"rate-limiting.{mech}")


def annotate_download_surfaces(report: Report) -> int:
    """Tag endpoint findings that are file-download surfaces with metadata['download_surface'].
    In place, additive-only; returns the count tagged. Never raises."""
    n = 0
    for f in getattr(report, "findings", []) or []:
        try:
            desc = classify_download_surface(f)
        except Exception:
            desc = None
        if desc:
            md = f.metadata if isinstance(f.metadata, dict) else {}
            md["download_surface"] = desc
            f.metadata = md
            n += 1
    return n


# Console/HTML helpers ------------------------------------------------------------------------

_RISK_LABEL = {"path_traversal": "path-traversal", "ssrf": "SSRF", "file_idor": "file-IDOR",
               "forced_browsing": "forced-browsing", "authz_review": "authz-review",
               "file_download_review": "verify-file-download"}


def risk_label(risk: str) -> str:
    return _RISK_LABEL.get(risk, risk)


def _download_surface_sort_key(item: tuple[Finding, dict[str, Any]]) -> tuple[int, int]:
    descriptor = item[1]
    risk = descriptor["primary_risk"]
    return (
        0 if descriptor.get("certainty") in {"strong_signal", "confirmed"} else 1,
        _RISK_ORDER.index(risk) if risk in _RISK_ORDER else 99,
    )


def iter_download_surfaces(
    report: Report | JournalCommandReport,
) -> Iterator[tuple[Finding, dict[str, Any]]]:
    """Yield existing descriptors without retaining or sorting finding records."""
    for finding in getattr(report, "findings", []) or []:
        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        descriptor = metadata.get("download_surface")
        if isinstance(descriptor, dict):
            yield finding, descriptor


def download_surfaces(report: Report | JournalCommandReport) -> list[tuple[Finding, dict[str, Any]]]:
    """Order static download signals before possible surfaces, then by review priority."""
    return sorted(iter_download_surfaces(report), key=_download_surface_sort_key)
