<div align="center">

<img src="images/main_banner.png" alt="BundleInspector" width="100%">

# 🔎 BundleInspector

### 자바스크립트 속에 숨은 공격 표면을 드러냅니다.

정적 **+** 동적 분석으로 자바스크립트 번들에서 숨겨진 API 엔드포인트, 하드코딩된 시크릿,
내부 도메인, 클라이언트 사이드 우회 지점을 뽑아내는 보안 스캐너 —
모의해커, 버그바운티 헌터, AppSec 엔지니어를 위한 도구입니다.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10-3.13](https://img.shields.io/badge/Python-3.10--3.13-blue.svg)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-0.1.0-brightgreen.svg)](#)
[![Headless: Playwright](https://img.shields.io/badge/headless-Playwright-2ea44f.svg)](https://playwright.dev/)
[![Output: SARIF](https://img.shields.io/badge/output-JSON%20%C2%B7%20HTML%20%C2%B7%20SARIF-orange.svg)](#-무엇을-찾나요)

[English](README.md) · **한국어** · [📖 사용설명서](docs/USER_GUIDE.ko.md)

</div>

---

## ✨ 핵심 기능

- **두 가지 모드** — 라이브 사이트를 `scan`(크롤 → 렌더 → 다운로드 → 분석)하거나, 로컬 번들을 **네트워크 트래픽 없이** `analyze`.
- **깊이 있는 정적 추출** — 숨겨진 REST / GraphQL / WebSocket 엔드포인트(서버사이드 `.do`/`.jsp`/`.php`/`.aspx` 경로 포함), ~100종의 시크릿, 자격증명과 별도 분류되는 클라이언트 공개 provider 설정, 내부·스테이징 도메인, 피처 플래그, 디버그 엔드포인트, 최신 **DOM-XSS/코드인젝션 sink**, 도달 가능성을 구분하는 **confirmed/probable 데이터플로우**, 근거 기반 **파일 업로드 표면**을 템플릿 리터럴·문자열 결합·분기·상수·alias·typed receiver·실용적 호출 흐름까지 따라가며 해석.
- **공격 정찰 기능 내장** — 7가지 고도화: 클라이언트 사이드 접근제어 게이팅, **휴면/은닉 엔드포인트**, 재현 가능한 curl/fetch PoC, IDOR + HTTP 메서드-플립 힌트, SPA 라우트 맵 복원, GraphQL/WebSocket 표면, 그리고 정적 분석은 놓쳤지만 크롤 중 response가 관측된 **런타임 엔드포인트**.
- **기본이 안전** — route/click 탐색이 활성화된 동안 유발된 상태변경 요청은 기본적으로 가로채어 blocked attempt로 기록하고 차단하며, 차단된 시도는 response-observed runtime evidence로 취급하지 않습니다. 도메인별 레이트리밋·적응형 백오프, SSRF·스코프 가드, 시크릿 마스킹도 적용합니다.
- **자원 경계와 회귀 gate** — 필수 Tree-sitter JS/TS/TSX 백엔드, 선택적 Acorn,
  콘텐츠 해시 중복 제거, 재개 가능한 체크포인트, 원격 `scan` 자산 분석의 opt-in
  멀티프로세싱을 제공합니다. 기본값과 로컬 `analyze` 경로는 serial입니다. terminal 수집 손실,
  deterministic cap, 복구 불가능한 resume artifact, 상관분석 truncation은 clean zero가 아니라
  명시적 completeness issue가 됩니다.
- **워크플로에 맞는 리포트** — 단일 파일·오프라인 HTML **대시보드**(기본; 전역 검색,
  first-party focus, 패싯, 드로어, 상관/의존성 그래프, 인쇄, fuzz export), 그리고 JSON과
  **SARIF**(GitHub Code Scanning). HTML은 `file://`로 바로 열리며 자동 브라우저 계약은
  Chromium에서 검증됩니다.

## 🚀 설치

**Python 3.10-3.13** 필요. 헤드리스 스캔에는 Playwright Chromium 바이너리가 필요합니다.

```bash
git clone https://github.com/g2hsec/bundleInspector.git
cd bundleInspector
python -m venv .venv
```

가상환경 활성화 후 설치:

| 셸 | 활성화 |
|---|---|
| **macOS / Linux (bash/zsh)** | `source .venv/bin/activate` |
| **Windows PowerShell** | `.venv\Scripts\Activate.ps1` |
| **Windows cmd** | `.venv\Scripts\activate.bat` |

```bash
python -m pip install -e .
python -m playwright install chromium
```

clean Linux host/container에서는 Chromium OS 의존성도 함께 설치하세요.

```bash
python -m playwright install --with-deps chromium
```

> **Windows PowerShell 5.1**은 `&&`를 지원하지 않으며 `source`는 Unix shell 명령입니다. 각 줄을 따로 실행하세요. `Activate.ps1`이 차단되면("스크립트 실행이 사용 안 함") 세션에서 한 번 `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`를 먼저 실행하세요.

## ⚡ 빠른 시작

```bash
# 라이브 타겟 스캔 — 반드시 스코프 안에서
bundleInspector scan https://target.example.com --scope "*.example.com"

# 로컬 번들 분석 — 네트워크 트래픽 전혀 없음
bundleInspector analyze ./dist

# 단일 파일 HTML 대시보드 생성 (기본 출력 형식)
bundleInspector scan https://target.example.com -f html -o report.html

# CI / GitHub Code Scanning 용 SARIF 출력
bundleInspector scan https://target.example.com -f sarif -o findings.sarif

# job id 로 긴 스캔 재개
bundleInspector scan https://target.example.com --job-id acme --resume
```

## MCP 서버

source checkout에서 선택 의존성을 설치합니다. 먼저 persisted report를 만든 뒤 MCP client가
stdio 서버를 실행하도록 설정합니다.

```bash
python -m pip install -e ".[mcp]"
bundleInspector analyze ./dist --job-id mcp-example
bundleInspector-mcp
```

`--cache-dir`를 생략하면 CLI 기본값인 `~/.bundleInspector/cache`를 공유합니다. scan이 custom
또는 fallback cache를 사용했다면 그 **정확히 같은 cache root**를 서버에 전달해야 합니다.
경로가 다르면 서버가 다른 위치를 검색하지 않고 빈 job 목록을 반환합니다.

일반적인 MCP client 설정은 아래처럼 해당 entry point를 등록하여 host가 scan/analyze 결과를 MCP로
읽을 수 있게 합니다. OS에 맞는 절대 실행 경로와 cache 경로를 쓰고, 기본 cache를 쓸 때는 `args`를
생략합니다.

```json
{
  "mcpServers": {
    "bundleInspector": {
      "command": "/absolute/path/to/.venv/bin/bundleInspector-mcp",
      "args": ["--cache-dir", "/absolute/path/to/.bundleInspector/cache"]
    }
  }
}
```

로컬 stdio 전용 서버는 읽기 전용 도구 `list_jobs`, `get_job_status`,
`get_report_page` 세 개를 공개합니다. report page는 `findings`, `assets`,
`correlations`, `clusters` 중 하나입니다. 또한 `application/json` MIME의
`bundleinspector://jobs/{job_id}` 상태 resource template을 제공합니다. 서버가 반환한 opaque
ID만 허용합니다. scan 시작·취소, report 쓰기, network 제어, raw artifact/config/snippet 반환은
지원하지 않습니다. standalone status는 live in-process queue가 아니라 persisted report에서
계산합니다.

내장 local principal 소유 job만 보이며 ownerless legacy cache entry는 자동 채택하지 않습니다.
read-only는 MCP capability를 뜻하며 filesystem 무쓰기를 뜻하지 않습니다. 최초 초기화 시
cache, `.public-view-key`, lock shard를 만들 수 있습니다.

이 transport에는 protocol 인증이 없으며 client가 실행하는 로컬 process 용도입니다. 별도 인증과
격리 없이 network bridge로 공개하면 안 됩니다. 현재 worktree는 공개 surface를 정확히 3개 tool과
1개 resource template로 유지하면서 **아직 release되지 않은 public-v4 payload contract**를 선택합니다.
모든 direct public DTO는 숫자 `schema_version: 4`를 사용합니다. Report finding row는 운영
트리아지를 위해 effective `severity`, `risk_tier`, `risk_score`를 사용하고 `raw_severity`,
`raw_risk_tier`, `raw_risk_score`, `is_noise`, `confirmed`, `likely_false_positive`를 함께
보존합니다. 각 row는 `tags_total`과 `tags_truncated`를 밝히고 report header는 closed runtime
observation state/reason/HTTP(S)-only request count와 raw-free correlation quality counter를 제공합니다.
Runtime count는 unavailable 상태에서만 `null`이고, not-collected 상태에서는 0이며, 그 밖에는 strict
nonnegative integer입니다. Correlation counter는 closed unavailable 상태에서만 모두 `null`이고
complete/truncated 상태에서는 모든 counter와 산술 불변식이 필요합니다.
Public-v4와 analysis-v7의 모든 count/cardinality는 최대 `9,007,199,254,740,991`인 strict
nonnegative I-JSON integer입니다. Boolean, coercion, 더 큰 Python integer, non-finite value는 wire에서
반올림하지 않고 거부합니다. 이는
public-v3와 byte/semantic 호환을 유지한 것이 아니라 의도적으로 version을 올린 breaking
migration입니다. 이전 version selector, negotiation, fallback, dual-serving mode는 없으므로 pre-v4
cursor를 가진 client는 pagination을 처음부터 다시 시작해야 합니다. FastMCP가 광고하는
`outputSchema`는 계속 `additionalProperties: true`인 generic object이며 client는 direct payload의
`schema_version`으로 계약을 구분해야 합니다. 공개 page는 그 밖의 field allowlist,
revision-bound pagination, 시크릿·URI redaction을 유지합니다. 새 job-list/report-page cursor는
숫자 `schema_version: 4`와 `kind: "jobs"` 또는 `kind: "report"`뿐 아니라 principal, request,
revision, limit, offset에 결속된 signed payload입니다. Limit는 1부터 100까지의 strict nominal
integer만 허용합니다. Boolean, coercion 가능한 숫자, 범위 밖 값은 거부합니다. 이미 request만으로
잘못됐음을 알 수 있는 `request-known-invalid` schema/kind/page-kind/limit/cursor context는 opaque ID 해석, repository 접근,
snapshot 조회·구성 전에 거부합니다.
하위 `list_job_ids` job enumeration 실패는 repository exception이나 path detail을 노출하지 않고 안정된
`resource unavailable` 경계로 정규화합니다. Queue `get_job()`의 `OSError`/`ValueError`도 exception
chaining 없이 같은 고정 경계로 처리합니다. 이는 invalid cursor/page kind/limit의 기존 구체적
validation error를 대체하지 않습니다.
Completeness는 typed reason code와 bounded closed
loss telemetry를 보존합니다. 대시보드 검색·패싯·first-party focus는 rendered artifact에
내장된 모든 finding 위의 브라우저 로컬 view state입니다. 설정된 output threshold는 rendered
copy에서 row를 생략할 수 있지만 canonical persisted report는 변경하지 않습니다. 이 filter
state는 MCP에 전달되지 않으며 MCP는 자체 explicit argument로 canonical report를 읽습니다.
Public tool 결과는 direct public-v4 DTO object를 사용하고 privileged `mcp-ai-1` /
`mcp-ai-error-1` envelope를 사용하지 않습니다.
그래도 cache는 OS 수준의 비공개 신뢰 경계입니다.
[MCP 운영 가이드](docs/USER_GUIDE.ko.md#mcp-서버)와
[저장소 계약](docs/CONFIG_REFERENCE.md#persistent-storage-and-mcp-contract)을 참고하세요.
Public service와 privileged `query_findings` service는 각각 독립된 prepared-snapshot weighted
LRU를 가지며, 각 cache의 상한은 32 entry, prepared row 100,000개, logical prepared data
64 MiB입니다. 실제 report read는 **전체** prepared report snapshot을 원자적으로 admit해야 하므로
한 row만 요청해도 그 snapshot이 어느 상한이든 넘으면 `resource unavailable`을 반환합니다.
준비 전후에는 report HEAD를 인증합니다. 새 process는 같은 authenticated semantic revision에서
cursor-compatible report entry를 한 번 재구성할 수 있지만 revision이 바뀌면 cursor는 stale입니다.
실제 sidecar-free legacy report는 bounded compatibility read만 허용하고 cache하지 않습니다.

Admit된 in-process job-list drain은 immutable snapshot입니다. Cache entry에는 public row byte,
principal-AAD AES-GCM으로 sealed된 job ID, fixed-size keyed HMAC marker commitment만 있고 plaintext
raw job ID나 report-generation token은 없습니다. Continuation마다 반환 예정 row만 즉시 다시
authorize하고 exact marker를 재계산하므로 작업량은 `O(page size)`입니다. 반환 예정 row가 변경,
권한 회수, unseal 실패, tamper 상태이면 fail closed합니다. 무관한 off-page 변경은 admit된 drain을
즉시 stale시키지 않습니다. Cursor-free first page 또는 pagination restart는 전체 descriptor를
새로 probe하여 새 revision으로 변경을 관찰하며, cache entry가 evict된 뒤에는 변경된 descriptor를
가로질러 continuation을 보장하지 않습니다. Public report와 job-list revision은 공개 content hash가
아니라 key와 principal에 결속된 소문자 64자리 hex입니다.

진짜 HEAD-less legacy row 때문에 generation-backed job-list를 admit할 수 없으면 `list_jobs`는 uncached
경로를 사용합니다. Authorized enumeration이 `max_items`를 넘으면 status 작업 전에 거부합니다.
결정적 logical-byte admission은 principal/revision context를 먼저 예약하고, 각 raw job ID는 status를
읽기 전에, 각 canonical public row는 digest/page 작업 전에 charge합니다. 경계와 같은 값은 허용하고
처음 초과하는 지점에서 cache mutation 없이 stable `resource unavailable`을 반환합니다. 이 item/byte
상한은 Python heap이나 RSS 상한이 아닙니다. 따라서 cold first page, restart, continuation은 authorized
set을 다시 열거하고 각 latest legacy report를 다시 parse할 수 있습니다.

Snapshot 구성은 한 candidate의 결정적 encoded material과 secret-pattern 작업이 설정된 logical
limit에 들어갈 수 없다는 점이 확인되는 즉시 중단합니다. 이는 construction/admission bound이지
전체 process RSS를 64 MiB로 보장하는 계약이 아닙니다. 이미 적재된 Pydantic `Report`, repository의
job-ID list, Python/container overhead, cache + candidate + 동시 in-flight footprint의 합은 이
64 MiB 보장 범위가 아닙니다. 별도로 public secret matcher 구성은 deduplicated pattern 최대
4,096개와 각 retained raw pattern + normalized selected mask를 합산한 UTF-8 logical work
16 KiB로 제한됩니다. 주입된 cache limit는 이를 더 낮출 수만 있습니다:
`min(max_items, 4,096)` pattern과 `min(max_bytes, 16 KiB)` work byte입니다. 이 결정적 logical
accounting은 matcher/container heap allocation이나 RSS 상한이 아닙니다.

Public matcher는 URI/text projection 전에 raw/lower/casefold, NFC/NFD/NFKC/NFKD, reversible IDNA,
compressed/exploded IP 표기를 중복 제거해 파생합니다. Retained semantic variant 각각과 그 normalized
selected mask가 동일한 4,096-pattern/16-KiB logical budget을 소비하며 normalization family마다 별도
예산을 받지 않습니다. Canonical 또는 raw-compatible `masked_value`만 신뢰합니다. Arbitrary,
incompatible, near-raw, oversized mask는 고정 `***redacted***`로 fallback하고 거부된 mask 자체도 public
text 어디에 있든 제거합니다. Known-secret replacement는 URI sanitize 전에 실행한 뒤 URI clip 이후
마지막 operation으로 다시 실행합니다. Public text도 sanitize와 truncation 뒤 final pass를 수행하여 NUL
제거, URL normalization, `...` marker가 secret을 재구성하는 경우를 차단합니다. Secret이 아닌
internationalized hostname은 일반 IDNA public form을 유지합니다.

Public job/report selector 해석은 별도 process-local positive-only LRU를 사용합니다. HMAC key는
principal, selector kind, public job ID, optional public report ID를 결속합니다. Value는 matching AAD 아래
raw selector kind와 raw job/report ID를 AES-GCM으로 seal합니다. 기본 hard ceiling은 32 entry와 logical
key+ciphertext 64 KiB이며 주입된 `max_entries`, `max_items`, `max_bytes`가 이를 더 낮출 수만 있습니다.
Exact report selector는 combined job+report entry 하나만 차지하고 job-only entry는 status/latest lookup을
처리합니다. Hit마다 public ID를 constant-time 재계산하고 current job owner를 재인가합니다. Invalid
tag/type/context/transplant 또는 revocation은 entry를 evict하고 stable `resource unavailable`을 반환하며,
exact report generation/storage는 downstream authority로 남습니다. Admit 가능한 동일 cold exact-report
selector는 selector-scoped weak-lock singleflight를 사용하고 다른 selector는 head-of-line block하지
않습니다. Optional sealing RNG, budget 또는 admission 실패는 valid request를 uncached serve합니다.

이 positive-only cache는 persistent하지 않습니다. Unknown 또는 evicted selector와 process restart 뒤의
모든 selector는 full authorized job/report scan을 수행합니다. Active selector set보다 capacity가 작으면
thrash와 bounded per-call rebuild가 발생할 수 있으므로 universal one-build 보장은 없습니다. 64 KiB
logical cap은 enumeration list, in-flight work, Python heap/overhead, RSS를 포함하지 않습니다. 별도로
cursor-free first page/restart `list_jobs`는 `materializes every visible status` 동작을 유지하고 각 latest
report를 한 번 authorize/parse할 수 있습니다. 위에서 설명한 `O(returned page)` reauthorization/marker
check는 admit된 job-list snapshot의 continuation에만 적용됩니다.
Public URI path는 고정 `[local-resource]` 또는 `/[resource]` token으로 축약되고 privileged
free text의 로컬 경로도 같은 고정 token을 사용합니다. 따라서 경로 동일성은 후보 검증 가능한
fingerprint가 아니라 opaque object reference로만 연결합니다. Privileged envelope를 내보내기
전에 모든 중첩 string value와 mapping key는 credential 및 local-path redaction의 고정점이어야
합니다. 명시적으로 승인된 `get_source_slice`의 `text` 필드만 bounded slice 안에서 의도적으로
공개된 local path를 유지할 수 있으며, 이 예외도 credential redaction을 우회하지 않습니다.
Path classifier는 완전한 HTTP(S) 또는 protocol-relative URL을 하나의 원자적 값으로 보존합니다.
Replay 가능한 HTTP request를 canonicalize할 때는 query나 fragment가 제거될 수 있지만,
client-route inventory는 `#/admin`, `/admin#settings`, `/search?tab=admin` 같은 hash route와
query/fragment 포함 route identity를 보존합니다. Generic URI scheme으로 해석되는
`abcD:/...` 같은 모호한 형식과 유효한 route와 충돌하는 대소문자 무시 macOS
`/users/...` alias는 문서화된 정밀도 한계로 남습니다.

### Privileged AI 및 Burp 협업 (opt-in)

더 깊은 AI 분석이 필요하면 별도 default-off `bundleInspector-mcp-privileged` stdio 서버가
저장된 원격/로컬 report에 대해 `get_capabilities`와 12개 grant-gated passive evidence 도구,
즉 base 도구 13개를 등록합니다. 별도 collaboration grant를 추가하면 비권한 target handoff,
append-only 외부 관찰, revision 고정 재조회, feedback overlay를 위한 도구 6개가 추가됩니다.
따라서 완전히 활성화된 privileged process는 도구 19개를 공개하지만, 실제 사용 가능한
grant-gated 도구는 signed startup profile이 계속 제한합니다.

Installed-artifact privileged smoke는 default-off startup의 fail-closed, 등록·광고된 정확한
nonduplicate 19개 이름, 대표 read-only chain인 `get_capabilities` ->
`list_authorized_analyses` -> `get_analysis_manifest` -> `get_collaboration_manifest`를
검증하며 text/structured parity와 protected-data 부재도 확인합니다. 19개 handler 전체의 exhaustive
coverage는 별도 source-level contract matrix가 소유합니다. Installed smoke가 모든 handler를
호출했다는 의미는 아닙니다.

`query_findings`는 정확한 `is_noise`, `confirmed`, `likely_false_positive` 상태로 필터링하며
effective severity/risk를 필터와 정렬에 사용하고 raw 값을 함께 반환합니다.
Privileged projector도 같은 semantic secret candidate와 mask-compatibility rule을 사용하며 retained
pattern 4,096개와 logical pattern+mask work 16 KiB를 고정 hard ceiling으로 적용합니다. 어느 경계든
초과하면 원문을 반영하지 않는 privileged projection error로 실패합니다. Known-secret expansion은 각
scalar field의 선언된 output ceiling을 forward bound로 받고, source-slice replacement는 final byte clip과
truncation marker 전에 candidate의 UTF-8 output ceiling을 받습니다. 이는 결정적 transformation
bound이지 matcher/container heap 또는 process RSS 보장이 아닙니다.
모든 privileged tool call은 canonical-equivalent JSON text와 `structuredContent`를 top-level
`mcp-ai-1` success 또는 `mcp-ai-error-1` error envelope로 반환하고, error는 MCP
`isError=true`입니다. 정적 `bundleinspector://capabilities` resource만 의도적인 예외로 direct
capability document를 유지합니다. Capability negotiation은 `mcp-ai-analysis-7`(analysis-v7)과
collaboration-v2 data contract를 광고하며 passive projector revision은
`passive-privileged.v7`입니다. Analysis-v7은 language hint로 추정하지 않고 저장된
실제 parser backend를 보고하며, closed correlation-quality telemetry, aggregate provenance의
available/truncated/unavailable 상태, projected tag loss와 전체 canonical tag 대상 필터링을
제공합니다. Privileged runtime feature availability는 closed state/reason 쌍만 제공하고 public-v4의
`observed_request_count`는 제공하지 않습니다. Client는 이 필드가 없다는 사실로 count를 추론하면 안
됩니다. Request-contract structural header/query/body name은 name-aware sanitization을 사용합니다.
일반 name은 typed slot을 유지하지만 name 안에 포함된 detected secret은 mask되어 wire에 들어갈 수
없습니다. 모든 material analysis claim에는 analysis/projection
revision과 scoped evidence digest에 결속된 typed `EvidenceRef`가 있으며, 필요한 경우 finding,
asset, coordinate subject도 포함합니다. 이 reference는 claim 옆에 반환되는 비권한 인용값이지
별도 resolver handle이 아닙니다. Host는 추론하거나 근거를 인용할 때 반환된 reference를 그대로
보존해야 합니다. 이는 이전에 append된 validation event ID를 담는 collaboration
`cited_evidence_refs`와 다른 계약입니다. Reason code, analysis stage, completeness issue/capped-pass identity,
neighborhood edge type, provenance kind/attribute는 닫힌 schema vocabulary이며 unknown 값이나
component와 맞지 않는 치환은 fail-closed입니다.

복구 가능하게 bounded된 list/completeness/graph/request/flow/handoff/evidence view는 exact total과
signed continuation을 제공합니다. Count 한도로 잘린 page는 계속 요청 capacity를 채웁니다. 반면
byte-aware producer 8개(`query_findings`, `get_completeness`, `get_provenance`,
`get_correlation_neighborhood`, `get_request_contract`, `get_collaboration_manifest`,
`query_validation_evidence`, `get_feedback_overlay`)는 최종 DTO가 96 KiB 이하가 되는 결정적 최대
prefix를 고릅니다. Byte 한계 때문에 미반환 row가 남은 채 요청 count를 채우지 못한 truncated
page는 signed cursor가 실제로 전진하고 canonical payload가 64 KiB 이상 96 KiB 이하일 때만
wire가 허용합니다. Terminal page와 count를 채운 page는 더 작을 수 있습니다. Graph cursor는
실제 node 우선, 이후 edge prefix만큼 전진합니다. Truncated
source slice는 의도적으로 continuation이 없습니다.
Privileged wire는 별도로 canonical tool data를 128 KiB에서 preflight하고 완전한 host-visible
`CallToolResult`가 256 KiB를 넘으면 fail-closed합니다. Capability negotiation은
`PRIVILEGED_EFFECTIVE_LIMITS.combined_read_payload_bytes`의 default와 hard maximum을 모두
`262144`로 광고합니다.

닫힌 capability document는 이제 `mcp-ai-capabilities-2`이며, 이 미출시 계약에는 v1 selector,
negotiation, fallback, dual serve가 없습니다. Public/future profile의
`source_artifact_plaintext_bytes_max`, `source_authority_aggregate_scan_bytes_max`,
`normalized_source_lines_max`는 `null`이고, normative disclosure profile은 candidate 20개,
never-full budget default 10%/64 KiB와 hard 20%/256 KiB, outstanding plan 1/4개, TTL
30/60초이며 각 budget profile은 `percentage_rounding="floor"`와
`combination="minimum"`을 명시합니다. 실제로 제공되는 privileged profile은 exact source artifact당 64 MiB, authority
aggregate scan 64 MiB, normalized line 1,000,000개, candidate 20개, `never_full=true`인 10% 및
64 KiB cap, outstanding plan 1개, TTL 30초를 광고하며 default와 hard 값이 같습니다.

`PERF-003: NOT_MET`은 정식 `G2`/`G8` release blocker로 남아 있습니다. 현재 단일-envelope
AES-GCM reader와 전체 line index는 100 MiB artifact에서 16 KiB bounded-range read를 additional
RSS 32 MiB 이하로 제공하지 못하며, provider access 전에 64 MiB source ceiling을 강제합니다.
Chunk-authenticated range store, authenticated index, range-provider API, RSS/read-byte 측정 gate가
아직 필요합니다.

비페이지형 analysis manifest는 정확한 `rule_identities_total`, 그 값과 일치하는
`rule_identities_truncated`, 그리고 1,000개 및 96 KiB producer target을 모두 지키는 정렬·중복 제거
prefix를 반환합니다.

Request-contract field selector는 서로 다른 bounded name을 최대 200개 포함하고, 200개
header/query name과 50개 body field source cap을 적용하기 전에 정확한 redacted projected
name과 대조합니다. 따라서 명시적으로 고른 뒤쪽 field가 무관한 global prefix 뒤에서 사라지지
않습니다. Unfiltered cap, detector가 제공한 upstream loss, first-100-note 정책은 서로 독립적인
source-loss fact입니다. 각각 `REQUEST_CONTRACT_NAME_LIMIT`,
`REQUEST_CONTRACT_SOURCE_LIMIT`, `REQUEST_CONTRACT_NOTE_LIMIT`을 사용하며, upstream
`notes_truncated=true`는 현재 보이는 note가 local cap을 넘지 않아도 true로 보존됩니다. 하나라도
있으면 page continuation과 독립적으로 outer total이
`REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED` unknown이 됩니다.

Source disclosure는 서로 다른 server-issued anchor만 받습니다. Production generation-aware report에
`SECRET` finding이 하나라도 있으면 raw-free이며 report 인증을 통과한 source redaction authority가
필수입니다. Secret finding이 없는 report에는 authority가 필요하지 않습니다. Legacy authority 누락,
인증 실패, tamper, source evidence ambiguity가 있으면 source가 unavailable이 됩니다. 이 경우 anchor를
발급하지 않으며 이미 발급된 anchor나 plan도 reservation 또는 commit 전에 fail-closed합니다.
Finding은 exact `(file_url, original file_hash)`와 `(asset.url, asset.content_hash)` 쌍으로
authenticated report asset 정확히 하나에 대응해야 하며, 0개 또는 여러 개가 일치하면 거부됩니다.

현재 v4(`BISA4`) anchor는 nonce가 매번 달라지는 AES-GCM authenticated opaque token입니다. 암호화된
payload는 passive principal/policy, raw job scope, normalized-hash content family, 인증된 asset byte
size, finding line, 선택적 opaque asset reference, authority-bound analysis/projection revision과 keyed
source revision에 결속됩니다. Raw job, artifact hash, size, payload는 token에서 읽을 수 없습니다.
Legacy `BISA3` anchor는 거부됩니다. 반환된 source slice의 `EvidenceRef`는 같은 finding/asset subject와
byte coordinate를 반복합니다. Exact replay와 same-key restart는 이 subject를 보존하고 tamper 또는
tuple drift는 공개 전에 실패합니다. 명시적인 asset 없는 direct-engine compatibility 경로는
`asset_ref=null`을 유지합니다.

Production source read는 existing-only, non-creating, non-migrating이며 exact raw job에 한정됩니다.
Plaintext artifact metadata를 따르거나 다른 authorized job으로 fallback하지 않습니다. Reader는 예상된
bounded sealed-envelope size만 허용하고 `BIC1` AES-GCM 인증, 복호화된 byte size, normalized SHA-256을
검증합니다. `plan_source_disclosure`와 `get_source_slice`에서는 마지막 artifact-provider await 뒤
reservation 또는 commit 직전에 grant를 다시 인가하고 canonical finalization을 요구하며, loader가
지원하면 exact storage generation을 비교하고 전체 authority-bound `AnalysisRef`를 재계산합니다.
39-case Phase-B matrix가 이 경계와 거부 시 ledger 불변성을 고정합니다. Authority
recovery와 disclosure는 strict normalized-UTF-8 coordinate 계약 하나를 공유합니다. CRLF, lone CR, LF,
U+2028, U+2029가 동일하게 line을 전진시키며 byte cap은 UTF-8 scalar 일부를 공개하지 않습니다.
복구된 raw value는 request-local이고 canonical report, audit log, disclosure/collaboration journal,
public MCP output에는 이 흐름의 raw secret이 남지 않습니다.

보안 개선 상태: **현재 저장소 구현에서 REMEDIATED이며 명시된 범위로 repository-tested**입니다.
이전에 재현된 `VAL-039` **percent-encoded partial-slice**와
**form-urlencoded plus full-slice** 경로는 이제 original-byte provenance, protected-interval mask,
final fixed-point output 검사를 사용하는 bounded transform-aware matcher를 통과합니다.
Upper/lower/mixed/deeper percent encoding, UTF-8 encoded value, form `+`, exact/+1 work limit,
partial cut, 실제 RuleEngine -> service -> FastMCP 경로가 검증됩니다. 이는 한정된 구현 결과이며 임의
application에 알려지지 않은 encoding 또는 credential pattern이 절대 없다는 주장이 아닙니다.

Generation-aware canonical report는 JavaScript cooked string과 static composition evidence에
`SourceRedactionAuthorityV2`를 사용합니다. Authority는 raw-free이며 credential이나 raw credential의
SHA-256을 저장하지 않습니다. 대신 domain-separated keyed authentication이 decoded-value coverage를
normalized-UTF-8 identity/string-escape/template-escape span으로 매핑하는 ordered,
multiplicity-preserving recipe를 보호합니다. Recovery는 exact authenticated artifact를 다시 읽고 recipe를
재생하여 request-local replacement와 normalized content family별 protected interval을 만듭니다. Slice가
이 interval과 겹치면 transform matching보다 먼저 mask합니다. Content family 누락, malformed recipe,
authentication failure, 지원되지 않는 cooking mode, artifact 복구 실패는 ledger mutation 없이 source
disclosure unavailable로 처리됩니다.

Generationless direct/custom compatibility 경로에는 authenticated persisted recipe plane이 없으므로 더
좁은 계약이 적용됩니다. 실제 RuleEngine SECRET의 `static_composed=true`, present marker의 ill-typed
`static_composed`, 또는 이 경로에서 복구할 수 없는 exact/subclass v2 authority가 있으면 anchor
resolution, provider read, reservation, commit 전에 source access를 거부합니다. Missing/`false` marker는
legacy contiguous raw secret과 검증된 single cooked literal에만 호환성을 유지합니다. Custom caller는
composed secret에 이 호환성을 사용하거나 generation-aware persisted 경로와 같다고 판단하면 안 되며,
모호한 custom provenance는 fail closed해야 합니다.

Canonical stored report는 static, manifest, manifest-only attribution을 조정하는 데 필요한 deterministic
full asset discovery provenance를 보존합니다. Public MCP는 이 내부 provenance 대신 sanitized summary를
반환합니다. Privileged analysis-v7도 closed, bounded, redacted provenance projection과 명시적인
availability/truncation 상태만 반환합니다. 두 MCP surface 모두 internal source authority, raw stored
path/header/credential을 노출하지 않습니다. HTML dashboard는 finding-aware decoded provenance를 사용해
cooked JavaScript literal, static concatenation, template, repeated/reversed span, noncontiguous composition
evidence를 sanitize합니다. Dashboard는 self-contained offline `file://` artifact 하나이며 32 MiB embedded
data threshold는 telemetry일 뿐 report 크기가 server를 시작하지 않습니다.

Maintained operational certificate는 같은 53개 committed case를 direct engine과 4개 local 및 4개 real
loopback remote shard로 실행하고 discovery order를 뒤집어 두 번 반복합니다. Semantic parity,
completeness/correlation quality, static/manifest/manifest-only discovery, authenticated repeated
persistence, sanitized `Report` payload equality, trusted
`dashboard_join_context` structure를 확인합니다. `PublicReportProjector`,
`PrivilegedAnalysisProjector`, `DashboardReporter`는 실행하지 않으며 dashboard/public/privileged MCP
동작은 separate synthetic/contract tests로 검증합니다. 이는 53-case dashboard/MCP end-to-end
certificate가 아닙니다. **현재 full operational gate는 repository-tested PASS**입니다. 190.38초에
53 case, 2,765 adjudicated prediction과 383 unadjudicated finding(총 3,148)을 실행했습니다. 네 shard는
각각 1,228 / 780 / 537 / 603 finding이며 두 discovery order, 8 local + 8 actual real-loopback remote
persisted report로 구성됩니다. 16개 lane 모두 direct/local/remote semantic SHA-256
`e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717`을 공유합니다.
383 unadjudicated finding은 labeled FP/FN denominator 밖에 있으며 zero-FP 근거로 승격하지 않습니다.
따라서 이 gate는 committed fixture의 parity를 증명할 뿐 보편적인 precision, recall, exploitability를
증명하지 않습니다.
이 loopback gate는 `use_headless=False`를 사용합니다. 해당 pytest node는 complete pytest suite와
CI branch-coverage command에서 항상 선택됩니다. `no_cover` marker는 wall-clock에 민감한 call phase의
coverage tracing만 일시 중지하며 test를 skip하지 않습니다. 따라서 그 call path는 aggregate coverage
percentage에 기여하지 않습니다. Headless Chromium, public Internet, external target, Claude Desktop,
Burp, production model quality는 검증하지 않습니다.

Plan은 anchor별로 전체 승인 또는 전체 거부하고, 선택적 safe-token
`purpose_code`를 idempotency와 audit identity에 포함하며, 암호학적으로 무작위인 opaque plan
ID를 반환합니다.
Candidate의 `max_utf8_bytes`는 raw interval과 redaction 후 UTF-8 output을 모두 제한하고,
merge된 item은 모든 기여 candidate 중 가장 작은 cap을 사용합니다. JSON Schema는 별도로
`text`를 16,384 character로 제한하고 runtime은 UTF-8 encoding을 16,384 byte로 제한합니다.
Redaction 후 clipping이 발생하면 `truncated=true`이고, raw byte 좌표는 durable cumulative
unique-byte budget에 실제로 charge된 좌표를 유지합니다. Keyed `scoped_digest`는 공개
source-content hash가 아닙니다. Rejected anchor reason은 `INVALID_SPAN`,
`PER_CALL_LIMIT`, `BUDGET_EXCEEDED`만 허용됩니다.

크기가 `N` byte인 immutable asset에 shipped runtime은 정확한 default family budget
`max(0, min(64 KiB, N//10, N-1))`을 사용합니다. Contract는 별도로 gate되는 hard profile
`max(0, min(256 KiB, N//5, N-1))`도 인식하지만 이 server는 이를 내보내지 않습니다. 따라서
non-empty asset budget은 전체 asset 크기에 도달하지 않습니다. Cancel replay는 전용 keyed
digest를 통해 원래 plan과 정확한 idempotency key에 결속되고 key가 바뀐 replay는 fail-closed입니다.
Replay state는 원래 plan expiry(최대 60초)까지만 유지되며 committed charge는 만료되지 않습니다.
Plan의 `reserved_bytes`는 해당 plan에서 아직 commit되지 않은 interval의 unique union일 뿐이며
전역 committed interval이나 동시 reservation과 겹칠 수 있으므로 전역 charge에 더하면 안 됩니다.
`remaining_bytes`가 모든 live reservation과 commit을 반영한 authoritative 전역 잔여량입니다.
Sealed disclosure ledger는 nonblocking process-lifetime exclusive sibling lease도 보유합니다.
Contention, fork-child reuse, 지원되지 않는 Windows remote storage, WSL `9p`/`drvfs` shared
path는 fail-closed입니다. Native local Windows 및 native POSIX/WSL filesystem은 OS lock
lifetime을 사용하므로 explicit close 또는 process exit 때 lease가 해제됩니다.

Runtime evidence는 `runtime-observation-marker-v2`와 evidence version 2를 사용합니다.
`collected`, `partial`, `not_collected`를 구분하고 malformed/unsupported/integrity-invalid telemetry는
`collector_telemetry_invalid`, bounded retention overflow는 partial 상태의
`headless_runtime_observation_limit`으로 보고합니다. `request_blocked`는 시도됐지만 dispatch되지
않은 request이며 response observation이 아닙니다. HTTP evidence는 response 부재, auth outcome,
redirect, client/server error, success를 구분하고 WebSocket evidence는 request sent, handshake
confirmed, frame, socket error를 별도로 구분합니다. Canonical `observed_request_count`는
response-observed HTTP(S) request만 세며 privileged manifest는 availability state/reason만 공개하고
count나 관측 URL은 공개하지 않습니다.
Collaboration이 비활성이면 external validation reason은
`collaboration_tier_not_enabled`입니다. Tier가 활성화됐지만 해당 analysis journal에 evidence가
없으면 `collaboration_evidence_not_collected`이며, host는 validation을 available로 간주하지
말고 `get_collaboration_manifest`와 `query_validation_evidence`로 이동합니다.
Collaboration handoff, evidence append, feedback append 쓰기는 locked journal update 안에서 정확한
typed result를 preflight합니다. 결과가 96 KiB producer target을 넘으면 journal 변경 전에
`BUDGET_EXCEEDED`를 반환하므로 subject 또는 observation batch를 줄여 다시 요청해야 합니다. Journal
write와 그보다 앞선 audit intent는 durable하지만, commit 후 audit-success record는 별도 sidecar
transaction입니다. 따라서 journal의 idempotent mutation이 commit된 뒤 audit 실패가 error로 보일 수
있으며, durable outbox/shared transaction은 후속 과제로 남습니다.

**Burp MCP를 연결하면 열리는 것 — 능동적 체인 추적(active chain-tracing).** BundleInspector의
report를 MCP로 공개하고, *동시에* 독립적으로 등록된 **Burp MCP**를 같은 host(예: Claude
Desktop)에 연결하면, AI는 두 MCP를 엮어 host가 매개하는 반복적 **능동적 체인 추적** 루프를
구성할 수 있습니다. 정적 BundleInspector finding에서 출발해, Burp가 인가된 타겟을 상대로 수행한
라이브·in-scope 관찰로 피벗하고, 그 관찰을 immutable append-only evidence로 다시 append한 뒤,
정적+런타임이 결합된 체인을 재조회하여 다음 단계를 이끕니다. 일회성 report가 정적 근거와 실제
타겟 동작을 오가는 능동적 조사로 바뀝니다. '능동적' 작업 — 즉 라이브 타겟 트래픽 — 은 항상 host
통제 하의 Burp가 수행하며, BundleInspector 자체는 Burp/타겟 I/O를 전혀 하지 않고 bounded
evidence를 제공·기록만 합니다(아래 경계 참고).
이는 조건이 갖춰졌을 때의 의도된 workflow입니다. Repository mock은 특정 Claude Desktop build,
설치된 Burp MCP, live target과의 상호운용성을 인증하지 않습니다.

이 서버는 인증된 startup profile과 전용 key를 모두 제공하기 전까지 비활성입니다.
`bundleInspector-mcp-config`로 key를 만들고 payload를 서명한 뒤 privileged entry point를
실행합니다.

```bash
bundleInspector-mcp-config init-key --key /private/bundleinspector-mcp.key
bundleInspector-mcp-config sign --key /private/bundleinspector-mcp.key \
  --input /private/privileged-payload.json --output /private/privileged.json
bundleInspector-mcp-privileged --config /private/privileged.json \
  --config-key /private/bundleinspector-mcp.key
```

Startup schema는 `bundleinspector.privileged-startup/v2`만 허용합니다. Sign helper는 각 exact
`report_id`를 owner-authorized authenticated report snapshot으로 읽은 뒤
`dashboard_analysis_ref`와 `expected_analysis_revision`을 파생해 caller 입력을 덮어쓰며,
collaboration에도 같은 commitment를 복사합니다. `report_id: null`에는 두 commitment가 없고 deep
access selector로 사용할 수 없습니다. Schema v1은 `startup payload schema v1 is unsupported;
re-sign the profile using v2`라는 고정 안내로 거부합니다. 같은 report ID 아래 semantic content를
교체하면 profile을 다시 서명할 때까지 해당 binding은 unavailable입니다.

저장되는 top-level key domain은 다섯 개입니다. Job별 `.checkpoint-key`, artifact root별
`.artifact-key`, job별 `.report-head-key`, cache-root `.public-view-key`, 별도 privileged
`--config-key`이며 서로 바꿔 쓸 수 없습니다. Startup key에서 파생되는 runtime subkey 다섯 개는
추가 stored domain이 아닙니다. Current report write는 payload -> authenticated exact-report HEAD ->
authenticated latest-report HEAD 순서로 commit하고 read는 HEAD를 인증한 뒤 parse 전에 64 MiB
상한을 강제합니다. HEAD가 남아 있는데 `.report-head-key`를 잃거나 교체하면 fail-hard이므로 정확한
key를 복원해야 하며 migration을 위해 임의 생성하거나 HEAD를 삭제하면 안 됩니다. `BICP1`
checkpoint 암호화, `BIC1` artifact payload 암호화, report-HEAD 인증, report/MCP redaction은 서로
다른 통제입니다. `BIC1` AES-GCM과 path-name AAD는 JS/AST/source-map payload에만 적용됩니다.
Asset metadata is not `BIC1`-encrypted or authenticated: `redact_tree`를 적용한 sanitized plaintext
JSON입니다. Writable payload와 metadata access는 artifact root별 `.artifact-key` generation lease를
공유합니다. Metadata는 8 MiB(8,388,608 bytes) symmetric read/write admission을 적용하고 read에서
model validation을 수행하며 encrypted-entry migration/preflight에서 제외됩니다. Exact limit is
accepted; `+1`은 before any target write 시점에 `ValueError`를 냅니다. Artifact root를 private
local trust boundary로 취급하십시오.

**Artifact recovery and lease boundary.** JS/canonical-AST/source-map plaintext write/read는
67,108,864-byte limit에서 symmetric하며 sealed reader는 정확한 plaintext 크기와 32-byte `BIC1`
envelope overhead만 허용합니다. Exact limit is accepted이고 `+1`은 `ValueError`를 내며 no target
상태를 유지합니다. Missing key 상태에서 empty cache나 fully valid legacy plaintext는 bounded
검증 후 key를 만들고 migrate할 수 있습니다. Unverified sealed, invalid, oversized, unsafe
candidate는 `ArtifactKeyUnavailableError`와 no key or payload mutation으로 fail closed합니다.
Existing key가 있으면 invalid existing entries는 변경 없이 isolate되고 unrelated cache work는
writable합니다. Known-plaintext recapture는 requested same-SHA path만 repair합니다. Portable
casefold alias는 startup/live access에서 `ArtifactPathAliasError`로 거부되고 deep JSON
`RecursionError`는 `ValueError`로 normalize됩니다. 모든 live writable access는 exact 32-byte disk
key를 읽고 in-memory generation과 `compare_digest`한 뒤 access/mutation합니다.

Single `.artifact-key` generation lease는 writable store, cleanup, writable `ArtifactStore` read를
serialize합니다. Real subprocess가 contention, release, commit, readback을 증명합니다. Pre-set
cancellation은 lease entry 전에 `AtomicRepairCancelledError`를 내지만, 그 precheck 뒤 OS file-lock
call에서 이미 block된 thread는 token으로 interrupt할 수 없습니다. `ExistingArtifactReader`는
direct bounded path에서 mutation-free이며 outside the lease입니다.

Post-fix scanner replay의 3,227,780-byte TypeScript source는 68,141,120-byte canonical AST를
만듭니다. First run과 resume 모두 retryable `ast_persistence_failed`(`retryable=true`)를 반환하고
checkpoint `normalize`/partial, `parse_complete_assets=0`, `ast_hash=null`, no AST target을
유지하며 no `AtomicReadLimitError` or hard crash입니다. AST/metadata limit는 full serialization
뒤 검사되므로 stored readability만 보장하며 parser/redaction/serialization peak allocation은
보장하지 않습니다. Single lease 때문에 multi-SHA throughput may be lower이고 no throughput or
p95 benchmark입니다. OS-lock wait, full-directory portable-alias scan, cleanup duration은 no fixed
work/time bound이며 hostile namespace replacement는 cooperative threat model 밖입니다.
[storage key contract](docs/CONFIG_REFERENCE.md#storage-key-domains-encryption-and-redaction)을
확인하세요.

**Checkpoint durability와 aggregate limit.** 원격 `scan`과 로컬 `analyze`는 완료된 work attempt
수가 `1, 2, 4, ...`일 때 full-state checkpoint를 쓰고, 더 최신 progress가 남으면 ordinary
terminal residual snapshot 하나를 추가로 씁니다. 실제 checkpoint writer가 있을 때만 schedule을
만들며, await한 durable write가 성공한 뒤에만 acknowledge합니다. Writer 또는 checkpoint
oversize failure는 exact error를 전파하고 acknowledge하지 않으며 prior in-memory/on-disk
checkpoint를 보존합니다. Ordinary item failure는 terminal snapshot에 반영하지만 hard process
death에서는 checkpoint flush를 강제하지 않으므로 재시작 때 non-durable suffix를 replay합니다.
이는 `O(N log N)` serialization-work 상한일 뿐이며 speedup, `O(N)` 보장, unlimited-scale
주장이 아닙니다.

현재 checkpoint schema v2는 captured/inline JavaScript body를 authenticated content-addressed
artifact store로 옮기고 닫힌 `JSReferenceBodyRef v1` `body_ref` descriptor만 기록합니다. Legacy
checkpoint schema v1은 raw `captured_content` 또는 `inline_content`를 계속 읽을 수 있습니다.
v1은 `body_ref`를 거부하고 v2는 두 raw-body field를 거부합니다. Body plaintext limit, complete
authenticated checkpoint envelope limit, complete serialized persisted report limit은 서로
독립적인 64 MiB(67,108,864 byte) 경계입니다.

Body externalization은 body-driven checkpoint overflow만 해결합니다. Finding, provenance, line
map, source map, stage state, complete report는 계속 materialize되며 non-body aggregate가
checkpoint envelope 또는 persisted report 경계를 넘으면 fail-closed입니다. Sharding이나 silent
truncation이 없고 arbitrary-scale 보장도 없습니다. 별도의 4,096-finding threshold는
source-disclosure authority admission에만 적용되며 finding/report/dashboard/MCP cap이 아닙니다.
Serialized envelope가 맞으면 4,097-finding report도 유효하지만 source-disclosure authority는
unavailable입니다.

Final report persistence가 실패하면 반환 artifact는 `report_persistence_failed`를 가진 partial
presentation-only 상태이고 dashboard/MCP join reference와 새 canonical/exact report가 없습니다.
Prior authenticated report payload, exact/latest HEAD, report-key state는 변경되지 않습니다.

**두 MCP를 한 host에 연결.** 이미 설정된 Burp MCP *옆에* privileged 서버를 등록하여 host가 두
세션을 모두 소유하게 합니다 — BundleInspector는 Burp를 탐지하거나 실행하지 않습니다.

```json
{
  "mcpServers": {
    "bundleInspectorPrivileged": {
      "command": "/absolute/path/to/bundleInspector-mcp-privileged",
      "args": [
        "--config", "/private/privileged.json",
        "--config-key", "/private/bundleinspector-mcp.key"
      ]
    },
    "burp": {
      "command": "<existing Burp MCP command>",
      "args": ["<existing Burp MCP arguments>"]
    }
  }
}
```

대시보드는 canonical sanitized-report JSON island와 derived view-model JSON island를 내장하고
두 island에 동일한 unkeyed SHA-256 content binding을 둡니다. Browser code는 render 전에 이를
재계산하여 binding 누락, mixed pair, 한쪽만 손상된 경우를 탐지합니다. 이는 consistency check일
뿐 signature, authenticity proof, tamper-proof 경계가 아니며 두 island와 binding을 함께 다시 쓴
coordinated rewrite는 탐지하지 못합니다. 비권한 AI analysis/finding reference는 owned canonical final
report가 성공적으로 persist된 뒤에만 provision됩니다. Persistence failure와 ownerless output은
presentation-only이며 reference가 없습니다. 현재 search/facet selection은 browser-local이라
persist되거나 MCP로 전달되지 않습니다. Reference는 revision에 결속되고 legacy, stale,
presentation-only conversion에는 없습니다. `convert`는 입력에 들어 있던 join context도 폐기하고 새 context를
발급하지 않으며 reference는 raw report/job/finding ID에서 파생하지 않습니다. Host
model이 reference를 해석하고 체인 추적 루프를 구동합니다: (1) `analysis_revision`을 고정, (2) explicit argument로 bounded
context/source/request/flow/provenance evidence 조회, (3) `create_validation_handoff` 호출 —
자격증명·실행권한·Burp 서버/도구 이름 없이 target·subject binding만 반환, (4) host가 독립적으로
인가된 Burp MCP를 호출, (5) bounded 결과만 `append_validation_evidence`로 복사, (6) 새 evidence
revision을 재조회하고 필요하면 인용된 `supports | refutes | inconclusive` feedback overlay를
append/조회.
대시보드는 계속 self-contained `file://` artifact이며 report 크기 때문에 어느 stdio server도
자동 기동되지 않습니다. Host가 configured process를 명시적으로 실행해야 합니다.

**경계 — 의존하기 전에 반드시 확인.** BundleInspector는 Burp나 target을 직접 호출하지 않으며
host의 model/client가 AI reasoning을 제공하고 두 MCP session의 tool 선택·순서·사용자 승인을 소유합니다.
어느 BundleInspector MCP server도 LLM을 내장하거나 scan/re-scan을 시작하거나 다음 tool을
선택하지 않습니다. Stock-host import는 `caller_asserted_unverified` /
`comparison_unavailable`이며 detector finding·점수를 덮어쓰지 않고, Burp producer 인증, response
동일성 증명, coordinator-attested **A2 active 실행**(별도의 아직-비활성 tier)을 제공하지 않습니다.
Deterministic BundleInspector 계약과 원격/로컬 결과의 mock host-mediated chaining은 구현되어
repository에서 검증됐지만, A2 active tier 자체는 현재 disabled이며 구현되지 않았습니다. 실제
설치된 Burp MCP와 그 live tool schema, Claude Desktop 동작, 인가된 라이브 타겟은 external
certification gate를 실행하기 전까지 `NOT_ASSESSED`입니다. Mock round trip을 그 인증으로
간주하지 마세요. 자세한 절차는
[privileged 협업 workflow](docs/USER_GUIDE.ko.md#privileged-ai-및-burp-협업)를 참고하세요.

## 현재 검증 상태

| 계약 | 현재 근거 |
|---|---|
| Runtime | Source compatibility는 Python 3.10-3.13입니다. 최종 post-Step-45 wheel build/install/real-stdio, fresh Linux installed-wheel, external GitHub Actions 실행은 여전히 release gate이며 아래 source-level 결과가 이를 대신하지 않습니다 |
| 탐지 | public corpus 53 case / 2,765 label, visible frozen governance 13 case / 2,744 label이 모두 31개 release gate를 통과했고 해당 committed denominator 안의 labeled FP/FN은 0 |
| Operational parity (2026-07-29) | 16/16 local·real-loopback lane이 190.38초에 3,148 finding으로 PASS. Shard는 1,228 / 780 / 537 / 603이고 semantic SHA-256은 `e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717` |
| Coverage | CI는 line + branch 결합 coverage 80% 이상을 강제하지만 post-Step-45 source state에 대한 새 task-wide coverage percentage는 아직 게시하지 않습니다 |
| MCP | Source/contract test는 exactly three public tool의 public-v4와 privileged `mcp-ai-analysis-7` / `passive-privileged.v7` projection을 고정합니다. 최종 post-change installed-wheel stdio는 release gate로 남습니다. Signed passive/collaboration 계약과 host-mediated **mock** round trip은 repository-tested이지만 실제 Claude Desktop, installed Burp MCP, live tool schema, authorized live target은 `NOT_ASSESSED`입니다 |
| 성능 | parser, regex, lexical recovery, detector scaling, correlator에 대해 deterministic 30-run p95/RSS/semantic 회귀 gate 고정 |

frozen governance set은 저장소에 공개되어 있고 같은 vendor family를 공유하므로 unseen/external
독립 표본이 아닙니다. 성능 snapshot도 수정 후 처음 고정한 current-reference baseline이므로
재현성과 향후 회귀 한계는 보여 주지만 **전후 속도 개선률을 증명하지 않습니다**.
[성능](docs/USER_GUIDE.ko.md#성능)과
[Frozen Detection Governance](docs/HELDOUT_GOVERNANCE.md)를 참고하세요.

Source-ordered Axios/XHR 분석은 callable/created client/saved/bound/destructured alias와
`open`/`send`/listener lifecycle, provenance kill을 추적합니다. Side effect가 있는 receiver와
computed key는 한 번만 평가하며 shadowed, unknown, misordered, removed, late-listener flow는
abstain합니다. Public config gate는 parent `config`와 11개 provider subtype으로 구성됩니다.
Auth0 domain, Firebase database/storage URL, Google OAuth client, Google service-account marker,
New Relic browser key, Sentry DSN, SSH public key, Stripe publishable key, Twilio account SID,
Twilio API-key SID입니다. 위 53/2,765 및 13/2,744 결과는 committed labeled artifact에만 해당하며
임의의 외부 JavaScript 정확도 주장이 아닙니다.

`CONFIRMED`는 reporting과 triage에 쓰이는 scanner evidence class이며 exploit proof나 타겟이
취약하다는 보장이 아닙니다.

**검증된 Step-45 탐지 수정과 잔여 경계.** Bounded static evaluator는 지원되는
direct/member/constant-alias `atob` 형태와 async/Promise continuation, 실제 소비된
generator/async generator, source-order가 확정된 함수 재할당, direct `bind`/`call`/`apply`
호출을 통한 정확한 decoded-value propagation을 인식합니다. 이 흐름에서 provider credential,
HTTP endpoint literal, computed DOM sink key를 복원합니다. 무관한 raw literal은 finding으로
유지하고, dynamic/encrypted/ambiguous/unsupported 흐름은 abstain하여 이 typed closure 밖에
남깁니다. Encoded-origin finding에는 안전한 `static-transform-atob`와
`encoded-source` tag가 붙지만 decoded plaintext, raw decoded match text, encoded credential subject,
reconstruction recipe는 public/privileged MCP projection에 포함되지 않습니다. Lexical browser-global
ownership은 재현된 local `location` shadow에서 abstain합니다. Canonical flag-key 분류는 실제 flag
finding 25개를 유지하면서 secret-category duplicate는 제거합니다.

Route 탐지는 bounded unused TypeScript enum, static catalog, transpiled enum, 지원되는 alias를 포함해
`client_route`, `route_path`, `chunk_route`, `nextjs_page` inventory를 생성합니다. 이 finding은 route
catalog와 fuzzable path wordlist에서 유지되지만 실행 상태는 `not_assessed`입니다. Inventory만으로
reachability나 HTTP request를 증명하지 않습니다. Route/import/GraphQL/`ws_message` inventory는 별도
positive request finding 없이 HTTP replay, API map, download, static/runtime, taint projection으로
들어가지 않습니다. `websocket_url`은 실제 network request로서 network secret proximity와
client-side access-control gating에는 남지만 HTTP-only projection에는 들어가지 않습니다.

이 수정은 보편적이지 않습니다. 동적으로 조합되거나 암호화된 값, 지원하지 않는 transform,
runtime-only 값은 여전히 runtime evidence가 필요할 수 있고 bounded parser/evaluator/route cap은
typed completeness reason과 함께 recovery를 truncate할 수 있습니다. 임의의 외부 JavaScript,
route reachability, live-target 동작, production-model 분석 품질은 `NOT_ASSESSED`입니다.
`complete` report는 기록된 bounded-stage loss가 없다는 뜻이며 committed labeled corpus 밖의 zero
false-positive/false-negative를 보장하지 않습니다.

## 🛡️ 안전이 먼저

BundleInspector는 DoS 도구가 아니라 정찰 도구이며, 기본값이 이를 반영합니다:

- **인터랙티브 클릭 기본 OFF.** 폼 제출·삭제를 유발할 수 있는 버튼/탭을 크롤러가 클릭하지 않습니다.
- **탐색 유발 상태변경 기본 차단.** route/click 탐색이 활성화된 동안 `POST`/`PUT`/`PATCH`/`DELETE`를 가로채어 **blocked attempt**로 기록한 뒤 **전송하지 않습니다**. 명시적으로 설정한 저수준 collector callback이 승인하면 예외입니다. 차단된 시도는 dispatched 또는 response-observed runtime request가 아닙니다.
- **속도 제한 + 스코프.** 도메인별 레이트리밋(기본 `1 req/s`) + `429`/`5xx` 백오프, SSRF 방어, 엄격한 스코프 패턴.

초기 page-load 요청은 탐색 guard 대상이 아니며 method 기반 차단은 의미상 상태를 바꾸는 `GET`을
판별하지 못합니다. 설정으로 guard를 끄거나 저수준 callback으로 승인할 수도 있습니다. 가장 좁은
traffic surface가 필요하면 interactive clicking을 끄고 headless 수집을 비활성화한 profile을
사용하세요.

> **타겟이 처음이라면** **`ultra-safe`** 또는 **`conservative`** 프로파일로 시작하세요.
> 자세한 내용은 [트래픽 & 안전 가이드 »](docs/USER_GUIDE.ko.md#-트래픽--안전)

## 🎚️ 스캔 프로파일

[`examples/scan-profiles/`](examples/scan-profiles/) 의 프리셋은 커버리지와 트래픽을 절충합니다:

| 프로파일 | 크롤 | 헤드리스 | 트래픽 | 용도 |
|---|---|---|---|---|
| `ultra-safe` | 1 페이지 | off | 최저 | 규칙 불명, 첫 접촉 |
| `conservative` | 얕게 | off | 낮음 | 버그바운티 / 운영 트리아지 |
| `standard` | 중간 | on | 중간 | 인가된 진단 |
| `deep` | 넓게 | on + 라우트 | 높음 | SPA 위주 타겟 |
| `fast` | 얕게 | off | 낮음 | 로컬 normalization/source-map 작업 축소 |

```bash
bundleInspector scan https://target.example.com --config examples/scan-profiles/conservative.yml
```

## 🧭 명령어

| 명령 | 설명 |
|---|---|
| `scan <urls…>` | **라이브** 타겟 크롤 + 분석 |
| `analyze <paths…>` | 로컬 파일/디렉터리/글롭 분석 — **네트워크 없음** |
| `convert <report>` | 리포트를 JSON ⇄ HTML 로 변환 |
| `version` | 버전 출력 |

자주 쓰는 플래그: `--config`, `--rules-file`, `-s/--scope`, `-c/--cookie`,
`-H/--header`, `-o/--output`, `-f/--format {json,html,sarif}`, `-w/--wordlist`,
`--api-map`, `--no-headless`, `--job-id` / `--resume`, `--fail-on {심각도}`,
`--allow-private-ips`, `--chains`, `--first-party-only`.
전체 레퍼런스 → [사용설명서 CLI 섹션 »](docs/USER_GUIDE.ko.md#-cli-레퍼런스)

## 🔬 무엇을 찾나요

| 카테고리 | 예시 |
|---|---|
| **엔드포인트** | provenance-aware `fetch`/`Request`/`axios`/XHR 호출, REST · `/graphql` · WebSocket URL, 템플릿·URL object·상수에서 해석 |
| **시크릿** | ~100종 자격증명(AWS, GCP, GitHub, Slack, JWT, 개인키) + 엔트로피 분석 |
| **공개 설정** | OAuth client ID, publishable provider key/SID, Firebase/Auth0 host, Sentry DSN, browser monitoring ID — INFO이며 authenticator가 아님 |
| **도메인** | 내부/스테이징 호스트, `.internal`/`.local`, 사설 IP, S3/GCS/Azure 버킷 |
| **피처 플래그** | LaunchDarkly/Optimizely/Split 키워드, `isFeatureEnabled`, admin/debug 토글 |
| **디버그** | `/debug` `/actuator` `/console`, 경계가 확인된 민감 `console.*` 데이터, `debugger`, dev 전용 분기 |
| **Sink & flow** | typed modern DOM/React/code/navigation sink와 confirmed/probable source-to-sink 경로 |
| **업로드** | file/blob-backed FormData 또는 multipart, 검증된 file input, client-only extension/MIME 검증 |
| **Route & runtime** | 복원된 client route, named chunk, response-observed runtime-only endpoint, complete runtime baseline에서만 판정하는 dormancy |

모든 발견은 **P0 → P3**(치명적 → 정보성) 위험 등급과 영향/가능성 점수를 가집니다. report는
detector severity/risk를 raw evidence로 보존하며 console gate, report filter, dashboard, SARIF,
MCP는 finding을 삭제하지 않고 noise와 제한된 low-confidence evidence를 강등하는 canonical
effective priority를 사용합니다. 또한
`complete`, `partial`, `failed`, `cancelled` analysis completeness와 machine-readable
coverage-loss issue를 typed terminal/cap/resume/graph reason과 exact 또는 명시적
lower-bound/unknown 손실 counter와 함께 보존합니다.
[탐지 커버리지 가이드 »](docs/USER_GUIDE.ko.md#-탐지-커버리지)를 참고하세요.

## 📚 문서

- **[사용설명서](docs/USER_GUIDE.ko.md)** — 전체 CLI, 설정, 탐지, 안전 심층 설명, 성능
- **[설정 레퍼런스](docs/CONFIG_REFERENCE.md)** — 모든 설정 필드
- **[커스텀 룰](docs/CUSTOM_RULES.md)** — 나만의 regex / AST / semantic 룰 작성
- **[Frozen Detection Governance](docs/HELDOUT_GOVERNANCE.md)** — release gate 절차와 통계 한계
- **[구현 상태](docs/IMPLEMENTATION_CHECKLIST.md)** — 현재 기능, 검증, 명시적 제약

## ⚖️ 라이선스 & 고지

**MIT License** 로 배포됩니다 — [LICENSE](LICENSE) 참고.

> **본인이 소유했거나 명시적으로 테스트를 허가받은** 시스템만 스캔하세요. 타겟의 규칙·트래픽 제한·자동화 정책을 준수할 책임은 사용자에게 있습니다. 이 저장소의 테스트 픽스처에는 탐지·마스킹 검증을 위한 **가짜** 시크릿 문자열이 의도적으로 포함되어 있으며, 실제 자격증명이 아닙니다.
