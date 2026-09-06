# 📖 BundleInspector — 사용설명서

BundleInspector 설치·설정·실행에 대한 완전한 레퍼런스입니다.
간단한 개요는 [README](../README.ko.md)를 참고하세요.

---

## 목차

- [개요](#개요)
- [설치](#설치)
- [빠른 시작](#빠른-시작)
- [MCP 서버](#mcp-서버)
- [🧭 CLI 레퍼런스](#-cli-레퍼런스)
- [설정](#설정)
- [스캔 프로파일](#스캔-프로파일)
- [🛡️ 트래픽 & 안전](#-트래픽--안전)
- [🔬 탐지 커버리지](#-탐지-커버리지)
- [출력 & 리포트](#출력--리포트)
- [성능](#성능)
- [인증 & 세션](#인증--세션)
- [커스텀 룰](#커스텀-룰)
- [Python API](#python-api)
- [동작 원리](#동작-원리)
- [참고 & 제약](#참고--제약)
- [문제 해결](#문제-해결)

---

## 개요

BundleInspector는 자바스크립트 번들을 위한 Python 보안/정찰 스캐너입니다. 두 가지 방식으로 동작합니다:

- **`scan`** — 라이브 사이트를 크롤(정적 HTML 수집기 + 선택적 헤드리스 Playwright 렌더링 + 빌드 매니페스트 프로빙)하고, 발견한 자바스크립트를 다운로드해 분석합니다.
- **`analyze`** — 동일한 분석 엔진을 로컬 파일/디렉터리/글롭에 대해 **네트워크 트래픽 없이** 실행합니다.

다운로드한 byte는 content hash 아래 보존합니다. 조건에 맞는 일반 JavaScript는 raw literal
보존 검사를 통과한 whitespace-reflow 파생물을 사용할 수 있고, TS/JSX 형태 또는 literal을
잃는 후보는 decoded source와 byte-equivalent한 상태로 유지합니다. 선택된 분석 content를
AST로 파싱한 뒤 **endpoint, secret, 공개 configuration identifier, domain, flag, debug
surface, sink/dataflow, upload** rule을 실행하고, 7가지 recon 고도화와 `P0–P3` 위험 등급을
적용합니다. source-map 원본은 가능한 경우 bounded virtual source로 분석합니다.

> **버전:** `0.1.0` · **Python:** `3.10-3.13` (`>=3.10,<3.14`) · **라이선스:** MIT

---

## 설치

```bash
git clone https://github.com/g2hsec/bundleInspector.git
cd bundleInspector
python -m venv .venv
```

셸에 맞게 가상환경을 활성화한 뒤 설치:

| 셸 | 활성화 |
|---|---|
| macOS / Linux (bash/zsh) | `source .venv/bin/activate` |
| Windows PowerShell | `.venv\Scripts\Activate.ps1` |
| Windows cmd | `.venv\Scripts\activate.bat` |

```bash
python -m pip install -e .
python -m playwright install chromium          # 헤드리스 스캔에 필요
```

clean Linux host/container에서는 Chromium과 OS library를 함께 설치하세요.

```bash
python -m playwright install --with-deps chromium
```

> **Windows PowerShell 5.1**은 `&&`를 지원하지 않고 `source`는 Unix shell 명령입니다. 각 명령을 한 줄씩 실행하세요. 활성화 시 *"이 시스템에서 스크립트를 실행할 수 없습니다"* 오류가 나면, 세션에서 한 번 `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`를 실행한 뒤 `.venv\Scripts\Activate.ps1`을 다시 실행하세요.

개발용 설치(테스트·린팅):

```bash
pip install -e ".[dev]"              # pytest, pytest-asyncio, pytest-cov, ruff, mypy, pre-commit
```

**파서 선택.** 명시적인 `language_hint`가 있는 JavaScript, JSX, TypeScript, TSX는 필수
Tree-sitter 백엔드의 해당 문법으로 먼저 구조 파싱합니다. 힌트가 없는 일반 JavaScript는
완전한 legacy ESTree 결과를 사용할 수 있고, legacy 결과가 불완전하면 Tree-sitter로 다시
시도합니다. 선택적인 [Acorn](https://github.com/acornjs/acorn) ESTree 경로는 legacy Esprima
경로보다 먼저 켤 수 있으며, Node.js가 `PATH`에 있고 `acorn` 패키지를 찾을 수 있어야 합니다:

```bash
npm install acorn                     # Node가 찾을 수 있는 위치(또는 NODE_PATH)
export BUNDLEINSPECTOR_NATIVE_PARSER=1
```

Node/Acorn을 사용할 수 없으면 Esprima 및 구조 복구 경로로 계속 진행합니다. 모든 파싱
결과는 실제 선택된 backend, completeness, capability gap, truncation reason을 보고하며,
부분 또는 lexical 복구를 완전한 구조 파싱으로 표시하지 않습니다.

**런타임 의존성**(자동 설치): `httpx`, `httpcore`, `playwright`, `beautifulsoup4`, `lxml`,
`esprima`, `jsbeautifier`, `pydantic`, `click`, `rich`, `structlog`, `jinja2`, `aiofiles`,
`regex`, `cryptography`, `PyYAML`, `tree-sitter`, `tree-sitter-javascript`,
`tree-sitter-typescript`. Node.js/Acorn만 선택 사항입니다.

---

## 빠른 시작

```bash
# 도메인과 서브도메인으로 스코프를 제한한 원격 스캔
bundleInspector scan https://target.example.com --scope "*.example.com"

# 빌드 디렉터리 오프라인 분석
bundleInspector analyze ./dist

# HTML 대시보드 (기본 출력 형식)
bundleInspector scan https://target.example.com -f html -o report.html

# GitHub Code Scanning / CI 용 SARIF
bundleInspector analyze ./dist -f sarif -o findings.sarif

# 리포트와 함께 퍼징 워드리스트 + API 맵 생성
bundleInspector scan https://target.example.com -w all --api-map

# 멈췄다 재개할 수 있는 긴 스캔
bundleInspector scan https://target.example.com --job-id acme --resume
```

---

## MCP 서버

저장된 scan/analyze 리포트를 MCP 호스트(예: Claude Desktop)에 **로컬 stdio 전용·읽기 전용**
projection으로 노출합니다. 서버는 이전 CLI 실행이 저장한 것만 제공하며 scan·리포트 쓰기·network
접근은 하지 않습니다.

**설정**

```bash
python -m pip install -e ".[mcp]"
bundleInspector analyze ./dist --job-id mcp-example
bundleInspector-mcp
```

MCP client에 등록합니다. 기본 `~/.bundleInspector/cache`를 쓰면 `args`를 생략하고, 그 외에는 scan이
쓴 것과 **정확히 같은 root**를 전달합니다 — 서버를 다른 cache로 돌리는 지원되는 adoption command도
없습니다. 경로가 다르면 빈 job 목록만 반환합니다:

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

**도구 & resource** — 읽기 전용이며 서버가 반환한 opaque ID만 허용합니다:

| 도구 | 반환 |
|---|---|
| `list_jobs(limit=50, cursor=null)` | 접근 가능한 저장 job(opaque ID) |
| `get_job_status(job_id)` | `completed` / `partial` / `unknown` 상태 + 최신 opaque report ID |
| `get_report_page(job_id, kind, ...)` | `findings`, `assets`, `correlations`, `clusters` 한 페이지(≤100개) |

`bundleinspector://jobs/{job_id}` 상태 resource(`application/json`)도 제공합니다. built-in `local`
principal이 소유한 job만 보입니다. **transport는 `stdio`만 지원**하며(client가 실행하는 로컬 process,
network bridge 아님) cache는 OS 수준의 비공개 신뢰 경계입니다. 최초 초기화 시 cache,
`.public-view-key`, lock shard를 만들 수 있으므로 "읽기 전용"은 MCP capability를 뜻하지 filesystem
무쓰기를 뜻하지 않습니다. 전체 public wire 계약(schema 버전, signed pagination cursor, cache limit)은
[저장소 · MCP 계약](CONFIG_REFERENCE.md#persistent-storage-and-mcp-contract)에 있습니다.

### Privileged AI 및 Burp 협업

더 깊은 AI 분석을 위해 **별도의 기본 비활성** `bundleInspector-mcp-privileged` 서버가 같은 저장
리포트 위에 grant-gated **evidence 도구**와 선택적 **Burp 협업** tier를 제공합니다. signed startup
profile과 전용 key 없이는 기동하지 않고, 어떤 기본 런타임도 import하지 않으며, 기본 제공·사용 기능이
**아닙니다**.

**추가되는 것**

- **passive evidence 도구 12개** — `list_authorized_analyses`, `get_analysis_manifest`,
  `query_findings`, `get_finding_context`, `get_completeness`, `plan_source_disclosure`,
  `get_source_slice`, `cancel_source_disclosure_plan`, `get_provenance`,
  `get_correlation_neighborhood`, `get_request_contract`, `get_flow_path` — 모든 결과는 bounded·
  redacted·revision-pinned이며 자격증명은 경계를 넘지 않습니다.
- **collaboration 도구 6개** — `create_validation_handoff`, `get_collaboration_manifest`,
  `append_validation_evidence`, `query_validation_evidence`, `append_feedback_assessment`,
  `get_feedback_overlay` — host가 매개하는 Burp round trip용.

**기동** — key를 만들고 닫힌 profile을 서명한 뒤 실행합니다:

```bash
bundleInspector-mcp-config init-key --key /private/bundleinspector-mcp.key
bundleInspector-mcp-config sign --key /private/bundleinspector-mcp.key \
  --input /private/privileged-payload.json --output /private/privileged.json
bundleInspector-mcp-privileged --config /private/privileged.json \
  --config-key /private/bundleinspector-mcp.key
```

**Burp workflow (host-mediated).** privileged 서버를 기존 Burp MCP 옆에 등록해 host가 두 세션을
소유하게 한 뒤 루프를 구동합니다: 대시보드의 analysis/finding reference 해석 → bounded evidence 조회
→ `create_validation_handoff`(자격증명·Burp 이름 없이 target/subject binding만 반환) → host가 자체
인가된 Burp MCP 호출 → bounded 결과를 `append_validation_evidence`로 복사 → 재조회, 필요 시 인용된
feedback overlay append/조회.

**경계.** BundleInspector는 Burp나 target을 직접 호출하지 않고 host가 두 세션을 조율합니다. Stock-host
import는 `caller_asserted_unverified`입니다. 실제 설치된 Burp MCP, 라이브 인가 타겟, A2 attested active
실행은 repository-local 테스트로 **`NOT_ASSESSED`**입니다. 전체 evidence 계약(envelope 형식, byte
budget, disclosure profile, 저장소 key 도메인)은
[저장소 · MCP 계약](CONFIG_REFERENCE.md#persistent-storage-and-mcp-contract)에 있습니다.

## 🧭 CLI 레퍼런스

콘솔 명령 **`bundleInspector`**(또는 `python -m bundleInspector.cli`)로 실행합니다. 전역 옵션: `--version`, `--help`.

```
bundleInspector [scan | analyze | convert | version]
```

### `scan <urls…>` — 원격

하나 이상의 라이브 타겟 URL을 크롤·분석합니다(URL 최소 1개 필수).

| 플래그 | 기본값 | 설명 |
|---|---|---|
| `--config PATH` | — | YAML/JSON 설정 파일 로드(병합; CLI 플래그 우선) |
| `-s, --scope PATTERN` | 시드 도메인 | 허용 도메인 패턴 예: `*.example.com` (반복 가능) |
| `-c, --cookie name=value` | — | 세션 쿠키(반복 가능) |
| `-H, --header name:value` | — | HTTP 헤더(반복 가능) |
| `-d, --depth INT` | `3` | 크롤 깊이 |
| `-r, --rate-limit FLOAT` | `1.0` | 요청 간 간격(초, 도메인별) |
| `--no-headless` | 헤드리스 on | 헤드리스 브라우저 수집기 비활성화 |
| `-o, --output PATH` | `bundleInspector_report.<ext>` | 리포트 경로 |
| `-f, --format {json,html,sarif}` | `html` | 리포트 형식; `html`은 대시보드를 렌더링 |
| `--locale {en,ko,auto}` | `en` | 대시보드 locale; `auto`는 브라우저 언어를 해석 |
| `-w, --wordlist {all,endpoints,paths,params,domains,dirs}` | — | 퍼징 워드리스트 추가 생성 |
| `--api-map` | off | `api_map.json` + `api_map.txt` 추가 생성 |
| `--headers-file PATH` | — | `Name: Value` 텍스트 또는 JSON 파일에서 헤더 로드 |
| `--bearer-token TOKEN` | — | `Authorization: Bearer <token>` 설정 |
| `--basic-auth user:password` | — | HTTP Basic 인증(`:` 필수) |
| `--user-agent STRING` | Chrome UA | 커스텀 User-Agent |
| `--cookies-file PATH` | — | 쿠키 임포트(JSON / Netscape / 헤더 문자열) |
| `--cookies-from {chrome,firefox,edge,chromium}` | — | 로컬 브라우저에서 쿠키 임포트(`--cookies-file`과 배타) |
| `--rules-file PATH` | — | 커스텀 regex/AST/semantic 룰 로드 |
| `--job-id ID` | 자동 uuid | 캐시/재개용 영속 job id |
| `--resume` | off | 해당 job id의 최신 저장 리포트/체크포인트 재사용 |
| `--fail-on {info,low,medium,high,critical}` | — | 이 심각도 이상 발견 시 종료 코드 **2** (CI 게이트) |
| `--allow-private-ips` | off | **인가된** 내부/개발 서버 테스트용 — 대상이 **사설/내부** IP(RFC1918/CGNAT/ULA)로 resolve돼도 허용. 루프백·클라우드 메타데이터(`169.254.169.254`)·멀티캐스트·예약 대역은 계속 차단. |
| `--chains` | off | 발견 목록 뒤에 통합 **ATTACK CHAINS**를 출력 — sink 지표 + CONFIRMED 데이터플로우(`taint_flow`) + 업로드↔sink 상관관계를 sink별로 묶어 보고된 `source → flow → sink` 경로(연결된 업로드 표면·재요청용 동일-파일 엔드포인트 포함)를 한 체인으로 보여줌. CONFIRMED와 휴리스틱 **후보(candidate)** 체인을 구분 표기하며, CONFIRMED는 scanner classification이지 exploit proof가 아님. |
| `--first-party-only` | off | **노이즈 감소(비파괴적).** 벤더 파일 발견(`[3p:<lib>]`) **및** 오탐 가능(likely-FP, [노이즈 감소 & 트리아지](#노이즈-감소--트리아지) 참고)은 항상 **라벨링**되고 **맨 아래로 정렬**됨. 이 플래그는 추가로 *콘솔*에서 **숨김**. 저장 리포트에선 안 지워지고 탐지도 불변. |
| `-v, --verbose` / `--debug` / `-q, --quiet` / `--no-banner` | — | 출력 상세도 제어 |

### `analyze <paths…>` — 로컬, 네트워크 없음

로컬 파일/디렉터리/글롭을 분석합니다(경로 최소 1개 필수).

| 플래그 | 기본값 | 설명 |
|---|---|---|
| `--config PATH` | — | YAML/JSON 설정 파일 로드 |
| `-r, --recursive / --no-recursive` | recursive | 디렉터리 재귀 |
| `--include-json` | off | `.json` 파일도 분석 |
| `-o, --output PATH` | `bundleInspector_local_report.<ext>` | 리포트 경로 |
| `-f, --format {json,html,sarif}` | `html` | 리포트 형식; `html`은 대시보드를 렌더링 |
| `--locale {en,ko,auto}` | `en` | 대시보드 locale; `auto`는 브라우저 언어를 해석 |
| `-w, --wordlist {…}` / `--api-map` | — | `scan`과 동일 |
| `--rules-file PATH` | — | 커스텀 룰 |
| `--job-id ID` / `--resume` | — | 캐시 / 재개 |
| `--fail-on {info,low,medium,high,critical}` | — | 이 심각도 이상 발견 시 종료 코드 **2** (CI 게이트) |
| `--chains` / `--first-party-only` | off | `scan`과 동일 (어택 체인 뷰 / 벤더·오탐 숨김) |
| `-v, --verbose` / `--debug` / `-q, --quiet` / `--no-banner` | — | 상세도 |

> ⚠️ **`-r`은 명령마다 다릅니다:** `scan`에서는 `--rate-limit`, `analyze`에서는 `--recursive`입니다.

`scan`과 `analyze`의 대시보드 locale 우선순위는 명시적 CLI > `output.locale` > `en`입니다.

### `convert <report>`

기존 리포트를 형식 간 변환합니다. 입력은 BundleInspector JSON 리포트 또는 (JSON을 내장한) BundleInspector HTML 리포트입니다.

| 플래그 | 기본값 | 설명 |
|---|---|---|
| `-f, --format {json,html}` | `html` | 대상 형식(여기선 SARIF 없음) |
| `-o, --output PATH` | `report.<format>` | 출력 경로 |
| `--locale {en,ko,auto}` | embedded report locale, 없으면 `en` | 대시보드 locale; 우선순위는 명시적 CLI > embedded report locale > `en` |

### `version`

`BundleInspector version 0.1.0`을 출력합니다.

---

## 설정

설정은 **병합**되는 두 소스에서 옵니다 — CLI 플래그가 설정 파일 값을 덮어씁니다:

1. **YAML 또는 JSON 파일** (`--config`, `scan`/`analyze` 모두). `.yaml`/`.yml`은 직접
   의존성인 PyYAML을 사용합니다. PyYAML을 import할 수 없는 경우와 PyYAML의 특정
   unknown-escape 호환 사례에만 검증된 subset parser를 사용하며, 그 외는 JSON으로 파싱합니다.
2. **직접 CLI 플래그**(위 표 참고).

설정 파일은 `Config` 모델을 그대로 반영합니다. 예:

```yaml
scope:
  include_subdomains: true
  third_party_policy: tag_only        # analyze | skip | tag_only
crawler:
  max_depth: 2
  rate_limit: 1.25
  use_headless: true
  interactive_clicking: false          # 기본 OFF (안전 섹션 참고)
  block_state_changing_requests: true  # 기본 ON (안전 섹션 참고)
rules:
  min_confidence: low
  client_side_gating_enabled: true
  dormant_endpoint_detection_enabled: true
output:
  format: html
  locale: en                         # en | ko | auto
```

### 설정 레퍼런스

**`scope`** — 1st/3rd-party 스코프

| 필드 | 기본값 | 용도 |
|---|---|---|
| `allowed_domains` / `denied_domains` | `[]` | 허용/차단 도메인 패턴 |
| `include_subdomains` | `true` | 시드 도메인이 `*.domain`도 허용 |
| `allowed_paths` / `denied_paths` | `[]` | 허용/차단 경로 프리픽스 |
| `third_party_policy` | `tag_only` | `analyze` \| `skip` \| `tag_only` |
| `cdn_patterns` | 내장 16개 | 1st/3rd-party 판별용 CDN 패턴 |
| `allow_private_ips` | `false` | 인가된 RFC1918/CGNAT/ULA 대상 허용; loopback/metadata/reserved는 계속 차단 |

**`auth`** — 자격증명(cookie/header/bearer/basic 이름과 값의 CR/LF/NUL 거부,
transport-controlled header 거부)

| 필드 | 기본값 | 용도 |
|---|---|---|
| `cookies` | `{}` | `{name: value}` 맵 |
| `headers` | `{}` | 임의 HTTP 헤더 |
| `bearer_token` | `null` | `Authorization: Bearer <token>` |
| `basic_auth` | `null` | `(user, password)` → Basic 인증 |

**`crawler`** — 원격 크롤/다운로드 동작

| 필드 | 기본값 | 용도 |
|---|---|---|
| `max_depth` | `3` | 재귀 크롤 깊이 |
| `max_pages` | `100` | 재귀 수집기 최대 페이지 |
| `max_js_files` | `1000` | 다운로드 JS 자산 상한 |
| `rate_limit` | `1.0` | 요청 간 간격(초, 도메인별) |
| `max_concurrent` | `10` | 동시 요청 상한 |
| `request_timeout` / `page_timeout` | `30.0` / `60.0` | HTTP / 브라우저 네비게이션 타임아웃(초) |
| `max_redirects` / `follow_redirects` | `10` / `true` | 리다이렉트 처리 |
| `use_headless` | `true` | 헤드리스 브라우저 수집기 |
| `headless_wait_time` | `2.0` | 페이지 로드 후 대기(초) |
| `explore_routes` | `true` | 라우트-링크 탐색 |
| `max_route_exploration` | `20` | 라우트/클릭 탐색 상한 |
| **`interactive_clicking`** | **`false`** | 버튼/탭 클릭으로 지연 JS 유도 — **기본 off**(안전 참고) |
| **`block_state_changing_requests`** | **`true`** | UI 조작이 유발하는 상태변경 요청 차단 — **기본 on** |
| `max_retries` / `retry_delay` | `3` / `1.0` | 재시도 횟수 / 기본 지연 |
| `max_file_size` | `10 MB` | 원격/로컬 JS body 최대 크기, `0..67,108,864` byte(64 MiB) |
| `user_agent` | Chrome UA | 원격 스캔 User-Agent |

**`parser`**

| 필드 | 기본값 | 용도 |
|---|---|---|
| `extract_strings` / `extract_calls` / `extract_imports` | `true` | 해당 IR 기능 활성화 |
| `beautify` | `true` | 조건에 맞는 일반 JS reflow; TS/JSX 및 literal-loss 후보는 raw-equivalent 유지 |
| `resolve_sourcemaps` | `true` | 인라인 + 외부 소스맵 해석 |
| `beautify_max_bytes` | `1_000_000` | 이 크기 초과 시 beautify 생략 |
| `tolerant` / `partial_on_error` | `true` / `true` | 관대한/부분 파싱 |
| `build_call_graph` | `true` | 분석/상관관계용 호출 엣지 구축; `false`면 생략 |
| `analysis_worker_timeout` | `30.0` | 자산별 프로세스 워커 제한 시간(초, `0.1`-`600`) |

**`rules`**

| 필드 | 기본값 | 용도 |
|---|---|---|
| `enabled_categories` | `[endpoint, secret, config, domain, flag, debug, sink, upload]` | 활성 룰 카테고리 |
| `min_confidence` | `low` | `low` \| `medium` \| `high` |
| `mask_secrets` | `true` | 출력에서 시크릿 값 마스킹 |
| `secret_visible_chars` | `4` | 앞/뒤 노출 문자 수(각 측 최대 전체의 1/4); `0`이면 전체 마스킹 |
| `entropy_threshold` | `3.5` | 제네릭 시크릿 엔트로피 임계값 |
| `custom_rules_file` | `null` | 커스텀 룰 경로 |
| `extract_headers` / `extract_parameters` | `true` | endpoint request contract 추출 |
| **`client_side_gating_enabled`** | **`true`** | enh1 — 클라이언트 사이드 접근제어 게이팅 |
| **`client_side_gating_severity`** | **`medium`** | enh1 — 심각도 하한; high-confidence role/permission/entitlement guard는 최소 `high`로 승격 |
| **`dormant_endpoint_detection_enabled`** | **`true`** | enh2 — complete response-observed runtime baseline에서만 휴면/은닉 endpoint 판정 |
| **`runtime_endpoint_surfacing_enabled`** | **`true`** | enh7 — first-party response-observed runtime-only HTTP/WS endpoint |

**`output`**

| 필드 | 기본값 | 용도 |
|---|---|---|
| `format` | `html` | `json` \| `html` \| `sarif`; HTML 단일 파일 dashboard가 기본 |
| `locale` | `en` | `en` \| `ko` \| `auto`; `auto`는 `navigator.languages`를 en/ko로 해석하고 그 외에는 en |
| `output_file` / `output_dir` | `null` | 명시 파일 / 기본 디렉터리 |
| `min_severity` | `info` | rendered report copy의 최소 심각도 |
| `min_risk_tier` | `P3` | rendered report copy의 최소 위험 등급 |
| `include_snippets` / `snippet_context_lines` | `true` / `3` | finding evidence snippet 보존/자르기 |
| `include_raw_content` | `false` | JSON에만 asset 분석 입력 byte payload 포함; eligible asset에는 승인된 normalized derivative가 들어갈 수 있음 |
| `include_ast` | `false` | finding `ast_node_type`과 `metadata.ast_path` 보존; full report AST가 아님 |

output filtering은 persisted internal report를 변경하지 않습니다. report threshold, console
triage, `--fail-on`은 effective severity/risk를 사용하고 raw value는 finding metadata에
보존됩니다. Wordlist는 이 output threshold와 무관하게 eligible replayable-HTTP 및
client-route path inventory를 보고, API map은 replayable HTTP finding만 받습니다.

**최상위:** `log_level`(`info`), `verbose`, `quiet`, `cache_dir`
(`~/.bundleInspector/cache`, 쓰기 불가 시 워크스페이스 로컬로 폴백), `temp_dir`(병렬
워커를 포함한 네이티브 파서 전달 파일), `job_id`, `resume`. 파일시스템 `job_id`는
1-128자의 소문자 portable 식별자이며 첫 문자는 영숫자, 나머지는 `[a-z0-9._-]`만
허용합니다. 경로, 후행 점, alias, `con`/`com1` 같은 Windows 장치 이름은 거부합니다.

모든 config model은 unknown field를 거부합니다. 숫자 resource limit은 음수/비유한 값을
거부하고, `max_concurrent >= 1`, `analysis_worker_timeout=0.1..600`,
`secret_visible_chars=0..1024`, `snippet_context_lines=0..50`을 강제합니다.

자세한 내용은 [`docs/CONFIG_REFERENCE.md`](CONFIG_REFERENCE.md).

---

## 스캔 프로파일

바로 쓰는 YAML 프리셋이 [`examples/scan-profiles/`](../examples/scan-profiles/)에 있습니다. 아래 트래픽은 실제 보장이 아니라 실무적 *기대치*이며, 실제 양은 타겟 프론트엔드와 렌더링이 유발하는 자산/API 호출 수에 따라 달라집니다.

| 프로파일 | 깊이 | 페이지 | 헤드리스 | 라우트 | 동시성 | 레이트리밋 | 트래픽 | 용도 |
|---|---|---|---|---|---|---|---|---|
| `ultra-safe` | 0 | 1 | off | off | 1 | `5.0s` | 최저 | 규칙 불명, 엄격한 프로그램, 첫 접촉 |
| `conservative` | 1 | 10 | off | off | 2 | `2.5s` | 낮음 | 1차 트리아지, 버그바운티 |
| `standard` | 2 | 30 | on | off | 4 | `1.25s` | 중간 | 인가된 진단 |
| `deep` | 3 | 80 | on | **on** | 8 | `0.75s` | 높음 | SPA 위주 타겟 |
| `fast` | 1 | 15 | off | off | 3 | `1.5s` | 낮음 | 정밀도보다 속도 — **beautify + 소스맵 off** |

```bash
bundleInspector scan https://target.example.com \
  --config examples/scan-profiles/conservative.yml \
  --scope "*.example.com" \
  --job-id target-conservative --resume
```

**가이드.** 버그바운티/운영 트리아지의 첫 선택은 `ultra-safe` / `conservative`입니다. 주요 탐지기 세트는 유지하지만 트래픽과 함께 수집·source-map 커버리지를 의도적으로 줄입니다. `standard`는 인가된 진단에 적합합니다. `deep`은 커버리지가 가장 높고, 작거나 취약한 서비스에서 눈에 띄는 부하를 줄 가능성도 가장 큽니다. `fast`는 여기에 정규화 정밀도까지 속도와 맞바꾸므로, 그 트레이드오프가 허용될 때만 쓰세요.

---

## 🛡️ 트래픽 & 안전

원격 `scan`은 단일 페이지 fetch가 **아닙니다**. HTML 페이지 요청, 빌드 매니페스트 프로빙, JS 자산 다운로드, 그리고 헤드리스 활성 시 실제 브라우저 렌더링까지 발생합니다. 이 트래픽은 로그·WAF·모니터링에 보입니다.

### 상태변경 가드 (기본 ON)

가드는 scanner 자체의 route/click 탐색이 만드는 mutation 위험을 줄입니다.

- **`interactive_clicking = false`** — button/tab/role element click은 기본 off입니다.
  standard config의 route-link 탐색은 계속 활성화됩니다.
- **`block_state_changing_requests = true`** — 탐색이 시작된 뒤 유발된
  `POST`/`PUT`/`PATCH`/`DELETE`는 가로채어 blocked-attempt 안전 telemetry로 기록한 뒤
  abort합니다. 저수준 collector의 `on_state_change_attempt` callback이 명시적으로 승인하면
  예외입니다. 차단된 attempt는 dispatched 또는 response-observed endpoint가 아닙니다.
- guard는 delayed request를 포함해 해당 page lifetime의 나머지 동안 유지됩니다. Playwright
  routing은 service worker가 가로챈 request를 검사할 수 없으므로 method 기반 guard를 꺼도
  headless context에서는 service worker를 항상 차단합니다.
- 초기 page-load request는 guard가 armed되기 전에 발생합니다. 의미상 상태를 바꾸는 `GET`은
  method list 밖이며, operator가 guard를 끄거나 승인 callback을 연결할 수도 있습니다.

이는 bounded traffic safeguard이지 절대적인 non-mutation 증명이 아닙니다. 가장 좁은 traffic
surface가 필요하면 interactive clicking을 끄고 headless 수집을 비활성화한 profile을
사용하세요.

### 스로틀링, 스코프 & SSRF

- **도메인별 적응형 레이트리밋** — 요청 간 `rate_limit`초(기본 `1.0`), `429`/`5xx`에 자동 백오프(×2, 최대 60s), 성공 시 회복. 동시성은 `max_concurrent`로 제한.
- **SSRF / 스코프 가드** — 모든 시드와 다운로드를 검증: localhost·클라우드 메타데이터 호스트, 사설/루프백/링크로컬/CGNAT IP(`169.254.169.254` 포함), DNS 리바인딩 체크, non-`http(s)` 스킴 차단. `ScopePolicy`가 허용/차단 도메인 강제.
  - **인가된 내부 스캔** — 내부망의 dev/staging 서버처럼 대상이 **사설**(RFC1918/CGNAT/ULA) 대역으로 resolve되는 경우 `--allow-private-ips`(또는 `scope.allow_private_ips: true`)로 허용. 기본 **off**의 명시적 옵트인이며, 루프백·클라우드 메타데이터(`169.254.169.254`)·멀티캐스트·예약 대역과 차단 호스트명(`localhost` 등)은 플래그와 무관하게 계속 차단됩니다.
- **시크릿 마스킹** — 시크릿 발견은 마스킹(`secret_visible_chars=4`), 요청 컨트랙트 추출 시 자격증명 형태 값은 디스크에 닿기 전에 `<REDACTED_*>`로 리댁션.
- **기타 하드닝** — 10 MB 다운로드 상한, 10 리다이렉트 상한, 인증 입력 CR/LF/NUL 검증, 로컬 분석 경로 순회 방지.

**부하는 어느 정도?** download limiter 기본 목표는 도메인당 약 초당 1요청이지만
collector/navigation request와 target이 생성하는 browser traffic이 더해지므로 보편적인 “사용자
한 명” 부하로 환산할 수 없습니다. `rate_limit`을 `0`에 가깝게 낮추고
`max_concurrent`를 올리면 burst가 발생할 수 있으므로 기본값 또는 conservative profile을
유지하세요.

> **BundleInspector는 DoS 도구가 아닙니다.** 다만 잘못 설정한 공격적 스캔은 일부 프로그램에 과할 수 있습니다. 항상 타겟 규칙과 트래픽 제한을 준수하세요.

### 자주 겪는 차단 & 권장 옵션

수정 가능한 이유로 차단/스킵될 때 경고 **바로 옆에 `hint=`**가 출력되고, **JS 0개 분석** 시에는 요약에 권장 조치 목록이 눈에 띄게 나옵니다:

| 상황 (로그 이벤트) | 이유 | 권장 옵션 |
|---|---|---|
| `seed_url_blocked` / `ssrf_blocked` — *"Resolved IP is blocked"* | 대상이 **사설/내부** IP로 resolve됨 | **인가된** 내부/개발 대상이면: `--allow-private-ips` (또는 `scope.allow_private_ips: true`) |
| `seed_url_blocked` — *"Blocked host"* | `localhost` / 클라우드 메타데이터 호스트명 | **설계상 차단** — 스캔 불가(우회 불가) |
| `seed_url_blocked` — *"Blocked/Unsupported scheme"* | non-`http(s)` URL(`javascript:`/`data:`/`file:`) | `http://` 또는 `https://` URL 사용 |
| `file_too_large` | JS가 `crawler.max_file_size`(기본 10 MB) 초과 | `--config`에서 최대 67,108,864 byte(64 MiB)까지 상향 |
| `headless_error` | Playwright/Chromium 미설치 또는 TLS 가로채기 프록시 | `playwright install chromium`, 또는 `--no-headless`(conservative 프로파일) |
| **JS 0개 분석** | 시드 차단 / 스코프 밖 / 런타임 주입 JS | 출력된 권장 목록 참고: `--allow-private-ips`, `--scope` 확대, 또는 헤드리스 프로파일 |

---

## 🔬 탐지 커버리지

### 핵심 카테고리

| 카테고리 | 기본 심각도 | 무엇을 찾나 |
|---|---|---|
| **Endpoint** | INFO | provenance-aware global `fetch`/`Request` clone·override, exact axios import/`require`/instance/default, 할당된 `XMLHttpRequest`의 open/header/send 순서, `URL`/`URLSearchParams` mutation, API/server-path literal을 탐지합니다. lexical shadowing이나 reassignment는 client provenance를 kill합니다. 해석되지 않은 dynamic segment는 resolver note와 bounded-resolution telemetry를 가진 `${dynamic}` LOW-confidence finding으로 남습니다. |
| **Route inventory** | INFO | 인식된 framework declaration뿐 아니라 bounded unused TypeScript enum, static catalog, transpiled enum, supported alias에서 `client_route`, `route_path`, `chunk_route`, `nextjs_page`를 찾습니다. Query/hash identity를 보존하고 `execution_state=not_assessed`이므로 inventory 자체는 reachability나 HTTP request의 증명이 아닙니다. |
| **Secret** | HIGH | credential capability가 있는 AWS/Azure/GCP/OpenAI/Anthropic/GitHub/GitLab/Stripe/Slack/Twilio token, DB connection string, JWT/private-key material, generic secret assignment, entropy-backed random blob을 찾습니다. 명백한 placeholder는 제외하고 demo/mock provider 형태 credential은 context-suppressed evidence로 보존합니다. 의도적으로 공개되는 provider identifier는 별도 **Config**로 보고합니다. |
| **Config** | INFO | Google OAuth client ID, Stripe publishable key, Twilio account/API-key SID, Firebase database/storage host, Auth0 domain, Sentry DSN, browser monitoring key, SSH public key, Google service-account document marker처럼 의도적으로 공개되는 client configuration을 찾습니다. authenticator가 아니므로 secret masking이나 기본 rotation 권고를 적용하지 않으며 origin/referrer/bundle/provider restriction을 검토해야 합니다. |
| **Domain** | MEDIUM | host 형태 또는 network provenance가 있는 내부/스테이징 대상(`dev`/`staging`/`qa`, suffix에 고정된 `.internal`/`.local`/`.corp`), Kubernetes/Docker/AWS-internal host, 사설/루프백 IP, cloud bucket, metadata target을 찾습니다. `test.user.profile` 같은 환경 namespace는 환경 단어가 있다는 이유만으로 host가 되지 않습니다. |
| **Flag** | LOW | 피처 플래그 키워드, SDK(LaunchDarkly, Optimizely, Split, ConfigCat, Unleash …), 플래그 설정 엔드포인트, 플래그 체크 함수, admin/debug 식별자. |
| **Debug** | 경로별 | 등급화된 debug surface(`/shell`,`/eval` → CRITICAL; `/debug` → HIGH; `/actuator`,`/test` → MEDIUM; `/health`,`/swagger` → LOW), 민감 경계의 `console.*`, `debugger`, dev-only branch, source-map 노출을 찾습니다. 일반 `/admin`/`/internal` route와 `alert()`은 더 강한 debug evidence 없이는 debug finding이 아닙니다. |
| **Sink** | sink별 | dynamic value가 들어가는 typed DOM/code/navigation sink를 찾습니다. `innerHTML`/`outerHTML`/`srcdoc`, `setHTMLUnsafe`, `Range.createContextualFragment`, `document.write`, 위험 attribute, jQuery HTML API, React/JSX `dangerouslySetInnerHTML`, typed DOM receiver의 `Reflect.set`/`Object.assign`, `eval`/`Function`/`execScript`, string timer, dynamic navigation을 포함합니다. 지원되는 source-to-sink pattern은 CONFIRMED scanner evidence class를 받을 수 있지만 이는 not exploit proof입니다. Decode propagation, exact Map key, bounded `atob` decoding은 direct/member/constant alias, 정확한 async/Promise continuation, 실제 소비된 generator, source-order가 확정된 재할당, direct `bind`/`call`/`apply` 흐름을 거쳐 credential/HTTP endpoint literal/computed sink key까지 추적합니다. 무관한 raw literal은 finding으로 유지합니다. Shadowed/unknown Axios/XHR client와 typed receiver는 abstain하고, 재현된 local `location` shadow case도 이제 abstain합니다. Dynamic/encrypted/unsupported transform과 runtime-only value는 static closure 밖에 남습니다. |
| **Upload** | 신호별 | file/blob-backed `FormData.append`/`set`, 실제 file input, multipart file evidence, upload context의 client-side extension/MIME allowlist처럼 evidence-backed file-upload surface를 찾습니다. bare 또는 text-only `FormData`와 generic `allowedTypes` config는 upload가 아닙니다. |

Axios/XHR semantics는 source order를 따릅니다. Callable/default/created client와 saved, bound,
destructured method alias를 추적하고 XHR은 유효한 `open` -> `send` 및 listener lifecycle을
요구합니다. Assignment/delete/compound/logical-assignment에서 side effect가 있는 receiver와
computed key는 한 번만 평가합니다. Shadowed/unknown client, 잘못된 순서, provenance kill,
removed listener, late listener는 abstain합니다. `config` release profile은 parent gate와 정확히
11개 provider subtype으로 구성됩니다. Auth0 domain, Firebase database/storage URL, Google OAuth
client 및 service-account marker, New Relic browser key, Sentry DSN, SSH public key, Stripe
publishable key, Twilio account/API-key SID입니다.

**Chunk Analyzer**가 Webpack/Vite 코드 스플릿 인프라와 지연/은닉 라우트를 추가로 드러냅니다.

> **Sink**·**Upload** 탐지기는 *지표*이지 확정 취약점이 아닙니다: 정적 번들 스캔은 서버측 통제(인가, 서버 파일 재검증)나 입력의 공격자 제어 여부를 볼 수 없습니다. 수동/DAST로 확인할 sink·표면을 정확히 안내합니다 — 저장값이 흘러드는 `.html()`/`innerHTML=`는 **저장형 XSS**의 클라이언트 절반, 클라이언트측 `allowedExt` 검사는 **무제한 파일 업로드**의 클라이언트 절반입니다.

### 7가지 고도화

| ID | 이름 | 내용 |
|---|---|---|
| **enh1** | 클라이언트 사이드 접근제어 게이팅 | 실제 role/permission/entitlement/`canX` authorization evidence가 guard하는 positive HTTP 또는 `websocket_url` network request를 표시하고 심각도를 올립니다. 별도 positive request finding이 없는 route/import/GraphQL/`ws_message` inventory는 제외합니다. generic browser Permissions API, `accessKey`, upload `allowedTypes` config는 authz evidence가 아닙니다. |
| **enh2** | 휴면/은닉 엔드포인트 | 정적 endpoint를 **complete response-observed** runtime baseline과만 대조합니다. partial baseline은 관측된 positive를 annotate할 수 있지만 dormant negative를 증명하지 않으며, `not_collected`는 dormancy claim을 만들지 않습니다. |
| **enh3** | 재현 가능한 요청 컨트랙트 + PoC | request clone/override, exact client, alias, source-ordered XHR lifecycle, URL mutation을 따라 method, URL, header, auth, query, body shape를 복원합니다. unresolved dynamic segment와 resolver cap은 note로 남고 credential 형태 값은 redaction됩니다. |
| **enh4** | IDOR + HTTP 메서드-플립 | 모든 dynamic path segment를 먼저 neutral `path_parameter`로 태깅하고 entity/object selector evidence가 있을 때만 `idor_candidate`를 추가합니다. calendar/version/search/socket 숫자는 neutral이며 unseen 표준 method는 advisory fuzz hint입니다. |
| **enh5** | 클라이언트 라우트 inventory | 인식된 framework provenance와 bounded unused TypeScript enum/static catalog/transpiled enum/alias recovery에서 `client_route`, `route_path`, `chunk_route`, `nextjs_page`를 냅니다. 모든 route는 `not_assessed`이며 hidden/dormant/reachable claim에는 별도 runtime 또는 request evidence가 필요합니다. |
| **enh6** | GraphQL + WebSocket 표면 | `gql` tagged operation과 verified GraphQL HTTP/client transport의 plain query-object property만 추출합니다. WebSocket `.send()`/`.emit()`도 verified WS/Socket.IO client가 필요하므로 무관한 application method는 abstain합니다. |
| **enh7** | 런타임 관측 엔드포인트 | response에서 관측됐지만 정적으로 없는 first-party HTTP/WebSocket endpoint를 노출합니다. report는 `collected`/`partial`/`not_collected`, observed count, reason을 기록하며 attempted/blocked/merely dispatched request는 runtime-observed가 아닙니다. |

### 다운로드 표면 (Download surfaces)

파일을 클라이언트로 서빙하는 replayable-HTTP 엔드포인트는 고가치 표면입니다 — path traversal,
파일 IDOR, SSRF, forced browsing. 전용 분류기가 **파일** 다운로드 엔드포인트를 태깅하고
**어떤 파라미터**가 **어떤 위험**인지 지목합니다. Route/import/GraphQL/`ws_message`
inventory와 `websocket_url` finding은 이 HTTP-only projection에 들어가지 않습니다.

**엔드포인트 이름이 아니라 "파일을 서빙하느냐"로 등급 판정.** 판단 기준은 "쿠폰이냐"가 아니라 **"파일을
서빙하느냐"** — 쿠폰/리포트/기프트 "다운로드"는 바코드 **PDF/이미지**를 서빙하는 경우가 많고(임의파일다운로드/
traversal/IDOR 취약점), 그래서 **일괄 제외하지 않습니다.** 2단계:

- **CONFIRMED** — 파일-다운로드 키워드(`fileDown`/`getFile`/`atchFileDown`/`excelDown`/`download.php`…),
  강한 파일 파라미터, office/archive 확장자, **또는 호출부 근처의 파일-응답 메커니즘**(`responseType:'blob'`,
  `createObjectURL`, `download` 속성, `saveAs`, `content-disposition`, `application/pdf`) — 이름과 무관하게
  PDF를 스트리밍하는 쿠폰 엔드포인트도 잡습니다.
- **POSSIBLE(검증)** — 강한 신호 없는 download/export 키워드; 낮은 신뢰도로 "응답이 파일인지 검증하라" 노트와 함께
  표기(`…Count`/`…Agree` 같은 데이터/액션 엔드포인트는 제외).

키워드는 **단어 경계** 매칭(→ `uploadFile`/`profileView`/`targetImage` 오탐 없음), 업로드 엔드포인트 제외,
고위험 판정은 강키워드 **AND** 강파라미터 필요.

**한국 엔터프라이즈 관례(깊이).** eGovFrame / Nexacro / XE·Rhymix / 그누보드 파라미터명:

| 파라미터 | 의미 | 위험 |
|---|---|---|
| `atchFileId`, `fileSn`, `fileMngId`, `nttFileId`, `bsnsFileSn`, `file_srl` | 첨부파일ID/순번 | **file-IDOR** |
| `fileNm`, `orgnlFileNm`, `streFileNm` (`Nm`=名) | 파일명 | **path-traversal** |
| `fileStreCours` (`Cours`=경로), `filePath`, `savePath` | 저장경로 | **path-traversal** |
| `imageUrl`, `fileUrl`, `remoteUrl` | 원격 fetch | **SSRF** |
| `objectKey`, `s3Key` | 클라우드 스토리지 키 | file-IDOR |

엔드포인트에 **`▾ download: <위험>`** 태그 + 전용 **Download Surfaces 표**(콘솔) / 대시보드 드로어의
**`DOWNLOAD: <위험>` 배지와 Download-surface 패널**로, 정확한 파라미터와 테스트 방법(`../../etc/passwd`,
id 열거, `169.254.169.254` …)을 표기. 비파괴 — 태깅만, 탐지 불변.

### 위험 등급

모든 발견은 점수화·등급화됩니다:

| 등급 | 의미 |
|---|---|
| **P0** | 치명적 — 즉시 대응 |
| **P1** | 높음 |
| **P2** | 중간 — 조사 필요 |
| **P3** | 낮음 / 정보성 |

---

## 노이즈 감소 & 트리아지

정적 스캐너는 서드파티 라이브러리와 패턴-only 매치에서 과탐이 많습니다. BundleInspector는 이를
**비파괴적으로** 줄입니다. 아래의 좁은 규칙을 충족한 finding만 **라벨링 + 하위 정렬(demote)하고
절대 삭제하지 않으므로** detector output과 탐지 불변성 gate는 그대로 유지됩니다.

프레젠테이션 레이어 패스가 다음일 때 `likely_fp`(사유 포함)로 태깅합니다:

| 규칙 | 무엇을 강등 | 왜 오탐인가 | 안전장치 |
|---|---|---|---|
| **A** | **서드파티 라이브러리 파일**(`jquery`/`swiper`/`jsencrypt`/…) 안의 "시크릿" | 라이브러리 정규식/CSS/base64 알파벳 문자열, 앱 크리덴셜 아님 | `category == secret` + 벤더 파일일 때만 |
| **C** | base64 키 본문 없는 `-----BEGIN … PRIVATE KEY-----` **마커만** | PEM 파싱/라벨 코드, 유출된 키 아님 | 실제 키는 절대 강등 안 함 — 스니펫에 base64 본문 **또는** PEM 구조(`-----END`/`Proc-Type:`/`DEK-Info:`)가 있으면 유지 |

**CONFIRMED** scanner evidence class를 가진 finding은 triage에서 **절대** 강등되지 않습니다.
이 우선순위는 exploit proof나 타겟이 취약하다는 확인이 아닙니다.

canonical operational triage는 additive이며 raw severity, risk tier, risk score를 보존합니다.

1. `confirmed: true`는 noise 및 low-confidence 강등보다 우선합니다.
2. 그 외에 `likely_fp: true` 또는 nonblank `third_party_file`이면 effective 결과는
   `INFO` / `P3` / `0.0`입니다.
3. 그 외 unconfirmed LOW-confidence finding은 severity를 한 단계 낮추고, raw `P0`/`P1`은
   effective `P2`가 되며 effective risk score는 최대 `4.99`입니다.
4. 나머지는 raw value를 유지합니다.

console ordering과 `--fail-on`, report threshold, HTML dashboard, SARIF, 두 MCP projection은
effective operational value를 사용합니다. raw value와 triage reason은 감사용으로 남으므로
underlying finding set이 아니라 우선순위만 달라집니다.

**어디서 보이나**
- **콘솔** — likely-FP/벤더 발견은 맨 아래로 정렬 + 태깅(`[3p:…]` / `[likely FP: …]`), 카운트 라인이 `--first-party-only`로 숨기라고 안내.
- **HTML 대시보드** — 벤더/오탐 findings는 **강등**됨: 플래그되고 최하단에 정렬되며 **Status** 패싯으로 필터할 수 있습니다. Triage는 canonical scanner/persisted finding set에서 이를 삭제하지 않지만, 별도로 설정한 output threshold는 rendered HTML/JSON/SARIF copy에서 row를 생략할 수 있습니다. Findings 뷰의 안내 문구는 embedded row 중 몇 개가 강등됐는지와 **나열된 항목이 전부 확정 취약점은 아님**을 명시함(정직한 표현 — "likely-real"은 절대 사용하지 않음). 각 finding의 드로어를 열면 sink에 도달하는 정확한 값을 **Dangerous value**로 표기하고, 코드 스니펫이 그 값 기준으로 하이라이트됨(여러 줄 HTML 템플릿 깊숙이 있어도).

---

## 출력 & 리포트

| 형식 | 플래그 | 비고 |
|---|---|---|
| **HTML 대시보드** | `-f html` (기본) | 단일 파일·오프라인 대시보드 — 패싯, 드릴다운 드로어, 상관/파일 의존성 그래프, source→sink 플로우, Access-Scoped 투영 미리보기; 자체 JSON을 내장(`convert`로 왕복 가능) |
| **JSON** | `-f json` | redaction을 적용한 전체 구조 필드. asset 분석 입력 byte는 `include_raw_content`를 켜야 포함하며 승인된 normalized derivative일 수 있음; source-map 원본 위치와 고도화 metadata를 보존 |
| **SARIF 2.1.0** | `-f sarif` | GitHub Code Scanning / Azure DevOps용; 룰 `JSFINDER001–009`(secret/endpoint/domain/flag/debug/sink/upload/config 및 `ClientRouteInventory`), CWE 분류, 정규화 vs 원본 위치 코드 플로우; public config와 route inventory는 별도 note-level rule 사용 |

HTML 파일은 `file://`로 바로 여십시오. 보기 위해 BundleInspector 프로세스나 네트워크
listener가 필요하지 않습니다. First-party focus는 처음부터 켜지지만 confirmed vendor taint는
계속 표시됩니다. 전역 검색, 패싯, 키보드 탐색, 인쇄 시 전체 행 확장, wordlist/fuzz export,
그래프 edge filter를 파일 안에서 사용할 수 있습니다. 대시보드는 전체 finding을 항상
내장하는 것이 아니라 rendered report copy의 모든 finding을 내장합니다. 설정된
`min_severity` / `min_risk_tier` threshold는 그 copy에서 row를 생략할 수 있지만 MCP가 다시
읽는 complete canonical persisted report는 변경하지 않습니다. embedded JSON 32 MiB 기준은
telemetry일 뿐 truncation이나 자동 server fallback이 아닙니다. 매우 큰 실제 리포트는 로컬
브라우저 용량으로 별도 평가해야 합니다. 자동 UI 회귀 gate는 Chromium이며
Firefox/WebKit은 지속 검증 대상이 아닙니다.

상단 selector는 영어, 한국어, Auto를 완전히 offline으로 전환합니다. 선택은 report ID별
localStorage key에 저장되므로 서로 다른 report가 선호 언어를 공유하지 않습니다. `auto`는
`navigator.languages`를 en/ko로 해석하고 그 외에는 en으로 fallback합니다. Storage가 거부돼도
dashboard와 현재 page의 선택은 동작하지만, 다음에 열 때는 artifact에 내장된 locale로
fallback합니다. Application UI, built-in finding/issue 설명, ARIA text는 번역하지만 raw machine
value, rule ID, evidence, code, URL, JSON, SARIF semantics는 번역하지 않습니다.

finding row 하나는 occurrence 하나이지 취약점 수가 아닙니다. Secret unique-value group은 같은
report 안의 exact equality에만 report-local opaque ordinal ID를 사용합니다. 이는 raw-value hash가
아니며 report 사이에서 비교할 수 없고 canonical report를 바꾸지 않습니다. Config 형태 경로는
이제 Flag가 아니라 Endpoint로 분류됩니다. 저장 report와 static HTML은 migration하지 않고
`convert`는 다시 render만 하므로 현재 탐지/category semantics가 필요하면 fresh `scan` 또는
`analyze`를 실행하십시오.

모든 dashboard에는 additive `dashboard_binding`이 있는 canonical sanitized-report JSON island와
동일한 binding을 가진 derived view-model JSON island가 있습니다. Browser는 render 전에 unkeyed
SHA-256 material을 재계산하여 binding 누락, mixed pair, report/job/revision/projection/finding-count/
join-context field의 한쪽 손상을 탐지합니다. 이는 consistency check일 뿐 signature, authenticity
proof, tamper-proof 경계가 아니며 두 island와 binding을 함께 교체하는 coordinated rewrite는
탐지하지 못합니다. Remote `scan`과 local `analyze`는 persistence에 사용된 것과 같은 finalized
report를 render합니다. Successful owned persistence만 MCP reference publication authority이며
generic persistence failure와 ownerless output은 reference 없는 presentation-only 상태로 남지만
self-contained HTML로는 열립니다. Dashboard search/facet/status는 현재 browser projection만
filter하고 두 island나 persisted report를 변경하지 않으며 암묵적 MCP filter가 되지 않습니다.

기본값 `rules.mask_secrets: true`는 두 JSON island를 모두 sanitize합니다. `false`로 설정하면
HTML/JSON/SARIF 출력에 raw 값이 의도적으로 포함되므로 신뢰된 로컬 산출물에만 사용하고
trust boundary 밖으로 공유하지 마십시오.

부가 산출물(메인 리포트 옆에 생성):

- **퍼징 워드리스트** — `-w {all,endpoints,paths,params,domains,dirs}` → `wordlist_endpoints.txt`, `wordlist_paths.txt`, `wordlist_params.txt`, `wordlist_domains.txt`, `wordlist_dirs.txt` (`${…}` → `FUZZ`; ffuf/dirsearch/feroxbuster 호환). Endpoint/path inventory는 replayable HTTP와 client route를 포함하고 route `?/#` identity를 보존합니다. Enum/catalog declaration/member key는 parameter가 되지 않지만 literal route query name은 남습니다.
- **API 맵** — `--api-map` → `api_map.json` + `api_map.txt` (도메인 → 라우트 → 파라미터 ASCII 트리). Replayable HTTP finding만 사용하며 route/import/GraphQL/WebSocket inventory를 HTTP로 재해석하지 않습니다.

기본 리포트 파일명: `bundleInspector_report.<ext>`(scan), `bundleInspector_local_report.<ext>`(analyze), `report.<ext>`(convert).

### 체크포인트 내구성과 aggregate limit

원격 `scan` 또는 로컬 `analyze`의 각 active stage는 완료된 work attempt 수가
`1, 2, 4, ...`일 때 full-state checkpoint를 쓰고 더 최신 progress가 남으면 ordinary terminal
residual snapshot 하나를 추가합니다. Writer가 없으면 schedule state나 synthetic acknowledgement도
없습니다. Await한 durable write가 성공한 뒤에만 acknowledge합니다. Checkpoint serialization
또는 storage가 실패하면 exact exception을 전파하고 acknowledge하지 않으며 이전 in-memory
snapshot과 authenticated checkpoint byte가 계속 authority입니다. Ordinary item failure는 fresh
terminal snapshot에 기록하지만 hard process death에서는 checkpoint flush를 강제하지 않으므로
다음 authenticated resume가 non-durable suffix를 replay합니다. 이는 `O(N log N)`
serialization-work 상한일 뿐이며 speedup, `O(N)` 보장, unlimited-scale 주장이 아닙니다.

현재 checkpoint schema v2는 checkpoint JSON에서 raw JavaScript body를 제거합니다. Captured
또는 inline body는 content hash 아래 authenticated artifact store에 저장되고 checkpoint에는
version, authority, kind, SHA-256, plaintext size를 가진 닫힌 `JSReferenceBodyRef v1` `body_ref`
descriptor만 들어갑니다. Legacy checkpoint schema v1은 raw `captured_content` 또는
`inline_content`를 계속 읽을 수 있습니다. Schema v1은 `body_ref`를 거부하고 schema v2는 두
raw-body field를 거부합니다. 다음 세 admission은 서로 독립적인 64 MiB(67,108,864 byte)
경계입니다: artifact body plaintext limit, complete authenticated checkpoint envelope limit,
complete serialized persisted report limit.

Body externalization은 body-driven checkpoint overflow만 해결합니다. Finding, provenance, line
map, source map, stage state, completeness evidence, complete report는 계속 memory와 각 serialized
candidate에서 materialize됩니다. Non-body aggregate가 checkpoint envelope 또는 persisted report
경계를 넘으면 sharding이나 silent truncation 없이 fail-closed입니다. Arbitrary-scale 보장은
없습니다. 4,096-finding admission은 source-disclosure authority 구성에만 적용되며
finding/report/dashboard/MCP cap이 아닙니다. Serialized envelope가 맞으면 4,097-finding report도
유효하고 ordinary report/dashboard/MCP projection은 사용할 수 있지만 source-disclosure
authority는 unavailable입니다.

Final report serialization 또는 persistence가 실패하면 반환 output은 retryable
`report_persistence_failed` issue가 있는 partial presentation-only 상태입니다. Dashboard/MCP join
reference와 새 canonical/exact report가 없으며 prior authenticated report payload, exact/latest
HEAD, report key state, membership, latest selection은 변경되지 않습니다.

### 분석 completeness

모든 report는 `Report.completeness.status`로 `complete`, `partial`, `failed`,
`cancelled` 중 하나를 가집니다. issue는 stable code/stage, retryable 여부, affected count,
internal diagnostic detail을 포함합니다. 따라서 parser recovery, collection failure,
source-map/virtual-source 손실, cap, custom-rule failure, worker timeout이 clean한 0-finding
결과로 숨지 않습니다. terminal collector loss와 deterministic discovery cap은 `partial`이며
가능한 경우 exact `discovered`/`retained`/`dropped` count와 resumable-frontier marker를
기록합니다. resume 중 AST가 없으면 retained source에서 다시 parse하고, AST와 source가 모두
없으면 `resume_parse_source_missing`을 기록해 partial을 유지하며 분석 완료로 표시하지
않습니다. runtime observation은 `collected`/`partial`/`not_collected`, observed-response count,
stable reason code를 별도로 기록합니다. correlation cap은 known candidate의 exact count 또는
명시적인 lower-bound/unknown count를 `correlation_graph_truncated`로 보고합니다.

HTML은 incomplete banner/issue를, SARIF는 completeness property/notification을, JSON은 설정된
redaction/raw-content 정책 범위에서 structured model을 보존합니다. public 및 privileged MCP는
private diagnostic 없이 allowlisted typed issue/reason code와 닫힌 event/failure,
discovered/retained/dropped, resumable, HTTP-status, graph-truncation telemetry를 보존합니다.
runtime observed-response count는 HTTP(S)-only이며 WebSocket evidence는 별도입니다. Public
report page의 shared header는 completeness issue를 최대 100개 반복하지만 exact issue count를
유지합니다. Privileged `get_completeness`는 100-item page limit을 permanent loss로 취급하지
않고 모든 sanitized issue를 exact total과 signed continuation으로 page합니다.

`partial`, `failed`, `cancelled` 실행은 finding 또는 false negative가 없음을 입증하지 못합니다.
Detector나 classification이 업그레이드된 뒤에는 fresh `scan` 또는 `analyze`만 현재 code와 rule을
평가하며, 저장 artifact를 다시 열거나 convert하는 것으로는 갱신되지 않습니다.

---

## 성능

- **원격 scan 병렬 분석** — 원격 `scan` orchestrator가 `BUNDLEINSPECTOR_PARALLEL`을
  읽습니다. 미설정/`0`/`1` = serial, `auto` = CPU당 worker 1개, 정수 `N` = worker
  `N`개입니다. parse/analyze는 각 worker 안에서 합쳐져 큰 AST가 process 경계를 넘지
  않습니다. 로컬 `analyze`는 현재 serial이며 이 변수를 읽지 않습니다.

  ```bash
  BUNDLEINSPECTOR_PARALLEL=auto bundleInspector scan https://target.example.com
  ```

- **파서 백엔드** — language hint가 있는 JS/JSX/TS/TSX는 필수 Tree-sitter 문법을 먼저
  사용합니다. `BUNDLEINSPECTOR_NATIVE_PARSER=1`은 선택적으로 Node.js/Acorn을 legacy
  Esprima보다 먼저 시도하며, 불완전한 legacy 파싱은 구조 backend로 다시 시도합니다.
- **재개 / 체크포인트** — `--job-id <id> --resume`이 최신 저장 report 또는 authenticated full-state checkpoint를 재사용합니다. 원격/로컬 stage는 위 durable geometric/terminal schedule을 사용합니다. **resume 시그니처**가 동일 job id에서 프로파일·파서·룰·인증·스코프·깊이·헤드리스 설정이 바뀌면 오래된 상태를 무효화합니다.
- **재개 정확성** — local input content, config, report schema, parser identity, engine identity가
  resume contract에 들어갑니다. retryable/incomplete collection work는 false-complete
  checkpoint가 아니라 retry barrier로 유지됩니다. checkpoint AST가 없으면 retained source로
  다시 만들고, 둘 다 없으면 `resume_parse_source_missing`으로 report를 partial 유지합니다.
- **내부 최적화** — content-hash dedup, linear beautify line mapping, pass별
  dependency/runtime cache, call-target/AST memoization, sound required-literal secret prefilter로
  반복 작업을 제한합니다. custom regex, candidate recovery, correlation pass에는 명시적
  time/count/work cap이 있고 모든 graph cap은 exact 또는 lower-bound/unknown loss telemetry를
  공개합니다.
- **릴리스 benchmark gate** — 커밋된 baseline은 정확한 의존성, 측정 origin, CPU provenance를
  가진 Linux x86-64 CPython 3.13 측정입니다. 동일 CPU에서는 point p95 +20%와 RSS +25%를
  적용합니다. CPU가 달라도 gate를 생략하지 않고 current p95 bootstrap 하한을 baseline
  상한 +20%와 비교하며 RSS +25%도 유지합니다. 다만 cross-hardware 결과는 원인을 코드와
  하드웨어 중 하나로 귀속할 수 없으며
  `applied_cross_hardware_attribution_unavailable` 상태를 기록합니다. 절대 상한, 의미,
  completeness, sample, bootstrap, CV gate는 항상 유지되며 baseline은 자동 갱신되지 않습니다.

### 현재 기준 측정

committed reference는 WSL2 Linux x86-64, CPython 3.13.7, AMD Ryzen 9 9950X에서 scenario별
warmup 2회와 measured run 30회로 측정했습니다.

| Correlator fixture | p50 ms | p95 ms | p95 95% bootstrap CI | observed peak RSS | Edge |
|---:|---:|---:|---:|---:|---:|
| 80 module / 160 finding | 503.812 | 555.457 | 544.152-570.135 | 181,248,000 B | 1,130 |
| 200 module / 400 finding | 1,358.582 | 1,443.690 | 1,399.741-1,465.805 | 203,223,040 B | 1,250 |
| 500 module / 1,000 finding | 3,619.876 | 3,831.504 | 3,711.081-3,872.170 | 248,573,952 B | 1,550 |

| Detection/resource scenario | Fixture size | p50 ms | p95 ms | p95 95% bootstrap CI | observed suite peak RSS |
|---|---:|---:|---:|---:|---:|
| complete Tree-sitter TypeScript parse | 1,048,576 B | 813.575 | 871.949 | 851.626-916.838 | 403,648,512 B |
| bounded custom regex timeout | 20,029 B | 53.844 | 53.905 | 53.873-58.864 | 403,648,512 B |
| lexical candidate flood/recovery | 150,123 B | 18.848 | 20.421 | 19.546-20.679 | 403,648,512 B |
| deterministic detector scaling | 134,076 B | 494.395 | 534.477 | 520.760-572.153 | 403,648,512 B |

네 번째 고정 detection contract는 160/320/640/1280개의 독립 binding을 사용합니다. taint와
sink detector를 별도로 측정하면서 크기 `N`마다 detector별 finding이 정확히 `N`개인지,
output digest가 하나로 안정적인지, taint work가 `8N+1`인지, incomplete run이 0인지 고정합니다.

이는 remediation 뒤 처음 기록한 current-reference baseline입니다. 동일 방법의 수정 전 baseline이
없으므로 **속도 개선률을 증명하지 않습니다**. synthetic stage gate이지 end-to-end
`scan`/`analyze`, crawler/browser/network throughput 또는 SLA가 아닙니다. peak RSS는 process
lifetime high-water 관측값이므로 뒤 row와 같은 detection 값은 scenario별 독립 allocation이
아닙니다. 이 고성능 WSL host의 결과를 다른 hardware 성능으로 일반화할 수 없습니다.

### 검증 snapshot과 한계

- 현재 Step-45 source evidence에는 위의 operational local/real-loopback 16/16 lane이
  포함됩니다. 최종 post-change wheel build/install/real-stdio, fresh Linux installed-wheel,
  external GitHub Actions 실행은 release gate로 남으며 이전 installed-artifact/full-suite
  snapshot은 현재 public-v4 source state를 인증하지 않습니다.
- public labeled corpus는 53 case와 2,765 label/prediction에서 31개 release gate를 모두
  통과하며 labeled FP/FN, parser, completeness, invariance, graph, regression failure list가
  비어 있습니다.
- repository-visible frozen governance artifact도 13 case와 2,772 label/prediction에서 같은
  31-key profile을 통과합니다.
- 이 완벽한 in-corpus 관측은 일반적인 100% 정확도 주장이 아닙니다. frozen case는 공개되어
  있고 하나의 vendor-family identity를 공유하며 unseen external independent sample이 아닙니다.
- exact import-edge precision, original source-map column 정확도, injected-cap attribution,
  diagnostic recall에는 각각 독립적인 external labeled estimate가 없습니다.

---

## 인증 & 세션

인증 스캔용 자격증명을 여러 방식으로 제공합니다(CLI 값이 파일 값을 덮어씀):

```bash
# 인라인
bundleInspector scan https://app.example.com -c "session=abc123" -H "X-Env: staging"
bundleInspector scan https://app.example.com --bearer-token "$TOKEN"
bundleInspector scan https://app.example.com --basic-auth "user:pass"

# 파일에서
bundleInspector scan https://app.example.com --headers-file headers.txt      # "Name: Value" 라인 또는 JSON
bundleInspector scan https://app.example.com --cookies-file cookies.json      # JSON / Netscape / 헤더 문자열

# 로컬 브라우저 프로필에서
bundleInspector scan https://app.example.com --cookies-from chrome
```

`--cookies-file`과 `--cookies-from`은 배타적입니다. cookie/header 이름과 값, bearer token,
basic-auth의 두 구성요소는 CR/LF/NUL control character를 거부합니다.

### 전체 `Cookie:` 헤더 재사용

큰 브라우저 세션을 재사용하는 가장 쉬운 방법은 `--cookies-file`입니다: DevTools의 `Cookie: …` 헤더 전체를 텍스트 파일에 붙여넣고 지정하면 됩니다. `--cookies-file`은 다음을 모두 받습니다:

- **쿠키 헤더 문자열** — `Cookie: a=1; b=2; …` (`Cookie:` 접두사는 선택),
- **Netscape/curl** 쿠키 파일,
- **JSON 배열**(브라우저 확장 익스포트) 또는 **EditThisCookie** JSON.

```bash
# cookies.txt 에 한 줄:  Cookie: WMONID=…; sso_key=…; JSESSIONID=…
bundleInspector scan https://app.example.com --cookies-file cookies.txt --scope "*.example.com"
```

긴 세션에는 `-c name=value` 보다 이 방식을 권장합니다: 셸 이스케이프가 전혀 필요 없고(값에 `$`, `%`, `:`, `=`, 빈 값이 있어도 됨) 헤드리스 브라우저의 쿠키 잼에 실제 쿠키로 주입됩니다. 파일은 라이브 세션이므로 **비밀로 취급**하고 커밋하지 마세요.

---

## 커스텀 룰

`--rules-file`로 나만의 탐지를 추가합니다(단일 JSON/YAML 파일, 디렉터리, 또는 `rules/` 형제 디렉터리를 둔 `meta.yml`). 세 가지 매처 계열을 지원합니다: **regex**, **ast_pattern**, **semantic**. 전체 DSL과 예제는 [`docs/CUSTOM_RULES.md`](CUSTOM_RULES.md) 참고.

```bash
bundleInspector analyze ./dist --rules-file my-rules.yml
```

---

## Python API

프로그램적으로도 구동할 수 있습니다:

```python
import asyncio
from bundleInspector import BundleInspector, Config

async def main():
    report = await BundleInspector(Config()).scan(["https://target.example.com"])
    for f in report.findings:
        print(f.risk_tier, f.category, f.extracted_value)

asyncio.run(main())
```

공개 심볼: `BundleInspector`, `Config`, `ScopeConfig`, `AuthConfig`, `JSAsset`, `Finding`, `Evidence`, `Correlation`, `Cluster`, `Report`, `Severity`, `Confidence`, `Category`, `RiskTier`.

---

## 동작 원리

`scan` 파이프라인은 8단계로 실행됩니다(`analyze`는 동등한 로컬 파이프라인 실행):

1. **Crawl** — JS 발견(정적 HTML 수집기 — 외부 `<script src>` **및 인라인 `<script>` 본문** — 선택적 헤드리스 렌더, 빌드 매니페스트 프로빙); SSRF 검증 시드; response-observed headless HTTP/WS traffic만 runtime 분석에 들어가며 attempted/blocked/dispatched telemetry는 분리.
2. **Download** — 도메인별 레이트리밋·동시성 세마포어·SSRF 재검증·크기 상한·콘텐츠 해시 중복 제거로 JS 다운로드.
3. **Normalize** — raw content-hash artifact를 유지하고, raw-literal monotonicity 검사를 통과한
   일반 JS만 선택적으로 beautify하며, generated/original line mapping과 bounded inline/external
   source map을 해석. TS/JSX 형태 또는 literal을 잃는 후보는 raw-equivalent 유지.
4. **Parse** — JS/JSX/TypeScript/TSX language hint가 있으면 해당 Tree-sitter 문법을 먼저
   사용하고, 힌트가 없는 입력은 선택적 Acorn 및 legacy/recovery 순서로 AST 생성.
5. **Analyze** — provenance-aware built-in/custom rule, typed dataflow, context filtering, enh1 gating, position mapping 실행. source-map `sourcesContent`는 bounded virtual-source evidence로 분석하고 configured loss를 명시.
6. **Correlate** — observation-safe enh2 annotation 뒤 canonical exact import/re-export/dynamic/runtime identity로 deterministic directional edge와 cluster 구축. partition-fair work cap은 graph를 조용히 자르지 않고 exact 또는 lower-bound/unknown drop telemetry를 기록.
7. **Classify** — raw risk/severity를 부여한 뒤 raw evidence를 덮어쓰지 않고 canonical effective triage 추가.
8. **Report** — finding/report/checkpoint 조립·요약·영속화. console, dashboard, SARIF, MCP가 같은 effective operational projection을 사용하면서 raw audit value를 보존.

---

## 참고 & 제약

- **내장 프록시 미지원.** `--proxy` 플래그가 없어 트래픽을 Burp/ZAP 같은 상위 프록시로 라우팅하지 않습니다. 필요하면 OS/네트워크 레벨에서 가로채세요.
- **종료 코드.** `0` = 성공(발견이 **있어도**), `1` = 오류/중단, `2` = `--fail-on` effective-severity gate 발동. `--fail-on` 없이는 심각도 기반 게이트가 없어 발견이 있어도 `0`으로 종료됩니다 — `--fail-on`을 쓰거나 리포트/SARIF로 판정하세요. (잘못된 CLI 인자도 Click에 의해 파싱 단계에서 `2`로 종료되지만, 스캔 전·리포트 미생성 시점이라 게이트 발동과 구분됩니다.)
- **설정 파일 전용 항목.** 주요 예로 `interactive_clicking`,
  `block_state_changing_requests`, `min_severity`, `min_risk_tier`가 있으며
  `--config` YAML/JSON 파일로 지정합니다.
- **`on_state_change_attempt` 승인 callback**은 저수준 `HeadlessCollector` integration
  point이며 CLI option이나 wiring된 high-level `BundleInspector` API가 아닙니다. callback이
  없으면 guarded state-changing request를 차단합니다.
- **중복 쿠키 이름**은 헤더 문자열에서 뒤 값이 채택됩니다(last-wins).
- **Headless response memory bound.** 신뢰할 수 있는 `Content-Length`는 capture 전에
  거부하지만, length가 없거나 거짓인 한 response는 Playwright `response.body()`가 materialize한
  뒤에야 `max_file_size`를 검사할 수 있습니다. capture semaphore는 동시성만 제한하고 이 한
  response allocation을 제한하지 않습니다.
- **정적 분석 경계.** dynamic code, unresolved cross-file/runtime value, server-side
  authorization/validation, 의도적으로 bounded cap은 여전히 FP/FN을 만들 수 있습니다.
  0-finding 결과를 해석하기 전에 `Report.completeness`를 확인하세요.
- **검증된 Step-45 closure와 residual.** 지원되는 direct/member/constant-alias `atob` 형태와
  async/Promise continuation, 실제 소비된 generator/async generator, source-order가 확정된
  함수 재할당, direct `bind`/`call`/`apply` 호출을 통한 정확한 propagation은 provider
  credential, HTTP endpoint literal, computed DOM sink key를 복원합니다. 무관한 raw literal은
  finding으로 유지하고 dynamic/encrypted/ambiguous/unsupported 흐름은 abstain합니다. Encoded
  finding에는 `static-transform-atob`, `encoded-source`가 붙지만 decoded plaintext, raw
  decoded match text, encoded credential subject, reconstruction recipe는 public/privileged
  MCP에 노출되지 않습니다. 재현된 local `location` shadow case는 abstain하고 실제 flag
  finding 25개는 유지하되 secret-category duplicate는 제거했습니다. Route inventory는 unused
  enum/catalog entry까지 포함하지만 `not_assessed`이며 reachability claim이 아닙니다.
  Dynamic/encrypted value, unsupported transform, runtime-only behavior, bounded
  evaluator/parser/route cap은 typed completeness loss와 함께 residual FN risk로 남습니다.
  53-case corpus 결과는 universal zero-FP/FN 주장이 아니며 임의의 external JavaScript,
  route reachability, live target, Claude Desktop/Burp interoperability, production-model
  quality는 `NOT_ASSESSED`입니다.

---

## 문제 해결

| 증상 | 해결 |
|---|---|
| `scan`에서 `playwright`/브라우저 오류(`headless_browser_not_installed`, `Executable doesn't exist` 등) | `playwright install chromium` 실행, 또는 `--no-headless`(headless 수집 비활성화 profile) 사용. 정적/매니페스트 수집은 계속 돌지만 SPA는 headless browser가 있어야 JS를 얻을 수 있습니다. |
| `playwright install`이 `SELF_SIGNED_CERT_IN_CHAIN`으로 실패 | TLS를 가로채는 프록시(사내 MITM)가 Node 다운로드를 깨뜨리는 경우. **안전한 해결:** 프록시 루트 CA를 지정 — `setx NODE_EXTRA_CA_CERTS C:\경로\corp-root-ca.pem` 후 셸 재시작하고 재실행. **빠른(비보안) 해결:** `$env:NODE_TLS_REJECT_UNAUTHORIZED=0; playwright install chromium` (해당 세션만). 프록시가 필요하면 `$env:HTTPS_PROXY`도 설정. |
| 스캔이 너무 공격적/시끄러움 | `--config examples/scan-profiles/conservative.yml` 사용, `--rate-limit` 상향, `max_concurrent` 하향 |
| Acorn 경로가 안 쓰임 | Acorn은 선택 사항입니다. Node.js가 `PATH`에 있고 `acorn`을 찾을 수 있으며 `BUNDLEINSPECTOR_NATIVE_PARSER=1`인지 확인하세요. language hint가 있는 최신 입력은 의도적으로 Tree-sitter를 먼저 사용합니다. |
| 재개가 처음부터 다시 돎 | 동일 `--job-id`에서 설정(프로파일/룰/스코프 등)이 바뀌어 오래된 상태가 의도적으로 무효화됨 |
| 시크릿이 마스킹됨 | 정상 — 로컬·신뢰 분석에서만 설정 파일에 `rules.mask_secrets: false` 지정 |
| 큰 로컬 번들이 느림 | 로컬 `analyze`는 serial입니다. fidelity tradeoff가 허용되면 config에서 beautify/source map을 끄거나 독립 input set을 나누세요. |
| MCP가 시작되지만 job이 없음 | `scan`/`analyze`와 정확히 같은 `cache_dir`를 사용하세요. ownerless legacy job은 의도적으로 보이지 않습니다. |
| `bundleInspector-mcp` 실행이 멈춘 것처럼 보임 | stdio에서는 정상입니다. MCP client가 process를 실행하고 stdin/stdout으로 protocol message를 교환하도록 설정하세요. |
| `bundleInspector-mcp-privileged`가 시작을 거부함 | signed `--config`와 전용 `--config-key`를 모두 지정하거나 문서의 두 환경변수를 모두 설정하세요. closed payload를 바꾼 뒤에는 다시 서명해야 하며 `.public-view-key`를 재사용하면 안 됩니다. |
| 대시보드 AI reference로 privileged analysis/finding을 찾지 못함 | signed profile이 대시보드의 정확한 persisted `report_id`, 동일 cache/owner principal, 동일 remote/local analysis kind를 사용하는지 확인하세요. Reference는 lookup aid일 뿐 grant 범위를 넓히지 않습니다. |
| 로컬 분석 handoff에 live target이 없음 | 해당 asset의 raw ID 또는 SHA-256 content hash로 선택되는 모호하지 않고 만료되지 않은 signed `local_target_mappings` 항목을 하나 추가하세요. BundleInspector는 로컬 파일 경로에서 배포 target을 추론하지 않습니다. |
| Windows에서 한글 등 비ASCII 콘솔 출력이 깨짐 | 자동 처리됨 — CLI가 stdout/stderr를 UTF-8로 강제하므로 `PYTHONIOENCODING` 설정 불필요. UTF-8 지원 터미널(예: Windows Terminal) 사용 |
| `--cookies-from`이 쿠키를 못 가져옴 | DB(및 `-wal`)를 복사하므로 브라우저를 켜둔 채로 가능합니다. 필수 `cryptography` 의존성이 지원되는 Chrome/Edge/Chromium 값을 Windows에서 복호화합니다. 그래도 비면 app-bound 암호화(Chrome 127+)일 수 있으므로 쿠키 확장으로 JSON을 내보내 `--cookies-file`을 사용하세요. |

---

인가된 보안 테스트를 위해 만들어졌습니다. 책임감 있게 사용하세요. 짧은 버전은 [README](../README.ko.md)를 참고하세요.
