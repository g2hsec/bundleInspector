# 📖 BundleInspector — 사용설명서

> 2026-12-28 갱신: 서버·프레임워크·서비스 식별과 이를 위한 선택적 추가 요청(`--server-probes`), PC 메모리에서 정한 예산 안에서 여러 CPU로 하는 분석, 메모리 한도를 넘는 스크립트를 텍스트로 읽는 분석, 전역 값으로 완성하는 요청 URL을 반영했습니다. 이전 갱신(2026-12-10): 리포트 하나로 병합하는 다중 target 스캔, 복사할 수 있는 요청 텍스트를 제공하는 요청 재구성, 페이지 location으로 만든 URL(`base_url` finding), 분석하는 모든 스크립트의 base64 재분석, 크기·리다이렉트 횟수·요청 간격 제한 없는 first-party 수집을 반영했습니다. 이전 갱신(2026-12-01): 모듈 간 DOM 데이터 흐름, 완료한 결과를 반환하는 작업 단위별 분석 제한 시간, 체크포인트 실패와 리포트 크기 계약, partial-parse fragment replay, hinted parse fallback, 브라우저와 같은 텍스트 디코딩, confidence-threshold note, 스캔 브라우저 트래픽 정책, taint/sink 규칙 보완, 파일 안의 전송 수단이 보내지 않는 GraphQL 문서의 `graphql_document` 단서를 반영했습니다. 이전 갱신(2026-11-30): endpoint evidence lane, 런타임 참조 수집, source-map header와 probe, route 기반 headless 탐색, semantic risk tier, coverage signal, `--fail-on-tier`, legacy masking 경고. 출력은 원문을 보존하며 public MCP schema는 6, privileged는 analysis 9 / policy v9입니다.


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

- **`scan`** — 하나 이상의 라이브 사이트를 크롤(정적 HTML 수집기 + 링크와 client route를 탐색하는 선택적 헤드리스 Playwright 렌더링 + 빌드 매니페스트 프로빙)하고, 발견한 자바스크립트와 그 코드가 런타임에 불러오는 스크립트(webpack chunk map, worker, service worker 등록, `importScripts`, Vite preload 목록, Next.js build manifest)를 함께 다운로드해 분석합니다. target이 여러 개면 target마다 sub-job 하나로 스캔한 뒤 리포트 하나로 병합합니다.
- **`analyze`** — 동일한 분석 엔진을 로컬 파일/디렉터리/글롭에 대해 **네트워크 트래픽 없이** 실행합니다.

다운로드한 byte는 content hash 아래 보존합니다. 조건에 맞는 일반 JavaScript는 raw literal
보존 검사를 통과한 whitespace-reflow 파생물을 사용할 수 있고, TS/JSX 형태 또는 literal을
잃는 후보는 decoded source와 byte-equivalent한 상태로 유지합니다. 선택된 분석 content를
AST로 파싱한 뒤 **endpoint, secret, 공개 configuration identifier, domain, flag, debug
surface, sink/dataflow, upload** rule을 실행하고, 7가지 recon 고도화와 `P0–P3` 위험 등급을
적용합니다. source-map 원본은 가능한 경우 bounded virtual source로 분석합니다.

> **버전:** `0.1.0` · **Python:** `3.10-3.14` (`>=3.10,<3.15`) · **라이선스:** MIT

---

## 설치

Python 3.10-3.14가 필요하며, 그 밖의 버전에는 `pip`이 설치를 거부합니다. 3.14는 가능하면 3.14.5
이상을 쓰세요. 3.14.0-3.14.4에는 증분(incremental) 가비지 컬렉터가 들어 있었고, 메모리 사용량이 크다는
보고가 있어 CPython이 3.14.5에서 이를 되돌렸습니다. 테스트 스위트는 두 경우 모두 통과하지만, 그
컬렉터는 순환 가비지를 더 늦게 회수하므로 큰 스캔에서 메모리를 더 오래 잡고 있을 수 있습니다.

**uv로 설치(권장).** [uv](https://docs.astral.sh/uv/)는 지원 버전 CPython이 없으면 직접 내려받고,
PEP 668이 externally managed로 취급하지 않는 가상환경에 설치합니다. 그래서 Python이 3.10-3.14
밖(예: 3.15)이거나 `pip`이 시스템 Python 수정을 거부하는 기본 상태의 시스템에서도 추가 작업이 필요
없습니다.

```bash
git clone https://github.com/g2hsec/bundleInspector.git
cd bundleInspector
uv venv --python 3.13 .venv                    # CPython 3.13이 없으면 내려받음
```

셸에 맞게 가상환경을 활성화한 뒤 설치:

| 셸 | 활성화 |
|---|---|
| macOS / Linux (bash/zsh) | `source .venv/bin/activate` |
| Windows PowerShell | `.venv\Scripts\Activate.ps1` |
| Windows cmd | `.venv\Scripts\activate.bat` |

```bash
uv pip install -e .
python -m playwright install chromium          # 헤드리스 스캔에 필요
```

uv 자체는 `curl -LsSf https://astral.sh/uv/install.sh | sh`(macOS / Linux, curl이 없으면
`wget -qO- https://astral.sh/uv/install.sh | sh`) 또는
`powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`(Windows)로
설치합니다. 지원 버전(`--python 3.13`, 또는 3.10-3.14 중 하나)을 항상 지정하세요. `uv pip`은 `pip`과
달리 지원하지 않는 인터프리터를 거부하지 않으므로, 3.15로 만든 가상환경에는 아무 경고 없이 설치됩니다.

**pip으로 설치.** Python 3.10-3.14가 이미 있으면 그 버전으로 가상환경을 만듭니다.

```bash
python3.13 -m venv .venv                       # Windows: py -3.13 -m venv .venv
# 위처럼 활성화한 뒤:
python -m pip install -e .
python -m playwright install chromium
```

**가상환경 활성화 없이 `PATH`의 명령으로 설치.** clone한 폴더에서:

```bash
uv tool install --python 3.13 --with-executables-from playwright .
playwright install chromium
```

`--with-executables-from playwright`는 tool 환경 자신의 `playwright` 명령도 연결하므로, 설치되는
브라우저가 스캐너가 쓰는 Playwright 버전과 맞습니다. `git pull` 뒤에는 같은 `uv tool install`을
`--reinstall`과 함께 실행하세요. `bundleInspector`를 찾지 못하면 `uv tool update-shell`을 실행하고 새
셸을 여세요(`uv tool dir --bin`이 그 디렉터리를 출력합니다). pipx라면
`pipx install --python python3.13 --include-deps .`(Windows는 `--python 3.13`) 뒤에
`playwright install chromium`을 실행합니다. `--include-deps`는 의존성의 명령도 연결하며 그중에
`playwright`가 있습니다.

clean Linux host/container에서는 Chromium과 OS library를 함께 설치하세요.

```bash
python -m playwright install --with-deps chromium
```

> **Windows PowerShell 5.1**은 `&&`를 지원하지 않고 `source`는 Unix shell 명령입니다. 각 명령을 한 줄씩 실행하세요. 활성화 시 *"이 시스템에서 스크립트를 실행할 수 없습니다"* 오류가 나면, 세션에서 한 번 `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`를 실행한 뒤 `.venv\Scripts\Activate.ps1`을 다시 실행하세요.

개발용 설치(테스트·린팅):

```bash
pip install -e ".[dev]"              # pytest, pytest-asyncio, pytest-cov, ruff, mypy, pre-commit
# uv 가상환경(pip 없음): uv pip install -e ".[dev]"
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

language hint가 있는 JavaScript 또는 JSX 파일의 Tree-sitter 파싱에 syntax error가 있으면 힌트 없는
경로(선택적 Acorn, 완전한 Esprima 파싱, 힌트 없는 구조 파싱)로 다시 파싱합니다. 원격 `scan`이 같은
byte에 사용하는 경로입니다. Tree-sitter의 JavaScript 문법은 일부 유효한 코드, 예를 들어 module
export 이름으로 쓴 예약어(`export { x as new }`)나 JSX 속성 `class=`/`for=`를 거부합니다. 완전한
fallback 결과는 분석하고 analysis note `hinted_syntax_fallback`으로 기록합니다. 그렇지 않으면 hinted
부분 파싱을 그대로 쓰며, 작업 제한 시간이 시도를 끊었을 때는 `hinted_syntax_fallback_cut`(coverage
loss)을 기록합니다. TypeScript와 TSX 힌트에는 이 fallback이 없습니다. 파싱이 부분 결과로 남아도
flag, route, taint detector는 파싱된 문장을 계속 분석합니다.
[분석 completeness](#분석-completeness)를 참고하세요.

**런타임 의존성**(자동 설치): `httpx`, `httpcore`, `playwright`, `beautifulsoup4`, `lxml`,
`esprima`, `jsbeautifier`, `pydantic`, `click`, `rich`, `structlog`, `jinja2`, `aiofiles`,
`regex`, `cryptography`, `PyYAML`, `tree-sitter`, `tree-sitter-javascript`,
`tree-sitter-typescript`. Node.js/Acorn만 선택 사항입니다.

### 설치 문제 해결

| 메시지 또는 증상 | 원인 | 해결 |
|---|---|---|
| `ERROR: Package 'bundleinspector' requires a different Python: 3.15.0 not in '<3.15,>=3.10'` | 가상환경, 또는 `pip`을 실행한 `python`이 3.10-3.14 밖의 버전입니다. Python 3.14에서 `'<3.14,>=3.10'`으로 나오면 3.14 지원 이전의 체크아웃입니다. | `.venv`를 지우고 지원 버전으로 다시 만드세요: `uv venv --python 3.13 .venv`(uv가 3.13을 직접 내려받음), `py -3.13 -m venv .venv`(Windows), `python3.13 -m venv .venv`. 활성화한 뒤 `python --version`이 3.10-3.14여야 합니다. 3.14에서 오래된 체크아웃이라면 `git pull` 후 다시 설치하세요. `--ignore-requires-python`은 쓰지 마세요. 다른 버전은 테스트하지 않았습니다. |
| `error: externally-managed-environment` ... `hint: See PEP 668` | `pip`이 가상환경이 아니라 OS나 uv가 관리하는 인터프리터(Debian, Ubuntu, Kali, Arch, Homebrew, `uv python install`로 설치한 Python)에서 실행됐습니다. | 현재 셸에서 `.venv`를 먼저 활성화하세요. `python -c "import sys; print(sys.prefix)"`가 `.venv` 경로를 출력해야 합니다. 또는 `uv pip install -e .`로 설치하거나 `uv tool install` / `pipx`로 명령으로 설치하세요. `--break-system-packages`나 `sudo pip install`은 쓰지 마세요. 둘 다 시스템이 의존하는 인터프리터에 씁니다. |
| `The virtual environment was not created successfully because ensurepip is not available` | Debian, Ubuntu, Kali는 `venv`를 별도 패키지로 제공합니다. | `sudo apt install python3-venv`(다른 버전이면 `python3.13-venv`)를 설치하고 `.venv`를 다시 만드세요. 또는 둘 다 필요 없는 `uv venv`를 쓰세요. |
| 가상환경 안에서 `No module named pip` | `uv venv`는 pip 없이 가상환경을 만듭니다. | `uv pip install -e .`로 설치하거나 `uv venv --seed --python 3.13 .venv`로 다시 만드세요. |
| `bundleInspector: command not found` / `'bundleInspector' is not recognized` | 현재 셸에서 가상환경이 활성화되지 않았거나 tool 디렉터리가 `PATH`에 없습니다. | 새 셸마다 `.venv`를 활성화하거나 `.venv/bin/bundleInspector`(Windows는 `.venv\Scripts\bundleInspector.exe`)를 직접 실행하세요. `uv tool install` 뒤에는 `uv tool update-shell`(pipx: `pipx ensurepath`)을 실행하고 새 셸을 여세요. |
| `Python was not found; run without arguments to install from the Microsoft Store...` (Windows) | `PATH`에 Python이 없어 Store의 app execution alias가 응답했습니다. | `winget install --id Python.Python.3.13`(또는 python.org 설치 프로그램)로 설치한 뒤 `py -3.13 -m venv .venv`를 쓰거나, 자체 Python을 가져오는 uv를 쓰세요. |
| `uv tool install`이나 `pipx install` 뒤 `playwright: command not found` | 스캐너 자신의 명령만 연결됐습니다. | `--with-executables-from playwright`(uv, `--reinstall` 함께) 또는 `--include-deps`(pipx)로 다시 설치한 뒤 `playwright install chromium`을 실행하세요. |
| `scan`에서 `Executable doesn't exist` / `headless_browser_not_installed` | 설치된 Playwright 버전에 맞는 Chromium이 없습니다. | 활성화한 가상환경에서 `python -m playwright install chromium`을 실행하세요(Linux container는 `--with-deps` 추가). [문제 해결](#문제-해결)도 참고하세요. |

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
python -m pip install -e ".[mcp]"          # uv 가상환경: uv pip install -e ".[mcp]"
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
  크기 제한과 revision binding을 유지하며 자격증명을 포함한 원본 값을 보존합니다.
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
bundleInspector [scan | analyze | render | publish | replay | bounded | convert | version]
```

### `scan <urls…>` — 원격

하나 이상의 라이브 타겟 URL을 크롤·분석합니다. URL 인자나 `--targets-file`을 하나 이상 지정해야 하며, target이 두 개 이상이면 [다중 target 스캔](#다중-target-스캔)으로 실행됩니다.

| 플래그 | 기본값 | 설명 |
|---|---|---|
| `--config PATH` | — | YAML/JSON 설정 파일 로드(병합; CLI 플래그 우선) |
| `-s, --scope PATTERN` | 시드 도메인 | 허용 도메인 패턴 예: `*.example.com` (반복 가능) |
| `-c, --cookie name=value` | — | 세션 쿠키(반복 가능) |
| `-H, --header name:value` | — | HTTP 헤더(반복 가능) |
| `-d, --depth INT` | `3` | 크롤 깊이 |
| `-r, --rate-limit FLOAT` | `1.0` | 요청 간 간격(초, 도메인별). first-party·스코프 안 요청에는 `--bounded-first-party`를 지정할 때만 적용 |
| `--no-headless` | 헤드리스 on | 헤드리스 브라우저 수집기 비활성화 |
| `--max-pages INT` | `100` | 방문할 페이지 수(`crawler.max_pages`) |
| `--max-js-files INT` | `1000` | 수집할 JavaScript 자산 수(`crawler.max_js_files`). first-party 스크립트를 third-party보다 먼저 유지 |
| `--max-routes INT` | `20` | 페이지당 client route/click 탐색 동작 수(`crawler.max_route_exploration`). `0`이면 탐색 안 함 |
| `--no-collection-limits` | off | 이번 스캔의 페이지·자산·route 개수 상한을 해제. 명시한 `--max-pages`, `--max-js-files`, `--max-routes`는 그대로 우선. captured-body queue와 third-party 자산별 크기 상한은 유지 |
| `--max-asset-size MiB` | `10` | 수집할 third-party 또는 스코프 밖 자산의 최대 크기(상한 `64`). `crawler.max_file_size`를 설정. first-party·스코프 안 자산은 `--bounded-first-party`가 없으면 1 GiB storage ceiling까지 수집 |
| `--bounded-first-party` | off | first-party·스코프 안 URL에도 리다이렉트 횟수·body 크기·요청 간격 제한을 적용(`crawler.first_party_unbounded: false`). [제한 없는 first-party 수집](#제한-없는-first-party-수집) 참고 |
| `-o, --output PATH` | `bundleInspector_report.<ext>` | 리포트 경로 |
| `-f, --format {json,html,sarif}` | `html` | 리포트 형식; `html`은 대시보드를 렌더링 |
| `--locale {en,ko,auto}` | `en` | 대시보드 locale; `auto`는 브라우저 언어를 해석 |
| `-w, --wordlist {all,endpoints,paths,params,domains,dirs}` | — | 퍼징 워드리스트 추가 생성 |
| `--api-map` | off | `api_map.json` + `api_map.txt`와 request-site candidate용 `api_map_unverified.json` 추가 생성 |
| `--headers-file PATH` | — | `Name: Value` 텍스트 또는 JSON 파일에서 헤더 로드 |
| `--bearer-token TOKEN` | — | `Authorization: Bearer <token>` 설정 |
| `--basic-auth user:password` | — | HTTP Basic 인증(`:` 필수) |
| `--user-agent STRING` | Chrome UA | 커스텀 User-Agent |
| `--cookies-file PATH` | — | 쿠키 임포트(JSON / Netscape / 헤더 문자열) |
| `--cookies-from {chrome,firefox,edge,chromium}` | — | 로컬 브라우저에서 쿠키 임포트(`--cookies-file`과 배타) |
| `--share-credentials-across-targets` | off | 다중 target 실행에서 `-c`, `-H`, `--bearer-token`, `--basic-auth`를 모든 target에 전송(지정하지 않으면 거부). [한 번에 여러 사이트](#한-번에-여러-사이트-사이트별-세션) 참고 |
| `--targets-file PATH` | — | 텍스트·YAML·JSON 파일에서 target을 읽어(`-`는 표준 입력) URL 인자에 추가 |
| `--target-mode {origin,url,single}` | `origin` | origin마다 target 하나, URL마다 target 하나, 또는 `single`: 모든 URL을 target별 귀속 없이 한 job으로 |
| `--target-concurrency INT` | `1` | 동시에 스캔하는 target 수, `1`–`8`. target마다 crawler를 따로 실행하므로 메모리도 함께 늘어남 |
| `--target-group NAME` | — | URL 인자로 준 target의 group 이름 |
| `--server-info` / `--no-server-info` | on | 스캔이 어차피 받는 응답에서 그 뒤의 서버·프레임워크·서비스를 식별. 추가 요청 없음. [서버 정보](#서버-정보) 참고 |
| `--server-probes GROUPS` | `none` | 서버 소프트웨어를 식별하는 추가 요청을 전송: `none`, `basic`, `extended`, `all`, 또는 쉼표로 나눈 그룹 이름. 먼저 [서버 탐침](#서버-탐침-기본-off)을 읽으세요 |
| `--server-probe-budget INT` | `40` | origin 하나에 보내는 탐침 요청의 최대 수, `1`–`64`(`server_info.max_requests_per_origin`) |
| `--rules-file PATH` | — | 커스텀 regex/AST/semantic 룰 로드 |
| `--job-id ID` | 자동 uuid | 캐시/재개용 영속 job id |
| `--resume` | off | 해당 job id의 최신 저장 리포트/체크포인트 재사용 |
| `--fail-on {info,low,medium,high,critical}` | — | effective severity가 이 수준 이상인 발견이 있으면 종료 코드 **2** (CI 게이트; P0–P3 등급이 아니라 effective severity 기준) |
| `--fail-on-tier {P0,P1,P2}` | — | effective risk tier가 이 등급 이상인 발견이 있으면 종료 코드 **2** (CI 게이트); `--fail-on`과 함께 사용 가능 |
| `--chains` | off | 발견 목록 뒤에 통합 **ATTACK CHAINS**를 출력 — sink 지표 + CONFIRMED 데이터플로우(`taint_flow`) + 업로드↔sink 상관관계를 sink별로 묶어 보고된 `source → flow → sink` 경로(연결된 업로드 표면·재요청용 동일-파일 엔드포인트 포함)를 한 체인으로 보여줌. CONFIRMED와 휴리스틱 **후보(candidate)** 체인을 구분 표기하며, CONFIRMED는 scanner classification이지 exploit proof가 아님. |
| `--first-party-only` | off | **노이즈 감소(비파괴적).** 벤더 파일 발견(`[3p:<lib>]`) **및** 오탐 가능(likely-FP, [노이즈 감소 & 트리아지](#노이즈-감소--트리아지) 참고)은 항상 **라벨링**되고 **맨 아래로 정렬**됨. 이 플래그는 추가로 *콘솔*에서 **숨김**. 저장 리포트에선 안 지워지고 탐지도 불변. |
| `--performance-receipt FILE` | — | 소스를 담지 않는 별도 성능 JSON receipt 기록(새 파일만). [성능](#성능) 참고 |
| `--performance-telemetry {summary,diagnostic}` | `summary` | receipt 상세도. `--performance-receipt` 없이는 동작 안 함 |
| `-v, --verbose` / `--debug` / `-q, --quiet` / `--no-banner` | — | 출력 상세도 제어 |

### 다중 target 스캔

한 번의 실행에서 여러 사이트를 URL 인자로, targets 파일로, 또는 둘을 함께 지정할 수 있습니다:

```bash
bundleInspector scan https://app.example.com https://admin.example.net --job-id estate
bundleInspector scan --targets-file targets.txt --target-concurrency 2 --job-id estate
```

**URL이 target이 되는 방식.** `--target-mode origin`(기본값)에서는 서로 다른 origin
(`scheme://host[:port]`)마다 target이 하나이므로, 한 사이트의 URL 두 개는 한 target의 entry URL
두 개가 됩니다. `url`은 URL마다 별도 target을 만들고, `single`은 모든 URL을 target별 기록 없이 한
job으로 스캔합니다. label이 같은 entry는 origin과 관계없이 한 target이 됩니다. target의 `id`는
key(label, 없으면 origin, `url` 모드에서는 URL)에서 파생한 `t-`와 hex 12자리이므로 반복하거나
재개한 실행에서도 같은 이름을 가지며, 기본 label은 `host[:port]`입니다. host가 있는 `http(s)`
URL이 아닌 entry는 status `blocked`(`url_invalid`)인 별도 target이 되고 나머지 target은 그대로
실행됩니다. 사용할 수 있는 target이 하나도 없으면 실행을 거부하며(종료 코드 `2`), target이
1,000개를 넘으면 경고를 출력합니다.

**targets 파일.** 텍스트 파일은 한 줄에 URL 하나를 쓰고, 그 뒤에 TAB으로 구분한 label과 다시
TAB으로 구분한 group을 붙일 수 있습니다. 빈 줄과 `#`으로 시작하는 줄은 무시합니다:

```text
# url<TAB>label<TAB>group
https://app.example.com	App	production
https://staging.example.com	Staging	pre-production
```

YAML 또는 JSON 파일에는 `targets` key 하나만 두며, 각 항목은 `url`(문자열)과 `urls`(목록) 중
정확히 하나를 가지고 `label`, `group`, `auth`를 선택적으로 가집니다:

```yaml
targets:
  - urls: [https://app.example.com, https://app.example.com/admin]
    label: App
    group: production
    auth:
      cookies_file: cookies/app.txt   # 이 파일 기준 상대 경로
  - url: https://partner.example.org
    auth:
      bearer_token: "..."
```

`auth`는 `headers`, `cookies`, `cookies_file`, `bearer_token`, `basic_auth`(`"user:password"`
또는 `[user, password]`)를 받으며, target의 credential은 그 target 자신의 origin에만 전송됩니다.
텍스트 파일은 credential을 담지 않습니다. `.json`, `.yaml`, `.yml` 파일은 구조화 파일로,
`.txt`, `.tsv`, `.list` 파일은 텍스트로 읽고, 그 밖의 이름과 표준 입력(`-`)은 처음 나오는 의미
있는 줄로 형식을 판단합니다. 16 MiB를 넘는 파일, 8 KiB를 넘는 줄, UTF-8이 아닌 텍스트, 200자를
넘는 label이나 group, 그리고 한 target에 서로 다른 group 두 개나 서로 다른 `auth` 블록 두 개를
준 입력은 거부합니다. `--target-group`은 URL 인자로 준 target의 group을 정합니다.

**실행 방식.** 각 target은 일반 pipeline을 거치는 자기만의 sub-job `<job id>--<target id>`로
스캔되며, 스코프는 사용자가 준 `--scope` 패턴에 그 target의 seed domain을 더한 것입니다. 링크
크롤은 다른 target의 page host로 들어가지 않고(스크립트는 어디서든 load됩니다), 모든 sub-job이
rate limiter 하나를 공유합니다. 동시에 실행하는 sub-job 수는 `--target-concurrency`입니다. 실패한
target은 `failed`(`status_reason`이 `sub_job_failed:<error type>`, 또는 수집이 실패해 스크립트를
하나도 수집하지 못하면 `collection_failed`)로 기록되고 나머지는 계속 실행됩니다. 중단(`Ctrl+C`)하면
병합 리포트는 작성되지 않으며, 각 sub-job은 `--resume`을 위해 자기 checkpoint를 유지합니다. 다중
target 실행의 job id는 최대 112자이므로 모든 sub-job id가 128자 한도 안에 들어갑니다.

**병합된 리포트 하나.** sub-job들의 리포트는 상위 job id 아래 저장되는 리포트 하나로 병합되므로
`render`, `publish`, `replay`에는 그 id를 줍니다. asset은 URL과 content hash로, finding은 identity로
병합됩니다. 두 target이 공유하는 finding은 한 번만 나타나 `target_ids`에 둘을 모두 담고, 가장 높은
severity·confidence·risk tier를 유지하며, target별로 다른 점은 `metadata.target_contexts`(최대
64개)와 점수가 다를 때 `metadata.target_scores`에 기록합니다. correlation과 cluster id 앞에는
target id가 붙습니다. sub-job의 모든 completeness issue에는 `details.target_id`가 붙고, 실패하거나
blocked인 target은 `multi_target_target_failed`(retryable) 또는 `multi_target_target_blocked`를
추가합니다. 리포트를 리포트 예산에 맞춰야 할 때는 다른 finding을 모두 제외할 때까지 target마다
순위가 가장 높은 finding 200개를 유지하며, `report_findings_dropped`는 `dropped_by_target`을
보고합니다. 병합 리포트는 target 순서에만 의존하고 어느 sub-job이 먼저 끝났는지에는 의존하지
않습니다.

**재개.** 같은 `--job-id`로 `--resume`하면 설정과 entry URL이 바뀌지 않은 target의 sub-job은
재개하고(완료된 sub-job은 저장된 리포트를 재사용) 나머지는 처음부터 시작합니다. target의 설정에는
다른 target의 page host가 포함되므로, target을 추가하거나 제거하면 대개 나머지 target도 처음부터
시작합니다. 상위 job은 target별 status를 `multi_target_manifest.json`에 보관합니다.

리포트 field와 대시보드는 [target별 귀속](#target별-귀속), credential은
[한 번에 여러 사이트](#한-번에-여러-사이트-사이트별-세션)를 참고하세요.

### `analyze <paths…>` — 로컬, 네트워크 없음

로컬 파일/디렉터리/글롭을 분석합니다(경로 최소 1개 필수).

| 플래그 | 기본값 | 설명 |
|---|---|---|
| `--config PATH` | — | YAML/JSON 설정 파일 로드 |
| `-r, --recursive / --no-recursive` | recursive | 디렉터리 재귀 |
| `--include-json` | off | `.json` 파일도 분석 |
| `--base-url URL` | 미지정 | 상대 경로와 지원하는 JavaScript Location 표현식을 해석할 HTTP(S) 문서 URL |
| `--bounded-first-party` | off | 입력 파일에도 `crawler.max_file_size`를 적용. 기본값에서는 사용자가 지정해 first-party인 로컬 입력을 1 GiB storage ceiling까지 분석 |
| `-o, --output PATH` | `bundleInspector_local_report.<ext>` | 리포트 경로 |
| `-f, --format {json,html,sarif}` | `html` | 리포트 형식; `html`은 대시보드를 렌더링 |
| `--locale {en,ko,auto}` | `en` | 대시보드 locale; `auto`는 브라우저 언어를 해석 |
| `-w, --wordlist {…}` / `--api-map` | — | `scan`과 동일 |
| `--rules-file PATH` | — | 커스텀 룰 |
| `--job-id ID` / `--resume` | — | 캐시 / 재개 |
| `--fail-on {info,low,medium,high,critical}` | — | effective severity가 이 수준 이상인 발견이 있으면 종료 코드 **2** (CI 게이트) |
| `--fail-on-tier {P0,P1,P2}` | — | effective risk tier가 이 등급 이상인 발견이 있으면 종료 코드 **2** (CI 게이트) |
| `--chains` / `--first-party-only` | off | `scan`과 동일 (어택 체인 뷰 / 벤더·오탐 숨김) |
| `--performance-receipt FILE` | — | 소스를 담지 않는 별도 성능 JSON receipt 기록(새 파일만). [성능](#성능) 참고 |
| `--performance-telemetry {summary,diagnostic}` | `summary` | receipt 상세도. `--performance-receipt` 없이는 동작 안 함 |
| `-v, --verbose` / `--debug` / `-q, --quiet` / `--no-banner` | — | 상세도 |

> ⚠️ **`-r`은 명령마다 다릅니다:** `scan`에서는 `--rate-limit`, `analyze`에서는 `--recursive`입니다.

`scan`과 `analyze`의 대시보드 locale 우선순위는 명시적 CLI > `output.locale` > `en`입니다.

로컬 파일에서 `bundleInspector analyze dist/app.js --base-url https://example.test/guide/`를 실행하면 `fetch("./notes")`의 문서 기준 URL이 `https://example.test/guide/notes`로 표시됩니다. 보고서는 기준 문서와 해석 결과(basis `user_base_url`, medium confidence)를 함께 기록하며, 같은 페이지로 코드가 `location`에서 만드는 URL도 완성합니다([페이지 location으로 만든 URL](#페이지-location으로-만든-url) 참고). base64로 인코딩된 텍스트에서 발견한 항목은 원본 리터럴의 행과 열을 가리킵니다([Base64로 인코딩된 payload](#base64로-인코딩된-payload) 참고).

### `render` — 저장 보고서 출력

저장된 [다중 target](#다중-target-스캔) 보고서의 대시보드는 **대상** 페이지에서 대상별·그룹별 합계를 보여 줍니다. 대상 행을 선택하면 그 대상으로 범위를 좁힌 실행 결과를 볼 수 있습니다. 같은 그룹에서 공유하는 항목은 한 번 집계하며, 대상이 확인되지 않은 항목은 ‘대상 미지정’ 행에 표시합니다.

수집·분석을 다시 실행하지 않고 인증된 저장 보고서를 출력합니다:

```bash
bundleInspector render --job-id my-job -f html -o recovered.html
```

`--report-id`는 정확한 commit을 지정하며, 생략하면 최신 commit을 선택합니다.
`--cache-dir`는 원래 저장소를 가리켜야 합니다. 형식은 `json`, `html`, `sarif`이며,
`--locale` 기본값은 저장된 locale 또는 `en`입니다. 출력은 캐시 밖에 둡니다.
partial 상태는 유지되며 저장소가 없거나 손상되면 새 스캔 없이 실패합니다.

### `replay` — 일괄 재실행 자료

저장된 report의 재구성한 request를 직접 실행하는 shell 자료로 변환합니다.
[다중 target 스캔](#다중-target-스캔)의 target별로 파일 하나씩 생성됩니다.

```bash
bundleInspector replay --job-id my-job -o ./material
export BI_REPLAY_COOKIE='<본인 session cookie 헤더>'
export BI_REPLAY_TOKEN='<본인 bearer/API token>'
sh ./material/replay-t-1a2b3c4d5e6f.sh
```

`render`와 같은 방식으로 저장된 report를 읽습니다 — `--report-id`로 commit을 고정하고,
`--cache-dir`은 원본 store를 지정해야 하며, 출력 디렉터리는 cache 밖이어야 합니다. 수집을
시작하지 않고 request도 보내지 않습니다.

**스캐너에는 일괄 실행기가 의도적으로 없습니다.** report의 request를 실제 사이트로 되쏘는 것은
테스트 권한이 있는 대상을 상대하는 운영자의 결정이므로, 생성과 실행을 분리해 둡니다.

**자격증명 값은 자료에 기록되지 않습니다.** session은 `BI_REPLAY_COOKIE`와 `BI_REPLAY_TOKEN`으로
참조되며, 실행 전에 직접 export합니다. 스캔이 값을 확인한 자격증명 계열 헤더도 마찬가지입니다 —
`Authorization`, `Cookie`, `X-Api-Key` 및 유사 헤더는 같은 방식으로 참조되고 리터럴 값은 report에
남습니다. 2026-11-20 masking 변경 이후 report는 원본 값을 담고 있으며, 여기서의 목적은 *새* 파일이
그 노출면을 넓히지 않게 하는 것입니다. 이 파일은 공유하거나 commit할 수 있는 파일이기 때문입니다.

**분석이 확정한 request만 실행 가능한 형태로 출력됩니다.** 자료는 각 finding의
[요청 재구성](#요청-재구성)으로 만들며, 이전 report에서는 request contract로 만듭니다. method가
확정된 HTTP verb이고 선택한 URL이 `{{name}}` placeholder가 남지 않은 확정된 절대 URL이면 실행
가능합니다. 그 밖의 request — verb가 `UNKNOWN`으로 남았거나, URL이 아직 상대 URL이거나 host가
확정되지 않은 경우 — 는 모든 줄이 **주석 처리된** 인벤토리 항목으로 기록되어 직접 완성하도록
합니다. header나 body에 남은 placeholder는 request를 실행 불가로 만들지 않으며, 주석에 request에
남은 모든 placeholder와 풀리지 않은 이유를 나열합니다. 각 target의 파일은 그 target에 귀속된 첫
번째 확정 URL을 쓰고, 다른 확정 URL과 추정한 base 후보는 주석에 나열하되 후보에는 확정되지 않았다고
표시하며 후보를 쓰지는 않습니다. 모든 request는 자체 `confidence`와 `notes`를 함께 담으므로 `low`
항목이 복원된 호출로 오해되지 않습니다. 파일 하나는 request를 최대 2,000개 담고, 넘친 개수를
밝힙니다.

**RPC 연산은 나열되며, 주장되지 않습니다.** GraphQL 연산은 문서에 transport가 귀속되었다는 사실만
기록하고 어느 URL이 수신하는지는 기록하지 않습니다. 따라서 연산은 RPC endpoint처럼 보이는 경로의
request 옆에 주석으로 나타나며, 어느 request가 어느 연산을 보내는지는 확립되지 않았음을 명시합니다.
transport가 귀속되지 않은 문서는 그렇게 표시됩니다.

`replay-manifest.json`이 자료와 함께 생성되어 group별 개수를 담습니다 — request 수, 실행 가능한
수, confidence 분포, RPC 연산을 가진 수입니다. 어느 target에도 귀속되지 않은 finding(target을 기록하지 않는
단일 target 스캔에서는 모든 finding)은 `replay-unattributed.sh`로 가고, 두 사이트가 공유하는 request는 양쪽 파일에 모두 나타납니다.

### `publish` — 체크포인트에서 보고서 복구

분석 후 최초 보고서 저장이 실패했다면 기존 terminal analysis를 발행합니다:

```bash
bundleInspector publish --job-id my-job --attempt-id recovery-one -f html -o recovered.html
bundleInspector publish --job-id my-job --attempt-id recovery-one --resume-attempt -f html -o retried.html
```

기본 입력은 `--from-checkpoint latest-terminal-analysis`이며 기존 owner/checkpoint/artifact
키가 필요합니다. 수집기나 탐지기를 재실행하지 않습니다. 불완전한 분석은
`--allow-partial-analysis`가 필요합니다. `--report-package-quota-mib`로 큰 보고서 package를
명시적으로 허용하며 재시도 시 같은 quota와 발행 옵션을 사용합니다. 한도는
[발행 계약](CONFIG_REFERENCE.md#report-publication-and-output-recovery)을 참고하세요.

### `bounded` — 프로세스 트리 메모리 경계

```text
bundleInspector bounded --memory-limit-mib 2048 --job-id example --status status.json -- analyze ./dist
```

`scan` 또는 `analyze`만 실행하며 job ID는 wrapper에 지정합니다. status는 부모 폴더가
존재하는 캐시 밖의 새 파일이어야 합니다. 기본 경계는 자식 interpreter·controller·browser·worker를
포함하며 supervisor와 bootstrap은 제외합니다. Linux는 위임된 cgroup-v2를 가리키는
`--cgroup-parent`도 필요합니다. supervisor까지 포함하는 strict host 경계는 미리 구성하고
검증한 systemd service 또는 [Windows native host](../native/windows_host/README.md)가 필요합니다.
OS 지원이 없으면 실패하며, 일반 실행 기본값이나 전체 호스트 메모리 한도를 바꾸지 않습니다.
host 옵션은 `--host-systemd-unit UNIT`(Linux. user service manager는 `--host-systemd-user` 추가)과
`--host-windows-provider PATH`, `--host-windows-sha256 HEX`, `--host-windows-channel HANDLE`(Windows.
셋을 함께 지정)입니다.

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
| `max_pages` | `100` | 재귀 수집기 최대 페이지. `null`이면 상한 해제 |
| `max_js_files` | `1000` | 다운로드 JS 자산 상한. `null`이면 상한 해제 |
| `rate_limit` | `1.0` | 요청 간 간격(초, 도메인별). `first_party_unbounded`가 켜져 있으면 first-party·스코프 안 URL에는 적용하지 않음 |
| `max_concurrent` | `10` | 동시 요청 상한 |
| `request_timeout` / `page_timeout` | `30.0` / `60.0` | HTTP / 브라우저 네비게이션 타임아웃(초) |
| `max_redirects` / `follow_redirects` | `10` / `true` | 리다이렉트 처리. `first_party_unbounded`가 켜져 있으면 first-party·스코프 안 URL 두 개 사이의 hop은 세지 않음(loop나 20 hop 초과는 여전히 중단) |
| `use_headless` | `true` | 헤드리스 브라우저 수집기 |
| `headless_wait_time` | `2.0` | 페이지 로드 후 대기(초) |
| `explore_routes` | `true` | 라우트 탐색: 같은 origin의 링크, 그다음 수집한 번들이 선언한 client route |
| `max_route_exploration` | `20` | 페이지당 라우트/클릭 탐색 동작 수 상한 |
| `route_param_placeholder` | `null` | 모든 route parameter 자리에 넣을 path segment 하나(`/reports/:id` → `/reports/1`); `null`이면 parameter가 있는 route는 건너뜀 |
| `probe_chunk_directories` | `true` | 매니페스트 단계의 chunk 디렉터리 listing 탐색 요청 |
| **`interactive_clicking`** | **`false`** | 버튼/탭 클릭으로 지연 JS 유도 — **기본 off**(안전 참고) |
| **`block_state_changing_requests`** | **`true`** | UI 조작이 유발하는 상태변경 요청 차단 — **기본 on** |
| `max_retries` / `retry_delay` | `3` / `1.0` | 재시도 횟수 / 기본 지연 |
| `max_file_size` | `10 MB` | third-party 또는 스코프 밖 URL의 JS body 최대 크기(`first_party_unbounded`가 `false`면 모든 URL과 로컬 파일), `0..67,108,864` byte(64 MiB). CLI `--max-asset-size`(MiB) |
| `first_party_unbounded` | `true` | first-party·스코프 안 URL과 로컬 입력을 리다이렉트 횟수·body 크기·요청 간격 제한 없이 수집. `false`는 CLI `--bounded-first-party`. [제한 없는 first-party 수집](#제한-없는-first-party-수집) 참고 |
| `user_agent` | Chrome UA | 원격 스캔 User-Agent |

**`parser`**

| 필드 | 기본값 | 용도 |
|---|---|---|
| `extract_strings` / `extract_calls` / `extract_imports` | `true` | 해당 IR 기능 활성화 |
| `beautify` | `true` | 조건에 맞는 일반 JS reflow; TS/JSX 및 literal-loss 후보는 raw-equivalent 유지 |
| `resolve_sourcemaps` | `true` | 인라인 + 외부 소스맵 해석 |
| `probe_sourcemaps` | `true` | 소스맵을 선언하지 않은 first-party 스크립트마다 `<script>.map`을 한 번 요청(`resolve_sourcemaps` 필요) |
| `beautify_max_bytes` | `1_000_000` | 이 크기 초과 시 beautify 생략 |
| `tolerant` / `partial_on_error` | `true` / `true` | 관대한/부분 파싱 |
| `build_call_graph` | `true` | 분석/상관관계용 호출 엣지 구축; `false`면 생략 |
| `analysis_worker_timeout` | `150.0` | 자산별 프로세스 워커 기본 제한 시간(초, `0.1`-`600`) |
| `analysis_worker_timeout_per_mib` | `600.0` | 자산 입력 MiB당 추가 시간(초, `0`-`600`; `0`이면 고정). 실효 제한 시간: `max(base, min(600, base + per_mib x MiB, 4 x base))` |
| `first_party_analysis_timeout_ceiling` | `1800.0` | 제한 없이 수집한 first-party 자산의 제한 시간 상한(초, `30`-`7200`): `max(실효 제한 시간, min(ceiling, base + per_mib x MiB))`. `600`과 `4 x base` 항이 상한이 되지 않음 |

격리 실행과 프로세스 풀에서 제한 시간 안에 끝나지 않은 자산은 중단되는 대신 완료된 결과와 함께
반환됩니다. 실행되지 못한 룰은 사유 `analysis_deadline`인 `rule_analysis_incomplete` 이슈로
룰마다 하나씩(자산 수만큼 집계, 커버리지 손실) 표시되고, 콘솔의 자산 줄에는
`analysis deadline reached (<seconds>s): rule analysis incomplete`가 표시됩니다. 이런 자산을
완전히 분석하려면 `analysis_worker_timeout` 또는 `analysis_worker_timeout_per_mib`를 늘리세요.
자산 소스맵의 원본 소스(자산당 최대 512개·20 MiB, 제한 없이 수집한 first-party 자산은 번들된
의존성보다 애플리케이션 소스를 먼저 해서 4,096개·256 MiB)는 각각 그 소스 크기에 맞춘 제한 시간을 가진 별도 작업
단위로 분석되며, 제한 시간은 새 워커 풀이 기동하는 동안이 아니라 워커가 작업을 시작할 때부터
계산됩니다. 저장할 수 없는
체크포인트(64 MiB 초과 또는 저장 오류)는 스캔을 중단하지 않고 분석 노트
`checkpoint_persistence_failed`로 보고되며, 이후 `--resume`은 마지막으로 저장된 체크포인트 이후의
작업을 다시 수행합니다(마지막 체크포인트였다면 리포트는 작성되지만 저장소에 게시되지 않습니다:
`report_persistence_failed`).
리포트는 파일 전체를 설명하는 메타데이터(`call_graph`, `call_names`, import/export 표)를 그 파일의 첫
finding에만 쓰고, 같은 파일의 나머지 finding은 `metadata.file_metadata_ref`에 그 finding의 `id`를
적습니다. 그래도 리포트 투영 예산을 넘으면 가치가 가장 낮은 finding부터 제외합니다
(`report_findings_dropped`). 8 MiB 분석 레코드 한도를 넘는 단일 finding(예: 큰 first-party 번들처럼
매우 조밀한 파일)도 같은 방식으로 파일 단위 메타데이터 없이 유지되며(같은 파일의 다른 finding이
그 메타데이터를 유지하면 `report_file_metadata_elided`, 아니면 커버리지 손실
`analysis_file_metadata_dropped`), 그래도 크면 제외됩니다(`report_findings_dropped`). 스캔은 항상
리포트로 끝납니다. finding을 제외한 부분만으로 예산을 넘는 리포트(예: 수만 개 파일 분석)는 클러스터,
상관관계, 에셋 항목도 일부 제외합니다(`report_entries_dropped`). finding 저널 할당량(32 GiB, 디렉터리
항목 131,136개, finding 집합당 페이지 131,072개)도 실행을 중단하지 않습니다: 저장할 수 없는 finding은
제외되고 정확히 집계됩니다(`report_findings_dropped`, `details.reason` `journal_byte_quota` /
`journal_entry_quota` / `journal_block_quota`). 네이티브 인덱스가 한도를 넘는 HTML·SARIF 출력은 일반
렌더러가 작성하며 `report_output_index_limit`을 공개합니다(`publish`, `render` 포함).

**`rules`**

| 필드 | 기본값 | 용도 |
|---|---|---|
| `enabled_categories` | `[endpoint, secret, config, domain, flag, debug, sink, upload]` | 활성 룰 카테고리 |
| `min_confidence` | `low` | `low` \| `medium` \| `high`; 제외된 finding은 파일마다 informational note 하나(`confidence_threshold_filtered`)에 집계됩니다. [분석 completeness](#분석-completeness) 참고 |
| `mask_secrets` | `false` | 호환용 옵션으로 무시됨. 항상 원본 값을 보존하며 `true`로 두면 legacy masking 경고가 표시됨 |
| `secret_visible_chars` | `4` | 호환용 옵션으로 출력에 영향 없음. `4`가 아닌 값이면 legacy masking 경고가 표시됨 |
| `entropy_threshold` | `3.5` | 제네릭 시크릿 엔트로피 임계값 |
| `custom_rules_file` | `null` | 커스텀 룰 경로 |
| `extract_headers` / `extract_parameters` | `true` | endpoint request contract 추출 |
| `base64_rescan` | 활성 | 분석하는 모든 스크립트의 문자열 literal이 base64로 담은 텍스트를 다시 분석. [Base64로 인코딩된 payload](#base64로-인코딩된-payload)와 [`rules.base64_rescan`](CONFIG_REFERENCE.md#rules) 참고 |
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

**`server_info`** — 원격 스캔이 받은 응답 뒤의 서버·프레임워크·서비스

| 필드 | 기본값 | 용도 |
|---|---|---|
| `enabled` | `true` | 서버 정보 수집. 추가 요청 없음 |
| `probes` | `[]` | 추가 요청 그룹. [서버 탐침](#서버-탐침-기본-off) 참고 |
| `max_requests_per_origin` / `max_origins` | `40` / `10` | origin 하나에 보내는 탐침 요청의 최대 수, 탐침을 보내는 origin의 최대 수 |
| `probe_interval_s` / `probe_timeout_s` / `probe_deadline_s` | `1.0` / `10.0` / `300.0` | origin 하나에 보내는 두 탐침 요청의 간격, 요청 하나의 제한 시간, 스캔의 모든 탐침에 쓰는 시간(초) |
| `doh_resolver` | `cloudflare` | `dns` 그룹이 쓰는 DNS-over-HTTPS 서비스: `cloudflare` 또는 `google` |
| `min_level` | `low` | 이보다 약한 제품은 리포트에서 제외: `low`, `medium`, `high` |

output filtering은 persisted internal report를 변경하지 않습니다. report threshold, console
triage, `--fail-on`(effective severity)과 `--fail-on-tier`(effective risk tier)는 effective 값을
사용하고 raw value는 finding metadata에 보존됩니다. Wordlist는 이 output threshold와 무관하게
eligible replayable-HTTP 및 client-route path inventory를 보고, `api_map.json` 트리는
replayable HTTP finding만 받습니다(request-site candidate는 별도 `api_map_unverified.json`에
기록). `route_param_placeholder`, `probe_chunk_directories`, `probe_sourcemaps`,
`parser.first_party_analysis_timeout_ceiling`, `rules.base64_rescan`과 `enabled`, `probes`,
`max_requests_per_origin`을 뺀 `server_info` 필드에는 CLI 플래그가 없으므로 설정 파일로
지정하세요.

**최상위:** `log_level`(`info`), `verbose`, `quiet`, `cache_dir`
(`~/.bundleInspector/cache`, 쓰기 불가 시 워크스페이스 로컬로 폴백), `temp_dir`(병렬
워커를 포함한 네이티브 파서 전달 파일), `job_id`, `resume`. `scan`, `analyze`, `publish`,
`render`의 리포트 렌더링 스풀(명령, 대시보드 프래그먼트, SARIF/HTML 인덱스 파일)은 OS 임시
디렉터리가 아니라 `<temp_dir 또는 cache_dir>/.report-spools/`에 보관되며, 이 명령들은 시작할 때
강제 종료된 명령이 남긴 스풀을, 종료할 때 자신의 스풀을 삭제합니다(`convert`는 외부 리포트 파일을
렌더링하므로 OS 임시 디렉터리를 사용합니다). 파일시스템 `job_id`는
1-128자의 소문자 portable 식별자이며 첫 문자는 영숫자, 나머지는 `[a-z0-9._-]`만
허용합니다. 경로, 후행 점, alias, `con`/`com1` 같은 Windows 장치 이름은 거부합니다.

모든 config model은 unknown field를 거부합니다. 숫자 resource limit은 음수/비유한 값을
거부하고, `max_concurrent >= 1`, `analysis_worker_timeout=0.1..600`,
`secret_visible_chars=0..1024`, `snippet_context_lines=0..50`을 강제합니다. `server_info`에서는
`max_requests_per_origin`과 `max_origins`가 `1..64`, `probe_interval_s`가 `0.5..60`,
`probe_timeout_s`가 `0` 초과 `60` 이하, `probe_deadline_s`가 `0` 초과 `3600` 이하입니다.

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

`ultra-safe`와 `conservative`는 `probe_chunk_directories: false`, `probe_sourcemaps: false`도 지정하므로 chunk 디렉터리 탐색 요청을 보내지 않으며, `resolve_sourcemaps: false`이기 때문에 소스맵 요청도 전혀 하지 않습니다. `standard`와 `deep`은 두 탐색을 모두 켜 두므로 소스맵을 선언하지 않은 first-party 스크립트마다 `<script>.map`을 한 번 요청합니다(디렉터리당 최대 8번 miss). 모든 프로파일은 수집한 스크립트의 런타임 참조(webpack chunk map, worker, Vite preload 목록, Next.js build manifest)를 따라갑니다. route 기반 탐색에는 headless 수집과 `explore_routes`가 모두 필요하며, 제공 프로파일 중에서는 `deep`만 둘 다 켭니다.

`ultra-safe`와 `conservative`는 `crawler.first_party_unbounded: false`도 지정하므로 rate limit, 리다이렉트 상한, 크기 제한이 대상 자신의 first-party·스코프 안 요청에도 적용됩니다. `standard`, `fast`, `deep`에서는 프로파일의 rate limit이 third-party와 스코프 밖 요청의 간격만 둡니다. 대상 자신의 요청은 간격 없이 보내고 대신 프로파일의 동시성으로 제한합니다. 프로파일의 간격을 이 요청에도 적용해야 하면 `--bounded-first-party`를 추가하세요([제한 없는 first-party 수집](#제한-없는-first-party-수집) 참고).

어떤 프로파일도 [서버 탐침](#서버-탐침-기본-off)을 켜지 않습니다. `ultra-safe`와 `conservative`는 `server_info.probes: []`를 명시합니다. 모든 프로파일의 서버 정보는 스캔이 어차피 받는 응답에서 나옵니다.

---

## 🛡️ 트래픽 & 안전

원격 `scan`은 단일 페이지 fetch가 **아닙니다**. HTML 페이지 요청, 빌드 매니페스트 프로빙, JS 자산과 그 자산이 참조하는 chunk·worker·manifest 다운로드, 소스맵 요청(끄지 않으면 소스맵을 선언하지 않은 first-party 스크립트마다 `<script>.map` 탐색 1회 포함), 그리고 헤드리스 활성 시 실제 브라우저 렌더링과 링크·선언된 client route 열기까지 발생합니다. 이 트래픽은 로그·WAF·모니터링에 보입니다.

### 상태변경 가드 (기본 ON)

가드는 scanner 자체의 route/click 탐색이 만드는 mutation 위험을 줄입니다.

- **`interactive_clicking = false`** — button/tab/role element click은 기본 off입니다.
  route 탐색(링크와 수집한 번들이 선언한 client route)은 기본 config에서 계속 활성화되며 이
  guard가 똑같이 적용됩니다.
- **`block_state_changing_requests = true`** — 탐색이 시작된 뒤 유발된 request 중 method가
  `GET`·`HEAD`가 아닌 모든 request(브라우저가 만든 CORS preflight는 통과)를 가로채어
  blocked-attempt 안전 telemetry로 기록한 뒤 abort합니다. 저수준 collector의
  `on_state_change_attempt` callback이 명시적으로 승인하면 예외입니다. 차단된 attempt는
  dispatched 또는 response-observed endpoint가 아닙니다.
- guard는 delayed request를 포함해 해당 page lifetime의 나머지 동안 유지됩니다. Playwright
  routing은 service worker가 가로챈 request를 검사할 수 없으므로 method 기반 guard를 꺼도
  headless context에서는 service worker를 항상 차단합니다.
- 초기 page-load request는 guard가 armed되기 전에 발생합니다. 의미상 상태를 바꾸는 `GET`은
  method list 밖이며, operator가 guard를 끄거나 승인 callback을 연결할 수도 있습니다.
- **세션을 끝내는 대상은 열지 않음** — logout / sign-off / de-authentication, 종료·무효화·삭제되는
  session 또는 token, 삭제되는 account / profile / user. 링크, 선언된 route, crawl page,
  interactive element뿐 아니라 crawl request와 headless navigation의 모든 redirect hop,
  그리고 guard가 armed된 동안 탐색이 유발한 모든 navigation·`fetch`/XHR·beacon에 method와
  무관하게 적용됩니다.
- **스캔 브라우저 트래픽 정책**(guard와 별개) — Playwright routing이 보지 못하는 traffic을
  닫습니다: `SharedWorker`, `WebSocketStream`, `fetchLater`, shared storage, 광고 경매, FedCM
  비활성화; 모든 frame에서 `RTCPeerConnection`, `AudioWorklet`, service worker 등록 제거;
  unload 중인 document의 keepalive request 거부; WebRTC는 proxy를 거치는 전송만 허용하고
  Chromium이 직접 이름을 resolve하지 않음(스캔용 SOCKS proxy가 모든 목적지를 resolve). page의
  WebSocket은 HTTP request와 같은 요청 URL·scope 판단을 받지만 상태변경 guard **밖**에 있으며,
  proxy는 scope의 도메인 규칙 밖 host도 거부합니다.

이는 bounded traffic safeguard이지 절대적인 non-mutation 증명이 아닙니다. 가장 좁은 traffic
surface가 필요하면 interactive clicking을 끄고 headless 수집을 비활성화한 profile을
사용하세요.

### 서버 탐침 (기본 OFF)

`--server-probes`는 서버 소프트웨어를 알아볼 수 있게 하는 추가 요청을 보냅니다. 예를 들어 `Server`
헤더를 지운 서버에 씁니다. 수집이 끝난 뒤 분석 전에 한 번 실행합니다. 시험할 권한이 있는
시스템에만 사용하세요.

| 그룹 | origin 하나에 보내는 것 | 최대 | 프리셋 |
|---|---|---|---|
| `icon` | 페이지가 선언한 아이콘 또는 `/favicon.ico` 요청 | 3 | `basic` |
| `notfound` | 존재하지 않는 무작위 경로 요청 | 2 | `basic` |
| `range` | 사이트의 정적 파일 하나를 두 바이트 구간으로 요청 | 1 | `basic` |
| `tls` | HTTP 요청이 없는 일반 TLS 연결 | 1 | `basic` |
| `methods` | `OPTIONS`, 그리고 무작위 경로에 알려지지 않은 method `FOO` | 2 | `extended` |
| `rawhttp` | 무작위 경로에 보내는 특이한 HTTP: `HTTP/9.9`, `HTTP/1.2`, `Host` 헤더 없음, 8,500바이트 URL | 4 | `extended` |
| `h2` | 요청 없이 HTTP/2 연결의 시작 부분만 | 1 | `extended` |
| `tls_anomaly` | 알 수 없는 프로토콜 이름을 담은 TLS 인사, 알 수 없는 host 이름을 담은 TLS 인사, TLS 포트에 보내는 평문 HTTP | 3 | `extended` |
| `confirm` | 이미 후보가 된 제품의 문서에 있는 요청, 예를 들어 그 제품의 디버그 헤더 | 4 | `extended` |
| `graphql` | 이 스캔의 브라우저가 이미 호출한 GraphQL 엔드포인트에 `POST`로 보내는 작은 질의. 데이터를 읽지 않음 | 5 | `all` |
| `waf` | 매개변수 하나의 뜻만 다른 요청의 쌍: 필터가 반응하는 문자열과 평범한 문자열 | 11 | `all` |
| `dns` | 스캔한 이름과 그 도메인의 DNS 조회. 공개 DNS-over-HTTPS 서비스로 전송 | 스캔당 400 | `all` |
| `origin` | 기본으로는 보내지 않음: CDN 뒤의 서버일 수 있는 주소를 목록으로 보여 줌. 스코프에 주소 자체가 적혀 있으면 그 주소에 요청 하나 | 3 | `all` |

origin 하나에 `basic`은 최대 7개, `extended`는 최대 21개, `all`은 최대 40개를 보내며, 간격은 최소
1초입니다(`probe_interval_s`). 그룹 하나나 목록도 쓸 수 있습니다:
`--server-probes icon,notfound,tls`.

이 요청이 일으킬 수 있는 일:

- **로그 기록과 경보.** `methods`, `rawhttp`, `tls_anomaly`는 브라우저가 보내지 않는 요청을 보냅니다.
  `waf`는 `../../../../etc/passwd.`와 무작위 주석을 담은 `<script>`를 보냅니다. 존재하지 않는 파일의
  이름과 아무 일도 하지 않는 스크립트이지만, 필터가 경보를 올리거나 사용자의 주소를 한동안 차단할 수
  있습니다. `origin`은 평소 CDN만 접속하는 서버의 로그에 사용자의 주소를 남길 수 있습니다.
- **제3자에게 알려지는 이름.** `dns`(`all`에도 포함)를 쓰면 Cloudflare 또는 Google
  (`server_info.doh_resolver`)이 스캔한 host의 이름을 알게 됩니다. 이름이 비밀이면 쓰지 마세요.
  `localhost`나 `*.internal`처럼 공개 도메인이 없는 이름은 보내지 않습니다.
- **원본까지 가는 헤더.** CDN이 `confirm`의 디버그 헤더(예: `Fastly-Debug`)를 사이트로 전달할 수
  있습니다.

하지 않는 일: 쿠키나 자격증명을 붙이지 않고, 이 스캔이 아직 접속하지 않은 host에 접속하지 않으며,
스코프를 벗어나거나 세션을 끝내는 URL을 열지 않습니다. host 이름을 추측하거나 로그인 이름을 시도하지도
않습니다. host의 탐침은 `429`, `Retry-After`가 있는 `503`, challenge 또는 차단 페이지, 연속 두 번의 연결
실패나 게이트웨이 오류에서 멈추고 스캔은 계속됩니다. 재개한 job은 이미 보낸 탐침을 다시 보내지
않습니다. 중간에 끊긴 job도 마찬가지입니다.

### 스로틀링 & 스코프

- **도메인별 적응형 레이트리밋** — 요청 간 `rate_limit`초(기본 `1.0`), `429`/`5xx`에 자동 백오프(×2, 최대 60s), 성공 시 회복. 동시성은 `max_concurrent`로 제한. 간격은 third-party와 스코프 밖 요청에 적용하며, first-party·스코프 안 요청은 기본적으로 간격을 두지 않습니다([제한 없는 first-party 수집](#제한-없는-first-party-수집) 참고).
- **스코프 가드** — 모든 시드·다운로드·redirect hop·소스맵 요청을 검사: `ScopePolicy`가 허용/차단 도메인과 경로를 적용하고, host가 있는 `http://`·`https://` URL만 요청합니다. 그 밖의 통신은 사용자가 켠 [서버 탐침](#서버-탐침-기본-off)뿐입니다: 스캔이 이미 접속한 host로 가는 TCP·TLS 연결과 DNS over HTTPS.
- **주소 기반 차단 없음** — 목적지를 IP 주소나 host 이름으로 거르지 않습니다. `localhost`, 루프백, 사설(RFC1918/CGNAT/ULA), 링크로컬, 클라우드 메타데이터 호스트(`169.254.169.254` 등)도 스코프가 허용하는 다른 host와 똑같이 요청하므로 내부망 dev/staging 대상에 별도 옵션이 필요 없습니다. 기본 `third_party_policy: tag_only`는 페이지가 참조하는 모든 host를 허용하므로, 내부망이나 클라우드 메타데이터 서비스에 닿는 머신에서 직접 통제하지 않는 대상을 스캔할 때는 스코프를 좁히세요(`allowed_domains`와 `third_party_policy: skip`, 또는 `denied_domains`).
- **원본 값 보존** — 시크릿, 요청 계약, 저장 보고서와 모든 출력 형식에서 자격증명·헤더·쿼리·확인된 body 값을 보존합니다. 기존 마스킹 옵션은 무시합니다.
- **기타 하드닝** — third-party와 스코프 밖 URL의 10 MB 다운로드 상한과 10 리다이렉트 상한(first-party·스코프 안 URL은 1 GiB storage ceiling과 20 hop 리다이렉트 상한), 인증 입력 CR/LF/NUL 검증, 로컬 분석 경로 순회 방지.

**부하는 어느 정도?** download limiter 기본 목표는 third-party와 스코프 밖 host에 대해 도메인당
약 초당 1요청입니다. 대상 자신의 first-party·스코프 안 요청은 기본적으로 간격 없이 보내고 대신
`max_concurrent`(기본 `10`)로 제한하며, `--bounded-first-party`를 쓰면 이 요청에도 간격을 둡니다.
여기에 collector/navigation request와 target이 생성하는 browser traffic이 더해지므로 보편적인 “사용자
한 명” 부하로 환산할 수 없습니다. `rate_limit`을 `0`에 가깝게 낮추고
`max_concurrent`를 올리면 burst가 발생할 수 있으므로 기본값 또는 conservative profile을
유지하세요.

> **BundleInspector는 DoS 도구가 아닙니다.** 다만 잘못 설정한 공격적 스캔은 일부 프로그램에 과할 수 있습니다. 항상 타겟 규칙과 트래픽 제한을 준수하세요.

### 제한 없는 first-party 수집

기본값(`crawler.first_party_unbounded: true`)에서는 스코프 안에 있으면서 first-party인 URL — 대상
자신의 페이지, 스크립트, 소스맵 — 을 커버리지를 대가로 신중함만 얻는 제한 없이 수집합니다:

- **요청 간격 없음.** `rate_limit`이 이 요청들을 늦추지 않습니다.
- **리다이렉트 횟수 계산 없음.** first-party·스코프 안 URL 두 개 사이의 hop은 `max_redirects`나
  소스맵의 5 hop 한도에 세지 않습니다. 그 밖의 URL로 가거나 그 밖의 URL에서 오는 hop은 그대로
  셉니다.
- **크기 상한 없음.** 스크립트 body는 `max_file_size`를 넘어 1 GiB storage ceiling까지, 소스맵은
  10 MiB 대신 64 MiB까지 받을 수 있습니다. 16 MiB를 넘는 다운로드 body는 받는 동안 디스크에
  spool하며 동시에 최대 두 개까지만 받고, 64 MiB를 넘는 body는 인증된 8 MiB chunk로 저장합니다.
- **더 큰 분석 예산.** 이런 자산은 소스맵 원본 소스를 512개(20 MiB) 대신 4,096개(256 MiB)까지,
  번들된 의존성보다 애플리케이션 소스를 먼저 분석합니다. 작업 제한 시간은 크기에 따라
  `parser.first_party_analysis_timeout_ceiling`(기본 1,800초)까지 늘어나고,
  [base64 재분석](#base64로-인코딩된-payload) 상한은 설정값의 네 배입니다. `max_js_files`에
  도달하면 first-party 스크립트를 third-party 스크립트보다 먼저 유지합니다.
- **메모리.** 예상 분석 메모리가 worker 예산을 넘는 first-party 자산은
  `asset_memory_admission_limit`로 거부하지 않고 단독으로 분석합니다. 분석 메모리는 바이트
  크기보다 이름과 구문 노드의 수에 따라 늘어나며, 압축된 코드는 MiB당 약 600 MiB가 필요합니다.
  [worker 하나의 한도](CONFIG_REFERENCE.md#memory-limit-of-a-worker)(기본값은 PC 메모리의 절반에서
  4분의 3)를 넘을 스크립트는 대신 [텍스트로 읽습니다](#텍스트로-읽는-스크립트). 메모리를 더 적게
  쓰려면 다음 중 하나를 고르십시오.
  - `--bounded-first-party`: 일반 크기 상한을 그대로 적용합니다.
  - `bundleInspector bounded --memory-limit-mib 8192 --job-id run-1 --status run-status.json -- scan …`:
    명령 전체의 메모리를 제한하며, 모든 실행 모드에서 동작합니다. Linux는 `--cgroup-parent`도
    필요합니다.
  - `performance.worker_memory_limit_mib`: 분석 worker마다 적용할 한도를 정합니다.
    `performance.execution: legacy`는 이 값을 무시합니다
    ([자세한 내용](CONFIG_REFERENCE.md#performance-execution)).

그대로 남는 것: redirect loop 감지와 브라우저가 적용하는 20 hop 상한, `request_timeout`,
`max_concurrent`, `max_js_files`, 스코프, 상태변경 가드, 그리고 서버가 지시하는 재시도입니다.
`429`나 `503`은 `Retry-After` 지연(최대 60초, 없으면 지수 백오프) 뒤에 `max_retries`번까지
재시도하며, 서버가 계속 제한하면 `details.reason`이 `server_throttled`인
`download_transient_failure` 또는 `crawl_transient_failure` issue가 남습니다. storage ceiling을
넘는 body는 수집하지 않고 크기와 함께 `first_party_asset_storage_ceiling`(coverage loss)으로
보고합니다. third-party와 스코프 밖 URL에는 모든 제한이 그대로 적용됩니다.

리포트는 이 정책이 허용한 내용을 informational note `first_party_limits_bypassed` 하나에
기록하며, 이 note는 리포트를 `partial`로 만들지 않습니다: `assets_over_default_size`,
`largest_bytes`, `redirect_hops_uncounted`, `unpaced_requests`, `server_throttle_retries`, 그리고
최대 32개의 `unbounded_hosts`(`unbounded_hosts_total`이 전체 수)입니다.

`--bounded-first-party`(`crawler.first_party_unbounded: false`)는 모든 URL에 모든 제한을 다시
적용합니다. "first-party"는 스코프를 따릅니다. seed는 자기 host와 그 host의 subdomain을 포함하므로,
`static.example.com` 같은 형제 host도 같은 방식으로 수집하려면 `--scope "*.example.com"`을
추가하세요. `analyze`에서는 사용자가 지정한 입력이 first-party입니다. 다른 설정값으로 재개한 job은
분석을 처음부터 다시 합니다.

### 수집 요청과 라우트 탐색

[서버 탐침](#서버-탐침-기본-off)은 수집에 들어가지 않으며, 그룹을 지정하지 않으면 아무것도 보내지 않습니다.

- **런타임 참조.** 수집한 스크립트를 정적으로 평가해 런타임에 불러오는 스크립트를 찾습니다.
  webpack 5 chunk filename 함수(public path `X.p`와 함께 쓰는 `X.u`)와 webpack 4
  `jsonpScriptSrc`, worker·shared worker 스크립트(`new URL(x, import.meta.url)` 포함),
  `navigator.serviceWorker.register`, `importScripts`, Vite `__vite__mapDeps` preload 목록,
  Next.js build manifest가 대상입니다. Next.js `_buildManifest.js` URL은 페이지의 `buildId`에서
  계산하며, 예전의 고정 탐색 경로 `/_buildManifest.js`, `/_ssgManifest.js`,
  `/_next/static/chunks/webpack.js`는 더 이상 요청하지 않습니다. 이 URL에도 모든 다운로드와
  같은 scope·rate-limit·`max_js_files` 제한이 적용됩니다. 번들이 chunk URL의 base를 밝히지
  않으면 그 집합에서 하나가 실제로 수집될 때까지 최대 3개만 요청합니다. 이때 서버가 모든 경로에
  돌려주는 HTML 페이지는 수집으로 치지 않고 script body만 인정합니다. 스크립트 하나는 chunk rule
  전체를 합쳐 chunk 파일명을 최대 20,000개까지 계산하고, 비용이 큰 runtime은 더 적은 base URL(최소
  8개)에 대해서만 계산하며, 잘린 경우 `dependency_frontier_truncated`로 보고합니다. 이미 배포되지 않은
  파일이 chunk 테이블에 남아 있으면 404가 발생하며 일반 다운로드 issue로 보고됩니다.
- **소스맵.** `sourceMappingURL` directive가 우선입니다. 없으면 `SourceMap` 또는 `X-SourceMap`
  response header가 소스맵을 연결하고, 그것도 없으면 `parser.probe_sourcemaps: true`(기본값)일 때
  HTTP로 받은 first-party 스크립트에 대해 형제 경로 `<script>.map`을 한 번 요청합니다. hit 없이
  miss가 8번 쌓인 디렉터리는 이후 수집 라운드와 `--resume`을 포함해 그 job이 끝날 때까지 다시
  탐색하지 않습니다. miss는 completeness issue가 아닙니다. 소스맵 요청은 `crawler.follow_redirects`와
  `max_redirects`를 따르며(세는 hop 최대 5개, first-party·스코프 안 URL 두 개 사이의 hop은 세지
  않음), 거부된 redirect는 소스맵 실패 `redirect_not_followed`로 기록합니다.
- **chunk 디렉터리 탐색.** 매니페스트 단계는 디렉터리 listing을 기대하고 관례적인 chunk
  디렉터리(`/static/js/`, `/assets/` 등)도 요청합니다. `crawler.probe_chunk_directories: false`로
  끌 수 있습니다.
- **route 기반 탐색.** headless 수집과 `explore_routes`가 켜져 있으면 페이지마다 후보를 최대
  50개 만듭니다. 같은 origin의 링크가 먼저이고, 그다음 수집한 번들이 선언한 client route(router
  record, Next.js manifest key)입니다. 루트 route, 세션을 끝내는 route(`logout`, `signout`,
  `logoff`), scope 밖이거나 다른 origin인 route는 열지 않습니다. parameter가 있는 route는
  `crawler.route_param_placeholder`로 segment를 지정해야 엽니다. route는 링크 클릭, 앱 내부 route
  변경(`window.next.router.push` 또는 `history.pushState` + `popstate`), 페이지가 반응하지 않을
  때의 문서 로드 순서로 엽니다. `max_route_exploration`(기본 `20`)이 페이지당 동작 수를 제한하고
  위의 상태변경 guard가 그대로 적용됩니다. 따라서 링크가 없는 single-page application도
  페이지마다 최대 20번의 route 동작을 받을 수 있으며, `explore_routes: false`로 피할 수 있습니다.
- **반복 다운로드.** 서버가 저장을 허용한 스크립트 응답은 다시 다운로드하지 않고 수집기가
  재생합니다(수집기당 최대 64 MiB, `xhr`/`fetch` 응답은 재생하지 않음). 크롤한 페이지는 한 번만
  로드하고 route는 크롤 전체에서 한 번만 엽니다.
- **텍스트 디코딩.** 페이지와 스크립트는 브라우저와 같은 방식(WHATWG Encoding Standard)으로
  디코딩합니다. 페이지는 BOM, 없으면 HTTP `charset`, 없으면 앞 1,024 byte 안의 `<meta charset>`,
  그것도 없으면 UTF-8을 씁니다. classic 스크립트는 BOM, 없으면 HTTP `charset`, 없으면 참조한
  `<script charset>` 또는 페이지 인코딩을 쓰고, module 스크립트는 항상 UTF-8입니다. label은
  브라우저와 같이 해석합니다(`latin1`과 `ascii`는 windows-1252, 알 수 없는 label은 UTF-8). 로컬
  파일은 BOM을 감지하고 그 밖에는 UTF-8을 씁니다.

2026-11-29 업그레이드의 로컬 검증 사이트(스크립트 9개, header로 연결된 소스맵 1개; 변경 전후
수동 end-to-end 실행)에서 기본 정적 스캔은 스크립트 5개 대신 9개를 모두 수집하고 소스맵을
분석했습니다. 요청 수는 24개에서 33개로 늘었고(그중 404가 20개: manifest/디렉터리 13개, `.map`
탐색 7개), 두 탐색을 끄면 19개였습니다. 같은 사이트의 기본 headless 스캔은 요청이 69개에서
42개로 줄었고 main/runtime/vendor 스크립트를 7번이 아니라 1번씩 내려받았습니다. 단일 fixture의
관측값이며 다른 사이트의 트래픽을 보장하지 않습니다.

### 자주 겪는 차단 & 권장 옵션

수정 가능한 이유로 차단/스킵될 때 경고 **바로 옆에 `hint=`**가 출력되고, **JS 0개 분석** 시에는 요약에 권장 조치 목록이 눈에 띄게 나옵니다:

| 상황 (로그 이벤트) | 이유 | 권장 옵션 |
|---|---|---|
| `seed_url_blocked` / `download_url_blocked` — *"Unsupported scheme"* / *"No hostname in URL"* | host가 있는 `http(s)` URL이 아님(`javascript:`/`data:`/`file:`, 오타) | `http://` 또는 `https://` URL 사용 |
| `Request error fetching …` — *"unable to resolve connection host"* | 이 머신에서 대상 이름이 resolve되지 않음(VPN, 내부 DNS, 오타) | DNS를 고치거나 IP 주소·hosts 항목 사용. 내부망·루프백 대상은 그대로 스캔됨 |
| `file_too_large` | third-party 또는 스코프 밖 JS(`--bounded-first-party`면 모든 JS)가 `crawler.max_file_size`(기본 10 MB) 초과 | `--max-asset-size`나 `--config`로 최대 67,108,864 byte(64 MiB)까지 상향 |
| `first_party_asset_storage_ceiling` | first-party JS가 1 GiB storage ceiling 초과 | 없음. 자산은 수집하지 않고 리포트가 크기를 기록 |
| `headless_error` | Playwright/Chromium 미설치 또는 TLS 가로채기 프록시 | `playwright install chromium`, 또는 `--no-headless`(conservative 프로파일) |
| **JS 0개 분석** | 시드 접근 불가 / 스코프 밖 / 런타임 주입 JS | 출력된 권장 목록 참고: URL·네트워크 접근 확인, `--scope` 확대, 또는 헤드리스 프로파일 |

---

## 🔬 탐지 커버리지

### 핵심 카테고리

| 카테고리 | 기본 심각도 | 무엇을 찾나 |
|---|---|---|
| **Endpoint** | INFO | provenance-aware global `fetch`/`Request` clone·override, exact axios import/`require`/instance/default, 확립된 ofetch·ky 호출(Nuxt의 `$fetch` global, import한 `ofetch`/`$fetch`/`useFetch`/`useLazyFetch`, `ky` default import, 이들의 `require`·namespace·alias 형태, ofetch `.raw`, 그리고 이들로 만든 instance), 할당된 `XMLHttpRequest`의 open/header/send 순서, `EventSource`, `WebSocket`, `URL`/`URLSearchParams` mutation, API/server-path literal을 세 가지 [evidence lane](#엔드포인트-evidence-lane)으로 보고합니다. request row(`api_endpoint`, `websocket_url`), 구현이 확인되지 않은 요청 구문의 request-site candidate(`request_site_candidate`) — Angular `this.http`, Vue `this.$http`/`this.$axios`, AngularJS `$http`, 이름으로만 인식되는 ky와 ofetch, superagent, jQuery `$.get`/`$.post`/`$.getJSON`/`$.ajax`, RTK Query, SWR, import 없는 Nuxt `useFetch`, socket.io, webpack interop을 거친 axios, webpack interop이나 Rollup/Vite가 이름을 바꾼 import를 거친 다른 module export의 HTTP verb 호출(`r.Z.get(url)`, `o().post(url)`, `(0, r.Z)({url, method})`, `h.delete(url)`), jQuery global에 바인딩된 이름 바뀜 `$`의 jQuery 호출(`!function(e){e.post(url)}(jQuery)`, `jQuery(function(e){...})`) — 그리고 literal clue입니다. webpack/JSONP chunk wrapper, AMD factory, callback 안의 요청도 보고합니다. lexical shadowing이나 파일 안의 명시적 교체는 client provenance를 kill합니다. 문자열 결합과 template URL은 해석되지 않은 슬롯 앞뒤의 고정 조각을 유지하며(request row는 `/api/v3/projects/${...}/members`, candidate는 `${dynamic}`), 해석되지 않은 segment에는 resolver note와 bounded-resolution telemetry가 붙습니다. |
| **Route inventory** | INFO | 인식된 framework declaration뿐 아니라 bounded unused TypeScript enum, static catalog, transpiled enum, supported alias에서 `client_route`, `route_path`, `chunk_route`, `nextjs_page`를 찾습니다. Next.js `__BUILD_MANIFEST`의 page key와 `sortedPages`는 kind `next_build_manifest` / `next_ssg_manifest`의 `client_route`가 됩니다(`[id]` → `:id`, catch-all → `*`). hash가 붙은 chunk 파일명은 route가 되지 않으며 `/_app`, `/_document`, `/_error`, `/_not-found`는 route도 `hidden_endpoint`도 아닙니다. 다른 host로 향하는 `__rewrites` destination은 `full_url` clue(`kind: next_rewrite`)입니다. socket.io/engine.io option 객체, cookie attribute 객체, `fetch` init 객체, SVG path data의 `path:` 값은 `route_path`가 아니며, 같은 위치를 `client_route`나 endpoint row가 이미 보고한 `route_path`는 다시 나오지 않습니다. Query/hash identity를 보존하고 `execution_state=not_assessed`이므로 inventory 자체는 reachability나 HTTP request의 증명이 아닙니다. |
| **Secret** | HIGH | credential capability가 있는 AWS/Azure/GCP/OpenAI/Anthropic/GitHub/GitLab/Stripe/Slack/Twilio token, DB connection string, JWT/private-key material, generic secret assignment, entropy-backed random blob을 찾습니다. 명백한 placeholder는 제외하고 demo/mock provider 형태 credential은 context-suppressed evidence로 보존합니다. AWS 공식 문서의 예제 credential(`AKIAIOSFODNN7EXAMPLE`과 같은 계열)은 보존하되 `documentation_example` tag와 함께 LOW로 낮추고 noise로 처리합니다. `accessKeyId` 같은 데이터 타입 slot에 들어 있는 자기식별 provider 형식은 slot 이름 때문에 강등되지 않습니다. AWS slot의 40자 secret access key는 `aws_secret_key`로 분류합니다(같은 객체 literal이나 같은 선언에 AWS key ID가 있거나, 그 객체의 access-key-ID slot이 key ID로 선언된 변수를 참조하면 CRITICAL, 아니면 HIGH). 40자 hex digest와 길게 오르거나 내리는 문자 나열은 분류하지 않습니다. generic `key: "value"` 매치는 string literal 하나여야 하며, label 값(`password: "password"`)과 placeholder(`your_...`, `****`, `{{...}}`)는 보고하지 않습니다. 정확한 기본 비밀번호(`changeme`, `change_me`)는 `default_credential` tag와 함께 LOW로 보고하며 조치 대상으로 남고, database URL 하나는 finding 하나가 됩니다. 생성 부분이 placeholder 채움인 provider 형태 값(`AKIAXXXXXXXXXXXXXXXX`, `sk_live_000...`)은 보존하되 `placeholder_credential` tag와 함께 LOW로 낮추고 noise로 처리합니다. 문맥이 없는 identifier·파일 경로·CSS(BEM class 이름 포함)·selector·URL scheme·콜론 namespace hook 이름·쉼표로 나열한 identifier 목록·생성된 module id 형태는 entropy noise로 내지 않습니다. credential slot은 치환이 없는 template literal, `"Bearer "+"..."` 연결, 상수를 치환하는 template 또는 `+` 연결(`` `Bearer ${token}` ``, 조합한 header를 먼저 변수에 담은 경우 포함), `||` / `??` / `?:`의 각 literal 후보(`apiKey: window.KEY || "..."`)를 통해서도 읽으며 일반 문자열과 같은 분류를 적용합니다. credential이 독립된 문자열 literal(치환된 상수나 연결된 조각)이면 그 credential의 finding 하나를 그 literal 위치에 보고하고 literal의 source context를 유지합니다. 자기 이름으로 이미 분류된 literal(`const apiKey = "..."`)은 그 분류를 유지합니다. test·mock 위치(`/test/`, `/spec/`, `/fixtures/`, `__tests__`, `.test.` / `.spec.` 파일 이름)는 경로로만 판단하고 host·scheme·query는 보지 않습니다. 그 위치의 provider secret은 confidence를 유지한 채 severity가 한 단계 낮아지고, 그 밖의 secret은 LOW confidence가 되며, 둘 다 `test-context` tag와 `test_context_reason`을 가집니다. 여러 위치에서 수집한 같은 content는 한 번만 분석하며, 이때 test context는 모든 위치가 test 경로일 때만 적용되고 finding은 가장 강한 위치(`metadata.strongest_content_location`, test가 아닌 사본이 있으면 그 사본이며 콘솔과 리포트가 이 위치를 표시)와 `content_alias_count`, 정렬된 `content_alias_urls` 최대 8개를 담습니다. 의도적으로 공개되는 provider identifier(Sentry SaaS host의 Sentry DSN 포함)는 별도 **Config**로 보고합니다. |
| **Config** | INFO | Google OAuth client ID, Stripe publishable key, Twilio account/API-key SID, Firebase database/storage host, Auth0 domain, Sentry DSN, browser monitoring key, SSH public key, Google service-account document marker처럼 의도적으로 공개되는 client configuration을 찾습니다. authenticator가 아니므로 secret masking이나 기본 rotation 권고를 적용하지 않으며 origin/referrer/bundle/provider restriction을 검토해야 합니다. |
| **Domain** | MEDIUM | host 형태 또는 network provenance가 있는 내부/스테이징 대상(`dev`/`staging`/`qa`, suffix에 고정된 `.internal`/`.local`/`.corp`), Kubernetes/Docker/AWS-internal host, 사설/루프백 IP, cloud bucket, metadata target을 찾습니다. `corp`/`intranet`/`internal`/`int`/`lan`/`priv`/`private` label 뒤에 등록 가능한 domain이 오거나(`jenkins.corp.umbrella-internal.net`) TLD가 아닌 label에 `internal` hyphen token이 있으면(`api.shopcorp-internal.io`, `internal-gw.hooli.xyz`) `internal_domain`(`metadata.internal_naming`)으로 보고하며, `who.int`, `corp.com`, `international`, `acme-corp`는 보고하지 않습니다. 지역 상수 배열로 넘긴 host(`hosts: entries`)는 파일 안의 코드가 배열을 변경하거나 밖으로 넘기지 않을 때 원소 literal 위치에서 찾습니다(`host_provenance=indirect_host_array`). `$1.internal` 같은 정규식 치환 조각은 host가 아닙니다. `test.user.profile` 같은 환경 namespace는 환경 단어가 있다는 이유만으로 host가 되지 않습니다. |
| **Flag** | LOW | 피처 플래그 키워드, SDK(LaunchDarkly, Optimizely, Split, ConfigCat, Unleash …), 플래그 설정 엔드포인트, 플래그 체크 함수, admin/debug 식별자. 추적되는 client(`initialize("<24자리 hex client-side ID>", {key: ...})`로 만든 번들러 이름의 client, LD 패키지에서 별칭으로 import한 hook / `initialize` 포함)의 LaunchDarkly `variation`/`variationDetail`/typed variation, `useFlags()`/`allFlags()` 읽기, 조건으로 쓰인 `featureFlags`/`featureToggles`/`flags`/`features`/`toggles`/`experiments` 속성 읽기를 보고합니다(`flag_sdk`, `feature_flag`). 그런 `initialize` 호출이나 `clientSideID` 옵션의 LaunchDarkly client-side ID는 `launchdarkly_client_side_id`(설계상 공개 값이며 secret이 아님)로 보고합니다. role·permission 필드를 권한 값과 비교하거나(`"admin" === user.role`), 권한 boolean을 조건으로 쓰거나(`user.isSuperuser`), `hasRole(...)`, `roles.includes("admin")`처럼 클라이언트에서 역할을 검사하면 `client_role_check` finding이 됩니다. 코드를 gate하면 MEDIUM, 아니면 LOW이며 서버가 같은 규칙을 강제해야 합니다. |
| **Debug** | 경로별 | 등급화된 debug surface(`/shell`,`/eval` → CRITICAL; `/debug` → HIGH; `/actuator`,`/test` → MEDIUM; `/health`,`/swagger` → LOW), 민감 경계의 `console.*`, `debugger`, dev-only branch, source-map 노출을 찾습니다. 일반 `/admin`/`/internal` route와 `alert()`은 더 강한 debug evidence 없이는 debug finding이 아닙니다. |
| **Sink** | sink별 | dynamic value가 들어가는 typed DOM/code/navigation sink를 찾습니다. `innerHTML`/`outerHTML`/`srcdoc`, `setHTMLUnsafe`, `Range.createContextualFragment`, `document.write`, 위험 attribute, jQuery HTML API, React/JSX `dangerouslySetInnerHTML`, typed DOM receiver의 `Reflect.set`/`Object.assign`, `eval`/`Function`/`execScript`, string timer(`setTimeout`/`setInterval`의 첫 인자가 문자열을 만드는 경우이며 함수, member 참조, 알 수 없는 함수 호출은 sink가 아님), dynamic navigation을 포함합니다. `new Function(...)`, `Function(...)`, `eval(...)`이 tainted body로 만든 함수를 호출하는 경우(`new Function(x)()`)도 흐름입니다. 컴파일된 번들도 다룹니다. bundler module 값 위의 React `jsx`/`jsxs`/`createElement` 호출(`(0,r.jsx)(...)`, interop wrapper)에 동적 `dangerouslySetInnerHTML.__html`이 들어가는 경우, Vue 3 `v-html` 컴파일 결과와 `vue`/`@vue/runtime-*`에서 어떤 지역 이름으로든 import한 vnode helper(hash가 붙은 runtime chunk에서 Vue 전용 runtime helper와 함께 import한 `h`는 shape tier), Vue 2 render data `domProps.innerHTML`, 그리고 React 자체 entry point나 Vue runtime이 아닌 module에서 가져온 ES import 위의 factory 이름 호출(`jsx`, `jsxs`, `createElement`, `h` 등)에 동적 `dangerouslySetInnerHTML.__html`이 들어가는 경우(shape tier)가 대상입니다. URL·markup sink로 `script.src`, `iframe.src`, `a.href`/`area.href`, `form.action`, `formAction`, `embed.src`, `object.data`, `base.href`, `link.href`, jQuery `$(html)`(`$(location)`의 `Location` 객체는 markup이 아님), `$.globalEval`, 인라인 `on*` handler를 넣는 `setAttribute`/`.attr()`을 포함하며 media element는 sink가 아닙니다. 읽은 그대로의 현재 문서 URL(`location`, `location.href`, `document.URL`)을 URL sink에 쓰면 `security_impact=not_established`인 INFO입니다. 페이지가 scheme과 origin을 고정한 값(`"/items/" + id` 같은 literal prefix, 페이지 자신의 fragment나 query)은 흐름이 아니며, 공격자가 시작 부분을 제어하는 값(`location.hash.slice(1)`, `"https://" + x`)은 HIGH로 남습니다. source에는 `window.name`, `document.cookie`, `document.referrer`, `history.state`(explain 설명과 대시보드에 이름으로 표시되며 한국어 대시보드에서는 창 이름, 쿠키, 리퍼러 URL, 히스토리 상태), `document.baseURI`, React Router `useLocation()`/`useSearchParams()`가 포함됩니다. module body가 직접 호출하지 않으면서 export되었거나 global 객체에 붙은 함수는 module의 완료된 top-level 상태를 봅니다. `const` source는 `confirmed` 흐름, 쓰기 가능한 binding은 `provenance_assumptions: ["module_state_unchanged_until_call"]`이 붙은 `probable` 흐름이 됩니다. 같은 파일의 해석되지 않은 `eval` 뒤에 있는 흐름은 `provenance_assumptions: ["eval_preserves_bindings"]`와 함께 `probable`로 유지하고, event 자신의 `origin`을 정확히 검사하는 `message` handler의 흐름은(payload의 `origin` 필드는 검사로 보지 않음) `origin_checked: true`와 함께 LOW confidence로 유지합니다. bundler binding으로 도달한 DOMPurify(`r.Z.sanitize`, `o().sanitize`, 이름이 바뀐 import)는 module 이름이나 signature로 DOMPurify임이 식별되면 sanitizer로 취급합니다(그 값이 여전히 도달하는 흐름에는 `provenance_assumptions: ["dompurify_identity_by_module_evidence"]`가 붙습니다). 식별되지 않은 bundler `.sanitize()`는 흐름을 지우지 않고 tag `sanitizer_possible`, `provenance_assumptions: ["sanitize_method_identity_unknown"]`와 함께 LOW confidence로 유지합니다. 지원되는 source-to-sink pattern은 CONFIRMED scanner evidence class를 받을 수 있지만 이는 not exploit proof입니다. Decode propagation, exact Map key, bounded `atob` decoding은 direct/member/constant alias, 정확한 async/Promise continuation, 실제 소비된 generator, source-order가 확정된 재할당, direct `bind`/`call`/`apply` 흐름을 거쳐 credential/HTTP endpoint literal/computed sink key까지 추적합니다. 무관한 raw literal은 finding으로 유지합니다. Shadowed/unknown Axios/XHR client와 typed receiver는 abstain하고, 재현된 local `location` shadow case도 이제 abstain합니다. Dynamic/encrypted/unsupported transform과 runtime-only value는 static closure 밖에 남습니다. |
| **Upload** | 신호별 | file/blob-backed `FormData.append`/`set`, 실제 file input, multipart file evidence, upload context의 client-side extension/MIME allowlist처럼 evidence-backed file-upload surface를 찾습니다. bare 또는 text-only `FormData`와 generic `allowedTypes` config는 upload가 아닙니다. |

Axios/XHR semantics는 source order를 따릅니다. Callable/default/created client와 saved, bound,
destructured method alias를 추적하고 XHR은 유효한 `open` -> `send` 및 listener lifecycle을
요구합니다. Assignment/delete/compound/logical-assignment에서 side effect가 있는 receiver와
computed key는 한 번만 평가합니다. Shadowed/unknown client, 잘못된 순서, provenance kill,
removed listener, late listener는 abstain합니다. `config` release profile은 parent gate와 정확히
11개 provider subtype으로 구성됩니다. Auth0 domain, Firebase database/storage URL, Google OAuth
client 및 service-account marker, New Relic browser key, Sentry DSN, SSH public key, Stripe
publishable key, Twilio account/API-key SID입니다.

**Chunk Analyzer**가 Webpack/Vite 코드 스플릿 인프라와 지연/은닉 라우트를 추가로 드러냅니다. production webpack runtime chunk map(webpack 5 `X.u`, webpack 4 `jsonpScriptSrc`)이 가리키는 모든 chunk 스크립트는 `webpack_chunk` finding으로 보고합니다. INFO이며 의미는 `module_reference`이고, 요청 경로(`X.p` + chunk 파일명), `chunk_id`, `public_path_kind`를 담고 webpack의 `[name]` code generation으로 확실할 때만 `chunk_name`을 붙입니다. webpack runtime owner가 없는 lookup table, i18n table, CSS map, asset URL은 보고하지 않으며 analyze 모드에서 절대 URL을 지어내지 않습니다.

**모듈 간 데이터 흐름.** 한 ES module이 이름으로 export한 source 값(`export const selected =
location.hash`)을 상대경로 specifier로 import한 module(`import { selected } from "./origin.js"`)이
sink에 쓰면 import한 파일의 `taint_flow` 하나로 보고합니다. evidence는 sink이고,
`metadata.source_location`이 source 파일·줄·열을, `metadata.flow_locations`가 두 위치를 담으며(SARIF는
artifact location 두 개를 쓰고 대시보드는 두 파일을 모두 보여 줌) finding에는 `cross_module` tag가
붙습니다. 판정은 같은 코드가 한 파일 안에 있을 때와 같고, 직접적인 import 순환이 있으면
`provenance_assumptions: ["module_evaluation_order"]`가 붙은 `probable` 흐름이 됩니다. specifier는 그것이
가리키는 분석된 파일 하나에만 연결합니다(같은 origin과 정확한 경로, 다음으로 `./a.js`에 대한 `a.ts` 같은
확장자 대체, 다음으로 디렉터리 index). package specifier, default·namespace import, 동적 `import()`,
re-export, 세 개 이상의 module을 거치는 경로는 따라가지 않으며, re-export나 여러 분석 파일이 응답할 수
있는 specifier에 의존하는 sink는 추측하지 않고 공개합니다(`re_export_not_followed`,
`import_target_ambiguous`). 연결은 `scan`과 `analyze`의 모든 executor에서, `--resume` 뒤에도 동작하며 파일
순서와 무관합니다.

> **Sink**·**Upload** 탐지기는 *지표*이지 확정 취약점이 아닙니다: 정적 번들 스캔은 서버측 통제(인가, 서버 파일 재검증)나 입력의 공격자 제어 여부를 볼 수 없습니다. 수동/DAST로 확인할 sink·표면을 정확히 안내합니다 — 저장값이 흘러드는 `.html()`/`innerHTML=`는 **저장형 XSS**의 클라이언트 절반, 클라이언트측 `allowedExt` 검사는 **무제한 파일 업로드**의 클라이언트 절반입니다.

### 엔드포인트 evidence lane

요청 형태의 호출 위치는 정확히 하나의 lane으로 보고합니다.

| Lane | Value type | 의미 | 쓰이는 곳 |
|---|---|---|---|
| A | `api_endpoint`, `websocket_url` | provenance walk가 증명한 요청, 또는 파일 밖의 코드나 확립된 client의 정체만 불확실한 요청(tag `provenance-assumed`, `metadata.provenance_assumptions`에 가정 기록 — 예: `["external_code_preserves_network_globals"]`, confidence 최대 MEDIUM) | request contract, PoC, `api_map.json`, MCP request contract |
| B | `request_site_candidate` | 구현이 확인되지 않은 요청 구문. `request_family`, `expected_method`, `request_shape`(method, URL, 필드 이름)와 사용한 `projection_assumptions`를 담으며 LOW confidence | 리포트, 대시보드, wordlist, `api_map_unverified.json`; replay하지 않음 |
| C | `api_path`, `full_url`, `route_path` 등; `graphql_document` | URL·경로 형태의 literal; `graphql_document`는 보고된 operation이 다루지 않는 실행 가능한 GraphQL 문서(LOW) | 리포트와 경로 wordlist(`graphql_document`는 리포트만) |

- **증명된 negative는 그대로 negative입니다.** shadowing되었거나 파일 안에서 명시적으로 교체된
  network global과 구문상 실행되지 않는 코드는 어느 lane에도 나오지 않습니다.
- **파일 안의 불확실성은 Lane B입니다.** callee를 바꿀 수 있는 computed write, direct `eval`,
  `with`, 이름 관례로만 인식되는 client는 candidate가 됩니다. 이런 jQuery 호출의 주소는 `/`로 시작하지
  않아도 됩니다(`$.post("getUserList")`).
- **classic script의 global은 하나의 값입니다.** script(`import`나 `export`가 없는 파일)에서
  최상위 `var`·function 선언과 선언 없이 할당한 이름은 global object의 property입니다. 그
  property에 대한 쓰기(`window.f = g`, `self["f"] = g`, `Object.assign(globalThis, {f: g})`,
  `Object.defineProperty(window, "f", ...)`)는 이후 `f`가 읽는 값을 바꾸고, `var fetch = custom`이나
  `function fetch() {}`는 `window.fetch`를 교체합니다(`var fetch = window.fetch`는 자기 값을 다시 쓰므로
  아무것도 교체하지 않음). 명시적 교체 뒤의 호출은 아무것도 보고하지
  않고, 그 전에 한 호출은 원래 lane을 유지합니다. computed write(`window[k] = g`)가 있으면 유일한
  값으로 선언한 `var`(`var f = fetch`)의 호출은 candidate가 됩니다. hoisting은 페이지가 정의한
  global을 초기화하지 않으므로, script가 할당하기 전까지 `var fetch`는 native `fetch`를 읽습니다.
  module 코드와 `let`/`const`/`class` binding은 global object의 property가 아니므로 영향이 없습니다.
- **파일 밖의 불확실성만 있으면 가정이 붙은 Lane A입니다.** webpack/JSONP chunk wrapper, AMD
  factory, `then` callback, 알 수 없는 코드가 호출하는 함수 안의 `fetch`, `XMLHttpRequest`,
  `WebSocket`, `EventSource` 호출은 외부 코드가 이 global을 network primitive로 유지한다는 가정
  아래 요청으로 보고합니다. `navigator.sendBeacon`은 Lane B로 남습니다. 대체값이 있는 이름도 그
  primitive입니다: `const f = window.fetch || polyfill`에서 `f`는 `fetch`입니다. 이런 row는 증명된 row와
  마찬가지로 API map과 PoC 출력에 들어가므로, network primitive의 증명이 필요하면
  `provenance-assumed`로 걸러내세요. bundler가 이름을 바꾼 axios export 호출(`r.Z.get(url)`,
  `o().post(url)`)도 같은 파일에 그 module이 함께 bundle되어 있고 그 코드에 axios 고유 이름이 있으면
  같은 방식으로 보고합니다(`bundled_module_identity_by_signatures`). 그렇지 않으면 candidate입니다.
- **확립된 ofetch·ky client는 가정이 붙은 Lane A입니다.** 파일 안에 반대 증거가 없는 unbound
  `$fetch`(Nuxt가 설치하는 global)는 `nuxt_global_fetch_is_ofetch` 가정 아래 ofetch 요청입니다.
  `ofetch`/`ohmyfetch`에서 import한 `ofetch`/`$fetch`, Nuxt의 `#build/fetch`에서 import한 `$fetch`,
  `#app`/`#imports`/`nuxt/app`에서 import한 `useFetch`/`useLazyFetch`, `ky`/`ky-universal`의 default
  import 호출은 `imported_module_is_named_library` 가정 아래 요청입니다. 같은 client에 다른
  방법으로 닿는 호출도 같습니다: `require("ofetch")`(또는 `ohmyfetch`)에서 읽은 `ofetch`/`$fetch`,
  `require("ky").default`로 얻은 ky, namespace import의 member(`import * as m from "ofetch";
  m.ofetch(...)`), 이들이나 Nuxt `$fetch`를 담은 binding(`const f = $fetch`)이며, 파일 안에 그
  binding이나 member에 반대되는 증거가 있으면 제외합니다. `require("ky")` 자체는 ky의
  namespace이므로 그 위의 verb 호출은 candidate로 남습니다. `.raw`(`$fetch.raw(...)`,
  `ofetch.raw(...)`, instance의 `.raw`)는 일반 호출과 같은 요청을 보내며 같은 요청 위치입니다. 둘 다
  `external_code_preserves_network_globals`, `metadata.request_client`(`ofetch` 또는 `ky`),
  `request_callee_basis`(`native_global` 또는 `module_import`)를 함께 기록합니다. contract와
  재구성은 client 자신의 option을 따릅니다([ofetch와 ky](#요청-재구성) 참고). `ofetch.native(...)`는
  런타임의 `fetch`이므로 그 option이 적용되지 않습니다. client나 fetch가
  거부하는 호출(GET·HEAD의 body, ky `prefixUrl` 아래에서 `/`로 시작하는 target, 문자열이 아닌 ky
  input)과 client 버전마다 다르게 보내는 호출(URL에 이미 query가 있는 ky `searchParams`, `/api` 아래
  `/apix`처럼 `baseURL` 뒤에 다른 문자가 이어지는 ofetch target, 알려진 텍스트가 아닌 ky `baseUrl`)은
  candidate로 남습니다. 이름만 있는 호출(`ofetch(...)`, `ky.get(...)`, import 없는 `useFetch(...)`),
  guarded `$fetch` factory, 다른 module에서 import한 같은 이름도 candidate로 남습니다.
- **확립된 client의 instance도 가정이 붙은 Lane A입니다.** 이 client들로 만든 instance(`ky.create(d)`,
  `ky.extend(d)`, `api.extend(d)`, `api.create(d)`, `$fetch.create(d)`, `ofetch.create(d)`, 최대 8단계)의
  호출은 그 client의 요청이며, instance 기본값은 library가 병합하는 방식대로 합칩니다. ky는
  `extend` layer를 깊게 병합하고(header는 이름별로, `undefined`는 그 header를 지움) `create`에서 새로
  시작합니다. ofetch는 option마다 그 option을 정한 마지막 `create` layer의 값을 쓰고 호출의 header와
  query를 그 위에 덮어씁니다. instance 이름은 아무것도 다시 쓰지 않는 파일 안의 binding이어야 하고
  모든 layer는 정적 객체여야 합니다. 그렇지 않으면(spread·computed 기본값, ky `extend`의 함수 형태,
  ofetch `create`의 두 번째 인자, 쓰기가 있는 `create` member) 그 호출은 해당 client의 candidate로
  남습니다. library 버전마다 다르게 병합하는 기본값도 candidate로 남습니다: body를 정하는 기본값, 정적
  객체이면서 이름이 겹치지 않는 경우가 아닌 여러 layer의 ky `searchParams`, ofetch 기본 `query`와 호출의
  `params`, 앞에서 정한 option에 대한 호출(ky는 뒤의 layer도)의 `undefined`나 `null`.
  값이 `undefined`인 ky header는 보내지 않습니다. `$fetch` option이 있는 Nuxt `useFetch`는 그
  instance로 보내며, instance가 Nuxt global에서 왔으면 두 identity 가정을 모두 기록합니다.
- **Nuxt app base URL.** Nuxt의 `$fetch`는 scheme이 없는 target을 파일 밖의 코드가 설정하는 app base
  URL(기본값 `/`)과 붙입니다. Nuxt `$fetch`(global, `#build/fetch`, `useFetch`, 또는 이들의 instance)를
  거치는 요청 중 기본값과 option에 `baseURL`이 없고 target에 scheme이 없는 요청은
  `projection_assumptions: ["nuxt_app_base_url_is_root"]`를 기록합니다.
- **다른 코드가 정하는 상태.** 파일 안에서 아무도 호출하지 않는 함수는 top-level 코드가 남긴 상태와,
  다른 함수가 줄 수 있는 상태로 각각 읽습니다.
  `let token = null; export const set = v => { token = v }; export const load = () => { if (!token) return; fetch("/api/orders") }`에서는
  요청이 보고됩니다. export한 객체의 member, 빈 값으로 시작하고 파일이 검사만 하는 script의 `var`, 파일
  밖의 코드가 추가할 수 있는 member(`Emitter(this); this.on(...)`)도 같습니다. 아무도 열 수 없는
  조건(`const on = false; if (on) ...`) 뒤의 요청은 보고하지 않습니다.
- **나중에 다시 불리는 함수.** 이벤트 핸들러, 타이머 callback, export, 공개한 객체의 method는 페이지가 다른
  인자로, 상태가 바뀐 뒤에 다시 부를 수 있습니다.
  `function onTab(tab) { if (tab === "orders") fetch("/api/orders") } onTab("home"); tabs.on("change", onTab)`에서는
  파일 안의 유일한 호출이 요청을 보내지 않아도 요청이 보고됩니다. 파일 안의 모든 호출이 건너뛰는 것이
  증명된 요청은 가정에 기대는 결과이므로 신뢰도는 최대 MEDIUM입니다.
- **지우지 않습니다.** 분석의 불확실성이나 예산 소진은 호출 위치를 더 약한 lane으로 옮길 뿐 모든
  lane에서 없애지 않습니다. provenance walk는 wall-clock과 무관한 결정적 작업 예산(1,600,000
  unit)으로 제한되며, 이를 넘으면 남은 호출은 assumed 또는 candidate row가 되고 walk의 세밀한
  negative(`x = 0; if (x)` 뒤의 호출 같은 경우)는 더 이상 증명되지 않습니다.
  `provenance_work_budget_exhausted` event는 request-site inventory 자체가 완전할 때 analysis
  note이고, 그렇지 않으면 coverage loss입니다.
- **호출 위치와 lane마다 finding 하나입니다.** 요청이나 candidate의 target으로 보고된 literal은
  clue로 다시 나오지 않습니다.
- **큰 번들도 분석합니다.** source-binding 증명 예산(AST node 100,000개)을 넘는 파일도 더 이상
  비지 않습니다. parser의 source seal이 일치하면 endpoint·secret·flag·sink·taint detector가
  degraded binding 모드로 실행되며 이는 analysis note로 기록됩니다.

예: webpack chunk wrapper 안의 `fetch("/api/chunk/ping", {method: "POST"})`는
`api_endpoint POST /api/chunk/ping`, MEDIUM, `provenance-assumed`가 되고, 같은 wrapper 안의
`o().create({baseURL: "https://api.example.com/v1"}).get("/orders/" + id)`는
candidate `axios GET https://api.example.com/v1/orders/${dynamic}`가 됩니다.

### 요청 재구성

재현 가능한 모든 HTTP request finding(`api_endpoint`)은 `metadata.request_reconstruction`(version
1)을 가집니다. 코드가 만드는 그대로의 request입니다. 분석이 확정한 값 — literal, 상수, module
export, 정적 member path, HTTP client의 base URL, 호출자가 넘기는 인자에서 온 값 — 은 채워지고,
확정하지 못한 값은 버려지지 않고 `{{token}}` 같은 이름 있는 placeholder로 남습니다. 그래서 header
하나를 모르는 request도 나머지 header와 body를 보여 줍니다. placeholder 하나는 값 하나를 뜻합니다.
URL에서 부른 `f()`와 header에서 다시 부른 `f()`는 placeholder 두 개이고, `page + 1` 같은 덧셈은
하나입니다. URL template은 값을 담은 absolute URL이 함께 있을 때만 아는 값의 이름을
남기고(`{{API}}/orders`), 없으면 값을 그대로 보여 줍니다(`/api/v2/orders?size=20&page={{p}}`).
`extracted_value`와 `metadata.request_contract`의 의미는 그대로입니다.

| Key | 내용 |
|---|---|
| `method` | `value`와 `source` |
| `url` | placeholder가 들어간 `template`, 그 `parts`, `resolution`, 조건부 `variants` 최대 8개, `absolute` URL 최대 16개(`absolute_total`이 전체 수) |
| `query`, `headers` | 각 항목의 이름·값·`source`, 각각 최대 64개; 값 전체를 알 수 없는 axios 항목은 그 항목을 빠지게 하는 값을 `omitted_if`에 나열하고, 값 전체를 알 수 없는 query 항목은 그 자리의 배열·객체를 어떻게 쓰는지를 `params_serializer`에 표시; URL 자신의 같은 이름 쌍 자리에 쓰는 ofetch 항목은 `replaces`를 가짐(재구성의 `query_merge`는 `set`) |
| `body` | `kind`(`none`, `json`, `text`, `urlencoded`, `form`, `unknown`), placeholder가 들어간 텍스트, 서로 다른 호출자의 인자로 만든 `variants` 최대 8개 |
| `placeholders` | 각 placeholder와 풀리지 않은 이유 — 예: `parameter_of:<function>#<index>`(호출자가 넘김), `unresolved_binding`, `external_value`, `written_elsewhere`, `dynamic_expression`, `params_serialization`, `body_serialization` — 후보 값 최대 5개, 그리고 request가 인코딩해서 쓰는 전역 값이면 그 `encodings` |
| `confidence` | `method`, `url`, `headers`, `body` 각각 |
| `options`, `analysis_assumptions`, `limits` | `credentials`, `mode`, `cache`, `redirect`; 재구성이 둔 가정; 잘린 목록 |

`source`는 값의 출처입니다: `literal`, `binding`, `module_export`, `member_path`,
`caller_argument`, `default`, `assumed`, `unresolved`. 다른 module의 export — 같은 origin에 있는
같은 번들의 다른 chunk가 정의한 export 포함(webpack 4/5, Rollup, Vite 출력) — 에서 읽은 URL이나
header도 해석하며, `metadata.module_export_resolution`이 그 export의 파일과 위치를 기록합니다.

**axios의 base URL과 기본 header.** axios나 `axios.create(...)` 인스턴스의 요청은 axios와 같은
방식으로 이어 붙입니다. 호출 자신의 설정에 있는 `baseURL`, 없으면 인스턴스의 것, 그것도 없으면
`axios.defaults.baseURL`을 절대 URL이 아닌 모든 target 앞에 붙이며, target이 `/`로 시작하지 않아도
같습니다. `api.defaults.baseURL = ...`은 그 인스턴스의 base로 봅니다. 스크립트만으로 base를 정할 수
없으면(`baseURL: process.env.API`, `axios.create(config)`, 인스턴스가 둘 중 하나) `extracted_value`는
코드에 적힌 경로를 유지하고, 재구성의 URL이 모르는 부분의 이름을 보여 줍니다:
`{{process.env.API}}/orders`, 식 하나로 정해지지 않으면 `{{api.defaults.baseURL}}/orders`. 이런 URL은
`unresolved`이고, 스크립트에 base 형태의 값이 있으면 `candidate`이며, 페이지의 host로 완성하지
않습니다. 같은 페이지의 다른 스크립트가 쓰는 전역에서 읽은 base(`baseURL: window.API_BASE`)는 다른
전역값처럼 채웁니다. 인스턴스의 `headers` 중 `common`과 요청 method의 묶음은 그 안의 header로 펼쳐서
보냅니다. 묶음 밖의 header가 묶음 안의 것보다 우선하고, 같은 종류끼리는 호출의 header가 인스턴스의
것보다 우선합니다.

**axios가 빼는 값.** axios는 값이 `null`, `undefined`, `false`인 header를 보내지 않고(axios 1.x;
0.x는 그 텍스트를 보냈음), 기본 `params` serializer에서는 값이 `null`이나 `undefined`인 `params`
항목도 보내지 않습니다(`false` param은 `false`로 보냄). axios request의 재구성은 이런 항목을 뺍니다. `request_contract`는 코드가
선언한 header와 param을 값과 함께 모두 그대로 나열합니다. 값 전체를 알 수 없는 항목은
placeholder를 유지하고, 그 항목을 빠지게 할 값을 `omitted_if`에 나열합니다(header는
`["null", "undefined", "false"]`, param은 `["null", "undefined"]`) — 값 자체일 때만 그렇습니다.
`String(x)`, template literal, 문자열 연결, 인코딩은 그 텍스트를 보냅니다. 나중에 전역 member
path의 값이나 module export가 이 항목을 그 값 중 하나로 채우면 항목이 빠지고,
`member_path_resolution`이나 `module_export_resolution`은 그 쓰기를 그대로 기록합니다. 값이 채워진
항목에서는 `omitted_if`가 없어집니다. 값 때문에 header가 빠지면 재구성의 `analysis_assumptions`에
`axios_1x_header_semantics`가 추가되며, 이 가정은 confidence를 제한하지 않습니다. `fetch`,
`XMLHttpRequest` 등 다른 client는 모든 header 값의 텍스트를 보냅니다.

**`params`가 query가 되는 방식.** axios는 axios 1.x의 기본 serializer로 `params`를 씁니다:
member는 JavaScript의 property 순서(배열 index 키가 먼저 오름차순, 같은 이름의 나중 member는 첫
member 자리)를 따르고, 각 키의 앞뒤 공백을 지우며, `null`과 `undefined` member는 뺍니다. 문자열·
숫자·불리언만 담은 배열, 또는 `[]`로 끝나는 키 아래의 모든 배열은 `null`·`undefined`가 아닌
item마다 `ids[]` 항목 하나가 됩니다(`ids[]=1&ids[]=2`). 그 밖의 배열과 객체는 대괄호 키로
펼칩니다 — `filter[a]=1`, `items[0][a]=1`, `nested[ids][0]=1`. `{}`로 끝나는 키 아래의 배열이나
객체는 그 JSON이 되고(`meta{}={"a":1}`), 불리언은 `true`나 `false`가 됩니다. 이름은 쓰인 그대로
나열하며, 실제 전송에서 axios는 대괄호를 percent-encoding합니다(`ids%5B%5D=1`). 이렇게 쓰인
param(배열이나 객체, 또는 공백을 지운 키)이 있으면 `analysis_assumptions`에
`axios_default_params_serializer`가 추가됩니다: 다른 script가 설정한 `paramsSerializer`나 axios
0.27 이하(객체를 JSON으로 썼음)는 다르게 씁니다.

`paramsSerializer`를 어디서든(request config, `axios.create`, `axios.defaults`) 이름으로 쓰는
파일과 다른 모든 HTTP client는 `params`를 자기 방식으로 씁니다. 그때 배열, 객체, `null`,
`undefined`는 이유가 `params_serialization`인 placeholder 하나로 남고(`expr`은 member의 식),
문자열·숫자·불리언은 그 텍스트로 씁니다. 기본 serializer의 출력을 확정할 수 없는 값도 같은
placeholder로 남습니다: spread나 계산된 키가 있는 객체, spread가 있는 배열, 함수, `[]` 키 아래에서
`length`를 가진 객체, 분석이 잘라낸 값. `request_contract`는 이런 param도 `array`나 `object`
타입으로 나열합니다. 값 전체를 알 수 없는 query 항목은 쓰이는 방식을 표시합니다:
`params_serializer: axios`(나중에 전역의 배열이나 객체로 채워지면 위의 항목들로 펼쳐지고 contract에
그 타입이 들어감) 또는 `opaque`(구조화된 param의 item·member, 또는 다른 client의 param: 그
자리의 배열·객체·`null`은 placeholder로 남고 값은 후보가 됨). `fetch`에는 `params` 옵션이
없으므로 init 객체의 `params` member는 전송되지 않고, 재구성과 `request_contract` 모두 이를
나열하지 않으며 request-site 목록도 그 query 이름을 나열하지 않습니다.

**ofetch와 ky.** ofetch(`$fetch`, `ofetch`, Nuxt `useFetch`)는 `baseURL`을 ufo의 `withBase`처럼
붙이고(scheme이 있거나 이미 base로 시작하는 target은 그대로 둠) `params`와 `query`를 차례로 ufo의
`withQuery`로 씁니다. instance 기본값의 `params`와 `query`가 호출의 것보다 먼저 오며, instance
기본값에서 온 항목은 header처럼 `source: default`입니다. URL 자신의 쌍이 먼저 오고, member는
같은 이름의 모든 쌍 자리를 대신하거나
(`replaces: true`; 재구성의 `query_merge`는 `set`이며 PoC와 복사 텍스트가 이를 따라 ufo처럼
JavaScript 객체 순서로 이름을 씀: `0` 같은 배열 index 이름이 오름차순으로 먼저, 나머지는 처음
나온 순서대로) 뒤에
붙으며, `undefined`는 그 이름을 URL과 `request_contract`에서도 지웁니다. 문자열·숫자·불리언은 그
텍스트, 객체는 JSON, 문자열·숫자·불리언 배열은 item마다 항목 하나입니다. `null`, 빈 문자열, URL에
이미 있는 이름의 배열, 그 밖의 배열은 ufo 버전마다 다르게 쓰므로 각각 `params_serialization`
placeholder 하나로 남습니다. ofetch는 `PATCH`, `POST`, `PUT`, `DELETE`에서 truthy한 객체·배열
body를 JSON으로, 문자열은 그대로 보내고, 호출이 정하지 않은 `content-type`과
`accept: application/json`을 기본값(`source: default`)으로 붙입니다. `FormData`,
`URLSearchParams`와 그 밖의 객체는 그대로 넘깁니다. urlencoded이거나 알 수 없는 content type
아래의 객체·배열 body, 또는 다른 verb의 객체·배열 body는 `body_serialization` placeholder 하나입니다.
ky는 `prefixUrl`(ky 1), `prefix`, `baseUrl`(ky 2, URL로 resolve)을 붙입니다. instance 각 layer의
`searchParams`, 그다음 호출의 `searchParams`를 `new URLSearchParams(value)`처럼 씁니다:
query 텍스트(앞의 `?` 하나는 뺌), 쌍의 목록, 또는
문자열·숫자·불리언·`null`을 텍스트로 쓰는 객체이며, `undefined`·배열·객체 member는
`params_serialization` placeholder입니다. `json`은 `JSON.stringify`로 쓰고(문자열은 따옴표가 붙은
JSON 문자열) `content-type: application/json` 기본값을 붙입니다. `json`이 `body`보다 우선하고
`body`는 그대로 넘깁니다. ky에는 `params` 옵션이 없습니다. 요청에 바로 호출한 body
shortcut(`ky.get(u).json()`, 같은 방식의 `.text()`, `.formData()`, `.arrayBuffer()`, `.blob()`)은
호출이나 instance layer가 보내는 `accept`가 없으면 `accept`를 `application/json`, `text/*`,
`multipart/form-data`, `*/*`로 정합니다(`source: default`, `json` content type 다음). 값이
`undefined`인 호출 header는 먼저 지워집니다. `.bytes()`는 runtime에
`Response.prototype.bytes()`가 있을 때만 `*/*`를 정하므로 header 대신 note를 붙입니다. 저장하거나
await한 response에 나중에 호출한 shortcut은 따라가지 않습니다.

**전역 member path 값.** header, query, body 값이 전역 member path(`window.APP_CLIENT_ID`,
`NX.api.KEY`)를 읽으면, 같은 script나 같은 페이지의 다른 script가 그 경로에 쓰는 값으로
채웁니다. 그런 경로를 읽는 URL을 완성하는 방식과 같습니다. 스캔한 문서가 불러온 script들, 그리고
`analyze`에서는 `--base-url`로 지정한 페이지의 파일들이 한 페이지를 이룹니다. 값은 페이지
location에도, 분석이 읽을 수 없는 값에도 의존하지 않는 문자열·숫자·boolean·`null`·배열·일반 객체
하나일 때만 채우며, `source`는 `member_path`이고 `request_contract`도 함께 갱신됩니다(header·query
값, body의 `raw_preview`와 `shape` — `string`, `number`, `boolean`, `null`, `array`, `object` —
그리고 하나의 알 수 없는 값이던 body 전체는 그 텍스트의 문자열 literal body와 똑같이 기술되며, 객체 하나인
JSON body는 객체 literal body처럼 member를 나열함). URL은 문자열만 완성하며, 그 밖의 값은 header,
query, body 값만 채웁니다. `window.API_BASE = "https://api.example.com"`이 있으면
`fetch(window.API_BASE + "/v1/orders")`는 `https://api.example.com/v1/orders`로 가는 request입니다. 둘이 한
script에 있어도, 두 script에 나뉘어 있어도 같습니다. URL 끝에 모르는 값이 있어도 host는 알려져
있으므로 placeholder를 넣은 채 `url.absolute`에 나옵니다(`https://api.example.com/users/{{expr#1}}`).
host 안에 모르는 값이 있는 URL은 나오지 않습니다. 알려진 텍스트가 같아도 다른 전역을 읽는
request(`window.A + "/x"`, `window.B + "/x"`)는 서로 다른 서버로 갈 수 있으므로 따로 보고합니다.

값은 request가 쓰는 방식 그대로 씁니다. `encodeURIComponent(window.X)`와 `encodeURI(window.X)`는
percent 인코딩해서, `JSON.stringify(window.X)`는 JSON 텍스트로, `URLSearchParams` 필드는 form
인코딩해서, `JSON.stringify({...})` 안의 문자열은 JSON escape해서, 그런 JSON 텍스트의 숫자·boolean
member는 따옴표 없이(`{"size":50}`) 채우고, `String(window.X)`나 template literal은 문자열로
남깁니다(`{"size":"50"}`). 숫자는 JavaScript가 쓰는 표기 그대로(`0.5`, `0.00005`, `1e+21`), 배열과
객체는 `JSON.stringify` 텍스트로(`{"o":{"a":"x"}}`, key는 JavaScript의 속성 순서) 쓰고, 문자열로
변환되는 자리에서는 `[object Object]` 또는 `,`로 이은 항목들로 씁니다. token 자체는 바뀌지 않으며,
placeholder의 `encodings`가 request 부분
(`header`, `query`, `body`)마다 그 token이 놓인 자리가 값을 어떻게 쓰는지 기록합니다 — 안쪽부터
적용되는 단계: `json`, `json_value`(따옴표를 포함한 token이 값의 JSON), `json_string`,
`encodeURIComponent`, `encodeURI`, `form`, `opaque`(spread 표시, 채우지 않음). `[]`는 그대로 쓰는
자리이고, 모든 자리가 그대로 쓰는 부분은 생략합니다.

쓰기에서 값이 여러 개 나오거나(어느 script가 마지막에 실행되는지 알 수 없음), 한 부분 안의
자리들이 값을 서로 다르게 쓰거나(`{"size": window.N, "label": "n=" + window.N}`), 그대로 쓰는 값이
JSON 또는 URL 인코딩 데이터처럼 보이는 이어 붙인 텍스트 안에서 escape가 필요하면 placeholder를
그대로 두고 그 값들을 후보로 올립니다(최대 5개). 배열과 객체 후보는 JSON으로 올립니다.
`Object.defineProperty`, `delete`, 복합 대입, `with` 블록이 바꿀 수 있는 경로는 해석하지 않습니다.
`metadata.member_path_resolution`은 각 값이 온 쓰기 위치와 `target`(`url`, `header`, `query`,
`body`)을 기록합니다.

다른 전역 경로를 읽는 값은 따라갑니다. 한 script에 `window.B = window.A + "-x"`, 다른 script에
`window.A = "acme"`가 있으면 `window.B` 읽기는 `acme-x`로 채워지며, request의 script 자신이
`window.B`를 쓰는 경우도 같습니다. 서로 안에 든 경로를 최대 8개까지 따라가고 각 경로의 가정을
함께 기록하며, 참조에는 거쳐 간 경로와 그 쓰기 위치가 남습니다(`through`). 순환하거나 해석되지 않는
경로가 있으면 placeholder를 그대로 둡니다. URL은 문자열 값만 거쳐서 완성합니다. 배열과 객체는 그
경로에 쓴 배열·객체 literal에서만, 일반 member만 있을 때(spread, getter, setter, 메서드, `toJSON`
없음), 그리고 쓰기 이후 페이지의 어떤 script도 그것을 바꾸지 않을 때만 채웁니다 — literal에 속하지
않는 하위 경로 쓰기, 계산된 key 쓰기, `delete`, `Object.assign`, 그것에 대한 `push` 같은 메서드 호출,
어딘가의 `with` 문이 있으면 채우지 않습니다. 이 값에는 항상 `member_path_not_aliased`가 붙습니다
(다른 참조를 통해 객체가 바뀔 수 있음). `BigInt`, `NaN`, 무한대 숫자는 채우지 않습니다.

다음 두 가정은 request의 confidence를 최대 MEDIUM으로 두며 `analysis_assumptions`에 기록됩니다.
`string_builtins_preserved`: URL을 만드는 `String.prototype` 메서드를 바꿀 수 있는 코드(예:
core-js 방식의 `redefine`)가 파일에 있지만, 바뀌지 않았다고 보고 URL을 보고합니다. 파일이 직접
바꾸는 경우(`String.prototype.concat = …`)에는 그 부분이 `${dynamic}`으로 남습니다.
`request_site_unverified`: 전체 분석이 작업 상한 안에 도달하지 못한 코드의 request 호출을, 호출
인자와 같은 함수·module의 상수만으로 복구한 결과입니다.

**절대 URL.** 상대 URL이나 페이지 기준 URL은 스크립트가 실행된 페이지마다 완성합니다.
`url.absolute`의 각 항목은 `url`, `basis`, 기준이 된 `page_url`, `confidence`, 속한
`target_ids`, 조건부 URL이면 `condition`을 가지며, basis 순서로 나열됩니다:

| Basis | URL의 출처 |
|---|---|
| `literal` | 코드에 적힌 절대 URL |
| `static_binding` | URL이 읽는 상수 |
| `module_export` | 다른 module의 export |
| `member_path` | `config.api.base` 같은 정적 member path |
| `client_config` | HTTP client의 base URL(`axios.create({baseURL})`) |
| `page_location` | 페이지의 location(`location.origin + "/api"`) |
| `page_relative` | 페이지나 그 `<base href>` 기준으로 해석한 상대 URL |
| `worker_relative` | worker 스크립트 기준으로 해석한 worker 안의 상대 URL |
| `user_base_url` | `analyze --base-url`로 준 페이지 |
| `base_candidate` | **추정값**: 스크립트의 다른 곳에서 찾은 base 형태의 값. LOW confidence이며 기본으로는 쓰지 않음 |

페이지는 스크립트를 load한 위치에서 정해지며, 다중 target 스캔에서 기록된 페이지가 없는 스크립트는
그 target의 페이지를 기준으로 완성합니다. host를 확정할 수 없는 URL은 template로 남습니다. 절대
URL은 finding 옆에 추가될 뿐이고 `extracted_value`를 대신하지 않습니다.

**대시보드에서.** request finding의 drawer에는 **요청** 섹션이 있습니다: method, URL(basis·페이지·
조건이 표시된 절대 URL 중에서 선택하며, 추정값에는 "추정값이며 확정되지 않음"이 표시됨), URL
variant, 값마다 출처를 표시한 query·header·body, placeholder와 그 이유, 그리고 복사할 수 있는
**HTTP**, **curl**(기본 선택), **fetch**, **PowerShell** 텍스트입니다. 그 URL은 URL 자체의 query를
유지하고 그 뒤에 query 항목을 붙입니다 — axios가 `params`를 붙이듯, URL에 이미 있는 이름이어도
붙입니다. 값을 모르는 항목에는 코드가 그 항목을 보내지 않는 경우와, 배열이나 객체라면 어떤 형식으로
쓰이는지가 함께 표시됩니다. placeholder는 `{{name}}`,
`FUZZ`, `<name>` 중 하나로 표시할 수 있습니다. 여러 호출자에서 만든 body는 호출자마다 탭이 있고,
Ext.Direct request에는 action 선택기가 있습니다. body에 필요한데 코드가 지정하지 않은
`Content-Type`은 추가되고 "생성기가 추가"로 표시됩니다. **공격 표면** 페이지의 **재구성한 요청**
표는 모든 request를 나열하며, 필터에 보이는 request를 curl 스크립트, `.http` 파일, JSON 배열로
복사하거나 저장합니다. 브라우저가 클립보드를 막으면(일부 브라우저는 `file://` 페이지에서 막습니다)
텍스트를 상자 안에 선택해 두어 직접 복사하게 합니다. request 텍스트 하나는 최대 128 KiB이고,
대시보드의 64 KiB 한도를 넘는 request는 텍스트 없이 표시되며 리포트 JSON에는 전체가 남습니다.
request를 직접 실행할 파일로 만들려면 [`replay`](#replay--일괄-재실행-자료)를 사용하세요.

### 페이지 location으로 만든 URL

많은 번들은 실행되는 페이지에서 API 주소를 만듭니다. 분석은 `location`, `window.location`,
`document.URL`, `document.baseURI`, `window.origin`, `new URL(location.href)`와 그 속성을 — 같은
이름의 지역 변수가 가리지 않는 한 — 실행 중인 페이지의 부분으로 읽고, 코드가 이들을 조합하는 방식
(문자열 결합, template literal, 문자열 메서드, 조건식)을 `{{location.origin}}/api` 같은 URL
template로 변환합니다. 아무것도 실행하지 않습니다.

**`base_url` finding.** location 부분과 경로를 조합한 값(`const api = location.origin + "/api"`)이나
base 형태의 이름 아래 location 부분을 담은 값(`baseUrl = location.origin`)을 가진 할당·선언·설정
속성은 `base_url` finding 하나로 보고합니다: INFO, category `endpoint`, 제목 "Document-based URL
definition", tag `base-url`과 `page-location`. metadata에는 할당 대상 이름(`definition_target`),
페이지별 절대 형태를 포함한 URL(`url_resolution`), 그 값을 쓰는 request·설정 객체·URL 조합을 줄과
열로 담은 `readers` 최대 16개, 그리고 `analysis_assumptions`가 있습니다. base 형태의 이름 아래 있는
절대 URL literal은 두 번 보고하지 않고, 그 `full_url` finding이 같은 metadata를 받습니다.

**request.** URL이 이런 값을 읽는 request는 template(`${location.origin}/api/items`)로 보고하며,
그 [재구성](#요청-재구성)은 location 부분을 placeholder로 유지합니다. 삼항 연산자나 `if`/`else`
할당은 조건부 URL variant를 최대 8개 만듭니다. location 기반 URL을 완성하는 데만 쓰인 경로
literal은 별도 단서로 보고하지 않습니다. `NX.direct.api.URL = …` 같은 정적 member path는 그 뒤에
오는 읽기까지 따라가며, 마지막 쓰기가 불확실한 읽기는 `analysis_assumptions`
(`member_path_last_write_unknown`, `member_path_not_aliased`)에 그렇다고 기록합니다. `top.location`
이나 `parent.location` 읽기는 같은 문서의 location으로 간주합니다(`same_document_location`).
`encodeURIComponent(…)`와 `encodeURI(…)`도 template의 일부입니다. 분석이 아는 값을 인코딩하면 인코딩된
텍스트로(`{{location.origin}}/s?q=a%20b`), location 부분을 인코딩하면 페이지마다 채우는
placeholder로(`{{location.origin}}/login?next={{expr#1}}`) 쓰며, 페이지의 다른 script가 쓰는 전역
경로를 인코딩한 URL은 인코딩된 값으로 완성합니다(`/search?q=acme%20corp`. 재구성의 query 항목과
`request_contract.query_params`도 source `member_path`로 함께 갱신). 그 밖에 페이지 없이 계산할
수 있는 식도 placeholder 대신 그 텍스트로 씁니다. location 부분을 이름으로 쓰지 않는 template
(`"/login?next=" + encodeURIComponent(location.href)`뿐인 경우)은 다시 template화하지 않습니다.

**구체적인 URL.** 페이지 부분은 스크립트가 실행된 페이지마다(basis `page_location`), 또는
`analyze --base-url`로 준 페이지에 대해(basis `user_base_url`) 채웁니다. 알려진 페이지가 없으면
절대 URL을 만들지 않으며, 대시보드는 finding의 **기본 URL 정의** 섹션에서 이를 알려 줍니다. 이
섹션은 페이지별 URL과 그 값을 쓰는 request도 보여 줍니다. **공격 표면** 페이지의 **기본 URL 정의**
표는 모든 정의를 나열합니다.

**Ext.Direct.** `Ext.direct.Manager.addProvider` 설정은 request 위치입니다. `remoting` provider는
`Content-Type: application/json`과 body
`{"action":"{{action}}","method":"{{method}}","data":[],"type":"rpc","tid":1}`를 가진 `POST`이며,
placeholder의 후보로 설정이 선언한 action을 최대 64개 나열합니다(`metadata.rpc_actions`에
`{action, method}` 쌍으로 기록). `polling` provider는 literal로
적힌 `GET`이나 `POST`를 쓰고, 없으면 `baseParams`가 있을 때 `POST`, 그 밖에는 `GET`을 씁니다.

variant가 8개를 넘거나, 한 script의 member path가 50,000개를 넘거나, 한 전역 member path에
8번 넘게 대입하면 analysis note `location_variants_truncated`, `member_path_budget_exhausted`
(component `location_urls`)로 기록합니다. 대입 상한을 넘은 경로는 한 페이지의 script 사이에서
해석하지 않습니다.

### Base64로 인코딩된 payload

분석하는 모든 스크립트 — 원격이든 로컬이든, first-party든 third-party든 — 는 자체 룰을 실행한 뒤
문자열 literal에 base64 텍스트가 있는지 검사합니다: literal 전체, 텍스트 type의 `data:` URI, JWT의
header와 payload, `Basic ` 뒤의 값, 그리고(`include_embedded_runs`일 때) 긴 문자열 안의 base64
구간입니다. 엄격한 UTF-8 텍스트로 디코딩되는 후보는 같은 룰 — custom rule 포함 — 로 다시 분석하며,
중첩은 최대 `max_depth` 겹까지 따라갑니다. JavaScript 프로그램으로 파싱되는 payload는 코드로
분석하므로 그 안의 request는 request가 되고, JSON과 일반 텍스트는 데이터로 분석하므로 그 안의 URL은
단서가 됩니다. 코드가 직접 `atob`/`Buffer.from`으로 디코딩하는 literal은 그 정적 디코딩에 맡기고 두
번 디코딩하지 않습니다. 단, 디코딩한 텍스트를 `eval`에 넘기는 경우는 예외입니다.

디코딩한 텍스트에서 나온 finding은:

- 인코딩된 literal을 가리키고(`evidence.line` / `column`), tag `decoded-base64`와 제목
  `Encoded <type>`을 가지며, `metadata.decoded_payload`에 `encoding`, `mode`(`code`, `json`,
  `text`), `container`(`data_uri`, `jwt`, `embedded_run`), `depth`, `literal_line`,
  `literal_column`, `literal_length`, `decoded_length`, `decoded_sha256`, 매치 offset을
  기록합니다.
- 자격증명이면 디코딩된 자격증명을 `extracted_value`에 두고 source snippet은 담지 않습니다
  ([디코딩한 자격증명](#디코딩한-자격증명) 참고).
- 그 밖의 finding — endpoint, domain, flag, 설정, route, custom rule — 이면 디코딩된 값을 보고하고,
  앞뒤로 디코딩된 문자를 최대 120자씩 `decoded_snippet`에 담습니다. 같은 payload에서 찾은 자격증명을
  포함하는 finding은 보고하지 않습니다.
- confidence는 최대 MEDIUM이고 가정 `encoded_literal_decoded_by_runtime`(코드는
  `decoded_payload_executed`)을 가집니다. 단, payload가 실행된다는 것을 코드가 증명하면 예외입니다:
  디코딩 결과를 곧바로 `eval`, `Function`, 문자열 timer에 넘기는 literal
  (`decoded_payload_eval_proven`), 또는 `import()`·worker·script의 source로 쓰는 `data:` URI입니다.

인코딩된 literal 자체에 대한 entropy finding은, 그 디코딩된 JSON이나 코드에서 finding이 나오면
`metadata.base64_children`에 그 내용을 기록하고 오탐 가능으로 표시됩니다
(`encoded_document_carrier`, [노이즈 감소 & 트리아지](#노이즈-감소--트리아지) 참고).

대시보드 drawer는 **Base64 디코딩 출처** 섹션(위치, 인코딩, payload 유형, container, 깊이, 디코딩 길이,
그리고 매치를 강조한 디코딩 텍스트)을 보여 주며, **디코딩에서 발견** 필터가 이 finding들을 고릅니다.
상한에 걸리거나 실패하면 component `base64_rescan`의 `rule_analysis_incomplete` issue가 되며, 사유는
`base64_rescan_candidate_cap`, `base64_rescan_decoded_bytes_cap`,
`base64_rescan_literal_too_large`, `base64_rescan_code_payload_cap`,
`base64_rescan_depth_limit`, `base64_rescan_deadline`, `base64_rescan_parse_failed`,
`base64_rescan_failed`(coverage loss) 중 하나입니다. 한도는
[`rules.base64_rescan`](CONFIG_REFERENCE.md#rules)에 있으며, 제한 없이 수집한 first-party 자산은
후보 수와 디코딩 byte 상한을 네 배로 받습니다. `rules.base64_rescan.enabled: false`로 이 단계를 끌 수
있습니다.

### 7가지 고도화

| ID | 이름 | 내용 |
|---|---|---|
| **enh1** | 클라이언트 사이드 접근제어 게이팅 | 실제 role/permission/entitlement/`canX` authorization evidence가 guard하는 positive HTTP 또는 `websocket_url` network request를 표시하고 심각도를 올립니다. 별도 positive request finding이 없는 route/import/GraphQL/`ws_message` inventory는 제외합니다. generic browser Permissions API, `accessKey`, upload `allowedTypes` config는 authz evidence가 아닙니다. |
| **enh2** | 휴면/은닉 엔드포인트 | 정적 endpoint를 **complete response-observed** runtime baseline과만 대조합니다. partial baseline은 관측된 positive를 annotate할 수 있지만 dormant negative를 증명하지 않으며, `not_collected`는 dormancy claim을 만들지 않습니다. |
| **enh3** | 재현 가능한 요청 컨트랙트 + PoC | request clone/override, exact client, alias, source-ordered XHR lifecycle, URL mutation을 따라 method, URL, header, auth, query, body shape를 복원합니다. unresolved dynamic segment와 resolver cap은 note로 남고 확인된 credential과 body 원문은 보존합니다. [요청 재구성](#요청-재구성) 참고. |
| **enh4** | IDOR + HTTP 메서드-플립 | 모든 dynamic path segment를 먼저 neutral `path_parameter`로 태깅하고 entity/object selector evidence가 있을 때만 `idor_candidate`를 추가합니다. calendar/version/search/socket 숫자는 neutral이며 unseen 표준 method는 advisory fuzz hint입니다. |
| **enh5** | 클라이언트 라우트 inventory | 인식된 framework provenance와 bounded unused TypeScript enum/static catalog/transpiled enum/alias recovery에서 `client_route`, `route_path`, `chunk_route`, `nextjs_page`를 냅니다. 모든 route는 `not_assessed`이며 hidden/dormant/reachable claim에는 별도 runtime 또는 request evidence가 필요합니다. |
| **enh6** | GraphQL + WebSocket 표면 | `gql` tagged operation과 verified GraphQL HTTP/client transport의 plain query-object property만 추출합니다. GraphQL을 보내는 파일(`/graphql` endpoint로만 알려진 client 포함, `gql` 이름의 tag에도 적용)에서 text가 executable GraphQL document로 parse되고 CSS 선언 모양(모든 top-level selection이 alias가 붙은 leaf field뿐인 익명 `{ ... }` shorthand로, CSS-in-JS ``a.ZP`{ color: red }` ``가 이렇게 parse됩니다)도 ICU MessageFormat 메시지(쉼표를 그대로 둔 `{Arg, select|plural|selectordinal,`로 시작하는 shorthand operation, 또는 Angular `$localize` 아래의 모든 shorthand. operation keyword가 있는 document는 언제나 해당하지 않습니다)도 아니며 provenance walk가 도달할 수 없다고 증명한 코드 밖에 있는 이름 바뀜 tag(compiled 또는 source-level)와 request body의 `query`로 보내는 static document는 `tag_basis: shape`, medium confidence로 보고합니다. verified GraphQL client 호출에 전달되는 compiled document object(`{kind: "Document", ...}`)는 그 호출의 operation입니다. 어떤 규칙도 operation으로 보고하지 않는 executable document(compiled 또는 이름 바뀐 tag, 모든 tag 이름의 tagged template, compiled document object)는 operation마다 하나씩 LOW Lane-C `graphql_document` 단서가 되며, 파일에 GraphQL 전송 수단이 없으면(code-split chunk) `transport-not-in-file`, 전송 수단은 있지만 어떤 규칙도 문서를 그 수단에 연결하지 않으면 `transport-unattributed` tag를 붙입니다. `graphql_operation`이 되는 일은 없습니다. fragment만 있는 document, schema 정의, 비슷하게 생긴 텍스트, CSS 선언 모양의 shorthand, ICU 메시지, 도달할 수 없다고 증명된 코드 안의 이름 바뀜 tag template, 파일에 GraphQL 전송 수단이 없을 때 `gql`/`graphql` 이름이 아닌 tag 아래의 `{ ... }` shorthand(그런 tag 아래에서 단서가 되려면 operation keyword가 필요합니다. text만으로는 CSS-in-JS, ICU 메시지, placeholder만 있는 메시지, GROQ projection과 구별할 수 없습니다), 실행 중에 만드는 document object는 operation도 단서도 되지 않습니다. WebSocket `.send()`/`.emit()`도 verified WS/Socket.IO client가 필요하므로 무관한 application method는 abstain합니다. |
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

raw tier는 다음 두 판정 중 더 높은 쪽입니다.

1. **Evidence tier**(기존과 동일): score = impact × likelihood × confidence × 10. critical이면서
   high-confidence인 secret 또는 score ≥ 7이면 P0, score ≥ 5 또는 CRITICAL finding이면 P1,
   score ≥ 3이면 P2, 나머지는 P3입니다. likelihood는 상관관계로 연결된 이웃 수와 무관합니다.
2. **Semantic tier rule**(`classifier/risk_model.py`): 곱셈 점수로는 우선순위를 표현할 수 없는
   evidence를 위한 고정 표입니다. rule은 tier를 올리기만 하며 confirmed evidence 또는 confidence가
   MEDIUM 이상일 때만 적용됩니다.

| Rule | 대상 | Tier |
|---|---|---|
| `confirmed_high_taint_flow` | `origin_checked`가 없는 confirmed HIGH/CRITICAL `taint_flow` | P1 |
| `origin_checked_taint_flow` | 같은 흐름이지만 sender origin을 정확히 검사하는 `message` handler에서 온 경우 | P2 |
| `probable_high_taint_flow` | confirmed가 아닌 HIGH/CRITICAL `taint_flow` | P2 |
| `confirmed_medium_taint_flow` | confirmed MEDIUM `taint_flow` | P2 |
| `unchecked_message_or_response_html_flow` | 검사하지 않은 `postMessage` 또는 서버 응답에서 HTML/code sink로 가는 흐름 | P2 |
| `state_changing_request` | POST, PUT, PATCH, DELETE를 쓰는 `api_endpoint` / `request_site_candidate` | P2 |
| `privileged_path_request` | 경로에 `admin`, `administration`, `administrator`, `internal`, `debug`, `actuator`, `superadmin`, `sysadmin`, `backoffice` segment token이 있는 `api_endpoint` / `request_site_candidate` / `websocket_url` | P2 |
| `debug_endpoint` | MEDIUM 이상의 debug endpoint 참조 | P2 |
| `internal_infrastructure_reference` | MEDIUM 이상의 내부/스테이징 host, 사설 IP, metadata host, cloud bucket | P2 |
| `upload_validation_surface` | MEDIUM 이상의 클라이언트 측 업로드 검증 | P2 |

secret, flag, config, sink indicator, inventory clue(`api_path`, `full_url`, route, chunk,
import)에는 rule이 없어 evidence tier를 그대로 씁니다. request-site candidate는 LOW
confidence이므로 request rule이 적용되지 않고 P3로 남습니다. rule이 tier를 올리면 `risk_score`는
그 tier의 구간(P0 7–10, P1 5–6.99, P2 3–4.99, P3 0–2.99)으로 옮겨지고 `RiskScore.reasoning`에
rule 이름이 남습니다. categorical rule로 P0/P1이 된 critical secret도 해당 구간 안으로 옮겨지므로
tier는 같아도 이전 버전과 숫자 점수가 다를 수 있습니다. 그 뒤 아래의 effective triage가
적용됩니다. 콘솔 정렬은 noise를 맨 뒤로, 그다음 effective tier, effective score 순입니다.

**CI gate.** `--fail-on <severity>`는 tier가 아니라 noise·low-confidence 강등 후의 *effective
severity*를 비교하며 동작은 바뀌지 않았습니다. `--fail-on-tier {P0,P1,P2}`는 콘솔과 대시보드에
보이는 effective risk tier를 비교합니다. 둘 다 종료 코드 2를 쓰며, 함께 지정하면 어느 쪽이든
실행을 실패시킬 수 있고 각자 메시지를 출력합니다.

### 서버와 인프라

원격 스캔은 first-party host마다 그 뒤에 무엇이 있는지도 추정합니다: CDN, WAF, 로드 밸런서, 웹 또는
애플리케이션 서버, 언어, 프레임워크, CMS, 연결된 서비스. 이는 finding이 아니며 심각도와 등급이
없습니다. 560개가 넘는 제품의 시그니처 1,400여 개를 다음 종류의 증거와 비교합니다.

| 종류(JSON의 `kind`) | 예 | 바꾸기 쉬운 정도 |
|---|---|---|
| 서버가 말하는 것(`declared`) | `Server`, `X-Powered-By`, 페이지에 적힌 제작 도구(generator) | 설정 한 줄 |
| 제품이 남기는 흔적(`artefact`) | 쿠키 이름, 제품 고유의 헤더, 파일 경로, 페이지 마크업, 스크립트 내용, 인증서, 아이콘 | 여러 곳을 바꿔야 함 |
| 동작 방식(`behaviour`) | `ETag`의 모양, 헤더의 순서, 내장 오류 페이지. [서버 탐침](#서버-탐침-기본-off)을 켜면 잘못된 HTTP 버전, 빠진 host 이름, 알 수 없는 TLS 프로토콜에 대한 반응, HTTP/2 설정 | 대부분의 제품에서 설정으로 바꿀 수 없음 |
| 바깥에서 말하는 것(`external`) | CDN이나 클라우드가 공개한 주소 대역, DNS 레코드(`dns` 그룹) | 서버에서 바꿀 수 없음 |

한 종류의 증거만으로는 강한 결론을 내지 않습니다. 서버만 말하는 이름은 최대 `medium`이고, 동작이 그
이름과 어긋나면 `low`입니다. CDN 뒤에서 연결로 얻은 증거는 CDN에 대한 것이므로 원본 서버의 근거로
세지 않습니다. 등급을 읽는 법은 [서버 정보](#서버-정보)에 있습니다.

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
| **D** | credential 문맥이 없거나(`entropy-no-context`) credential 역할이 확인되지 않은 LOW-confidence entropy 전용 `potential_secret` | entropy가 높은 문자열만으로는 credential의 근거가 아님 | 변환·decode된 값, encoded source, confirmed finding에는 적용하지 않으며 row는 raw inventory에 남음 |
| **E** | 공개된 vendor 문서 예제 credential(예: `AKIAIOSFODNN7EXAMPLE`; tag `documentation_example`, reason code `documentation_example`) | 공개된 예제라 동작하지 않음 | secret detector의 정확한 AWS 문서 예제 문법만 이 tag를 붙이며 finding은 `pre_demotion_severity`를 유지 |
| **F** | provider 형태의 placeholder 채움 값(예: `AKIAXXXXXXXXXXXXXXXX`; tag `placeholder_credential`, reason code `placeholder_credential`) | 생성 부분이 키 material이 아니라 채움 문자라 구조적으로 동작하지 않음 | secret detector의 채움 판정(서로 다른 문자 2개 이하, 또는 한 문자가 생성 부분의 절반 이상; connection URL·PEM·webhook·JWT 제외)만 이 tag를 붙이며 실제처럼 보이는 값은 CRITICAL 유지; 정확한 기본 비밀번호(`default_credential`)는 강등하지 **않음** |
| **G** | 그 자체가 인코딩된 문서인 entropy 전용 `potential_secret`: 디코딩된 JSON이나 코드에서 finding이 나옴(`metadata.base64_children`, reason code `encoded_document_carrier`) | literal은 문서를 담고 있을 뿐이며, 문서의 내용은 디코딩된 별도 finding으로 보고됨 | secret detector의 entropy lane에만, 그리고 디코딩된 payload에서 finding이 하나 이상 나온 경우에만 적용 |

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
| **HTML 대시보드** | `-f html` (기본) | 단일 파일·오프라인 대시보드 — 패싯, 드릴다운 드로어, 상관/파일 의존성 그래프, source→sink 플로우, [서버 정보](#서버-정보) 패널, Access-Scoped 투영 미리보기; 자체 JSON을 내장(`convert`로 왕복 가능) |
| **JSON** | `-f json` | 원본 값을 보존한 전체 구조 필드. asset 분석 입력 byte는 `include_raw_content`를 켜야 포함하며 승인된 normalized derivative일 수 있음; source-map 원본 위치와 고도화 metadata를 보존 |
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

마스킹을 제거했습니다. 두 JSON island, JSON/SARIF, 저장 보고서, CLI와 MCP는 원본 값을
보존합니다. 기존 `rules.mask_secrets`와 `secret_visible_chars` 설정은 호환을 위해 받지만
출력에 영향을 주지 않습니다. HTML 이스케이프·접근 권한·소스 결합·자원 제한은 유지합니다.
이전 보고서에서 이미 덮어쓴 값은 원본 소스를 다시 분석해야 복구할 수 있습니다.

`rules.mask_secrets: true`, 기본값이 아닌 `rules.secret_visible_chars`, 또는 custom rule의
`extract.fields.<name>.mask`가 적용되면 콘솔에 경고를 출력하고(`--quiet`에서도) 보고서에 경고
하나를 저장합니다: *Legacy masking options are no longer supported and were ignored (...):
reports contain original values; do not upload SARIF/JSON/HTML to shared systems without
review.* 이 경고는 JSON `warnings`, SARIF `toolExecutionNotifications`, 대시보드 경고 표,
저장된 보고서에 들어갑니다.

> **보고서를 공유하기 전에 검토하세요.** 이 경고가 있든 없든 JSON, SARIF, HTML 보고서에는
> 자격증명·헤더·쿼리·body의 원본 값이 들어 있고 SARIF는 한 값을 여러 result field에 반복합니다.
> SARIF를 GitHub Code Scanning에 올리거나 보고서를 티켓·채팅·공유 드라이브에 첨부하면 그곳에
> 접근할 수 있는 모든 사람에게 이 값이 노출됩니다.

부가 산출물(메인 리포트 옆에 생성):

- **퍼징 워드리스트** — `-w {all,endpoints,paths,params,domains,dirs}` → `wordlist_endpoints.txt`, `wordlist_paths.txt`, `wordlist_params.txt`, `wordlist_domains.txt`, `wordlist_dirs.txt` (`${…}` → `FUZZ`; ffuf/dirsearch/feroxbuster 호환). Endpoint/path inventory는 replayable HTTP와 client route를 포함하고 route `?/#` identity를 보존합니다. Enum/catalog declaration/member key는 parameter가 되지 않지만 literal route query name은 남습니다.
- **API 맵** — `--api-map` → `api_map.json` + `api_map.txt` (도메인 → 라우트 → 파라미터 ASCII 트리). `provenance-assumed` tag가 붙은 Lane-A row를 포함해 replayable HTTP finding만 사용하며 route/import/GraphQL/WebSocket inventory를 HTTP로 재해석하지 않습니다. request-site candidate는 별도 `api_map_unverified.json`과 `api_map.txt` 끝의 `UNVERIFIED REQUEST SITES` 섹션(method, URL 형태, request family, source:line)에 기록하며 replayable 트리에 섞지 않고 `api_map.json` schema도 그대로입니다.

기본 리포트 파일명: `bundleInspector_report.<ext>`(scan), `bundleInspector_local_report.<ext>`(analyze), `report.<ext>`(convert).

### 체크포인트 내구성과 aggregate limit

원격 `scan` 또는 로컬 `analyze`의 각 active stage는 완료된 work attempt 수가
`1, 2, 4, ...`일 때 full-state checkpoint를 쓰고 더 최신 progress가 남으면 ordinary terminal
residual snapshot 하나를 추가합니다. Writer가 없으면 schedule state나 synthetic acknowledgement도
없습니다. Await한 durable write가 성공한 뒤에만 acknowledge합니다. Checkpoint serialization
또는 storage가 실패하면 acknowledge하지 않고 durable generation도 올리지 않으며, 저장된
authenticated checkpoint가 계속 resume 지점입니다. 실행은 in-memory 상태로 계속되고 analysis note
`checkpoint_persistence_failed`를 기록합니다([설정 레퍼런스](#설정-레퍼런스) 참고). Store 자체의 무결성
실패(atomic commit 또는 unsafe path 오류)와 취소만 실행을 끝냅니다. Ordinary item failure는 fresh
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
complete serialized persisted report limit. 제한 없이 수집한 first-party JavaScript body는 첫 번째
한도를 넘을 수 있습니다. 64 MiB를 넘으면 인증된 8 MiB chunk로 이루어진 chunked artifact로 1 GiB
storage ceiling까지 저장하며, `body_ref`가 그 크기를 기록합니다.

Body externalization은 body-driven checkpoint overflow만 해결합니다. Finding, provenance, line
map, source map, stage state, completeness evidence, complete report는 계속 memory와 각 serialized
candidate에서 materialize됩니다. Non-body aggregate가 checkpoint envelope를 넘으면 저장하지 않고
(`checkpoint_persistence_failed`, 실행은 계속되어 리포트를 만듦), persisted report 경계를 넘는 리포트는
presentation-only로 반환합니다(`report_persistence_failed`, 아래 참고). 어느 쪽도 sharding이나 silent
truncation을 하지 않습니다. 리포트 투영 예산을 넘는 리포트는 그 전에 맞춥니다(파일 단위 메타데이터를
파일당 한 번만 유지하고, 그래도 크면 가치가 가장 낮은 finding을 제외하고 공개). Arbitrary-scale 보장은
없습니다. 4,096-finding admission은 source-disclosure authority 구성에만 적용되며
finding/report/dashboard/MCP cap이 아닙니다. Serialized envelope가 맞으면 4,097-finding report도
유효하고 ordinary report/dashboard/MCP projection은 사용할 수 있지만 source-disclosure
authority는 unavailable입니다.

Final report serialization 또는 persistence가 실패하면 반환 output은 retryable
`report_persistence_failed` issue가 있는 partial presentation-only 상태입니다. Dashboard/MCP join
reference와 새 canonical/exact report가 없으며 prior authenticated report payload, exact/latest
HEAD, report key state, membership, latest selection은 변경되지 않습니다.

### 서버 정보

원격 `scan`은 어차피 받는 응답에서 1st-party 호스트마다 CDN, 웹 서버, 언어, 프레임워크, CMS, 서비스를
추정합니다. 기본값에서는 추가 요청을 보내지 않습니다. 결과는 등급이 붙은 추정이며 finding이 아닙니다.
심각도, 위험 tier, 종료 코드를 바꾸지 않습니다. JSON 리포트에서는 `server_info`에 있습니다.
`--no-server-info`로 끌 수 있고, 로컬 `analyze`에는 읽을 응답이 없습니다.

대시보드에서는 **서버 정보** 메뉴에 호스트마다 한 줄로 보입니다. 열은 요청이 지나는 순서입니다.

| 열 | 내용 |
|---|---|
| 앞단(edge) | 사이트 앞의 CDN, WAF, 봇 방어 |
| 프록시(front) | edge 뒤의 부하 분산기나 리버스 프록시 |
| 원본(origin) | 응답하는 웹 서버나 애플리케이션 서버 |
| 앱(app) | 언어, 프레임워크, CMS |

클라이언트 코드, 외부 서비스, 계층을 확정하지 못한 제품은 호스트 상세 화면에 있습니다. "식별 못 함"은
응답에 제품을 가리키는 근거가 없다는 뜻이며, 아무것도 없다는 뜻이 아닙니다. "CDN 뒤에 가려짐"은 CDN까지만
볼 수 있었다는 뜻입니다.

| 등급 | 뜻 |
|---|---|
| 강한 근거(`confirmed`) | 서로 다른 증거군 2개 이상이 일치하고, 그중 하나는 실제 동작이나 외부 자료입니다 |
| 높음 | 서로 다른 증거군 2개 이상이 일치합니다 |
| 중간 | 이 제품을 가리키지만 증거군이 하나이거나, 약하거나, 일부가 어긋납니다 |
| 낮음 | 약한 단서이거나, 다른 근거가 반박한 이름이거나, 응답이 서로 맞지 않는 호스트의 값입니다 |

- **N개 보기**를 누르면 상세 화면이 열립니다. 요청이 지나는 계층, 제품마다 근거(값, 본 곳, 상태 코드, 예시
  URL, 시그니처 ID, 가중치), 관측한 상태 코드·주소·인증서, 카탈로그에 없는 헤더 이름을 보여 줍니다.
- **모순만**은 신호가 서로 맞지 않는 호스트만 남깁니다. 예를 들어 `Server: Microsoft-IIS` 헤더를 보내면서
  오류 응답은 Tomcat처럼 하는 호스트입니다. 이런 헤더는 일부러 넣은 값일 수 있습니다.
- 분류, 제품, 등급 필터는 한 제품에 함께 적용됩니다. "WAF"와 "높음"을 고르면 WAF의 등급이 높음인 호스트만
  보입니다.
- **요약 복사**, **CSV**, **JSON**에는 지금 화면에 보이는 호스트가 들어갑니다.
- 버전은 서버가 밝힌 번호이거나 실제 동작으로 확인한 범위("1.21.1 이상")입니다. 배포판은 번호를 그대로 두고
  보안 수정을 적용하므로 패치 수준을 뜻하지 않습니다.

### 디코딩한 자격증명

번들이 base64로 운반하는 자격증명은 디코딩된 원문과 함께 보고됩니다. 조치할 수 없는 digest가 아니라
실제로 발견된 값을 읽게 하기 위한 것입니다. 보고 방식은 번들이 그것을 어떻게 운반했는지에 따라
달라지며, 둘이 다른 데는 이유가 있습니다.

| 번들의 운반 형태 | `extracted_value` | 자격증명을 읽는 위치 |
|---|---|---|
| base64 **문자열 리터럴** | 디코딩된 자격증명 | `extracted_value` |
| `atob("…")` 또는 `Buffer.from("…", "base64")` | **인코딩된 리터럴** | `metadata.decoded_credential` |

두 번째 경우 `extracted_value`가 인코딩된 리터럴로 남는 이유는 그것이 finding을 고정하기
때문입니다 — finding의 identity와 dedup key이자 source provenance이며, redaction된 report가 어느
바이트를 제거할지 결정하는 span이 *리터럴의* 좌표 공간에서 측정됩니다. 여기에 디코딩된 원문을
넣으면 report가 잘못된 바이트를 redaction합니다. 그래서 자격증명은 그 옆의 명시적 필드가 되고,
dashboard drawer가 값 아래에 **디코딩한 자격증명**으로 표시합니다. 첫 번째 경우에는 그런 anchor가
없습니다. `literal_line`, `literal_column`, `literal_length`가 이미 원문에서 인코딩된 리터럴의
위치를 잡으므로 자격증명 자체가 subject입니다.

이 필드는 로컬 `json`, `sarif`, `html` 출력에 포함됩니다. MCP projection에는 **없습니다** — MCP는
metadata를 복사하는 대신 명명된 field로 payload를 구성하므로, MCP로 스캔을 읽는 agent는 인코딩된
subject를 보고 평문은 보지 않습니다.

`atob`/`Buffer.from`이 디코딩한 문자열이 단지 URL이나 endpoint처럼 *보이는* 경우에는 전문이
공개되지 않습니다. secret detector가 매치한 값만 자격증명으로 보고되고, 약한 단서는 인코딩된
occurrence에 대한 참조로 남습니다. endpoint 값은 그 단서가 공개를 정당화하지 않는 인접 field
값(예: query token)을 함께 담을 수 있기 때문입니다. 이런 디코더 호출 밖의 base64 문자열 literal은
대신 [base64 재분석](#base64로-인코딩된-payload)이 다룹니다. 재분석은 디코딩된 endpoint·domain·flag를
주변 디코딩 텍스트와 함께 보고하고, 같은 payload의 자격증명을 포함하는 secret 외 finding은 보고하지
않습니다.

### target별 귀속

[다중 target 스캔](#다중-target-스캔)은 target 목록을 `Report.targets`에 기록하고 모든 asset과
finding을 그 target들에 귀속시킵니다. 단일 target 스캔(target 하나, 또는 `--target-mode single`)은
target을 기록하지 않으며 `target_ids`를 비워 둡니다.

각 target은 `id`, `key`, `label`, `group`, `entry_urls`, `origin`, `final_urls`(그 sub-job이 실제로
수집한 페이지 최대 16개, entry 페이지가 먼저), `sub_job_id`, `status`(`complete`, `partial`,
`failed`, `blocked`, `skipped`), `status_reason`, `started_at` / `completed_at` /
`duration_seconds`를 가집니다. sub-job 리포트가 complete이면 `complete`, sub-job이 실패했거나
스크립트를 하나도 수집하기 전에 수집이 실패했으면 `failed`, entry가 사용할 수 없는 URL이면
`blocked`, 그 밖에는 `partial`입니다.

| 필드 | 대상 | 의미 |
|---|---|---|
| `target_ids` | asset, finding | 그 asset을 load했거나 그 finding을 보고한 sub-job의 모든 target |
| `first_party_target_ids` | asset | 그 asset이 first-party였던 target |

따라서 third-party CDN script는 그것을 끌어온 모든 사이트에 귀속되고, 두 사이트가 공유하는 script나
finding은 양쪽에 귀속되며, target별로 다른 점은 `metadata.target_contexts`가 기록합니다. 요청
재구성에서는 절대 URL마다 그 URL을 만든 target을 나열합니다. 어느 target에도 속하지 않는 기록은
유래하지 않은 target에 배정되는 대신 `target_ids`를 빈 값으로 유지합니다.

**대시보드에서.** target이 두 개 이상이면 대시보드에 **대상** 페이지 — target별 target과 URL, group,
coverage, first-/third-party asset, P0 / P1 / P2, endpoint, secret group, 공유 finding — 와 상단
막대의 **범위** 선택기(전체 대상, group, target 하나, 대상 미지정 기록)가 추가됩니다. 선택한 범위는
API map, request 표, issue 목록을 포함한 모든 페이지를 거르며, 주소(`#scope=…`)에 남으므로 링크가
같은 화면을 엽니다. finding의 drawer는 그 finding의 **대상**과 공유된 수를 보여 줍니다. 공유된
finding이나 asset은 각 target에 모두 집계되므로 target별 합계를 더하면 전체 실행보다 클 수 있습니다.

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
raw-content 포함 설정과 필드 제한 범위에서 structured model을 보존합니다. public 및 privileged MCP는
private diagnostic 없이 allowlisted typed issue/reason code와 닫힌 event/failure,
discovered/retained/dropped, resumable, HTTP-status, graph-truncation telemetry를 보존합니다.
runtime observed-response count는 HTTP(S)-only이며 WebSocket evidence는 별도입니다. Public
report page의 shared header는 completeness issue를 최대 100개 반복하지만 exact issue count를
유지합니다. Privileged `get_completeness`는 100-item page limit을 permanent loss로 취급하지
않고 모든 sanitized issue를 exact total과 signed continuation으로 page합니다.

**Coverage signal.** `Report.completeness.status`의 의미는 그대로입니다. 아래의 informational
confidence-threshold note를 제외하고 issue가 하나라도 기록되면 report는 `partial`입니다. 이와 별도로 발견 항목이 빠졌을 수 있는지를 알려 주는 추가
signal이 있습니다. 각 issue는 **analysis note** 또는 **coverage loss**로 분류됩니다. analysis
note는 영향받은 모든 항목을 여전히 보고하면서 불확실성만 기록한 경우로, 해당 detector가
`coverage_preserved: true`를 붙인 issue(예: 호출 위치가 assumed 또는 candidate row가 된
provenance event)이거나 allowlist에 있는 enrichment issue 세 가지입니다. 항목을 버리는 cap,
parse failure, 수집·다운로드·resume·source-map failure, 알 수 없는 code는 모두 coverage
loss입니다. 콘솔 Scan Summary의 `Coverage` 행은 `complete`, `complete · N analysis notes`,
`coverage loss · N issues: <codes>` 중 하나를 보여 주고, 대시보드는 completeness banner에 같은
내용을 표시하며 issue 표에 "커버리지 영향" 열을 추가합니다. 따라서 JSON에서는 `partial`이면서
signal은 analysis note와 함께 `complete`일 수 있습니다. JSON에 새 status 필드는 생기지 않으며
flag는 각 issue의 `details`에 남고 public·privileged MCP projection에는 들어가지 않습니다.
issue를 병합할 때 flag가 없는 occurrence가 하나라도 있으면 병합된 issue는 coverage loss입니다.
같은 파일 안의 correlation clique truncation은 더 이상 `correlation_graph_truncated`로 보고하지
않으며 대시보드의 correlation-truncated banner도 이 경우에는 나타나지 않습니다.

**Confidence-threshold note.** `rules.min_confidence`보다 낮은 finding은 제외하지만, threshold가 finding을
제외한 파일마다 note 하나(`rule_analysis_incomplete`, component `rule_engine`, reason
`confidence_threshold_filtered`)를 기록하고 rule·category·lane(`lane_a` 요청, `lane_b` request-site
candidate, `lane_c` literal clue, `other`)별 제외 개수를 담습니다. JSON completeness issue, 콘솔
`Threshold` 행, 대시보드 banner에 표시됩니다. 이 note는 informational이라 어떤 status나 판정에도 세지
않으므로(report status, SARIF `executionSuccessful`, MCP completeness) note만 있는 실행은 `complete`입니다.
privileged MCP의 completeness view는 coverage가 줄어든 issue만 보여 주므로 이 note를 넣지 않습니다. 해당
finding을 보고하려면 `min_confidence: low`로 설정하세요.

**부분 파싱.** syntax error, 디코딩할 수 없는 literal, 변환 cap이 있으면 파싱이 부분 결과가 되고, 완전한
프로그램이 필요한 flag, client-route, taint detector는 그런 파일에서 abstain합니다. 그래서 파싱된
top-level 문장이 이어진 각 구간을 원래 줄·열 번호를 유지한 채 독립된 프로그램으로 보고 이 세 detector로
다시 분석합니다. 이 finding에는 `partial-parse` tag, `metadata.analysis_assumptions: ["partial_parse"]`,
`metadata.partial_parse_fragment`(시작·끝 줄)가 붙고 confidence는 최대 MEDIUM입니다. 데이터 흐름은 구간
밖에서 정의된 것을 쓰지 않고 구간이 쓰는 global을 바깥 코드가 재정의하지 않는 구간에서만, `probable`로
confidence를 한 단계 낮춰 보고합니다. 파일당 최대 32개 구간만 다시 분석하고 자산의 작업 제한 시간이 지나면
시작하지 않으며, 추가한 결과와 건너뛴 작업은 `partial_parse_fragment_replay` event(coverage loss)에
기록합니다. confidence threshold가 제외한 재분석 finding은 threshold note에 집계됩니다.

**다중 target 스캔, 요청 재구성, location URL, base64 재분석, first-party 수집의 코드.**

| 코드 또는 사유 | 의미 | Coverage 영향 |
|---|---|---|
| `multi_target_target_failed` / `multi_target_target_blocked` | target의 sub-job이 실패했거나(retryable) entry가 사용할 수 없는 URL임. `details.target_id`와 `reason`이 대상을 가리킴 | coverage loss |
| `request_reconstruction_budget_exhausted`(component `endpoint_detector`) | request가 재구성 작업 허용량을 넘음. finding은 유지되고 허용량을 넘는 값은 placeholder로 남음 | analysis note |
| `request_reconstruction_component_failed`(component `endpoint_detector`) | request의 한 부분을 만들 수 없었음(`details.error_type`이 예외 이름). finding은 유지되고 그 부분만 placeholder나 빈 값으로 남으며, 파일의 다른 finding은 영향을 받지 않음 | analysis note |
| `deferred_state_unresolved`(component `endpoint_detector`) | 다른 함수가 주는 상태로 함수를 다시 읽다가 작업 예산에 도달함. 그때까지 정하지 못한 요청은 가정을 달아 최대 MEDIUM으로 보고함 | analysis note |
| `request_sites_unpublished` | request 복구가 추적한 네트워크 호출 위치가 어느 lane에도 게시되지 않음(`affected_count`, `sample_locations`) | coverage loss |
| `request_site_recovery_budget_exhausted` | request 위치 복구가 한도(위치 20,000개, 위치당 작업 단위 2,000)에서 멈춤 | coverage loss |
| `syntax_index_unavailable:<cause>`(component `source_syntax`) | 검증된 syntax tree로 파일의 syntax index를 만들 수 없었음(`<cause>` 예: `partial_ast`, `regex_fallback`, `source_hash_mismatch`). 그 index가 필요한 분석은 그 파일을 건너뜀 | coverage loss |
| `module_export_conflict` / `module_link_budget_exhausted`(component `module_export_linker`) | 한 module이 번들의 두 파일에서 서로 다른 export로 정의됐거나, 번들이 module 50,000개나 참조 100,000개를 넘음. 해당 참조는 placeholder로 남음 | analysis note |
| `location_variants_truncated` / `member_path_budget_exhausted`(component `location_urls`) | 조건부 URL variant 8개 초과, 또는 member path 50,000개 초과 | analysis note |
| `base64_rescan_*`(component `base64_rescan`) | base64 재분석의 상한 도달 또는 실패. [Base64로 인코딩된 payload](#base64로-인코딩된-payload) 참고 | coverage loss |
| `first_party_limits_bypassed` | [제한 없는 first-party 수집](#제한-없는-first-party-수집)이 허용한 내용 | informational. 리포트를 `partial`로 만들지 않음 |
| `first_party_asset_storage_ceiling` | 1 GiB storage ceiling을 넘는 first-party 자산을 수집하지 않음(`bytes`, `limit`) | coverage loss |
| `server_info_incomplete` | [서버 정보](#서버-정보)의 일부를 수집하지 못했거나 남기지 못함. `details.reason`은 `blocked_by_edge`, `resolver_unavailable`, `probe_deadline`, `probe_budget`, `evidence_limit`, `internal_error` 중 하나 | informational. 리포트를 `partial`로 만들지 않음 |
| `asset_analyzed_as_text` | 스크립트를 [텍스트로 읽음](#텍스트로-읽는-스크립트)(`affected_count`). `details.reason`이 이유를 알려줌: `memory_limit`(메모리 한도), `input_size`(한도보다 많은 메모리가 필요한 것이 확실함), `time_limit`(시간 한도), `worker_lost`(worker process가 사라짐) | coverage loss |
| `server_throttled`(`download_transient_failure`, `crawl_transient_failure`, 소스맵 실패의 `details.reason`) | 모든 재시도 뒤에도 서버가 `429`나 `503`으로 응답함 | coverage loss |

`partial`, `failed`, `cancelled` 실행은 finding 또는 false negative가 없음을 입증하지 못합니다.
Detector나 classification이 업그레이드된 뒤에는 fresh `scan` 또는 `analyze`만 현재 code와 rule을
평가하며, 저장 artifact를 다시 열거나 convert하는 것으로는 갱신되지 않습니다.

---

## 성능

- **원격 scan 병렬 분석** — 원격 `scan` orchestrator가 `BUNDLEINSPECTOR_PARALLEL`을
  읽습니다. `0`/`1` = serial, `auto` = CPU당 worker 1개, 정수 `N` = worker
  `N`개, 미설정 = 아래의 worker process입니다. parse/analyze는 각 worker 안에서 합쳐져 큰 AST가 process 경계를 넘지
  않습니다. 이 변수를 지정하면 `scan`은 아래의 worker process 대신 이 pool을 씁니다. 로컬 `analyze`는
  이 변수를 읽지 않습니다.

  ```bash
  BUNDLEINSPECTOR_PARALLEL=auto bundleInspector scan https://target.example.com
  ```

- **Worker process** — `scan`과 여러 파일을 받은 `analyze`는 최대 4개의 worker process에서
  분석합니다. 로컬 파일이 하나뿐이면 명령 자신의 process에서 분석합니다. worker 수는 코드의 양(64 KiB마다
  하나 추가), 사용할 수 있는 CPU, PC의 메모리에 따라 정해지고 시작 요약에 출력됩니다. `performance.execution`(`auto`,
  `isolated`, `legacy`), `performance.workers`(1–64 또는 `auto`), `performance.job_memory_mib`로
  직접 지정할 수 있습니다.
  [Performance execution](CONFIG_REFERENCE.md#performance-execution)을 참고하세요.

  ```yaml
  performance:
    execution: isolated
    workers: 8
  ```

  <a id="텍스트로-읽는-스크립트"></a>

- **텍스트로 읽는 스크립트** — 아주 큰 스크립트를 전부 분석하려면 PC의 메모리보다 많은 메모리가
  필요할 수 있습니다. 메모리 한도(기본값은 PC 메모리의 절반에서 4분의 3)에 도달하거나 작업 제한
  시간까지 답하지 않는 worker process는 멈추고, 그 스크립트만 새 worker가 텍스트로 읽습니다. 나머지 스크립트는 평소처럼
  분석합니다. 문자열 literal에 있는 secret, URL, path는 보고되지만 request와 data flow는 보고되지
  않으며, 리포트에 `asset_analyzed_as_text` issue로 표시됩니다. 전부 분석하려면 메모리가 더 많은
  PC에서 실행하거나, `performance.worker_memory_limit_mib` 또는 `parser.analysis_worker_timeout`을
  올리세요.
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
  적용합니다. 실행할 때마다 표준 라이브러리만 쓰는 고정 작업의 시간(`reference_speed_ms`)도 재며,
  제품을 바꿔도 이 값은 변하지 않습니다. CPU가 다르면 시간 한계에 "이 작업이 기준 머신보다 몇 배 오래
  걸리는가"를 곱하고, 더 빠른 머신이라고 한계를 줄이지는 않습니다. 이때 current p95 bootstrap 하한을
  baseline 상한에 이 배수를 곱한 값 +20%와 비교하며 RSS +25%도 유지합니다. 그래도 차이의 원인을 코드와
  하드웨어 중 하나로 확실히 귀속할 수는 없으므로
  `applied_cross_hardware_attribution_unavailable` 상태를 기록합니다. 절대 상한, 의미,
  completeness, sample, bootstrap, CV gate는 항상 유지되며 baseline은 자동 갱신되지 않습니다.

### 현재 기준 측정

committed reference는 WSL2 Linux x86-64, CPython 3.13.7, AMD Ryzen 9 9950X에서 scenario별
warmup 2회와 measured run 30회로 측정했습니다.

| Correlator fixture | p50 ms | p95 ms | p95 95% bootstrap CI | observed peak RSS | Edge |
|---:|---:|---:|---:|---:|---:|
| 80 module / 160 finding | 338.311 | 354.381 | 348.679-358.002 | 72,843,264 B | 1,130 |
| 200 module / 400 finding | 904.690 | 993.281 | 954.874-1,035.044 | 90,714,112 B | 1,250 |
| 500 module / 1,000 finding | 2,415.155 | 2,576.116 | 2,530.725-2,586.126 | 146,239,488 B | 1,550 |

| Detection/resource scenario | Fixture size | p50 ms | p95 ms | p95 95% bootstrap CI | observed suite peak RSS |
|---|---:|---:|---:|---:|---:|
| complete Tree-sitter TypeScript parse | 1,048,576 B | 985.430 | 1,052.107 | 1,022.335-1,069.123 | 360,329,216 B |
| bounded custom regex timeout | 20,029 B | 50.203 | 50.401 | 50.271-50.591 | 360,329,216 B |
| lexical candidate flood/recovery | 150,123 B | 24.353 | 25.969 | 25.090-26.958 | 360,329,216 B |
| deterministic detector scaling | 134,076 B | 1,314.655 | 1,401.528 | 1,370.461-1,407.194 | 360,329,216 B |

네 번째 고정 detection contract는 160/320/640/1280개의 독립 binding을 사용합니다. taint와
sink detector를 별도로 측정하면서 크기 `N`마다 detector별 finding이 정확히 `N`개인지,
output digest가 하나로 안정적인지, taint work가 `8N+1`인지, incomplete run이 0인지 고정합니다.

이 baseline은 2026-12-30에 기록했습니다. 이날 머신은 2026-12-28보다 약 10% 느렸으며, 2026-12-15의 코드와 현재 코드를
번갈아 실행하면 걸린 시간이 같았습니다. 2026-08-09에 commit된 이전 baseline(detector scaling p50 494 ms)은
그 commit보다 오래된 코드로 측정한 값이어서 이후 변화를 비교하는 기준이 되지 않습니다. 동일 방법의 수정 전
baseline이 없으므로 새 baseline은 **속도 개선률을 증명하지 않습니다**. 별도로 짧게(같은 머신, 각 measured run 10회)
세 날짜의 코드를 잰 p50은 다음과 같습니다.

| 코드 | detector scaling | TypeScript parse | 최고 RSS |
|---|---:|---:|---:|
| 2026-08-09 | 1,302 ms | 3,263 ms | 480 MB |
| 2026-12-15 | 1,186 ms | 1,355 ms | 491 MB |
| 2026-12-28 | 1,158 ms | 883 ms | 362 MB |

이 baseline은 synthetic stage gate이지 end-to-end
`scan`/`analyze`, crawler/browser/network throughput 또는 SLA가 아닙니다. peak RSS는 process
lifetime high-water 관측값이므로 뒤 row와 같은 detection 값은 scenario별 독립 allocation이
아닙니다. 이 고성능 WSL host의 결과를 다른 hardware 성능으로 일반화할 수 없습니다.

### 2026-12-28에 측정한 변화

공개 사이트의 최소화된 코드를 `analyze`로, 다른 작업이 없는 같은 머신에서 각각 1회 실행했습니다.
"메모리"는 worker process를 포함한 명령 전체의 최고치입니다. finding은 달라지지 않았습니다.

| 입력 | 이전 | 이후 |
|---|---:|---:|
| 25 KB | 1.9 s, 189 MB | 1.5 s, 92 MB |
| 11 KB, 난독화 코드 | 10.1 s, 204 MB | 5.6 s, 110 MB |
| 203 KB | 21.0 s, 361 MB | 11.9 s, 251 MB |
| 451 KB | 97.5 s, 1,213 MB | 29.4 s, 525 MB |
| 파일 5개, 합계 1.25 MB | 109.9 s, 988 MB | 30.0 s, 1,311 MB (worker 4개) |

3.2 MB와 3.4 MB 번들은 72초와 115초, 메모리 1.8 GB가 걸렸습니다. worker를 줄이면 메모리가
줄어듭니다. 파일 5개는 `performance.workers: 2`에서 51초와 1,025 MB, `1`에서 71초와 918 MB였습니다.

작은 스크립트(각 1 KB 미만)가 많은 페이지를 만들어 같은 머신에서 제공하고 `scan`한 결과입니다. request와
finding은 달라지지 않았습니다.

| 페이지의 스크립트 수 | 이전 | 이후 |
|---:|---:|---:|
| 3 | 4.6 s, 354 MB | 3.1 s, 178 MB |
| 100 | 22.7 s, 387 MB | 17.2 s, 296 MB |
| 1,000 | 244.6 s, 958 MB | 145.2 s, 590 MB |

### 2026-11-29 업그레이드에서 측정한 변화

아래 시간은 2026-11-29 production bundle 업그레이드의 work package 보고서에서 가져왔습니다.
다른 work package가 실행 중인 공유 Windows 개발 머신(16 core / 32 thread, CPython 3.12)에서
같은 명령의 변경 전후 실행을 번갈아 측정했으며, 각 행은 서로 다른 중간 소스 상태에서
측정했습니다. 커밋된 release gate가 아니고, 합쳐서 end-to-end 수치로 볼 수 없으며, 다른
hardware나 부하에서의 결과를 예측하지 않습니다.

| 측정 | 변경 전 | 변경 후 | 방법 |
|---|---:|---:|---|
| `trace_defaultSettingsView.js`(628 KB production Vite 번들)의 parse + IR | 16.70 s | 6.90 s (2.42×) | `bench/prof.py`, 양쪽 2회씩 번갈아 실행한 중앙값, bytecode cache 동일; 더 높은 부하에서 20.45 s → 9.50 s (2.15×); 별도 fresh-process harness의 3회 중앙값 2.10–2.11× |
| 같은 변경의 parser 출력 동일성 | — | 175,788 / 175,788 case 동일 | 입력 14,649개 × parser entry point 12개, AST와 IR의 canonical digest |
| 실제 번들 5개(1.5 MB)에 대한 CLI `analyze`, 기본 단일 worker | 293.9 s | 222.2 s (−24%) | 양쪽 1회 실행, finding과 completeness 동일; bytecode cache를 맞추기 전 측정이라 변경 후 값은 보수적 |
| 628 KB 번들의 `DomainDetector` | 14.242 s | 0.247 s | 3회 중 최솟값, 매번 새 analysis context |
| 628 KB 번들의 `EndpointDetector` | 15.8 s, 결과 0개 | 13.4 s, 결과 13개 | `bench/prof.py`, 다른 작업이 없는 머신 |
| source binding이 유지될 때 같은 번들의 `EndpointDetector` | 37분 초과, 중단 | 29.1 s | provenance walk에 결정적 작업 예산이 생김 |
| 로컬 웹 서버에 올린 실제 production 번들 5개의 기본 `scan`(`--no-headless -r 0 -d 0`) | finding 9개, 자산 5개 중 3개가 worker 제한 시간에 중단 | finding 34개, 중단된 자산 없음; 같은 파일의 로컬 `analyze` 결과와 동일 | 기본 설정으로 양쪽 1회, 작업 단위별 제한 시간 변경 전후 |
| 큰 번들 2개(finding 92개, journal record 약 100 MB)에 대한 `analyze`의 상관분석 단계 | 25분이 지나도 끝나지 않음 | 24.8 s | 수집한 finding을 새 journal로 재생, 상관분석 digest 동일 |
| 5,000-case `switch`가 있는 fixture의 `EndpointDetector` | 92.0 s | 16.7 s | 양쪽 새 process 3회 중앙값, 작업 단위와 결과 동일 |

detector가 예전에 건너뛰던 큰 번들은 이제 시간이 더 듭니다. 큰 번들 수정 전에는 DOM sink와
taint detector가 binding 검사 실패 뒤 628 KB 번들에서 아무것도 반환하지 않았습니다. 이를 실제로
분석하면서 동시 실행한 `prof.py`에서 5.2 s → 8.6 s, 5.0 s → 15.7 s가 되었고, 두 detector 모두
고정된 step·environment·node 예산으로 제한됩니다. 작업 예산에 도달하고도 finding을 추가하지 못하는
endpoint provenance walk의 비용은 그대로입니다. 12 KB promisify helper와 member chain 300개 fixture는
부하가 있는 머신에서 각각 약 33 s, 23 s가 걸립니다(3회 중앙값). 이 walk는 제한되고 공개되며 이 시간은
이번 릴리스에서 그대로 유지합니다. 이런 형태에 대한 출력 동일 copy-on-write 속도 개선은 예정된 후속
작업입니다.

### 검증 snapshot과 한계

- operational gate의 local/real-loopback 16/16 lane 결과는 아래에 설명한 2026-12-28의 검토된 재고정 이후 다시 현재
  결과입니다. 이 소스로 만든 wheel은 2026-12-28에 새 Windows 환경에 설치해 Python 3.12에서 `scan`과
  `analyze`를, Python 3.10에서 `analyze`를 실행했습니다. 설치한 wheel의 MCP stdio 실행과 새 Linux 환경의
  installed-wheel 실행은 release gate로 남고, 공개하는 commit마다 GitHub Actions 실행이 따로 필요합니다.
  이전 installed-artifact/full-suite snapshot은 현재 public-v6 source state를 인증하지 않습니다.
- public labeled corpus의 기록된 baseline은 53 case와 2,920 label/prediction에서 31개 release gate를 모두
  통과하며 labeled FP/FN, parser, completeness, invariance, graph, regression failure list가
  비어 있습니다.
- repository-visible frozen governance artifact도 13 case와 2,772 label/prediction에서 같은
  31-key profile을 통과합니다.
- 이 완벽한 in-corpus 관측은 일반적인 100% 정확도 주장이 아닙니다. frozen case는 공개되어
  있고 하나의 vendor-family identity를 공유하며 unseen external independent sample이 아닙니다.
- gate의 Wilson 하한은 모든 label을 독립 관측으로 취급하지만 많은 label은 한 case 안에서 같은
  template을 반복한 것입니다. public `config` label 550개는 case 2개에서, `sink/dom_html_sink`
  label 908개는 case 12개에서 나오며, public gate 31개 중 22개(frozen은 31개 중 18개)는 positive
  label 전체가 case 2개에서 나옵니다. 실질 표본 크기는 서로 다른 case 수에 가까우므로 `config`의
  0.993 같은 하한은 확실성을 과대 표시합니다. case 하나를 관측 하나로 보고 같은 식을 쓰면 case
  2개에서 0.342입니다.
- operational pipeline gate(`scripts/run_pipeline_detection_metrics.py`)는 2026-12-28의 검토된
  frozen profile 재고정 이후 통과합니다. 53개 public case(adjudicated prediction 2,920개와
  unadjudicated finding 437개)에서 local과 real-loopback remote 16개 lane이 모두 같은 semantic
  digest를 냅니다. 2026-12-28의 값은 전역 값으로 조합한 URL, 요청 URL에 적히는 숫자와 아는 값,
  그리고 route case에 더한 두 종류의 예시 40개를 따릅니다. 2026-12-14의 값은 요청 재구성,
  endpoint case에 더한 위치 조합 URL 예시, 페이지 위치 모델을 따랐습니다. remote lane은 각 shard를 한 페이지의 script로 실행하며, frozen
  profile은 페이지에서만 생기는 member-path 상한 note를 따로 기록합니다. 앞선 2026-12-01
  재고정에서는 달라진 값을 모두 의도된 변경(2026-11-20의 원본 값 relabel, 2026-11-29의
  detector·수집 변경, `graphql_document` label)으로 귀속했고, 위치에서 파생되는
  `test_context_reason` 문구는 다른 위치 파생 metadata처럼 lane 간 비교에서 제외됩니다
  (canonicalizer 3).
- exact import-edge precision, original source-map column 정확도, injected-cap attribution,
  diagnostic recall에는 각각 독립적인 external labeled estimate가 없습니다.

---

## 인증 & 세션

인증 스캔용 자격증명을 여러 방식으로 제공합니다. 명령줄 값이 `--config` 파일의 값을 덮어쓰고,
target과 통신하는 모든 lane(페이지 crawl, 헤드리스 브라우저 context, asset 다운로드)이 credential을
target 자신의 origin에만 보냅니다.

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

### 쿠키 명령 조합

아래 조합은 모두 받은 `Cookie` 헤더를 기록하는 서버로 정적 crawl과 헤드리스 브라우저 양쪽에서
확인했습니다.

```bash
# 플래그 하나에 쿠키 하나, 또는 플래그 하나에 ";"로 구분한 여러 개
bundleInspector scan https://app.example.com -c "session=abc123" -c "csrftoken=xyz"
bundleInspector scan https://app.example.com -c "session=abc123; csrftoken=xyz"

# DevTools나 Burp에서 복사한 Cookie 헤더 전체
bundleInspector scan https://app.example.com -H "Cookie: session=abc123; csrftoken=xyz"

# 쿠키와 API key 헤더, bearer token을 함께
bundleInspector scan https://app.example.com -c "session=abc123" -H "X-Api-Key: k" --bearer-token "$TOKEN"

# 값은 환경 변수에서 가져와 입력하는 명령에 남기지 않기
export SESSION='abc123'                        # PowerShell: $env:SESSION = 'abc123'
bundleInspector scan https://app.example.com -c "session=$SESSION"

# 파일: "Cookie: ..." 한 줄, Netscape cookies.txt export, JSON cookie export
bundleInspector scan https://app.example.com --cookies-file cookies.txt
bundleInspector scan https://app.example.com --headers-file headers.txt     # Cookie: 줄도 넣을 수 있음
```

같은 쿠키를 설정 파일로:

```yaml
# my-scan.yml
auth:
  cookies:
    session: abc123
    csrftoken: xyz
  headers:
    X-Api-Key: k
```

```bash
bundleInspector scan https://app.example.com --config my-scan.yml
bundleInspector scan https://app.example.com --config my-scan.yml -c "session=fresh"    # -c가 우선
```

- `Cookie` 헤더(`-H`, `--headers-file`, `auth.headers`)는 쿠키로 읽습니다. 그 pair들이 cookie jar에
  합쳐지고, 각 요청이 보내는 `Cookie` 헤더 하나는 그 jar로 만들어지며, 헤더를 그대로 보내지는
  않습니다. 같은 이름을 양쪽에 주면 `-c`(또는 `auth.cookies`)가 우선합니다.
- `;`는 쿠키를 구분하는 문자이며 쿠키 값의 일부가 아닙니다. `session: "abc123; csrftoken=xyz"` 같은
  설정 항목은 거부됩니다(`give each cookie separately`). 쿠키마다 `-c`나 항목을 따로 주세요.
- `-v`는 스캔 시작 전에 설정된 헤더와 `Cookies: <n> configured`를 출력하므로 세션이 읽혔는지 바로
  확인할 수 있습니다.
- 재구성된 요청을 내 세션으로 replay하는 것은 별도 단계입니다([`replay`](#replay--일괄-재실행-자료)).
  material은 쿠키를 `BI_REPLAY_COOKIE`로 참조하고 `curl -b "$BI_REPLAY_COOKIE"`로 보냅니다.

```bash
bundleInspector scan https://app.example.com -c "session=abc123" --job-id app
bundleInspector replay --job-id app -o ./replay
export BI_REPLAY_COOKIE='session=abc123; csrftoken=xyz'
export BI_REPLAY_TOKEN='<내 bearer/API token>'
sh ./replay/replay-unattributed.sh
```

### 전체 `Cookie:` 헤더 재사용

큰 브라우저 세션을 재사용하는 가장 쉬운 방법은 `--cookies-file`입니다: DevTools의 `Cookie: …` 헤더 전체를 텍스트 파일에 붙여넣고 지정하면 됩니다(`-H "Cookie: …"`는 같은 쿠키를 명령줄에서 바로 보냅니다). `--cookies-file`은 다음을 모두 받습니다:

- **쿠키 헤더 문자열** — `Cookie: a=1; b=2; …` (`Cookie:` 접두사는 선택),
- **Netscape/curl** 쿠키 파일,
- **JSON 배열**(브라우저 확장 익스포트) 또는 **EditThisCookie** JSON.

```bash
# cookies.txt 에 한 줄:  Cookie: WMONID=…; sso_key=…; JSESSIONID=…
bundleInspector scan https://app.example.com --cookies-file cookies.txt --scope "*.example.com"
```

긴 세션에는 `-c name=value` 보다 이 방식을 권장합니다: 셸 이스케이프가 전혀 필요 없고(값에 `$`, `%`, `:`, `=`, 빈 값이 있어도 됨), 다른 방식과 마찬가지로 쿠키가 헤드리스 브라우저의 쿠키 jar에 들어갑니다. 파일은 라이브 세션이므로 **비밀로 취급**하고 커밋하지 마세요.

### 한 번에 여러 사이트 (사이트별 세션)

`scan`은 URL 여러 개와 [targets 파일](#다중-target-스캔)을 받습니다. cookie jar는 보통 한 사이트에만
유효하므로, 다중 사이트 run은 세션을 분리해서 유지합니다. 각 target origin에는 jar가 **그 host에
대해** 기록한 cookie만 전송되고, 그 밖의 것은 전송되지 않습니다. `--cookies-from`은 target host마다
한 번씩 브라우저 cookie를 읽습니다.

```bash
# 브라우저 export가 host별로 기록한 cookie를 각 사이트에
bundleInspector scan https://app.example.com https://portal.other.com \
  --cookies-file cookies.txt --scope "*.example.com,*.other.com"

# 모든 사이트에 유효한 SSO cookie 하나
bundleInspector scan https://app.example.com https://admin.example.com \
  -c "sso=$SSO" --share-credentials-across-targets

# targets 파일로 사이트마다 세션 하나
bundleInspector scan --targets-file targets.yml
```

```yaml
# targets.yml
targets:
  - url: https://app.example.com
    auth:
      cookies: {session: A-SESSION}
  - url: https://portal.other.com
    auth:
      cookies_file: portal-cookie.txt      # 한 줄: Cookie: session=...
```

브라우저 export(Netscape나 JSON 파일을 준 `--cookies-file`)와 `--cookies-from`은 cookie별 host를
가지므로 귀속이 가능합니다. `Cookie:` 헤더만 담은 cookies 파일에는 host가 없습니다. 다중 사이트
run에 `--cookies-file`로 주면 `-c`처럼 거부되고(메시지는 `--cookie`를 가리킴), targets 파일의
`auth.cookies_file`로 주면 그 target에 묶여 그 target의 origin으로 전송됩니다. 직접 전달하는
credential — `-c/--cookie`, `-H/--header`, `--bearer-token`, `--basic-auth` — 은 host가 없습니다.
이를 모든 target에 보내면 각 사이트에 다른 사이트의 세션을 넘기게 되므로, 이들을 지정한 다중
target run은 broadcast 대신 **거부**됩니다. 두 가지 방법이 있습니다.

- credential이 실제로 모든 target에 걸쳐 있다면(단일 SSO cookie 등)
  `--share-credentials-across-targets`로 명시합니다.
- 사이트마다 따로라면 [targets 파일](#다중-target-스캔)에서 그 target의 `auth` 블록으로 주거나,
  config file의 `auth.per_origin`에 origin별로 bind합니다
  ([`CONFIG_REFERENCE.md`](CONFIG_REFERENCE.md#auth) 참고).

per-origin credential은 해당 사이트를 건드리는 **모든** lane에 적용됩니다. page crawl, headless
browser context, asset download 전부입니다. 따라서 인증된 다중 사이트 run이 어떤 사이트의 asset은
인증된 상태로 내려받으면서 page는 익명으로 crawl하는 일은 발생하지 않습니다.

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

직접 생성한 reporter(`JSONReporter`, `SARIFReporter`, `DashboardReporter`)는 legacy 인자
`mask_secrets`, `secret_visible_chars`를 받지만 무시합니다. truthy `mask_secrets` 또는 `4`가 아닌
`secret_visible_chars`를 주면 리포트 경고와 같은 문구의 `LegacyMaskingOptionWarning`
(`bundleInspector.core.report_finalizer`의 `UserWarning` 하위 클래스)을 한 번 냅니다. 출력은 바뀌지
않습니다.

---

## 동작 원리

`scan` 파이프라인은 8단계로 실행됩니다(`analyze`는 동등한 로컬 파이프라인 실행):

1. **Crawl** — JS 발견(정적 HTML 수집기 — 외부 `<script src>` **및 인라인 `<script>` 본문** — 링크와 선언된 route를 탐색하는 선택적 헤드리스 렌더, 빌드 매니페스트 프로빙, import와 런타임 참조(webpack chunk map, worker, service worker 등록, `importScripts`, Vite preload 목록, Next.js build manifest)를 따라가는 dependency frontier); host가 있는 `http(s)` URL인지 검사한 시드; response-observed headless HTTP/WS traffic만 runtime 분석에 들어가며 attempted/blocked/dispatched telemetry는 분리.
2. **Download** — 도메인별 레이트리밋·동시성 세마포어·hop별 스코프·URL 검사·크기 상한(first-party·스코프 안 URL은 간격 없이 storage ceiling까지)·콘텐츠 해시 중복 제거로 JS 다운로드. 페이지와 classic 스크립트는 브라우저의 인코딩 규칙으로 디코딩(module 스크립트는 UTF-8).
3. **Normalize** — raw content-hash artifact를 유지하고, raw-literal monotonicity 검사를 통과한
   일반 JS만 선택적으로 beautify하며, generated/original line mapping과 bounded inline/external
   source map(`sourceMappingURL` directive, 없으면 `SourceMap`/`X-SourceMap` response header,
   그것도 없으면 선택적 `<script>.map` 탐색 1회)을 해석. TS/JSX 형태 또는 literal을 잃는 후보는
   raw-equivalent 유지.
4. **Parse** — JS/JSX/TypeScript/TSX language hint가 있으면 해당 Tree-sitter 문법을 먼저
   사용하고, 힌트가 없는 입력은 선택적 Acorn 및 legacy/recovery 순서로 AST 생성. hint가 있는
   JS/JSX의 syntax error는 힌트 없는 순서로 fallback.
5. **Analyze** — provenance-aware built-in/custom rule, typed dataflow, context filtering, enh1 gating, position mapping 실행 뒤 페이지 location으로 만든 URL 구성, 문자열 literal의 base64 텍스트 재분석, request별 재구성. module export는 correlation 전에 한 번들의 chunk 사이에서 연결. source-map `sourcesContent`는 원본 소스마다 별도 작업 단위의 bounded virtual-source evidence로 분석하고, 부분 파싱된 파일은 파싱된 문장 구간에서 flag·route·taint detector를 다시 실행하며, configured loss를 명시.
6. **Correlate** — 상대경로로 import한 ES module 사이의 cross-module taint flow를 연결하고 observation-safe enh2 annotation 뒤 canonical exact import/re-export/dynamic/runtime identity로 deterministic directional edge와 cluster 구축. partition-fair work cap은 graph를 조용히 자르지 않고 exact 또는 lower-bound/unknown drop telemetry를 기록.
7. **Classify** — raw risk/severity를 부여한 뒤 raw evidence를 덮어쓰지 않고 canonical effective triage 추가.
8. **Report** — finding/report/checkpoint 조립·요약·영속화. console, dashboard, SARIF, MCP가 같은 effective operational projection을 사용하면서 raw audit value를 보존.

---

## 참고 & 제약

- **내장 프록시 미지원.** `--proxy` 플래그가 없어 트래픽을 Burp/ZAP 같은 상위 프록시로 라우팅하지 않습니다. 필요하면 OS/네트워크 레벨에서 가로채세요.
- **종료 코드.** `0` = 성공(발견이 **있어도**), `1` = 오류/중단, `2` = `--fail-on` effective-severity gate 또는 `--fail-on-tier` effective-tier gate 발동. 두 플래그가 모두 없으면 발견 기반 게이트가 없어 발견이 있어도 `0`으로 종료됩니다 — gate 플래그를 쓰거나 리포트/SARIF로 판정하세요. (잘못된 CLI 인자도 Click에 의해 파싱 단계에서 `2`로 종료되지만, 스캔 전·리포트 미생성 시점이라 게이트 발동과 구분됩니다.)
- **설정 파일 전용 항목.** 주요 예로 `interactive_clicking`,
  `block_state_changing_requests`, `route_param_placeholder`, `probe_chunk_directories`,
  `probe_sourcemaps`, `first_party_analysis_timeout_ceiling`, `base64_rescan`, `min_severity`,
  `min_risk_tier`가 있으며
  `--config` YAML/JSON 파일로 지정합니다.
- **`on_state_change_attempt` 승인 callback**은 저수준 `HeadlessCollector` integration
  point이며 CLI option이나 wiring된 high-level `BundleInspector` API가 아닙니다. callback이
  없으면 guarded state-changing request를 차단합니다.
- **중복 쿠키 이름**은 헤더 문자열에서 뒤 값이 채택됩니다(last-wins).
- **Headless response memory bound.** 신뢰할 수 있는 `Content-Length`는 capture 전에
  거부하지만, length가 없거나 거짓인 한 response는 Playwright `response.body()`가 materialize한
  뒤에야 body 크기(`max_file_size`, first-party URL은 storage ceiling)를 검사할 수 있습니다. capture semaphore는 동시성만 제한하고 이 한
  response allocation을 제한하지 않습니다.
- **정적 분석 경계.** dynamic code, unresolved cross-file/runtime value, server-side
  authorization/validation, 의도적으로 bounded cap은 여전히 FP/FN을 만들 수 있습니다.
  0-finding 결과를 해석하기 전에 `Report.completeness`를 확인하세요.
  `provenance-assumed` tag가 붙은 finding은 분석한 파일 밖의 코드에 대한 명시된 가정에 기대며,
  형태로 인식한 sink(bundler module 값 위의 컴파일된 factory 호출)는 같은 이름을 쓰는 React·Vue가
  아닌 module에서도 발생할 수 있습니다. 모듈 간 데이터 흐름은 분석한 두 파일 사이의 상대경로 named
  import와, 완료된 module body가 export binding에 남긴 값만 연결합니다. export한 객체, source를
  반환하는 함수, module body가 실행하지 않고 export나 global 속성으로도 호출 가능하게 되지 않은
  함수는 따라가지 않습니다.
- **서버 정보는 추정입니다.** CDN은 뒤의 서버를 가리고, 헤더는 무엇으로든 바꿀 수 있습니다. 근거가 없는
  host는 "식별 못 함"이지 "서버가 없음"이 아닙니다. 버전은 서버가 말하거나 동작이 증명하는 값이며 패치
  수준이 아닙니다. 배포판은 번호를 바꾸지 않고 보안 문제를 고칩니다. `waf` 그룹에서 "반응이 관찰되지
  않음"은 필터가 없다는 뜻이 아닙니다. `origin` 그룹이 적은 주소는 단서이지 증명이 아닙니다.
- **악의적 입력은 그 값에서 처리합니다.** 대상이 제어하는 값 하나가 더 이상 파일, 페이지, 리포트
  전체를 침묵시키지 않습니다. 매우 긴 숫자 literal과 `Infinity`, 짝이 없는 surrogate, NUL byte,
  Python이 컴파일할 수 없는 정규식 형태 문자열, 브라우저 목록에 없는 `charset` label, 브라우저가
  거부하는 `<base href>`, HTTP 요청으로 보낼 수 없는 링크나 redirect를 그 값에서 처리합니다. 요청할
  수 없는 URL은 `download_policy_skip`으로 건너뛰고, 한 페이지의 정적 또는 manifest 수집 단계 실패는
  `static_crawl_failed` / `manifest_crawl_failed`(운영체제 오류일 때만 retryable)로 기록하며 크롤은
  계속됩니다.
- **검증된 Step-45 closure와 residual.** 지원되는 direct/member/constant-alias `atob` 형태와
  async/Promise continuation, 실제 소비된 generator/async generator, source-order가 확정된
  함수 재할당, direct `bind`/`call`/`apply` 호출을 통한 정확한 propagation은 provider
  credential, HTTP endpoint literal, computed DOM sink key를 복원합니다. 무관한 raw literal은
  finding으로 유지하고 dynamic/encrypted/ambiguous/unsupported 흐름은 abstain합니다. Encoded
  finding에는 `static-transform-atob`, `encoded-source`가 붙습니다. Public/privileged MCP는
  선택된 원문 값을 보존하며 encoded credential subject와 요청 URL에 쓰인 decoded plaintext도
  포함합니다. 내부 evidence witness와 reconstruction recipe는 typed projection에 포함하지 않습니다. 재현된 local `location` shadow case는 abstain하고 실제 flag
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
| 설치 실패(`requires a different Python`, `externally-managed-environment`, `ensurepip is not available`, `No module named pip`, `command not found`) | [설치 문제 해결](#설치-문제-해결)을 보세요. Python 3.10-3.14로 가상환경을 만들고(`uv venv --python 3.13 .venv`) 시스템 Python이 아닌 그 가상환경에 설치합니다. |
| target이 세션 쿠키를 받지 못함 | `-v`로 실행해 `Cookies: <n> configured`를 확인하세요. 쿠키마다 `-c`를 주거나(한 `-c`에 여러 개면 `;`로 구분) 헤더 전체를 `-H "Cookie: …"`나 `--cookies-file`로 주세요. 다중 target run에서는 `--share-credentials-across-targets` 없이 직접 준 credential이 거부되므로, 사이트별 세션은 targets 파일이나 브라우저 export로 주세요. [쿠키 명령 조합](#쿠키-명령-조합) 참고. |
| `Error: Invalid value for '--config'` | 설정 파일이 파싱되지 않거나 값이 유효하지 않습니다. 메시지가 필드를 알려줍니다(예: 쿠키 값에 `;`가 있으면 `give each cookie separately`). |
| `scan`에서 `playwright`/브라우저 오류(`headless_browser_not_installed`, `Executable doesn't exist` 등) | `playwright install chromium` 실행, 또는 `--no-headless`(headless 수집 비활성화 profile) 사용. 정적/매니페스트 수집은 계속 돌지만 SPA는 headless browser가 있어야 JS를 얻을 수 있습니다. |
| `playwright install`이 `SELF_SIGNED_CERT_IN_CHAIN`으로 실패 | TLS를 가로채는 프록시(사내 MITM)가 Node 다운로드를 깨뜨리는 경우. **안전한 해결:** 프록시 루트 CA를 지정 — `setx NODE_EXTRA_CA_CERTS C:\경로\corp-root-ca.pem` 후 셸 재시작하고 재실행. **빠른(비보안) 해결:** `$env:NODE_TLS_REJECT_UNAUTHORIZED=0; playwright install chromium` (해당 세션만). 프록시가 필요하면 `$env:HTTPS_PROXY`도 설정. |
| 스캔이 너무 공격적/시끄러움 | `--config examples/scan-profiles/conservative.yml` 사용, `--rate-limit` 상향, `max_concurrent` 하향 |
| Acorn 경로가 안 쓰임 | Acorn은 선택 사항입니다. Node.js가 `PATH`에 있고 `acorn`을 찾을 수 있으며 `BUNDLEINSPECTOR_NATIVE_PARSER=1`인지 확인하세요. language hint가 있는 최신 입력은 의도적으로 Tree-sitter를 먼저 사용합니다. |
| 재개가 처음부터 다시 돎 | 동일 `--job-id`에서 설정(프로파일/룰/스코프/`--bounded-first-party` 등)이 바뀌어 오래된 상태가 의도적으로 무효화됨. 이전 버전의 분석이 쓴 리포트와 체크포인트도 재사용하지 않음. 다중 target 스캔에서는 설정이 바뀐 target만 처음부터 시작하며, target을 추가하거나 제거하면 대개 다른 target의 설정도 바뀜 |
| 이전 보고서에 마스크가 남음 | 새 분석은 마스킹하지 않음. 이미 덮어쓴 값은 원본 소스를 다시 분석해야 복구 가능 |
| 큰 로컬 번들이 느림 | 파일 하나는 CPU 하나로 분석합니다. 최소화된 코드는 빠른 데스크톱 CPU에서 MiB당 75~100초가 걸립니다. 여러 파일은 CPU 4개까지 나눠 쓰며, 더 쓰려면 `performance.workers`를 올리세요. worker 한도보다 많은 메모리가 필요한 스크립트는 [텍스트로 읽습니다](#텍스트로-읽는-스크립트). fidelity tradeoff가 허용되면 config에서 beautify/source map을 끄거나 독립 input set을 나누세요. AST node가 100,000개를 넘는 번들도 이제 건너뛰지 않고 분석하므로 이전보다 오래 걸립니다. |
| 콘솔에 `analysis deadline reached (<seconds>s): rule analysis incomplete`가 표시됨 | 자산의 작업 제한 시간(격리 실행 또는 원격 프로세스 풀)이 모든 룰이 실행되기 전에 끝났습니다. `rule_analysis_incomplete` issue(사유 `analysis_deadline`)에 이름이 나온 룰은 완료되지 않았고 나머지 룰의 finding은 유지됩니다. `parser.analysis_worker_timeout` 또는 `parser.analysis_worker_timeout_per_mib`를 늘리세요. |
| 스캔이 404를 받는 `.map` 또는 chunk 디렉터리 요청을 보냄 | 기본 설정에서는 정상입니다. 소스맵을 선언하지 않은 first-party 스크립트마다 `<script>.map` 탐색 1회(디렉터리당 최대 8번 miss)와 chunk 디렉터리 listing 탐색을 보냅니다. `parser.probe_sourcemaps: false`와 `crawler.probe_chunk_directories: false`를 지정하거나 `ultra-safe`/`conservative`를 사용하세요. |
| **서버 정보**가 어떤 host를 "식별 못 함"으로 표시 | 응답에 제품을 말하는 것이 없습니다. 시험할 권한이 있는 시스템이면 `--server-probes basic`이나 `extended`로 더 물을 수 있습니다. "CDN 뒤에 가려짐"은 CDN만 답했다는 뜻입니다. |
| `server_info_incomplete`의 이유가 `blocked_by_edge` | host가 `429`, challenge 또는 차단 페이지로 답했거나 연결이 실패해서 그 host의 탐침이 멈췄습니다. 스캔과 finding에는 영향이 없습니다. 그룹을 줄이거나 `server_info.probe_interval_s`를 올리거나 `waf`를 빼세요. |
| `--server-probes all`이나 `waf` 뒤에 사이트가 접속을 거부 | 필터가 사용자의 주소를 한동안 차단했을 수 있습니다. 기다리거나 운영자에게 문의하세요. `basic`과 `extended`는 필터가 찾는 문자열을 보내지 않습니다. |
| `server_info_incomplete`의 이유가 `resolver_unavailable` | 방화벽 차단 등으로 DNS-over-HTTPS 서비스에 접속하지 못했습니다. `server_info.doh_resolver`로 다른 서비스를 고르거나 `dns`를 빼세요. 스캔이 스스로 다른 resolver로 바꾸지는 않습니다. |
| MCP가 시작되지만 job이 없음 | `scan`/`analyze`와 정확히 같은 `cache_dir`를 사용하세요. ownerless legacy job은 의도적으로 보이지 않습니다. |
| `bundleInspector-mcp` 실행이 멈춘 것처럼 보임 | stdio에서는 정상입니다. MCP client가 process를 실행하고 stdin/stdout으로 protocol message를 교환하도록 설정하세요. |
| `bundleInspector-mcp-privileged`가 시작을 거부함 | signed `--config`와 전용 `--config-key`를 모두 지정하거나 문서의 두 환경변수를 모두 설정하세요. closed payload를 바꾼 뒤에는 다시 서명해야 하며 `.public-view-key`를 재사용하면 안 됩니다. |
| 대시보드 AI reference로 privileged analysis/finding을 찾지 못함 | signed profile이 대시보드의 정확한 persisted `report_id`, 동일 cache/owner principal, 동일 remote/local analysis kind를 사용하는지 확인하세요. Reference는 lookup aid일 뿐 grant 범위를 넓히지 않습니다. |
| 로컬 분석 handoff에 live target이 없음 | 해당 asset의 raw ID 또는 SHA-256 content hash로 선택되는 모호하지 않고 만료되지 않은 signed `local_target_mappings` 항목을 하나 추가하세요. BundleInspector는 로컬 파일 경로에서 배포 target을 추론하지 않습니다. |
| Windows에서 한글 등 비ASCII 콘솔 출력이 깨짐 | 자동 처리됨 — `bounded`를 포함한 모든 명령이 stdout/stderr를 UTF-8로 강제하므로 `PYTHONIOENCODING` 설정 불필요. UTF-8 지원 터미널(예: Windows Terminal) 사용 |
| `--cookies-from`이 쿠키를 못 가져옴 | DB(및 `-wal`)를 복사하므로 브라우저를 켜둔 채로 가능합니다. 필수 `cryptography` 의존성이 지원되는 Chrome/Edge/Chromium 값을 Windows에서 복호화합니다. 그래도 비면 app-bound 암호화(Chrome 127+)일 수 있으므로 쿠키 확장으로 JSON을 내보내 `--cookies-file`을 사용하세요. |

---

인가된 보안 테스트를 위해 만들어졌습니다. 책임감 있게 사용하세요. 짧은 버전은 [README](../README.ko.md)를 참고하세요.

<!-- evidence-meaning-governance-snapshot -->
현재 검증의 공개·고정 코퍼스 검사는 라벨로 정의된 범위에서 통과했습니다. 이 결과를 외부
애플리케이션 전체의 커버리지나 보편적인 FP/FN 비율로 확대하지 않습니다.
