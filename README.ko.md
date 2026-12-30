<div align="center">

<img src="images/main_banner.png" alt="BundleInspector" width="100%">

# 🔎 BundleInspector

### 자바스크립트 속에 숨은 공격 표면을 드러냅니다.

정적 **+** 동적 분석으로 자바스크립트 번들에서 숨겨진 API 엔드포인트, 하드코딩된 시크릿,
내부 도메인, 클라이언트 사이드 우회 지점을 뽑아내는 보안 스캐너 —
모의해커, 버그바운티 헌터, AppSec 엔지니어를 위한 도구입니다.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10-3.14](https://img.shields.io/badge/Python-3.10--3.14-blue.svg)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-0.1.0-brightgreen.svg)](#)
[![Headless: Playwright](https://img.shields.io/badge/headless-Playwright-2ea44f.svg)](https://playwright.dev/)
[![Output: SARIF](https://img.shields.io/badge/output-JSON%20%C2%B7%20HTML%20%C2%B7%20SARIF-orange.svg)](#-무엇을-찾나요)

[English](README.md) · **한국어** · [📖 사용설명서](docs/USER_GUIDE.ko.md)

</div>

---

## ✨ 핵심 기능

- **두 가지 모드** — 하나 이상의 라이브 사이트를 `scan`(크롤 → 렌더 → 다운로드 → 분석. target이 여러 개면 각각 따로 스캔한 뒤 리포트 하나로 병합)하거나, 로컬 번들을 **네트워크 트래픽 없이** `analyze`.
- **깊이 있는 정적 추출** — 숨겨진 REST / GraphQL / WebSocket 엔드포인트(서버사이드 `.do`/`.jsp`/`.php`/`.aspx` 경로 포함), ~100종의 시크릿, 자격증명과 별도 분류되는 클라이언트 공개 provider 설정, 내부·스테이징 도메인, 피처 플래그, 디버그 엔드포인트, 최신 **DOM-XSS/코드인젝션 sink**, 도달 가능성을 구분하는 **confirmed/probable 데이터플로우**(상대경로로 import한 ES 모듈 사이 포함), 근거 기반 **파일 업로드 표면**을 템플릿 리터럴·문자열 결합·분기·상수·alias·typed receiver·chunk 사이에서 공유하는 module export·페이지 `location`·실용적 호출 흐름까지 따라가며 해석. 모든 문자열 literal의 base64 인코딩 텍스트는 디코딩해 다시 분석.
- **사이트 뒤의 서버** — host마다 CDN, WAF, 웹 서버, 언어, 프레임워크, CMS, 연결된 서비스를 스캔이 어차피 받는 응답에서 추정하고, 등급과 근거를 함께 보여 줍니다. 기본으로는 추가 요청이 없으며, `--server-probes`는 시험할 권한이 있는 시스템에 정해진 수의 요청만 더 보냅니다.
- **production 번들 대응** — webpack/JSONP chunk wrapper와 AMD factory 안의 요청, Angular·Vue·AngularJS·jQuery·ky·ofetch/Nuxt `$fetch`(`require`·namespace import·alias·`.raw` 포함)·RTK Query·socket.io·`EventSource` client, webpack interop을 거친 axios, 컴파일된 React/Vue HTML sink, Next.js build manifest route와 webpack runtime chunk URL을 찾습니다. 모든 요청 위치는 evidence lane 하나에 들어갑니다: 증명된 요청, 파일 밖 코드나 Nuxt `$fetch`·import한 ky 같은 확립된 client의 정체에 대한 명시적 가정 아래 보고한 요청(`provenance-assumed`), method를 담은 미확인 request-site candidate, literal clue입니다. 분석의 불확실성은 호출 위치를 지우지 않고 더 약한 lane으로 옮기며, 여전히 위치를 버릴 수 있는 cap은 coverage loss로 보고합니다.
- **번들을 따라가는 수집** — `scan`은 수집한 스크립트가 런타임에 불러오는 chunk·worker·manifest도 요청하고, `SourceMap` response header를 따르며, 소스맵을 선언하지 않은 first-party 스크립트마다 `<script>.map`을 한 번 탐색하고(`ultra-safe`/`conservative`에서는 off), headless가 켜져 있으면 번들이 선언한 client route를 같은 상태변경 guard 아래에서 엽니다.
- **표시보다 먼저 정밀도 확보** — 문맥·역할 기반 시크릿 판정, 근거가 있는 플래그, endpoint가 소유하는 config 경로를 통해 구조적 신호와 공개 literal 노이즈를 탐지 단계에서 억제합니다. finding 하나는 관측된 **occurrence** 하나이지 취약점 수가 아니며, raw detector severity는 감사용으로 보존하고 effective severity를 트리아지에 사용합니다.
- **공격 정찰 기능 내장** — 7가지 고도화: 클라이언트 사이드 접근제어 게이팅, **휴면/은닉 엔드포인트**, 풀리지 않은 값을 이름 있는 placeholder로 남긴 채 HTTP/curl/fetch/PowerShell로 복사할 수 있는 요청 재구성, IDOR + HTTP 메서드-플립 힌트, SPA 라우트 맵 복원, GraphQL/WebSocket 표면, 그리고 정적 분석은 놓쳤지만 크롤 중 response가 관측된 **런타임 엔드포인트**.
- **기본이 안전** — route/click 탐색이 활성화된 동안 유발된 상태변경 요청은 기본적으로 가로채어 blocked attempt로 기록하고 차단하며, 차단된 시도는 response-observed runtime evidence로 취급하지 않습니다. third-party와 스코프 밖 host에 대한 도메인별 레이트리밋·적응형 백오프, 스코프 가드를 적용하며, 대상 자신의 first-party 요청은 대신 동시성으로 제한합니다(`--bounded-first-party`를 쓰면 이 요청에도 간격을 둠). 보고서와 MCP는 자격증명을 포함한 원본 값을 보존하므로 SARIF/JSON/HTML을 공유 시스템에 올리기 전에 검토하세요.
- **자원 경계와 회귀 gate** — 필수 Tree-sitter JS/TS/TSX 백엔드, 선택적 Acorn,
  콘텐츠 해시 중복 제거, 재개 가능한 체크포인트를 제공합니다. 스크립트가 여러 개면 PC의 메모리에
  맞춘 예산 안에서 CPU 4개까지 나눠 분석합니다. terminal 수집 손실,
  deterministic cap, 복구 불가능한 resume artifact, 상관분석 truncation은 clean zero가 아니라
  명시적 completeness issue가 되며, 추가 coverage signal이 실제 coverage loss와 analysis note를
  구분합니다. 워커에서 분석 제한 시간에 도달한 자산은 완료한 룰의 결과를 반환하고 나머지 룰을
  명시하며, 저장할 수 없는 체크포인트는 공개된 뒤 스캔이 계속됩니다.
- **워크플로에 맞는 리포트** — 단일 파일·오프라인 HTML **대시보드**(기본; 전역 검색,
  first-party focus, 패싯, 드로어, 상관/의존성 그래프, 인쇄, fuzz export), 그리고 JSON과
  **SARIF**(GitHub Code Scanning). HTML은 `file://`로 바로 열리며 자동 브라우저 계약은
  Chromium에서 검증됩니다. 영어/한국어/자동 selector는 서버나 외부 요청 없이 동작합니다.

## 🚀 설치

**Python 3.10-3.14** 필요. 3.14는 가능하면 3.14.5 이상을 쓰세요. 3.14.0-3.14.4에는 증분(incremental)
가비지 컬렉터가 들어 있었고, 메모리 사용량이 크다는 보고가 있어 CPython이 3.14.5에서 이를 되돌렸습니다.
헤드리스 스캔에는 Playwright Chromium 바이너리가 필요합니다.

**권장: [uv](https://docs.astral.sh/uv/)** — 지원 버전 CPython이 없으면 직접 내려받고 가상환경에
설치하므로, 기본 Python이 3.10-3.14 밖(예: 3.15)이거나 PEP 668로 `pip`이 막힌 기본 상태의
시스템에서도 추가 작업 없이 설치됩니다.

```bash
git clone https://github.com/g2hsec/bundleInspector.git
cd bundleInspector
uv venv --python 3.13 .venv
```

가상환경 활성화 후 설치:

| 셸 | 활성화 |
|---|---|
| **macOS / Linux (bash/zsh)** | `source .venv/bin/activate` |
| **Windows PowerShell** | `.venv\Scripts\Activate.ps1` |
| **Windows cmd** | `.venv\Scripts\activate.bat` |

```bash
uv pip install -e .
python -m playwright install chromium
```

uv는 `curl -LsSf https://astral.sh/uv/install.sh | sh`(macOS / Linux) 또는
`powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`(Windows)로
설치합니다. `--python`에는 3.10-3.14 중 한 버전(위 예시는 3.13)을 꼭 지정하세요. `uv pip`은
`pip`과 달리 지원하지 않는 Python을 거부하지 않습니다.

**pip으로** — Python 3.10-3.14가 이미 있으면 그 버전으로 가상환경을 만들고
(`python3.13 -m venv .venv`, Windows는 `py -3.13 -m venv .venv`) 위처럼 활성화한 뒤
`python -m pip install -e .`와 `python -m playwright install chromium`을 실행합니다.

**활성화 없이 명령으로 설치** — clone한 폴더에서
`uv tool install --python 3.13 --with-executables-from playwright .`를 실행한 뒤
`playwright install chromium`을 실행합니다(pipx: `pipx install --python python3.13 --include-deps .`).

clean Linux host/container에서는 Chromium OS 의존성도 함께 설치하세요.

```bash
python -m playwright install --with-deps chromium
```

> **Windows PowerShell 5.1**은 `&&`를 지원하지 않으며 `source`는 Unix shell 명령입니다. 각 줄을 따로 실행하세요. `Activate.ps1`이 차단되면("스크립트 실행이 사용 안 함") 세션에서 한 번 `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`를 먼저 실행하세요.

**설치 오류** — 기본 상태의 시스템에서 자주 나는 오류입니다. 더 많은 경우는
[설치 문제 해결](docs/USER_GUIDE.ko.md#설치-문제-해결) 표를 보세요.

| 메시지 | 해결 |
|---|---|
| `ERROR: Package 'bundleinspector' requires a different Python: 3.15.x not in '<3.15,>=3.10'` | 가상환경의 Python이 3.10-3.14 밖입니다. `.venv`를 지우고 `uv venv --python 3.13 .venv`(또는 `py -3.13 -m venv .venv` / `python3.13 -m venv .venv`)로 다시 만드세요. 3.14 가상환경인데 `'<3.14,>=3.10'`이라고 나오면 3.14 지원 이전의 체크아웃입니다. `git pull` 후 다시 설치하세요. |
| `error: externally-managed-environment` (PEP 668) | `pip`이 가상환경이 아닌 시스템 Python 또는 uv가 관리하는 Python에서 실행됐습니다. `.venv`를 먼저 활성화하거나 `uv pip install -e .`를 쓰세요. `--break-system-packages`나 `sudo pip`은 쓰지 마세요. |
| `ensurepip is not available` (Debian / Ubuntu / Kali) | `sudo apt install python3-venv`를 설치하거나 `uv venv`로 가상환경을 만드세요. |
| `No module named pip` | `uv venv`로 만든 가상환경에는 pip이 없습니다. `uv pip install -e .`를 쓰거나 `uv venv --seed --python 3.13 .venv`로 다시 만드세요. |
| `bundleInspector: command not found` | 현재 셸에서 `.venv`를 활성화하세요. `uv tool install`로 설치했다면 `uv tool update-shell`을 실행하고 새 셸을 여세요. |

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

BundleInspector는 **저장된** scan/analyze 리포트를 MCP 호스트(예: Claude Desktop)에 **로컬 stdio
전용·읽기 전용** projection으로 제공해, AI가 발견 결과를 구조화된 evidence로 탐색하게 합니다.
scan·리포트 쓰기·network 접근은 하지 않습니다.

**설정** — extra를 설치하고 리포트를 만든 뒤 서버를 실행합니다:

```bash
python -m pip install -e ".[mcp]"          # uv 가상환경: uv pip install -e ".[mcp]"
bundleInspector analyze ./dist --job-id mcp-example
bundleInspector-mcp
```

MCP client에 등록합니다. 기본 `~/.bundleInspector/cache`를 쓰면 `args`를 생략하고, 그 외에는 scan이
쓴 것과 **정확히 같은 cache root**를 전달합니다(경로가 다르면 빈 job 목록만 반환합니다):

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

**노출 범위** — 읽기 전용 도구 세 개: `list_jobs`, `get_job_status`, `get_report_page`
(report page: `findings`, `assets`, `correlations`, `clusters`)와 `bundleinspector://jobs/{job_id}`
상태 resource(`application/json` MIME). 서버가 반환한 opaque ID만 허용하며 raw artifact·config·
snippet은 반환하지 않습니다.

**더 깊은 AI / Burp workflow (opt-in)** — 별도의 **기본 비활성** privileged 서버
(`bundleInspector-mcp-privileged`)가 grant-gated evidence 도구와 선택적 host-mediated Burp 협업
workflow를 추가합니다. 설정, 전체 도구 계약, wire limit, 보안 경계는
[MCP 운영 가이드](docs/USER_GUIDE.ko.md#mcp-서버)와
[저장소 · MCP 계약](docs/CONFIG_REFERENCE.md#persistent-storage-and-mcp-contract)에 정리돼 있습니다.

## 현재 검증 상태

아래 표는 현재 전체 테스트·정적 검사·gate 검증의 범위를 수치 없이 요약합니다.

| 영역 | 상태 |
|---|---|
| **Runtime** | Python 3.10–3.14 (source). 최신 전체 테스트 실행, Ruff·mypy 결과, wheel/sdist 빌드·배포 검사와 검증하지 않은 범위는 날짜와 방법과 함께 검증 기록에 있습니다. 이 소스로 만든 wheel을 새 Windows 환경에 설치해 실행했습니다(Python 3.12에서 `scan`과 `analyze`, 3.10에서 `analyze`). 새 Linux 환경에 설치하는 검증은 하지 않았습니다. |
| **탐지** | public corpus 53 case / 2,920 label, visible frozen governance 13 case / 2,772 label의 기록된 baseline이 모두 31개 release gate를 통과했고 committed denominator 안의 labeled FP/FN은 0 — committed labeled corpus 한정이며 임의의 외부 JavaScript가 아닙니다. |
| **MCP** | public schema **6**, privileged **`mcp-ai-analysis-9` / `passive-privileged.v9`**. public three-tool 표면과 기본 비활성 privileged projection은 contract-tested입니다. 실제 Claude Desktop, 설치된 Burp MCP, 라이브 타겟은 **평가되지 않았습니다(not assessed)**. |
| **성능** | deterministic p95 / RSS / semantic 회귀 gate를 재현성 baseline으로 고정합니다 — 전후 속도 개선률 주장이 **아닙니다**. |

발견은 exploit 증명이 아니라 scanner **evidence**입니다. `CONFIRMED`는 타겟이 취약하다는 보장이
아니며, route/inventory 발견은 실제 요청으로 확인되기 전까지 reachability가 `not_assessed`입니다.
방법론·정확한 한계·corpus 수치는
[탐지 커버리지 가이드 »](docs/USER_GUIDE.ko.md#-탐지-커버리지)에 있습니다.

## 🛡️ 안전이 먼저

BundleInspector는 DoS 도구가 아니라 정찰 도구이며, 기본값이 이를 반영합니다:

- **인터랙티브 클릭 기본 OFF.** 폼 제출·삭제를 유발할 수 있는 버튼/탭을 크롤러가 클릭하지 않습니다.
- **탐색 유발 상태변경 기본 차단.** route/click 탐색이 활성화된 동안 method가 `GET`·`HEAD`가 아닌 모든 요청(브라우저의 CORS preflight는 통과)을 가로채어 **blocked attempt**로 기록한 뒤 **전송하지 않습니다**. 명시적으로 설정한 저수준 collector callback이 승인하면 예외입니다. 차단된 시도는 dispatched 또는 response-observed runtime request가 아닙니다. 세션을 끝내는 대상(logout, 세션·계정 삭제)은 열지 않습니다.
- **속도 제한 + 스코프.** 도메인별 레이트리밋(기본 `1 req/s`) + `429`/`5xx` 백오프, 엄격한 스코프 패턴. 간격은 third-party와 스코프 밖 host에 적용합니다. 대상 자신의 first-party·스코프 안 페이지·스크립트·소스맵은 요청 간격·리다이렉트 횟수·크기 제한 없이 수집하고 `max_concurrent`(기본 `10`)로 제한하며, `--bounded-first-party`를 쓰면 이들에도 모든 제한을 적용합니다. 목적지를 IP 주소로 거르지 않으므로 스코프가 허용하면 루프백·내부망·클라우드 메타데이터 호스트도 요청합니다. 내부망에 접근할 수 있는 머신에서 스캔할 때는 스코프를 좁히세요.
- **서버 탐침 기본 OFF.** `--server-probes`는 서버 소프트웨어를 식별하는 추가 요청을 보냅니다. 일부는 일부러 형식이 잘못된 요청이고, `waf`는 경보나 일시적 차단을 일으킬 수 있으며, `dns`는 스캔한 이름을 공개 DNS 서비스에 알립니다. 쿠키와 자격증명을 붙이지 않고, 스캔이 이미 접속한 스코프 안 host에만 보내며, host가 거부하면 멈춥니다. 시험할 권한이 있는 시스템에만 사용하세요.

초기 page-load 요청은 탐색 guard 대상이 아니며 method 기반 차단은 의미상 상태를 바꾸는 `GET`을
판별하지 못합니다. 설정으로 guard를 끄거나 저수준 callback으로 승인할 수도 있습니다. 가장 좁은
traffic surface가 필요하면 interactive clicking을 끄고 headless 수집을 비활성화한 profile을
사용하세요.

> **타겟이 처음이라면** **`ultra-safe`** 또는 **`conservative`** 프로파일로 시작하세요. 두 프로파일은 요청 간격, 리다이렉트 상한, 크기 제한을 대상 자신의 페이지와 스크립트에도 적용합니다(`first_party_unbounded: false`). 다른 프로파일에서 같은 효과를 원하면 `--bounded-first-party`를 추가하세요.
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

`ultra-safe`와 `conservative`는 chunk 디렉터리 탐색과 `<script>.map` 탐색도 끄고, 요청 간격·리다이렉트 상한·크기 제한을 대상 자신의 first-party 요청에도 유지합니다.

```bash
bundleInspector scan https://target.example.com --config examples/scan-profiles/conservative.yml
```

## 🧭 명령어

| 명령 | 설명 |
|---|---|
| `scan <urls…>` | 하나 이상의 **라이브** 타겟 크롤 + 분석(`--targets-file`로도 지정). target이 여러 개면 리포트 하나로 병합 |
| `analyze <paths…>` | 로컬 파일/디렉터리/글롭 분석 — **네트워크 없음** |
| `render` | 인증된 저장 보고서를 JSON / HTML / SARIF로 출력 |
| `publish` | 인증된 분석 체크포인트에서 보고서 저장·출력을 복구 |
| `replay` | 저장된 리포트에서 일괄 재실행 자료 생성 — target별 파일 하나씩, 자격증명 값 미기록, 전송 없음 |
| `bounded` | 명시적인 OS 프로세스 트리 메모리 경계 안에서 `scan` / `analyze` 실행 |
| `convert <report>` | 리포트를 JSON ⇄ HTML 로 변환 |
| `version` | 버전 출력 |

자주 쓰는 플래그: `--config`, `--rules-file`, `-s/--scope`, `-c/--cookie`,
`-H/--header`, `-o/--output`, `-f/--format {json,html,sarif}`, `-w/--wordlist`,
`--locale {en,ko,auto}`, `--api-map`, `--no-headless`, `--max-pages` / `--max-js-files` / `--max-routes`,
`--no-collection-limits`, `--targets-file`, `--bounded-first-party`, `--server-probes`, `--base-url`(`analyze`),
`--job-id` / `--resume`, `--fail-on {심각도}`,
`--fail-on-tier {P0,P1,P2}`, `--chains`, `--first-party-only`. 작업별 예시는
[대표 명령 모음](#-대표-명령-모음)에 있습니다.

인증된 여러 사이트를 한 번에 스캔할 때는 세션을 분리해 유지합니다. 각 target origin에는 jar가 그 host에 대해 기록한 cookie만 전송됩니다. 그러므로 그 때는 `--cookies-file`이나 `--cookies-from`을 사용하세요 — cookie별 host를 가지기 때문입니다. `-c/--cookie`, `-H/--header`, `--bearer-token`, `--basic-auth`는 host가 없으므로 모든 target에 보내면 각 사이트에 다른 사이트의 세션을 넘기게 됩니다. 다중 target run에서 이들을 지정하면 broadcast 대신 거부됩니다. 단일 SSO cookie처럼 실제로 모든 target에 걸치는 경우 `--share-credentials-across-targets`를 전달하고, 사이트마다 다르면 `--targets-file`에서 target마다 `auth` 블록을 주거나 config file의 `auth.per_origin`에 origin별로 bind하세요.
대시보드 locale 기본값은 `en`입니다. `scan`/`analyze` 우선순위는 명시적 CLI > `output.locale` > `en`이고, `convert`는 명시적 CLI > embedded report locale > `en`입니다. HTML을 연 뒤에도 offline selector로 언어를 바꿀 수 있습니다.
전체 레퍼런스 → [사용설명서 CLI 섹션 »](docs/USER_GUIDE.ko.md#-cli-레퍼런스)

## 🧰 대표 명령 모음

작업별로 묶은 대표 명령입니다. 모든 플래그는
[CLI 레퍼런스 »](docs/USER_GUIDE.ko.md#-cli-레퍼런스)에 있습니다.

**설정 파일과 프로필** — `--config`는 YAML 또는 JSON 파일을 먼저 읽고, 명령줄에 준 플래그가
그 값보다 우선합니다.

```bash
bundleInspector scan https://target.example.com --config examples/scan-profiles/conservative.yml
bundleInspector scan https://target.example.com --config my-scan.yml --depth 2 --rate-limit 2
bundleInspector analyze ./dist --config my-scan.yml --rules-file my-rules.yml
```

**출력 파일·형식·언어** — `-o`는 리포트 파일 이름, `-f`는 `html`(기본값)·`json`·`sarif` 중 형식,
`--locale`은 대시보드 언어(`en`, `ko`, `auto`)를 정합니다.

```bash
bundleInspector scan https://target.example.com -o report.html
bundleInspector scan https://target.example.com -f json -o findings.json
bundleInspector analyze ./dist -f sarif -o findings.sarif
bundleInspector analyze ./dist -o report.html --locale ko
bundleInspector analyze ./dist -o report.html -w all --api-map
```

**인증된 스캔** — `-c`는 `name=value` 형식이며 반복하거나 한 값에 `;`로 여러 개를 넣을 수 있고,
`-H`는 `Name: value` 형식입니다. DevTools나 Burp에서 복사한 `Cookie:` 헤더 전체는 `-H`나
`--cookies-file`로 그대로 쓸 수 있으며, 같은 이름을 양쪽에 주면 `-c`가 우선합니다. 모든 lane(페이지
crawl, 헤드리스 브라우저, asset 다운로드)이 credential을 target 자신의 origin에만 보냅니다.

```bash
bundleInspector scan https://app.example.com -c "session=abc123" -c "csrftoken=xyz"
bundleInspector scan https://app.example.com -H "Cookie: session=abc123; csrftoken=xyz" -H "X-Api-Key: k"
bundleInspector scan https://app.example.com -c "session=$SESSION" --bearer-token "$TOKEN"
bundleInspector scan https://app.example.com --cookies-file cookies.txt --headers-file headers.txt
bundleInspector scan https://app.example.com --cookies-from chrome
bundleInspector scan https://app.example.com https://admin.example.com -c "sso=$SSO" --share-credentials-across-targets
bundleInspector scan --targets-file targets.yml
```

`cookies.txt`에는 `Cookie:` 헤더 한 줄, Netscape `cookies.txt` export, JSON cookie export 중
아무것이나 쓸 수 있습니다. 여러 사이트를 한 번에 스캔할 때 `-c`/`-H` 값은
`--share-credentials-across-targets`로 모든 사이트에 유효하다고 밝히지 않으면 거부됩니다. 사이트마다
세션을 따로 주려면 targets 파일(target별 `auth.cookies` 또는 `auth.cookies_file`)이나 브라우저
export를 쓰세요. 재구성된 요청을 내 세션으로 replay하려면 `replay`가 만든 material을 실행하기 전에
`BI_REPLAY_COOKIE`(와 `BI_REPLAY_TOKEN`)를 export하세요. 쿠키는 `curl -b "$BI_REPLAY_COOKIE"`로
전송됩니다. [쿠키 명령 조합 »](docs/USER_GUIDE.ko.md#쿠키-명령-조합)

**여러 target을 한 번에** — target마다 따로 스캔한 뒤 결과를 리포트 하나로 병합합니다.

```bash
bundleInspector scan https://app.example.com https://admin.example.net --job-id estate
bundleInspector scan --targets-file targets.yml --target-concurrency 2 --job-id estate -o estate.html
```

**수집 규모와 트래픽** — 기본 상한은 페이지 100개, 스크립트 1,000개, 페이지당 route 동작
20개입니다.

```bash
bundleInspector scan https://target.example.com --no-headless --max-pages 20 --max-js-files 200
bundleInspector scan https://target.example.com --max-routes 0 --bounded-first-party
bundleInspector scan https://target.example.com --no-collection-limits --max-asset-size 32
```

**로컬 번들** — `--base-url`로 파일이 실행되는 페이지를 지정하면 상대 URL과 `location` 기반 URL이
해석됩니다.

```bash
bundleInspector analyze ./dist --base-url https://app.example.com/
bundleInspector analyze ./build --no-recursive --include-json
```

**CI 게이트** — finding이 지정한 effective severity나 risk tier에 이르면 종료 코드 `2`.

```bash
bundleInspector analyze ./dist -f sarif -o findings.sarif --fail-on high
bundleInspector scan https://staging.example.com --fail-on-tier P1 -q
```

**콘솔 트리아지** — 벤더·오탐 가능 finding을 콘솔에서 숨기고 attack chain을 출력합니다. 저장된
리포트에는 모두 남습니다.

```bash
bundleInspector analyze ./dist --first-party-only --chains
```

**재개·다시 렌더·replay·변환** — job id가 스캔의 저장 상태를 유지합니다.

```bash
bundleInspector scan https://target.example.com --job-id acme --resume
bundleInspector render --job-id acme -f sarif -o acme.sarif
bundleInspector replay --job-id acme -o ./replay
bundleInspector convert report.json -f html -o report.html --locale ko
```

**서버 정보** — 모든 스캔은 알아볼 수 있는 서버·프레임워크·서비스를 식별합니다. 둘째와 셋째 명령은
추가 요청을 보냅니다. 시험할 권한이 있는 시스템에만 쓰고, 먼저
[무엇을 보내는지](docs/USER_GUIDE.ko.md#서버-탐침-기본-off) 읽으세요.

```bash
bundleInspector scan https://target.example.com -o report.html
bundleInspector scan https://target.example.com --server-probes basic
bundleInspector scan https://target.example.com --server-probes all --server-probe-budget 24
```

**메모리 경계와 성능 receipt** — `bounded`는 OS 메모리 한도 안에서 명령을 실행하며(Linux는
`--cgroup-parent`도 필요), receipt는 소스를 담지 않는 별도 JSON 파일입니다.

```bash
bundleInspector bounded --memory-limit-mib 4096 --job-id big --status status.json -- analyze ./dist
bundleInspector analyze ./dist --performance-receipt perf.json
```

## 🔬 무엇을 찾나요

| 카테고리 | 예시 |
|---|---|
| **엔드포인트** | webpack chunk wrapper 안을 포함한 provenance-aware `fetch`/`Request`/`axios`/XHR/`EventSource` 호출, 이름 붙은 가정 아래 보고하는 ofetch(Nuxt `$fetch`, import한 `ofetch`/`useFetch`, `require("ofetch")`, namespace import, alias, `.raw`)와 import한 ky 호출(`require("ky").default` 포함), 그리고 기본값을 병합한 이들 instance의 호출, method를 담은 미확인 candidate로 보고하는 Angular/Vue/AngularJS/jQuery/RTK Query/socket.io와 이름만 있는 ky·ofetch 요청 위치, REST · `/graphql` · WebSocket URL, 템플릿·문자열 결합·URL object·상수·페이지 `location`(`base_url` 정의, Ext.Direct provider)에서 해석; 모든 request의 method·URL·header·body 재구성; 보고된 operation이 다루지 않는 실행 가능한 GraphQL 문서(예: code-split chunk 안)는 LOW `graphql_document` 단서 |
| **시크릿** | ~100종 자격증명(AWS, GCP, GitHub, Slack, JWT, 개인키) + 엔트로피 분석; AWS 문서 예제는 noise로 강등, AWS secret access key 분류와 key ID 짝 판정, `atob`/`Buffer` base64 literal 속 provider token, base64로 인코딩된 모든 문자열 literal에서 찾은 자격증명 |
| **공개 설정** | OAuth client ID, publishable provider key/SID, Firebase/Auth0 host, Sentry DSN, browser monitoring ID — INFO이며 authenticator가 아님 |
| **도메인** | 내부/스테이징 호스트, `.internal`/`.local`, `corp`·`-internal` host label, 상수 배열로 넘긴 host, 사설 IP, S3/GCS/Azure 버킷 |
| **피처 플래그** | LaunchDarkly/Optimizely/Split 키워드와 LaunchDarkly `variation()` 읽기, `featureFlags.*` 조건, `isFeatureEnabled`, admin/debug 토글, 클라이언트 측 role 검사 |
| **디버그** | `/debug` `/actuator` `/console`, 경계가 확인된 민감 `console.*` 데이터, `debugger`, dev 전용 분기 |
| **Sink & flow** | 컴파일된 React/Vue 출력을 포함한 typed modern DOM/React/Vue/code/navigation sink와 confirmed/probable source-to-sink 경로, 한 ES 모듈의 source에서 그 모듈을 import한 모듈의 sink까지 이어지는 경로 |
| **업로드** | file/blob-backed FormData 또는 multipart, 검증된 file input, client-only extension/MIME 검증 |
| **Route & runtime** | 복원된 client route(Next.js build manifest key 포함), named chunk, webpack runtime chunk URL, response-observed runtime-only endpoint, complete runtime baseline에서만 판정하는 dormancy |
| **서버 & 인프라** | host마다 CDN/WAF, 로드 밸런서, 웹 또는 애플리케이션 서버, 언어, 프레임워크, CMS, 연결된 서비스와 서버가 밝힌 버전 — finding이 아니라 등급과 근거가 붙은 추정 |

모든 발견은 **P0 → P3**(치명적 → 정보성) 위험 등급과 영향/가능성 점수를 가집니다. 점수가
과소평가하는 evidence는 고정 semantic rule이 올립니다. confirmed high-severity DOM-XSS 흐름은
P1, 상태변경 또는 admin/internal 요청 위치·내부 host·debug endpoint는 P2입니다. `--fail-on`은
effective severity를, `--fail-on-tier`는 effective tier를 기준으로 gate합니다. report는
detector severity/risk를 raw evidence로 보존하며 console gate, report filter, dashboard, SARIF,
MCP는 finding을 삭제하지 않고 noise와 제한된 low-confidence evidence를 강등하는 canonical
effective priority를 사용합니다. 또한
`complete`, `partial`, `failed`, `cancelled` analysis completeness와 machine-readable
coverage-loss issue를 typed terminal/cap/resume/graph reason과 exact 또는 명시적
lower-bound/unknown 손실 counter와 함께 보존합니다. 콘솔과 대시보드는 발견 항목을 누락했을 수
있는 issue와 analysis note를 구분하는 coverage signal을 추가로 보여 줍니다.
[탐지 커버리지 가이드 »](docs/USER_GUIDE.ko.md#-탐지-커버리지)를 참고하세요.

모든 출력과 새 저장 보고서는 자격증명·헤더·쿼리·확인된 body를 포함한 선택된 원문 값을
보존합니다. `mask_secrets`, `secret_visible_chars`, 커스텀 field-mask는 호환용 입력으로만
받으며, 하나라도 지정하면 콘솔과 보고서에 경고가 추가됩니다. 과거에 덮어쓴 값은 재분석해야 복원됩니다. HTML 텍스트 이스케이프·접근 권한·출력 크기 한도는 유지합니다.

## 📚 문서

- **[사용설명서](docs/USER_GUIDE.ko.md)** — 전체 CLI, 설정, 탐지, 안전 심층 설명, 성능
- **[설정 레퍼런스](docs/CONFIG_REFERENCE.md)** — 모든 설정 필드
- **[커스텀 룰](docs/CUSTOM_RULES.md)** — 나만의 regex / AST / semantic 룰 작성

## ⚖️ 라이선스 & 고지

**MIT License** 로 배포됩니다 — [LICENSE](LICENSE) 참고.

> **본인이 소유했거나 명시적으로 테스트를 허가받은** 시스템만 스캔하세요. 타겟의 규칙·트래픽 제한·자동화 정책을 준수할 책임은 사용자에게 있습니다. 이 저장소의 테스트 픽스처에는 탐지·원본 값 보존 검증을 위한 **가짜** 시크릿 문자열이 의도적으로 포함되어 있으며, 실제 자격증명이 아닙니다.

<!-- evidence-meaning-governance-snapshot -->
현재 검증의 공개·고정 코퍼스 검사는 라벨로 정의된 범위에서 통과했습니다. 이 결과를
외부 애플리케이션 전체의 커버리지나 보편적인 FP/FN 비율로 확대하지 않습니다.
