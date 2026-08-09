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

BundleInspector는 **저장된** scan/analyze 리포트를 MCP 호스트(예: Claude Desktop)에 **로컬 stdio
전용·읽기 전용** projection으로 제공해, AI가 발견 결과를 구조화된 evidence로 탐색하게 합니다.
scan·리포트 쓰기·network 접근은 하지 않습니다.

**설정** — extra를 설치하고 리포트를 만든 뒤 서버를 실행합니다:

```bash
python -m pip install -e ".[mcp]"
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
