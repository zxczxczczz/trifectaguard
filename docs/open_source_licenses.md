# 외부 코드·데이터·도구 사용 내역 증빙·설명 자료

**팀 이름**　bingbong　　**작품명**　TrifectaGuard　　**검토 기준일**　2026년 12월 11일

## 1. 프로젝트 개요 및 자체 개발 범위

TrifectaGuard는 AI 에이전트에 로컬 설정·스킬 또는 외부 MCP를 연결하기 전에 위험을 검수하는 작품이다. 작품 고유의 코드·정책·실험 데이터는 100% 신규 자체 개발했다. 기존 작품 개선 해당 없음.

| 자체 개발 구성 | 구현한 내용 |
|---|---|
| `tg-policy` · `tg-core` | 한·영 정책, 입력 파서, 3축 경로 판별, 등급 하한 고정, 원격 조회의 SSRF 방어, SHA-256 비교, 패치 생성 및 모의 실행 |
| `tg-mcp-server` · 에이전트 구성 | 네 MCP 도구의 서버 어댑터, 빌더 도구 연결·지시문, 판정 보고서 구성 |
| 벤치마크 | 정상·위험 표본, 회귀 검증 코드와 Streamable HTTP 통합 테스트 |

**저장소 주소**　<https://github.com/zxczxczczz/trifectaguard>  
**저장소 라이선스**　별도 오픈소스 라이선스 미지정 (팀 `bingbong` 저작권 유보 · Phase 2 공개 시 MIT 적용 예정)

## 2. 런타임 외부 오픈소스 라이브러리 목록

프로덕션 Dockerfile의 설치 명령은 `uv sync --frozen --no-dev --package tg-mcp-server`다. 같은 대상의 Linux 의존성 트리(`uv tree --frozen --no-dev --package tg-mcp-server`)와 `.venv`의 설치 배포본을 대조했다. 자체 패키지 3종을 제외한 외부 런타임은 **30종**이다. MCP SDK의 `PyJWT[crypto]` 경로로 설치되는 `cryptography`, `cffi`, `pycparser`도 포함했다.

버전·라이선스·출처는 `uv run --no-sync python`으로 읽은 `importlib.metadata`의 설치 메타데이터를 기준으로 한다. 라이선스는 `License-Expression` 또는 `License` 값이며, 이중 라이선스의 선택 관계는 원문대로 표시했다.

| 패키지명 | 버전 | 라이선스 | 용도 | 출처 URL |
|---|---|---|---|---|
| annotated-types | 0.8.0 | MIT | 타입의 값 범위 등 검증 제약 표현 | <https://github.com/annotated-types/annotated-types> |
| anyio | 4.16.0 | MIT | MCP 비동기 작업과 취소 처리 | <https://github.com/agronholm/anyio> |
| attrs | 26.1.0 | MIT | JSON 스키마 검증기의 내부 객체 정의 | <https://github.com/python-attrs/attrs> |
| certifi | 2026.11.20 | MPL-2.0 | HTTPS 인증서 검증용 신뢰 루트 묶음 | <https://github.com/certifi/python-certifi> |
| cffi | 2.1.1 | MIT-0 | 암호 라이브러리의 C 함수 연동 | <https://github.com/python-cffi/cffi> |
| click | 8.5.1 | BSD-3-Clause | Uvicorn 명령행 인자 처리 | <https://github.com/pallets/click> |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | JWT 서명 검증을 위한 암호 연산 | <https://github.com/pyca/cryptography> |
| h11 | 0.16.0 | MIT | HTTP/1.1 메시지 처리 | <https://github.com/python-hyper/h11> |
| httpcore | 1.0.9 | BSD-3-Clause | HTTPX의 연결 풀과 저수준 전송 | <https://github.com/encode/httpcore> |
| httpx | 0.29.0 | BSD-3-Clause | 원격 MCP 도구 목록을 조회하는 HTTP 클라이언트 | <https://github.com/encode/httpx> |
| httpx-sse | 0.4.3 | MIT | MCP 클라이언트의 서버 전송 이벤트 수신 | <https://github.com/florimondmanca/httpx-sse> |
| idna | 3.21 | BSD-3-Clause | 국제화 도메인 이름 변환 | <https://github.com/kjd/idna> |
| jsonschema | 4.26.0 | MIT | MCP 도구의 JSON Schema 검증 | <https://github.com/python-jsonschema/jsonschema> |
| jsonschema-specifications | 2025.9.1 | MIT | JSON Schema 표준 메타스키마 제공 | <https://github.com/python-jsonschema/jsonschema-specifications> |
| mcp | 1.30.0 | MIT | FastMCP 서버와 Streamable HTTP 프로토콜 구현 | <https://github.com/modelcontextprotocol/python-sdk> |
| pycparser | 3.12 | BSD-3-Clause | CFFI가 사용하는 C 선언 구문 분석 | <https://github.com/eliben/pycparser> |
| pydantic | 2.14.4 | MIT | 감사 보고서·도구 정의·정책 모델 검증 | <https://github.com/pydantic/pydantic> |
| pydantic_core | 2.50.5 | MIT | Pydantic의 저수준 검증·직렬화 엔진 | <https://github.com/pydantic/pydantic/tree/main/pydantic-core> |
| pydantic-settings | 2.16.4 | MIT | FastMCP 서버 설정 로드 | <https://github.com/pydantic/pydantic-settings> |
| PyJWT | 2.15.1 | MIT | MCP SDK의 JWT 처리 | <https://github.com/jpadilla/pyjwt> |
| python-dotenv | 1.2.4 | BSD-3-Clause | 환경 파일 기반 설정 로드 지원 | <https://github.com/theskumar/python-dotenv> |
| python-multipart | 0.0.34 | Apache-2.0 | ASGI 요청의 폼·멀티파트 본문 해석 | <https://github.com/Kludex/python-multipart> |
| PyYAML | 6.0.4 | MIT | 한·영 탐지 정책 YAML 파싱 | <https://github.com/yaml/pyyaml> |
| referencing | 0.37.0 | MIT | JSON Schema 참조 해석 | <https://github.com/python-jsonschema/referencing> |
| rpds-py | 2026.9.1 | MIT | 스키마 참조 레지스트리의 불변 자료구조 | <https://github.com/crate-py/rpds> |
| sse-starlette | 3.7.1 | BSD-3-Clause | ASGI 서버의 이벤트 스트림 응답 | <https://github.com/sysid/sse-starlette> |
| starlette | 1.10.0 | BSD-3-Clause | MCP 서버의 ASGI 라우팅·응답 처리 | <https://github.com/Kludex/starlette> |
| typing_extensions | 4.16.0 | PSF-2.0 | 런타임 타입 표기 호환성 지원 | <https://github.com/python/typing_extensions> |
| typing-inspection | 0.4.5 | MIT | Pydantic의 타입 어노테이션 분석 | <https://github.com/pydantic/typing-inspection> |
| uvicorn | 0.55.0 | BSD-3-Clause | ASGI 서버 프로세스와 HTTP 수신 | <https://github.com/Kludex/uvicorn> |

## 3. 개발·테스트 전용 도구 목록

개발 환경에만 추가되는 배포본은 **7종**이다. 개발 그룹에도 선언된 `httpx`는 원격 감사에 사용하므로 런타임 표에서 한 번만 집계했다.

| 패키지명 | 버전 | 라이선스 | 용도 | 출처 URL |
|---|---|---|---|---|
| iniconfig | 2.3.1 | MIT | pytest 설정 파일 해석 | <https://github.com/pytest-dev/iniconfig> |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | pytest의 버전 표기 해석·비교 | <https://github.com/pypa/packaging> |
| pluggy | 1.7.0 | MIT | pytest 테스트 훅과 플러그인 연결 | <https://github.com/pytest-dev/pluggy> |
| Pygments | 2.21.0 | BSD-2-Clause | pytest 실패 보고서의 구문 강조 | <https://github.com/pygments/pygments> |
| pytest | 9.2.0 | MIT | 픽스처 회귀 및 실서버 통합 테스트 실행 | <https://github.com/pytest-dev/pytest> |
| pytest-asyncio | 1.5.0 | Apache-2.0 | 비동기 MCP 테스트의 이벤트 루프 관리 | <https://github.com/pytest-dev/pytest-asyncio> |
| ruff | 0.17.6 | MIT | Python 정적 검사와 서식 검사 | <https://github.com/astral-sh/ruff> |

## 4. 베이스 이미지·플랫폼·LLM 모델 사용 내역

| 이미지·서비스 | 적용 범위 | 출처 |
|---|---|---|
| `python:3.12-slim` | 프로덕션 컨테이너의 Python 실행 환경. 인터프리터와 OS 구성요소에는 각각의 고지가 적용된다. | [공식 이미지](https://hub.docker.com/_/python) |
| `ghcr.io/astral-sh/uv:0.11` | 이미지에서 uv 실행 파일을 복사해 잠금 파일대로 의존성을 설치하고 서버를 실행한다. uv는 MIT 또는 Apache-2.0으로 제공된다. | [Astral uv](https://github.com/astral-sh/uv) |
| Be My Agent | MCP 컨테이너 직접 빌드 및 노코드 에이전트 구성·운영에 사용하는 공모전 플랫폼 | 공모전 제공 빌더 |
| Claude Sonnet | 빌더 제공 모델. 온도 0에서 MCP 도구를 선택하고 결과를 한국어로 설명한다. | [Anthropic](https://www.anthropic.com/claude) |
| Cloudflare Workers 무료 플랜 | 원격 MCP URL 실시간 감사 시연용 읽기 전용 엔드포인트(`https://wispy-bread-cded.justwidenme.workers.dev`) 호스팅 | [Workers 요금 안내](https://developers.cloudflare.com/workers/platform/pricing/) |

## 5. 벤치마크·시뮬레이터 데이터 출처

팀이 직접 작성한 `benchmarks/fixtures/`의 합성 표본은 24종이다. 위험 사례군 14개 중 러그풀 v1은 변조 전 정상 대조군이므로 검출 기대 표본은 13개, 정상 판정 기대 표본은 11개다. 이 데이터셋의 결과는 미탐 0/13, 오탐 0/11이다.

`packages/core/src/tg_core/simulator.py`의 네 시나리오는 숨김 지시, 3축 유출, 도구 변조, 정상 읽기 전용 호출을 메모리에서 모의 실행한다. 예시 값은 `DEMO_FAKE_ENV_TOKEN_001`, `MOCK_INTERNAL_SECRET_99` 등 자체 합성 문자열이다. 픽스처와 시뮬레이터 데이터에는 실제 개인정보·시크릿·외부 저작물이 없다.

## 6. 라이선스 호환성 검토 요약

외부 Python 배포본 37종의 선언에는 MIT, **MIT-0**(`cffi`), BSD-2-Clause, BSD-3-Clause, Apache-2.0, PSF-2.0, MPL-2.0이 있다. 이 범위에서 GPL/AGPL에 따른 카피레프트 충돌은 확인되지 않았다. 배포 시 선택한 라이선스가 요구하는 저작권 고지·라이선스 원문과 해당하는 NOTICE를 보존한다.

`certifi`의 MPL-2.0은 파일 단위로 적용된다. 실행 형태로 외부 배포할 때에는 해당 버전의 MPL 적용 소스를 구할 수 있는 방법을 수령자에게 안내하며, 해당 파일을 수정해 배포하면 그 수정 소스도 MPL-2.0으로 제공한다. 컨테이너 OS와 바이너리에 동봉된 제3자 구성요소에는 각 배포본의 고지가 별도로 적용된다. [Mozilla MPL 2.0 FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/)
