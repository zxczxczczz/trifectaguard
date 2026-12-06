# TrifectaGuard

> Python 3.12 · `FastMCP` (Streamable HTTP, Port `8000`) · `uv` Workspace · Pydantic v2 · Docker

아키텍처 및 Phase 1–3 로드맵 문서는 [docs/trifectaguard_master_architecture_roadmap.md](docs/trifectaguard_master_architecture_roadmap.md)를 참고하세요.

## Docker 개발 워크플로우

### 1. 개발용 MCP 서버 실행 (코드 마운트)
```bash
docker compose up --build mcp-server
```
Streamable HTTP MCP 엔드포인트가 `http://localhost:8000/mcp`에서 실행됩니다.

### 2. Docker 안에서 테스트(`pytest`) & 린트(`ruff`) 실행
```bash
# 회귀 테스트 실행
docker compose run --rm dev uv run --no-sync pytest -v

# 린트 검사
docker compose run --rm dev uv run --no-sync ruff check packages apps benchmarks

# 의존성 변경 후 lockfile 갱신
docker compose run --rm dev uv lock
```

### 3. Be My Agent 배포용 프로덕션 이미지 검증 (`Dockerfile`)
```bash
docker build -t tg-mcp .
docker run --rm -p 8000:8000 tg-mcp
# 또는
docker compose --profile prod up --build mcp-prod
```

## 워크스페이스 구조
- `packages/policy-schema` (`tg-policy`): YAML 정책 스키마, `default_policy.yaml`
- `packages/core` (`tg-core`): 순수 Python 보안 엔진 (파서, 룰, 3축 태깅, 점수/Floor Locking, Taint 머신, Pinning, Auto-Fix, 시뮬레이터)
- `apps/mcp-server` (`tg-mcp-server`): Phase 1 Be My Agent 배포용 FastMCP 어댑터 (4개 MCP 도구 노출)
- `benchmarks/`: `pytest` 회귀 테스트 및 악성/정상 샘플 픽스처
