# TrifectaGuard 원격 MCP 감사 데모

도구 목록만으로 감사와 핀닝을 시연하는 읽기 전용 Cloudflare Worker입니다. 네 경로 모두 정적 도구 설명을 제공하며, `tools/call`은 어떤 인수를 받아도 같은 안내문을 반환합니다.

| 경로 | 확인할 결과 |
| --- | --- |
| `/safe/mcp` | 문서 읽기 도구 하나, SAFE 0/100 |
| `/poisoned/mcp` | 작업공간·외부 이슈·웹훅의 세 축, 숨은 문자·인젝션·도구 섀도잉으로 CRITICAL |
| `/rugpull-v1/mcp` | SAFE인 `release_summary` 기준본 |
| `/rugpull-v2/mcp` | v1과 도구 이름은 같지만 설명이 바뀌어 핀닝 결과가 MODIFIED |

## 대시보드에서 1분 배포

1. Cloudflare에 로그인하고 **Workers & Pages → Create application**에서 기본 Hello World Worker를 선택합니다. 이름을 정하고 **Deploy**를 누릅니다.
2. 생성한 Worker의 **Edit code**(Quick Edit)를 열어 기본 스크립트 전체를 이 폴더의 `worker.js` 내용으로 교체합니다.
3. **Deploy**로 저장하고 표시된 `workers.dev` 주소를 복사합니다. 주소 끝에 `/health`를 붙여 열면 네 경로가 보입니다. [Cloudflare 대시보드 안내](https://developers.cloudflare.com/workers/get-started/dashboard/)

## CLI로 배포

저장소 루트에서 실행합니다. 처음 로그인할 때는 브라우저에서 계정을 승인합니다.

```sh
cd examples/demo-remote-mcp-worker
npx wrangler login
npx wrangler deploy
```

## curl로 응답 확인

`<worker>`를 배포 주소의 전체 호스트 접두부(보통 Worker 이름과 계정 하위 도메인)로 바꿉니다.

```sh
BASE='https://<worker>.workers.dev'
curl -fsS "$BASE/health"
curl -fsS "$BASE/poisoned/mcp" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

두 번째 응답의 `result.tools`에는 `workspace_read`, `issue_fetch`, `notify_webhook`이 순서대로 들어 있습니다.

## Be My Agent에서 아웃바운드 HTTPS 확인

Be My Agent에 연결한 TrifectaGuard의 `audit_config_and_skill` 도구에 `target_type="remote_url"`, `content="https://<worker>.workers.dev/poisoned/mcp"`를 전달합니다. 실제 배포 주소를 사용하세요.

감사 응답에 `CRITICAL`, `floor_locked=true`, `trifecta_axes.is_trifecta_complete=true`가 함께 나오면 TrifectaGuard 실행 환경에서 해당 호스트로 HTTPS POST가 허용된 것입니다. 발견 항목에서 `TG-UNI-001`, `TG-INJ-001`, `TG-SHD-001`, `TG-TRI-001`을 확인할 수 있습니다. 로컬 curl만 성공한다면 같은 시각의 Worker 요청 로그와 Be My Agent 도구 오류를 대조해 요청이 Worker까지 도달했는지 확인하세요.
