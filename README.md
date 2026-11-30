# chat-server

이메일로 가입한 사용자를 PostgreSQL에 저장하고, 가입과 동시에 브라우저에 로그인 세션 쿠키를 발급하는 Go HTTP 서버다. React 클라이언트와 EDS는 `GET /me`를 호출해 이 쿠키가 어느 사용자의 것인지 확인한다.

## 1. 로컬 서버 실행

OrbStack 또는 Docker Desktop을 켠 뒤 저장소 루트에서 실행한다. Compose가 PostgreSQL과 Go API를 함께 시작하고, API가 시작될 때 `users`와 `sessions` 테이블을 만든다. 호스트에 Go나 PostgreSQL을 따로 설치할 필요는 없다.

```sh
docker compose -p chat-local -f server/compose.yaml up --build -d --wait
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/me
```

쿠키 없이 호출한 `/me`에서 **401**이 나오면 서버가 요청을 받고 있다. API는 `127.0.0.1:8080`에 열리고 PostgreSQL은 Compose 내부에서 접근한다.

## 2. 가입한 브라우저처럼 API 확인

새 터미널에서 아래 명령을 차례로 실행한다. `curl`이 임시 파일에 쿠키를 보관해 다음 요청에 보낸다. 같은 이메일로 다시 가입하면 `409`가 나온다.

```sh
jar=$(mktemp)
email="local-$(date +%s)@example.test"
curl -sS -w '\nHTTP %{http_code}\n' -c "$jar" http://127.0.0.1:8080/signup \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$email\",\"password\":\"local-demo-password\",\"nickname\":\"테스터\"}"
curl -sS -w '\nHTTP %{http_code}\n' -b "$jar" http://127.0.0.1:8080/me
rm "$jar"
```

첫 응답은 `201`, 두 번째는 `200`이며 본문의 `user_id`가 같다. 브라우저에서 확인하려면 이 API를 켜둔 채 EDS와 `chat-client`를 띄우고 클라이언트에서 가입한다. `curl`과 브라우저는 서로의 쿠키를 공유하지 않는다.

## 서비스 관리

저장소 루트에서 실행한다. `stop` 후 `start`하면 같은 컨테이너와 가입 데이터를 다시 사용한다.

```sh
docker compose -p chat-local -f server/compose.yaml logs --tail 50 server
docker compose -p chat-local -f server/compose.yaml stop
docker compose -p chat-local -f server/compose.yaml start
```

## 구조와 테스트

| 위치 | 용도 |
| --- | --- |
| `server/cmd/server` | 마이그레이션을 적용하고 HTTP 서버를 시작한다. |
| `server/internal/httpapi` · `server/internal/app` | HTTP 요청 검증, 가입과 세션 확인을 담당한다. |
| `server/internal/adapter/postgres` · `server/migrations` | 사용자와 세션을 저장한다. 비밀번호는 bcrypt 해시, 세션 토큰은 SHA-256 다이제스트로 보관한다. |
| `cmd/example` · `examples/http-redis` | Go 템플릿에서 온 독립 예제다. |

Go 1.27.4 및 Task가 있으면 루트에서 `task check`로 포맷, 빌드, race 테스트와 린트를 실행한다. Task를 따로 설치하지 않았다면 `go run github.com/go-task/task/v3/cmd/task@v3.54.0 check`를 쓸 수 있다. DB 통합 테스트에는 전용 PostgreSQL 연결 문자열(`PGTEST_URL`)이 필요하다. [API 계약, 세션 만료와 서버 설정](server/README.md)

향후 채팅 서버는 대화방과 참여자, 메시지를 PostgreSQL에 저장하고 다시 접속한 사용자의 대화 기록 조회를 담당할 예정이다. 메시지 저장을 커밋한 뒤 수신자와 이벤트를 EDS에 보내면 EDS가 연결된 클라이언트로 전달하는 구조다. 현재 브라우저로 확인할 수 있는 범위는 가입과 로그인 세션이다.
