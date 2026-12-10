# email-signup 서버

이메일 가입 엔드포인트를 제공하는 독립 Go 모듈(`example.com/chat-server/server`)이다.
코어(`example.com/chat-server`)는 stdlib-only로 그대로 두고, DB·비밀번호
해싱과 같은 인프라 의존은 이 모듈 안에 둔다. 가입(LOU-6)은 세션 발행(LOU-7)과
함께 동작한다.

## 구성

| 경로 | 허용 import |
| --- | --- |
| `cmd/server` | `internal/app`, `internal/adapter/postgres`, `internal/httpapi` |
| `internal/app` | 표준 라이브러리 |
| `internal/httpapi` | 표준 라이브러리, `internal/app` |
| `internal/adapter/postgres` | 표준 라이브러리, `internal/app`, pgx, `golang.org/x/crypto/bcrypt` |
| `migrations/0001_init.sql` | `users` 테이블 생성(이메일 UNIQUE) |
| `migrations/0002_sessions.sql` | `sessions` 테이블 생성(digest UNIQUE, `expires_at`) |

`internal/app`는 `UserStore`·`Hasher` 인터페이스만 의존한다. postgres
어댑터는 `UserStore`를, `Hasher`는 bcrypt를 구현한다. `httpapi`는
`Signuper`·`Sessioner` 인터페이스를 사용해 `app.Service`와 결합된다.
가입 성공 시 `app.Service`는 사용자와 세션을 하나의 트랜잭션에 원자적으로
저장하고 불투명 token을 반환한다.

## 엔드포인트

`POST /signup` — 본문 JSON:

```json
{ "email": "a@b.com", "password": "secret", "nickname": "nick" }
```

- 세 필드 모두 필수. 누락·빈 값은 `400`이며 데이터베이스 삽입 없이 종료한다.
- 이메일 형식이 올바르지 않으면 `400`.
- 비밀번호는 72 바이트 초과 시 `400`(bcrypt 한도). 초과 입력은 잘리지 않고 거부한다.
- 이메일이 이미 존재하면 `409`(`users.email` UNIQUE 제약이 동시 요청에서도
  한 행만 보장).
- 닉네임은 중복을 허용한다.
- 성공은 `201`이며 본문은 `{"user_id": "<uuid>"}`만 반환한다.
- 성공 시 서버측 PostgreSQL 세션과 함께 `Set-Cookie: session`을 발행한다.
  token은 `crypto/rand`로 만든 32 바이트 불투명 값이며 응답 본문에 노출되지
  않는다. DB에는 SHA-256 다이제스트만 저장한다.
- 인증 실패(400/409/500)에는 cookie를 발행하지 않는다.
- 비밀번호 해시·시크릿·raw token은 로그·응답에 노출하지 않는다.

`GET /me` — `session` cookie가 있는 요청의 user_id를 반환한다:

- 유효한 cookie는 `200`이며 본문은 `{"user_id": "<uuid>"}`를 반환한다.
- cookie가 없거나, 값이 비어 있거나, 알 수 없거나, 만료된 cookie는 `401`이다.
- 만료는 DB가 강제한다(`expires_at > now()`). cookie lifetime과 동일하게
  7일로 설정된다.

## DB 스키마

`migrations/0001_init.sql`은 새 데이터베이스에 `users` 테이블을 만든다.
이메일은 UNIQUE, 비밀번호는 bcrypt 해시로 저장한다.

```sql
CREATE TABLE IF NOT EXISTS users (
    id            uuid        NOT NULL PRIMARY KEY,
    email         text        NOT NULL UNIQUE,
    nickname      text        NOT NULL,
    password_hash text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
```

`migrations/0002_sessions.sql`은 `sessions` 테이블을 만든다. 세션 token은
`crypto/rand` 32 바이트 불투명 값이고 DB에는 SHA-256 다이제스트만 저장한다.
만료(`expires_at`)는 가입 시 7일로 설정되며 조회 시 `expires_at > now()`로
DB가 강제한다.

```sql
CREATE TABLE IF NOT EXISTS sessions (
    user_id      uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_digest text        NOT NULL UNIQUE,
    expires_at   timestamptz NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
```

가입과 세션 발행은 하나의 트랜잭션에 원자적으로 이루어진다. 사용자 삽입이
실패하면(이메일 중복 등) 세션은 남지 않는다.

## 쿠키

`Set-Cookie: session`은 `HttpOnly`, `SameSite=Lax`, `Path=/`로 발행되며
Max-Age가 7일(세션 만료와 동일)이다. `Secure` 속성은 로컬 HTTP에서는
끄고, 프로덕션 HTTPS에서는 켜야 한다.

## 실행

진입점은 시작 시 `MIGRATIONS` 디렉터리의 `.sql`을 순서대로 실행해(기본
`migrations`) 신선한 스키마를 확보한 뒤 HTTP 서버를 기동한다. 종료는
`SIGINT`/`SIGTERM`을 받아 graceful shutdown 한다.

환경 변수: `ADDR`(기본 `127.0.0.1:8080`), `DATABASE_URL`(필수),
`MIGRATIONS`(기본 `migrations`), `COOKIE_NAME`(기본 `session`),
`COOKIE_SECURE`(기본 `false`; 프로덕션 HTTPS에서는 `true`로 설정해
`Secure` cookie를 발행한다).

저장소 루트에서 `task check`를 실행하면 포맷, race 테스트, 린트를 검사한다.
PostgreSQL 검증은 `PGTEST_URL`에 지정한 DB에서 각 테스트의 스키마를 만들고 종료 시 삭제한다.
`task integration`은 접속 설정이 누락되면 실패한다. 로컬 실행용 `DATABASE_URL`은 테스트 입력으로 사용하지 않는다.

서버 모듈만 점검하려면 루트에서 다음 명령을 실행한다.

```sh
(cd server && go test -race ./... && go vet ./... && go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...)
```

폐기할 DB를 띄워 실제 마이그레이션, 가입 중복 처리, 세션 생성·만료와 롤백을 검증하려면 저장소 루트에서 실행한다.

```sh
(
  set -eu
  db=$(docker run -d --rm -e POSTGRES_PASSWORD=test -p 127.0.0.1::5432 postgres:16.6-alpine)
  trap 'docker rm -fv "$db" >/dev/null' EXIT
  until docker exec "$db" pg_isready -h 127.0.0.1 -U postgres >/dev/null; do sleep 1; done
  port=$(docker port "$db" 5432/tcp)
  export PGTEST_URL="postgres://postgres:test@${port}/postgres?sslmode=disable"
  go run github.com/go-task/task/v3/cmd/task@v3.54.0 integration
)
```

로컬 API와 PostgreSQL을 함께 시작하고 실제 가입 쿠키로 `/me`를 확인하는 명령은 [루트 README](../README.md)에 있다. 기본 Compose의 PostgreSQL 포트는 컨테이너 내부에서만 열리므로, 이미 준비한 테스트 전용 DB를 쓰려면 호스트에서 접근 가능한 DSN을 `PGTEST_URL`로 지정하고 루트에서 `task integration`을 실행한다.

Postgres 이미지는 `postgres:16.6-alpine`으로 고정한다.
