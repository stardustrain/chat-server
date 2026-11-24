# email-signup 서버

이메일 가입 엔드포인트를 제공하는 독립 Go 모듈(`example.com/chat-server/server`)이다.
코어(`example.com/chat-server`)는 stdlib-only로 그대로 두고, DB·비밀번호
해싱과 같은 인프라 의존은 이 모듈 안에 둔다. 가입은 로그인(LOU-7)과 분리된다.

## 구성

| 경로 | 허용 import |
| --- | --- |
| `cmd/server` | `internal/app`, `internal/adapter/postgres`, `internal/httpapi` |
| `internal/app` | 표준 라이브러리 |
| `internal/httpapi` | 표준 라이브러리, `internal/app` |
| `internal/adapter/postgres` | 표준 라이브러리, `internal/app`, pgx, `golang.org/x/crypto/bcrypt` |
| `migrations/0001_init.sql` | `users` 테이블 생성(이메일 UNIQUE) |

`internal/app`는 `UserStore`·`Hasher` 인터페이스만 의존한다. postgres
어댑터는 `UserStore`를, `Hasher`는 bcrypt를 구현한다. `httpapi`는
`Signuper` 인터페이스를 사용해 `app.Service`와 결합된다.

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
  인증 cookie·token은 생성·반환하지 않는다.
- 비밀번호 해시·시크릿은 로그·응답에 노출하지 않는다.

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

## 실행

진입점은 시작 시 `MIGRATIONS` 디렉터리의 `.sql`을 순서대로 실행해(기본
`migrations`) 신선한 스키마를 확보한 뒤 HTTP 서버를 기동한다. 종료는
`SIGINT`/`SIGTERM`을 받아 graceful shutdown 한다.

환경 변수: `ADDR`(기본 `127.0.0.1:8080`), `DATABASE_URL`(필수),
`MIGRATIONS`(기본 `migrations`).

테스트는 표준 `testing`으로 작성했다. Postgres가 필요한 통합 테스트는
`PGTEST_URL`(또는 `DATABASE_URL`)이 없으면 스킵한다.

```sh
cd server
go test -race ./...
go vet ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...

# 실제 Postgres/HTTP 검증
docker compose up -d postgres
export DATABASE_URL="postgres://app:app@127.0.0.1:5432/chat?sslmode=disable"
export PGTEST_URL="$DATABASE_URL"
go test -race ./internal/adapter/postgres
ADDR=127.0.0.1:8080 go run ./cmd/server &
curl -s -X POST http://127.0.0.1:8080/signup \
  -H 'content-type: application/json' \
  -d '{"email":"a@b.com","password":"secret","nickname":"nick"}'
docker compose down -v
```

Postgres 이미지는 `postgres:16.6-alpine`으로 고정한다.
