# __PROJECT_NAME__

A Sefir REST API with in-memory CRUD, validation, Problem Details errors, and
OpenAPI 3.1 docs.

```bash
cargo run
cargo test
```

Open <http://127.0.0.1:3000/docs> and try:

```bash
curl -X POST http://127.0.0.1:3000/todos \
  -H 'content-type: application/json' \
  -d '{"title":"Write tests"}'

curl http://127.0.0.1:3000/todos
```

Replace the in-memory store with `sefir-data` (`Database` and `Tx`) when you
need persistence.
