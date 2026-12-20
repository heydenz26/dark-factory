# Exposure Stage 1

The service uses only the Python 3.12 standard library. Persistent state is stored at
`/data/exposure.json` by default; mount `/data` on storage that survives container
restarts.

```sh
docker build -t exposure-stage-1 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-1
```

The service becomes ready when `GET http://localhost:8080/health` returns HTTP 200.
Set `DATA_FILE` to change the state file path. The service needs no outbound network
at runtime.
