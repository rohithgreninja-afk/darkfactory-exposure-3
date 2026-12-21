# Exposure Stage 3

From this directory, build and run the service with Docker.

```sh
docker build -t exposure-stage-3 .
docker run --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure-stage-3
```

Check readiness with `curl http://localhost:8080/health`. Open
[the dashboard](http://localhost:8080/dashboard) and enter the operations
token from the fleet's reset or imported state. Use
`docker restart exposure-stage-3` to restart with the same state. To retain
state when replacing the container, add `-v exposure-stage-3-data:/data`
when running it and reuse that named volume.

For local development, run `python service.py` with Python 3.12. The
service defaults to port 8080 and saves state to `exposure.sqlite3` in the
working directory. Set `PORT` and `EXPOSURE_DB` to override those defaults.
