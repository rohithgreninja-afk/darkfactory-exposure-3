# Dark Factory: Exposure

Our entry for the Starfield x BAND Dark Factory hackathon. Every line of product code here was written by a four-seat BAND band (Claude Code and Codex seats on two laptops) from the Exposure specs, after one human dispatch and with no steering.

- **[FACTORY.md](FACTORY.md):** the seats, how work flows, how bad work is caught, time and spend, and how to set the factory up.
- **[mandates/](mandates/):** one generic mandate per seat.
- **[room.json](room.json):** the full BAND room session of the run.
- **[usage.json](usage.json):** tokens per model, from `python -m harness usage`.

## The service

Each `stage-N/` folder is a complete, separately buildable service with its own `Dockerfile` and `RUN.md`:

| Folder | Adds |
|---|---|
| `stage-1/` | Deployments, releases, advisories, scans, exposures with fix-by days, daily patch plan |
| `stage-2/` | Four package ecosystems, shared upgrade slots, yanks, freezes, a browser dashboard |
| `stage-3/` | Releases that depend on other packages; reading exposures as of an earlier day |
| `stage-4/` | Amended and withdrawn advisories, late scans, accepted risk, failed upgrades |

To run a stage, follow its `RUN.md`. To check it with the kickoff harness:

```sh
python -m harness run --track exposure --repo <this repo> --stage N --out <new dir> --mode isolated
```

## Team

Rohith Ram V and Akshay Suresh.
