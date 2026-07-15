# Third-Party Notices

SigmaForge is released under the MIT License (see `LICENSE`). It builds on the
following open-source projects, which retain their own licenses. SigmaForge
imports these as libraries (it does not modify or redistribute their source).

| Project | Role | License |
|---|---|---|
| [pySigma](https://github.com/SigmaHQ/pySigma) (SigmaHQ) | Core Sigma parsing/conversion engine | LGPL-2.1 |
| [pySigma-backend-splunk](https://github.com/SigmaHQ/pySigma-backend-splunk) | SPL backend | LGPL-2.1 |
| [pySigma-backend-kusto](https://github.com/AttackIQ/pySigma-backend-kusto) (AttackIQ) | Sentinel / Defender XDR KQL backend | LGPL-2.1 |
| [pySigma-backend-elasticsearch](https://github.com/SigmaHQ/pySigma-backend-elasticsearch) | Elasticsearch Lucene/ECS backend | LGPL-2.1 |
| pySigma-pipeline-sysmon / pySigma-pipeline-windows | Field-mapping pipelines | LGPL-2.1 |
| [FastAPI](https://github.com/tiangolo/fastapi) | Web framework | MIT |
| [Uvicorn](https://github.com/encode/uvicorn) | ASGI server | BSD-3-Clause |
| [Starlette](https://github.com/encode/starlette) | ASGI toolkit | BSD-3-Clause |
| [Pydantic](https://github.com/pydantic/pydantic) | Request validation | MIT |
| [PyYAML](https://pyyaml.org/) | YAML parsing (safe_load) | MIT |

**LGPL note:** pySigma and its backends/pipelines are licensed under LGPL-2.1.
SigmaForge uses them as unmodified dependencies via their public Python APIs.
Users may substitute their own compatible versions of these libraries.

**Sigma** is a project of [SigmaHQ](https://github.com/SigmaHQ/sigma). SigmaForge
is an independent, self-hosted tool and is not affiliated with SigmaHQ, AttackIQ,
or any commercial Sigma-conversion service.
