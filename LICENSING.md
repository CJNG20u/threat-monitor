# License proposal and dependency audit

**Status:** proposal for owner approval. No project `LICENSE` file has been
applied automatically.

## Recommended project license: Apache-2.0

Apache License 2.0 is recommended for the first public release:

- permissive reuse, modification and redistribution;
- an explicit patent grant;
- patent-retaliation and attribution requirements;
- compatible with the current MIT/BSD/Apache/ISC dependency set;
- familiar for self-hosted infrastructure and commercial evaluation.

An AGPL-3.0 alternative would strongly discourage closed hosted forks. Choose it
only if the owner wants a network-copyleft policy; it is a business decision, not
a technical requirement. MIT is simpler but omits an explicit patent grant.

Before applying Apache-2.0, add the standard `LICENSE` text and a copyright
holder/name chosen by the owner. Do not publish a stable release until the owner
approves the license.

## Dependency license summary

Frontend production and development dependency metadata was audited from
`package-lock.json`:

| License family | Packages (approx.) | Notes |
| --- | ---: | --- |
| MIT | 460 | Permissive; attribution required. |
| ISC | 34 | Permissive; attribution required. |
| Apache-2.0 | 33 | Permissive; patent grant. |
| MPL-2.0 | 12 | File-level copyleft, mostly build tooling (`lightningcss`). |
| BSD-2-Clause | 6 | Permissive; attribution required. |
| BSD-3-Clause | 7 | Permissive; attribution required. |
| BlueOak-1.0.0 | 9 | Permissive, mostly build tooling. |
| CC-BY-4.0 | 1 | `caniuse-lite` data; attribution required if redistributed. |
| Other permissive combinations | 2 | `type-fest`, `victory-vendor`. |

No GPL/AGPL runtime dependency was identified in the frontend lockfile. MPL-2.0
build-time packages do not impose copyleft on the project source, but modified
MPL files must remain available under MPL.

Backend and agent runtime dependencies:

| Package | License |
| --- | --- |
| FastAPI | MIT |
| Starlette | BSD-3-Clause |
| Uvicorn | BSD-3-Clause |
| aiosqlite | MIT |
| Pydantic | MIT |
| geoip2 | Apache-2.0 |
| pycountry | LGPL-2.1-only |
| PyYAML | MIT |

`pycountry` is LGPL-2.1. It is used as an unmodified Python dependency; keep it
as a separate installed package and do not vendor or statically modify it. Review
LGPL obligations with counsel if distributing a combined proprietary product.

## Data and trademark notes

- MaxMind GeoLite2 databases are **not** included. Operators obtain them under
  MaxMind's own license and must not commit them.
- The project name, logo and screenshots are not automatically licensed for
  trademark use by third parties; address branding separately.
- Security telemetry and backups may contain personal data. Operators are
  responsible for lawful basis, retention, access control and deletion.

This document is an engineering audit, not legal advice.
