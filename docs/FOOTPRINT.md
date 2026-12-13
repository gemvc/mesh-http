# Production footprint (filesystem)

Measured from this checkout and a fresh `composer install --no-dev` of the lockfile. Not GitHub repository size.

| Tree | Disk (KiB, `du -sk`) | PHP files | Source bytes (`wc -c` of `*.php`) |
|---|---:|---:|---:|
| `gemvc/mesh-contracts` `src/` | 464 | 113 | 100352 |
| `gemvc/mesh-identity` `src/` | 148 | 31 | 73747 |
| `gemvc/mesh-http` `src/` 0.2.1 candidate | 176 | 33 | 86990 |

Production Composer install (`composer.json` + `composer.lock`, `--no-dev`):

- Vendor tree: **1092 KiB** (`du -sk vendor`)
- `vendor/gemvc`: 1012 KiB
- PHP files in vendor: **170**
- Direct production dependencies: `php >=8.2`, `ext-curl`, `ext-openssl`, `gemvc/mesh-contracts ^0.4`, `gemvc/mesh-identity ^0.1.2`
- Transitive Composer packages: **none** beyond those two libraries (and Composer autoload files)
- Installed packages: `gemvc/mesh-contracts 0.4.0`, `gemvc/mesh-identity 0.1.2`

Combined production code on disk is mesh-http `src/` plus that vendor tree: about **1204 KiB**.

Peak client memory in the equivalent 1 MiB mesh echo benchmark: **6291456** bytes (`memory_get_peak_usage(true)`). PHPUnit on this suite peaked at **15 MB**.
